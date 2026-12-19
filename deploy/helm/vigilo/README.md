# Vigilo Helm Chart

Kubernetes Helm chart for deploying the [Vigilo](https://github.com/certeu/vigilo) web platform (UI, FastAPI backend, white-box Temporal worker, optional grey-box worker, and toggleable PostgreSQL / Temporal / MailHog).

## Architecture

| Component | Kind | Exposure | Notes |
|---|---|---|---|
| **UI** (`ui`) | Deployment + Service | Sole Ingress target (`:80`) | Serves the React SPA and proxies `/api/` to the internal API Service (`:8080`) using a Kubernetes-aware nginx `ConfigMap` (replacing Docker's `127.0.0.11` resolver). |
| **API** (`api`) | Deployment + 2 Services | Cluster-internal only | Public listener on `<release>-api:8080` (reached only by UI nginx). Separate `<release>-api-internal:8081` Service for per-run worker secret redemption (never proxied or exposed via Ingress). |
| **Worker** (`worker`) | Deployment | None | Persistent white-box Temporal worker. Shares `/data/jobs` with `api` and mounts an in-memory `2Gi` `/dev/shm`. Never mounts platform, vault, database, or SMTP secrets. |
| **Grey-box worker** (`greybox-worker`) | Deployment (opt-in) | None | Disabled by default (`greybox.enabled=false`). Reuses the `api` image to execute queued grey-box runs. Receives only `VIGILO_DATABASE_URL`, `VIGILO_FERNET_KEY`, and model credentials. |
| **PostgreSQL** (`postgresql`) | StatefulSet + Service | Cluster-internal (`:5432`) | Bundled `postgres:16` by default; set `postgresql.enabled=false` to use an external managed PostgreSQL instance. |
| **Temporal** (`temporal`) | StatefulSet + Service | Cluster-internal (`:7233`) | Bundled `temporalio/temporal:1.5.0` dev server by default; set `temporal.enabled=false` and `temporal.external.address` for an external Temporal cluster. |
| **MailHog** (`mailhog`) | Deployment + Service (opt-in) | Cluster-internal (`:1025` / `:8025`) | Dev mail catcher (disabled by default; configure `smtp.*` for production relays). |

## Prerequisites

- Kubernetes 1.30+ (or 1.24–1.29 if using the legacy AppArmor pod annotation when `greybox.enabled=true`)
- Helm 3.12+
- Container images built from this repository and pushed to a registry accessible by your cluster (CI does not publish public images yet):

```bash
REGISTRY=registry.example.org/vigilo
TAG=1.1.0

docker build -t "$REGISTRY/vigilo-worker:$TAG" -f Dockerfile .
docker build -t "$REGISTRY/vigilo-api:$TAG" -f deploy/Dockerfile.api .
docker build -t "$REGISTRY/vigilo-ui:$TAG" -f web/Dockerfile web

docker push "$REGISTRY/vigilo-worker:$TAG"
docker push "$REGISTRY/vigilo-api:$TAG"
docker push "$REGISTRY/vigilo-ui:$TAG"
```

- A `ReadWriteMany` (RWX) StorageClass for `/data/jobs` if `api` and `worker` run across multiple nodes (e.g. NFS, CephFS, Longhorn RWX, EFS). On single-node clusters or when pinning both pods to one node via `affinity`, you can set `storage.jobs.accessModes: [ReadWriteOnce]`.

## Quick start (production / GitOps / Rancher)

1. Create the namespace and Secrets (or manage them via External Secrets Operator / Sealed Secrets / Vault):

```bash
kubectl create namespace vigilo

# Platform secrets
kubectl -n vigilo create secret generic vigilo-secrets \
  --from-literal=jwt-secret="$(openssl rand -hex 32)" \
  --from-literal=fernet-key="$(python3 -c 'import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())')" \
  --from-literal=postgres-password="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 32)" \
  --from-literal=database-url="postgresql+asyncpg://vigilo:<POSTGRES_PASSWORD>@vigilo-postgresql:5432/vigilo" \
  --from-literal=first-admin-email="admin@example.org" \
  --from-literal=first-admin-password="<STRONG_ADMIN_PASSWORD>"

# LLM provider credentials (pick one backend: Anthropic, Codex/OpenAI, or LiteLLM)
kubectl -n vigilo create secret generic vigilo-model-creds \
  --from-literal=ANTHROPIC_API_KEY="sk-ant-..."
```

2. Create a `values-prod.yaml`:

```yaml
global:
  imageRegistry: registry.example.org/vigilo
  imagePullSecrets:
    - name: regcred

api:
  image:
    tag: "1.1.0"
worker:
  image:
    tag: "1.1.0"
ui:
  image:
    tag: "1.1.0"

secrets:
  existingSecret: vigilo-secrets

model:
  existingSecret: vigilo-model-creds
  executor: claude

storage:
  jobs:
    storageClass: nfs-client   # an RWX StorageClass in your cluster

ingress:
  enabled: true
  className: nginx
  annotations:
    nginx.ingress.kubernetes.io/proxy-body-size: "2100m"
    nginx.ingress.kubernetes.io/proxy-buffering: "off"
    nginx.ingress.kubernetes.io/proxy-read-timeout: "3600"
    cert-manager.io/cluster-issuer: letsencrypt-prod
  hosts:
    - host: vigilo.example.org
      paths:
        - path: /
          pathType: Prefix
  tls:
    - secretName: vigilo-tls
      hosts:
        - vigilo.example.org

networkPolicy:
  enabled: true
```

3. Install the chart:

```bash
helm upgrade --install vigilo deploy/helm/vigilo \
  --namespace vigilo \
  -f values-prod.yaml
```

> **Note on auto-generated secrets:** If `secrets.existingSecret` is left empty, the chart auto-generates random JWT, Fernet, and PostgreSQL secrets and preserves them across upgrades using Helm `lookup`. Stateless GitOps tools (Argo CD, Rancher Fleet, Flux) run `helm template` without cluster `lookup`, so always use `secrets.existingSecret` for GitOps deployments.

## Enabling grey-box assessments

Grey-box mode is off by default. To enable it:

```yaml
greybox:
  enabled: true
  executor: worker
  allowPrivateTargets: false   # keep false in production
  worker:
    replicaCount: 2
```

By default, `greybox-worker` sets `seccompProfile: Unconfined`, `appArmorProfile: Unconfined`, and drops all Linux capabilities except `SETUID`/`SETGID` (mirroring `deploy/docker-compose.full.yml`) so `bubblewrap` can isolate agent-written analysis tools in unprivileged user namespaces.

If your cluster enforces Kubernetes **Restricted** Pod Security Standards and forbids `Unconfined` seccomp/AppArmor profiles, either:
- grant `baseline`/`privileged` PSS only to the Vigilo namespace (or a dedicated grey-box worker namespace/node pool), or
- override `greybox.worker.securityContext` and review `greybox.sandboxIsolation` (see [`deploy/config-reference.md`](../../config-reference.md)). With `sandboxIsolation: auto` (default), Vigilo uses `bubblewrap` when user namespaces work, else falls back to `unshare` (network namespace only), and refuses agent-written tools only if neither is available.

## External PostgreSQL & Temporal

```yaml
postgresql:
  enabled: false
  external:
    # Or supply database-url inside secrets.existingSecret / secrets.existingDatabaseSecret
    url: postgresql+asyncpg://vigilo:secret@pg.internal:5432/vigilo

temporal:
  enabled: false
  external:
    address: temporal-frontend.temporal.svc.cluster.local:7233
```

## Security & NetworkPolicies

Enabling `networkPolicy.enabled: true` creates least-privilege `NetworkPolicy` resources matching [`SECURITY.md`](../../../SECURITY.md):

- **UI**: Ingress on `:80` (optionally restricted via `networkPolicy.ingressNamespaceSelector` / `ingressPodSelector`); egress only to `api:8080` and DNS.
- **API**: Ingress on `:8080` only from `ui`; ingress on `:8081` (internal secret redemption) only from `worker`.
- **Worker**: No ingress; egress to `api:8081`, `temporal:7233`, DNS, and external endpoints (blocking link-local/metadata `169.254.0.0/16`).
- **Grey-box worker**: No ingress; egress to `postgresql:5432`, DNS, and external targets while blocking `169.254.0.0/16`, `100.64.0.0/10`, and RFC1918 private ranges by default (use `networkPolicy.greyboxExtraEgress` if your LLM gateway, forward proxy, or external Postgres lives in a private CIDR).
- **PostgreSQL / Temporal / MailHog**: Ingress only from the exact components that require them.

Additionally, the chart automatically appends this release's internal Kubernetes Service names (`<release>-api`, `<release>-api-internal`, `<release>-ui`, `<release>-postgresql`, `<release>-temporal`, and `<release>-mailhog`, including their `<svc>.<ns>`, `.svc`, and `.svc.cluster.local` forms) to `VIGILO_GREYBOX_BLOCKED_HOSTS`, and adds the internal services plus `.svc`/`.cluster.local` to `NO_PROXY`.

## Key values reference

| Value | Default | Description |
|---|---|---|
| `global.imageRegistry` | `""` | Registry prefix for `vigilo-api`, `vigilo-worker`, and `vigilo-ui`. |
| `global.imagePullSecrets` | `[]` | Image pull secrets attached to all pods. |
| `secrets.existingSecret` | `""` | Pre-existing Secret holding platform, vault, and DB keys. |
| `model.existingSecret` | `""` | Pre-existing Secret holding LLM backend credentials (`ANTHROPIC_*`, `CODEX_*`, `LITELLM_*`). |
| `model.executor` | `""` | Default executor (`claude`, `codex`, `opencode`). |
| `ui.nginx.useCustomConfig` | `true` | Mount Kubernetes-aware nginx config pointing to `<release>-api:8080`. |
| `ingress.enabled` | `false` | Expose the UI via a Kubernetes `Ingress`. |
| `worker.enabled` | `true` | Deploy the white-box Temporal pipeline worker. |
| `worker.shmSizeLimit` | `2Gi` | In-memory `/dev/shm` size for Chromium/Playwright. |
| `greybox.enabled` | `false` | Enable grey-box feature flag and `greybox-worker` Deployment. |
| `storage.jobs.accessModes` | `[ReadWriteMany]` | Access mode for `/data/jobs` shared between `api` and `worker`. |
| `postgresql.enabled` | `true` | Deploy bundled PostgreSQL 16 StatefulSet (disable to use external DB). |
| `temporal.enabled` | `true` | Deploy bundled Temporal 1.5.0 StatefulSet (disable to use external cluster). |
| `networkPolicy.enabled` | `false` | Create least-privilege Kubernetes `NetworkPolicy` manifests. |
