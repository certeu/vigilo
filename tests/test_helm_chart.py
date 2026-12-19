"""Validation and security-invariant tests for the Kubernetes Helm chart."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from urllib.parse import unquote, urlsplit

import pytest
import yaml
from cryptography.fernet import Fernet

CHART_DIR = Path(__file__).resolve().parents[1] / "deploy" / "helm" / "vigilo"


def _helm_bin() -> str | None:
    return os.environ.get("HELM_BIN") or shutil.which("helm")


def _require_helm() -> str:
    helm = _helm_bin()
    if not helm:
        pytest.skip("helm binary not installed on PATH (set HELM_BIN to run)")
    return helm


def _render_chart(
    *extra_args: str,
    release: str = "vigilo",
    namespace: str = "vigilo",
) -> list[dict[str, Any]]:
    helm = _require_helm()
    cmd = [helm, "template", release, str(CHART_DIR), "--namespace", namespace, *extra_args]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"helm template failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    docs = [doc for doc in yaml.safe_load_all(res.stdout) if doc is not None]
    assert docs, "helm template produced no Kubernetes manifests"
    return docs


def _by_kind_and_name(docs: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    result: dict[tuple[str, str], dict[str, Any]] = {}
    for doc in docs:
        key = (doc["kind"], doc["metadata"]["name"])
        assert key not in result, f"Duplicate manifest rendered for {key}"
        result[key] = doc
    return result


def _env_map(deployment: dict[str, Any], container_index: int = 0) -> dict[str, dict[str, Any]]:
    container = deployment["spec"]["template"]["spec"]["containers"][container_index]
    return {item["name"]: item for item in container.get("env", [])}


def test_helm_lint_strict() -> None:
    helm = _require_helm()
    res = subprocess.run(
        [helm, "lint", "--strict", str(CHART_DIR)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"helm lint failed:\n{res.stdout}\n{res.stderr}"


def test_default_render_security_and_wiring() -> None:
    docs = _render_chart()
    objs = _by_kind_and_name(docs)

    # Core services exist; greybox-worker and mailhog are off by default
    assert ("Deployment", "vigilo-api") in objs
    assert ("Service", "vigilo-api") in objs
    assert ("Service", "vigilo-api-internal") in objs
    assert ("Deployment", "vigilo-worker") in objs
    assert ("Deployment", "vigilo-ui") in objs
    assert ("StatefulSet", "vigilo-postgresql") in objs
    assert ("StatefulSet", "vigilo-temporal") in objs
    assert ("Deployment", "vigilo-greybox-worker") not in objs
    assert ("Deployment", "vigilo-mailhog") not in objs

    # Auto-generated secrets satisfy runtime validation (JWT >= 32 chars, valid Fernet key)
    platform_secret = objs[("Secret", "vigilo-platform")]["stringData"]
    vault_secret = objs[("Secret", "vigilo-vault")]["stringData"]
    db_secret = objs[("Secret", "vigilo-db")]["stringData"]
    assert len(platform_secret["jwt-secret"]) >= 32
    Fernet(vault_secret["fernet-key"].encode())
    assert db_secret["database-url"].startswith("postgresql+asyncpg://vigilo:")
    assert "@vigilo-postgresql:5432/vigilo" in db_secret["database-url"]

    # ServiceAccount does not automount Kubernetes API tokens
    assert objs[("ServiceAccount", "vigilo")]["automountServiceAccountToken"] is False

    # Bundled Temporal sets fsGroup/UID 1000 so block-storage PVCs are writable
    temporal_psc = objs[("StatefulSet", "vigilo-temporal")]["spec"]["template"]["spec"]["securityContext"]
    assert temporal_psc["fsGroup"] == 1000
    assert temporal_psc["runAsUser"] == 1000
    assert temporal_psc["runAsNonRoot"] is True

    # UI nginx config targets only the public K8s API Service (never :8081 or -api-internal)
    nginx_cm = objs[("ConfigMap", "vigilo-ui-nginx")]["data"]["default.conf"]
    assert "127.0.0.11" not in nginx_cm
    proxy_lines = [line.strip() for line in nginx_cm.splitlines() if "proxy_pass" in line]
    assert proxy_lines == ["proxy_pass http://vigilo-api:8080/;"]

    # White-box worker never receives platform, vault, database, or SMTP secrets
    worker_env = _env_map(objs[("Deployment", "vigilo-worker")])
    forbidden_on_worker = {
        "VIGILO_JWT_SECRET",
        "VIGILO_FERNET_KEY",
        "VIGILO_DATABASE_URL",
        "POSTGRES_PASSWORD",
        "VIGILO_SMTP_USER",
        "VIGILO_SMTP_PASSWORD",
        "VIGILO_FIRST_ADMIN_EMAIL",
        "VIGILO_FIRST_ADMIN_PASSWORD",
    }
    assert forbidden_on_worker.isdisjoint(worker_env.keys())
    assert worker_env["VIGILO_INTERNAL_API_URL"]["value"] == "http://vigilo-api-internal:8081"
    assert worker_env["TEMPORAL_ADDRESS"]["value"] == "vigilo-temporal:7233"

    # White-box worker mounts /dev/shm memory volume and shared /data/jobs PVC
    worker_volumes = {
        v["name"]: v for v in objs[("Deployment", "vigilo-worker")]["spec"]["template"]["spec"]["volumes"]
    }
    assert worker_volumes["dshm"]["emptyDir"]["medium"] == "Memory"
    assert worker_volumes["jobs"]["persistentVolumeClaim"]["claimName"] == "vigilo-jobs"


def test_greybox_ingress_networkpolicy_and_ca_render() -> None:
    docs = _render_chart(
        "--set", "greybox.enabled=true",
        "--set", "greybox.worker.replicaCount=2",
        "--set", "ingress.enabled=true",
        "--set", "ingress.hosts[0].host=vigilo.example.org",
        "--set", "ingress.hosts[0].paths[0].path=/",
        "--set", "ingress.hosts[0].paths[0].pathType=Prefix",
        "--set", "ingress.tls[0].secretName=vigilo-tls",
        "--set", "ingress.tls[0].hosts[0]=vigilo.example.org",
        "--set", "networkPolicy.enabled=true",
        "--set", "networkPolicy.ingressNamespaceSelector.matchLabels.name=ingress-nginx",
        "--set", "networkPolicy.ingressPodSelector.matchLabels.app=ingress-nginx",
        "--set", "ui.realIp.trustedCidrs[0]=10.42.0.0/16",
        "--set", "api.extraCaBundle.existingConfigMap=corp-ca",
        "--set", "worker.extraCaCert.existingConfigMap=corp-ca",
        "--set", "model.executor=codex",
        "--set", "model.env.CODEX_BASE_URL=https://llm.example/v1",
        "--set", "model.existingSecret=vigilo-llm",
    )
    objs = _by_kind_and_name(docs)

    # Ingress exposes ONLY the UI service
    ingress = objs[("Ingress", "vigilo")]
    backend = ingress["spec"]["rules"][0]["http"]["paths"][0]["backend"]["service"]
    assert backend["name"] == "vigilo-ui"
    assert backend["port"]["number"] == 80

    # API derives UI base URL from TLS Ingress
    api_env = _env_map(objs[("Deployment", "vigilo-api")])
    assert api_env["VIGILO_UI_BASE_URL"]["value"] == "https://vigilo.example.org"
    assert api_env["VIGILO_GIT_CA_BUNDLE"]["value"] == "/etc/vigilo/certs/ca.crt"

    # Grey-box worker mirrors Compose seccomp/AppArmor isolation and matches API scope guard settings
    gb = objs[("Deployment", "vigilo-greybox-worker")]
    assert gb["spec"]["replicas"] == 2
    gb_sc = gb["spec"]["template"]["spec"]["containers"][0]["securityContext"]
    assert gb_sc["seccompProfile"] == {"type": "Unconfined"}
    assert gb_sc["appArmorProfile"] == {"type": "Unconfined"}
    gb_env = _env_map(gb)
    assert gb_env["VIGILO_RUN_MIGRATIONS_ON_START"]["value"] == "false"
    assert gb_env["VIGILO_GREYBOX_BLOCKED_HOSTS"]["value"] == api_env["VIGILO_GREYBOX_BLOCKED_HOSTS"]["value"]
    blocked = set(gb_env["VIGILO_GREYBOX_BLOCKED_HOSTS"]["value"].split(","))
    assert {"vigilo-api-internal", "vigilo-api-internal.vigilo.svc.cluster.local"}.issubset(blocked)
    assert gb_env["VIGILO_API_PORT"]["value"] == api_env["VIGILO_API_PORT"]["value"]
    assert gb_env["VIGILO_INTERNAL_PORT"]["value"] == api_env["VIGILO_INTERNAL_PORT"]["value"]
    for forbidden in ("VIGILO_JWT_SECRET", "POSTGRES_PASSWORD", "VIGILO_SMTP_PASSWORD", "VIGILO_FIRST_ADMIN_PASSWORD"):
        assert forbidden not in gb_env

    # Nginx ConfigMap uses plain Service proxy_pass (no resolver workaround) and custom realIp CIDR
    nginx_data = objs[("ConfigMap", "vigilo-ui-nginx")]["data"]
    assert "resolver " not in nginx_data["default.conf"]
    assert "proxy_pass http://vigilo-api:8080/;" in nginx_data["default.conf"]
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in nginx_data["default.conf"]
    assert "proxy_buffering off;" in nginx_data["default.conf"]
    assert "proxy_read_timeout 3600s;" in nginx_data["default.conf"]
    assert "set_real_ip_from 10.42.0.0/16;" in nginx_data["vigilo-realip.conf"]

    # NetworkPolicies exist for every active component and block private/metadata egress on greybox-worker
    for comp in ("ui", "api", "worker", "greybox-worker", "postgresql", "temporal"):
        assert ("NetworkPolicy", f"vigilo-{comp}") in objs

    ui_np = objs[("NetworkPolicy", "vigilo-ui")]
    ui_from = ui_np["spec"]["ingress"][0]["from"][0]
    assert ui_from["namespaceSelector"] == {"matchLabels": {"name": "ingress-nginx"}}
    assert ui_from["podSelector"] == {"matchLabels": {"app": "ingress-nginx"}}

    gb_np = objs[("NetworkPolicy", "vigilo-greybox-worker")]
    ip_blocks = [
        peer["ipBlock"]
        for rule in gb_np["spec"]["egress"]
        for peer in rule.get("to", [])
        if "ipBlock" in peer
    ]
    assert ip_blocks, "greybox-worker NetworkPolicy must declare an ipBlock egress rule"
    assert "169.254.0.0/16" in ip_blocks[0]["except"]
    assert "100.64.0.0/10" in ip_blocks[0]["except"]
    assert "10.0.0.0/8" in ip_blocks[0]["except"]


def test_external_dependencies_and_existing_secrets() -> None:
    docs = _render_chart(
        "--set", "postgresql.enabled=false",
        "--set", "temporal.enabled=false",
        "--set", "temporal.external.address=temporal-fe.platform.svc:7233",
        "--set", "secrets.existingSecret=external-vigilo-secrets",
        "--set", "model.existingSecret=external-llm-secrets",
        "--set", "global.imageRegistry=registry.example.org/sec",
    )
    objs = _by_kind_and_name(docs)

    assert all(kind != "Secret" for kind, _ in objs)
    assert ("StatefulSet", "vigilo-postgresql") not in objs
    assert ("StatefulSet", "vigilo-temporal") not in objs

    api_container = objs[("Deployment", "vigilo-api")]["spec"]["template"]["spec"]["containers"][0]
    assert api_container["image"] == "registry.example.org/sec/vigilo-api:1.1.0"
    api_env = _env_map(objs[("Deployment", "vigilo-api")])
    assert api_env["VIGILO_TEMPORAL_ADDRESS"]["value"] == "temporal-fe.platform.svc:7233"
    assert api_env["VIGILO_JWT_SECRET"]["valueFrom"]["secretKeyRef"]["name"] == "external-vigilo-secrets"
    assert api_env["VIGILO_DATABASE_URL"]["valueFrom"]["secretKeyRef"]["name"] == "external-vigilo-secrets"


def test_external_db_credentials_are_url_encoded() -> None:
    docs = _render_chart(
        "--set", "postgresql.enabled=false",
        "--set", "postgresql.external.host=db.example.org",
        "--set", "postgresql.external.username=user+1",
        "--set", "postgresql.external.password=p@ss/w:rd#% 2",
    )
    objs = _by_kind_and_name(docs)
    db_url = objs[("Secret", "vigilo-db")]["stringData"]["database-url"]
    parsed = urlsplit(db_url)
    assert parsed.hostname == "db.example.org"
    assert parsed.port == 5432
    assert unquote(parsed.username or "") == "user+1"
    assert unquote(parsed.password or "") == "p@ss/w:rd#% 2"


@pytest.mark.parametrize(
    "args,expected_err",
    [
        (["--set", "secrets.jwtSecret=too-short"], "at least 32 characters"),
        (["--set", "postgresql.enabled=false"], "When postgresql.enabled is false"),
        (["--set", "temporal.enabled=false"], "temporal.external.address is required"),
    ],
)
def test_validation_guards_fail_fast(args: list[str], expected_err: str) -> None:
    helm = _require_helm()
    res = subprocess.run(
        [helm, "template", "vigilo", str(CHART_DIR), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode != 0
    assert expected_err in res.stderr
