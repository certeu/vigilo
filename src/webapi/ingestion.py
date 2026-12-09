"""Repository ingestion: materialize a run's source into ``{data_dir}/repo``.

Two sources:
- **upload** — extract a user-provided archive (zip / tar.gz), with path-traversal
  guards (uploads are semi-trusted but we never trust archive member names).
- **a forge** (GitLab, GitHub; see ``src.services.forges``) — full-history ``git clone``
  over HTTPS with the owner's token injected into the URL (as the forge's user name). The token is NEVER left on disk or in logs (``origin`` is reset to the clean URL): the ``.vigilo-remote-url``
  marker records the CLEAN url (no credentials), and clone errors are scrubbed.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import tarfile
import tempfile
import re
import zipfile
from urllib.parse import quote, urlparse, urlunparse

REMOTE_MARKER = ".vigilo-remote-url"
_ARCHIVE_EXTS = (".zip", ".tar.gz", ".tgz", ".tar")


def upload_archive_path(uploads_dir: str, repo_id: str) -> str:
    return os.path.join(uploads_dir, f"{repo_id}.zip")


def upload_tree_dir(uploads_dir: str, repo_id: str) -> str:
    return os.path.join(uploads_dir, repo_id)


NO_UPLOADED_SOURCE = ("this repository has no uploaded source code: upload a .zip or "
                      ".tar.gz archive (or a folder) to it before starting a scan")


def upload_source_path(uploads_dir: str, repo_id: str) -> str | None:
    """Where an upload repository's source is stored (the archive, else the
    uncompressed folder), or None when nothing was uploaded."""
    archive = upload_archive_path(uploads_dir, repo_id)
    if os.path.isfile(archive):
        return archive
    tree = upload_tree_dir(uploads_dir, repo_id)
    return tree if os.path.isdir(tree) else None


def _is_appledouble(name: str) -> bool:
    """macOS AppleDouble sidecar (``._file``), added by a Mac's tar next to every file."""
    return name.rstrip("/").rsplit("/", 1)[-1].startswith("._")


def archive_kind(path: str) -> str | None:
    """``"zip"`` or ``"tar"`` (plain, gzip, bzip2 or xz) from the file's CONTENT, not
    its name: uploads are stored as ``<repo id>.zip`` whatever their format (see
    :func:`upload_archive_path`), so the extension cannot be trusted."""
    if zipfile.is_zipfile(path):
        return "zip"
    try:
        if tarfile.is_tarfile(path):
            return "tar"
    except (OSError, tarfile.TarError):
        pass
    return None


_COMMIT_ID = re.compile(r"^[0-9a-f]{40}$")


def archive_commit(path: str) -> str:
    """The commit an uploaded archive was made from, when it says so: GitHub, GitLab
    and ``git archive`` store it as the zip comment, and in tar archives as the
    ``comment`` of the pax global header. "" when absent or not a commit id."""
    try:
        kind = archive_kind(path)
        if kind == "zip":
            with zipfile.ZipFile(path) as zf:
                value = zf.comment.decode("ascii", "replace").strip()
        elif kind == "tar":
            with tarfile.open(path) as tf:
                tf.next()   # the pax global header is read with the first member
                value = str(tf.pax_headers.get("comment", "")).strip()
        else:
            return ""
    except (OSError, zipfile.BadZipFile, tarfile.TarError, EOFError):
        return ""
    return value if _COMMIT_ID.match(value) else ""


def is_archive_name(name: str) -> bool:
    return name.lower().endswith(_ARCHIVE_EXTS)


def copy_tree(src_dir: str, dest_dir: str) -> str:
    """Copy an uncompressed uploaded source tree into the run's repo dir."""
    os.makedirs(dest_dir, exist_ok=True)
    for root, _dirs, files in os.walk(src_dir):
        rel = os.path.relpath(root, src_dir)
        target_root = dest_dir if rel == "." else os.path.join(dest_dir, rel)
        os.makedirs(target_root, exist_ok=True)
        for f in files:
            shutil.copy2(os.path.join(root, f), os.path.join(target_root, f))
    return dest_dir


def _is_safe_member(name: str) -> bool:
    """Reject absolute paths and parent-directory traversal in archive members."""
    if name.startswith("/") or name.startswith("\\"):
        return False
    parts = name.replace("\\", "/").split("/")
    return ".." not in parts


# Sidecar directory macOS Finder's "Compress" adds alongside the real content;
# it holds resource-fork metadata, never source, so it is dropped on extraction.
_MACOSX_DIR = "__MACOSX"


def _flatten_extracted(staging_dir: str, dest_dir: str) -> None:
    """Move extracted content from ``staging_dir`` into ``dest_dir``, dropping the
    macOS ``__MACOSX`` sidecar and descending a single top-level wrapper directory.

    Finder's "Compress" (and many ``git archive`` / GitHub tarballs) nest all files
    under one wrapper dir, so a bare extract leaves the real source one level too
    deep and the scanner sees an empty root. When the only meaningful entry is a
    lone directory, its contents become the repo root instead."""
    entries = [e for e in os.listdir(staging_dir) if e != _MACOSX_DIR]
    root = staging_dir
    if len(entries) == 1 and os.path.isdir(os.path.join(staging_dir, entries[0])):
        root = os.path.join(staging_dir, entries[0])
    os.makedirs(dest_dir, exist_ok=True)
    for entry in os.listdir(root):
        if root is staging_dir and entry == _MACOSX_DIR:
            continue
        shutil.move(os.path.join(root, entry), os.path.join(dest_dir, entry))


def extract_archive(archive_path: str, dest_dir: str) -> str:
    """Extract a .zip or .tar(.gz) archive into ``dest_dir`` (created if needed).

    Extraction goes to a staging dir first, then :func:`_flatten_extracted` moves the
    real content into ``dest_dir`` — dropping ``__MACOSX`` and descending a single
    wrapper directory so Finder/tarball archives land at the repo root."""
    os.makedirs(dest_dir, exist_ok=True)
    # Stage on the same filesystem as dest_dir so the flatten step is a rename, not a copy.
    staging_dir = tempfile.mkdtemp(prefix=".extract-", dir=dest_dir)
    try:
        kind = archive_kind(archive_path)
        if kind == "zip":
            with zipfile.ZipFile(archive_path) as zf:
                for member in zf.namelist():
                    if not _is_safe_member(member):
                        raise ValueError(f"unsafe archive member: {member!r}")
                zf.extractall(staging_dir, members=[
                    m for m in zf.namelist() if not _is_appledouble(m)])
        elif kind == "tar":
            with tarfile.open(archive_path) as tf:
                # filter='data' (py3.12+) strips absolute paths / traversal / special files.
                tf.extractall(staging_dir, filter="data", members=[
                    m for m in tf.getmembers() if not _is_appledouble(m.name)])
        else:
            raise ValueError("not a .zip or .tar(.gz) archive: "
                             f"{os.path.basename(archive_path)!r}")
        _flatten_extracted(staging_dir, dest_dir)
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)
    return dest_dir


def validate_upload(upload_path: str) -> int:
    """Validate an uploaded source (archive file or uncompressed dir) WITHOUT doing a
    full run checkout. Returns the number of files found. Raises ValueError on an
    unreadable/empty/unsafe archive so the repo can be marked ``failed`` at upload
    time (early feedback) instead of only when a scan is started.

    Reads archive metadata (central directory / member list), not full contents, so
    it stays cheap even for large archives.
    """
    if os.path.isdir(upload_path):
        count = sum(len(files) for _root, _dirs, files in os.walk(upload_path))
        if count == 0:
            raise ValueError("uploaded folder contains no files")
        return count
    kind = archive_kind(upload_path)
    if kind == "zip":
        with zipfile.ZipFile(upload_path) as zf:
            names = zf.namelist()
            for m in names:
                if not _is_safe_member(m):
                    raise ValueError(f"unsafe archive member: {m!r}")
            files = [n for n in names if not n.endswith("/")]
            if not files:
                raise ValueError("archive contains no files")
            return len(files)
    if kind == "tar":
        try:
            with tarfile.open(upload_path) as tf:
                members = [m for m in tf.getmembers() if m.isfile()]
        except tarfile.TarError as exc:
            raise ValueError(f"not a valid tar archive: {exc}") from exc
        if not members:
            raise ValueError("archive contains no files")
        return len(members)
    raise ValueError("not a valid .zip or .tar(.gz) archive")


# Only real network git transports are allowed — never file://, ext::, ssh://, etc.
# Without this an authenticated user could set remote_url to file:///... (clone a
# local repo and exfiltrate it via the report/tree) or http://<internal-host> (SSRF).
_ALLOWED_GIT_SCHEMES = ("https", "http")
# git-level transport allowlist enforced on every git subprocess (defense-in-depth,
# incl. any sub-fetches like submodules). Blocks the dangerous transports — ext::
# (remote-helper command execution), ssh, git — while still permitting file (local
# clones in tests/dev); user-supplied file:// URLs are already rejected upstream by
# the scheme allowlist + the RepositoryCreate validator.
GIT_PROTOCOL_ENV = {
    "GIT_ALLOW_PROTOCOL": "file:http:https",
    "GIT_TERMINAL_PROMPT": "0",
    # Ignore any ambient git configuration (insteadOf rewrites, credential helpers, ...).
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
}


# ---------------------------------------------------------------------------------
# SSRF guard for repository hosts. A user-supplied gitlab_url is fetched server-side
# (git ls-remote / clone), so it must not reach loopback, private, link-local,
# metadata, multicast or reserved addresses unless the host is explicitly allowlisted
# (VIGILO_GITLAB_ALLOWED_HOSTS, or the host of the worker's GITLAB_URL). The policy is
# greybox_web.netguard's classify_ip (shared, not duplicated). The resolved address is
# pinned into git via http.curloptResolve so DNS cannot change between check and use;
# redirects are disabled so a 3xx cannot bounce git to an unchecked host.
# ---------------------------------------------------------------------------------
_getaddrinfo = socket.getaddrinfo   # indirection so tests can stub DNS


def _csv_hosts(value: str) -> set[str]:
    return {h.strip().lower().rstrip(".") for h in (value or "").split(",") if h.strip()}


def _allowed_git_hosts(settings) -> set[str]:
    hosts = _csv_hosts(settings.gitlab_allowed_hosts)
    env_url = os.environ.get("GITLAB_URL", "").strip()
    if env_url:
        h = (urlparse(env_url if "//" in env_url else "//" + env_url).hostname or "").lower()
        if h:
            hosts.add(h.rstrip("."))
    return hosts


def resolve_git_host(gitlab_url: str, settings=None) -> tuple[str, int, list[str]]:
    """Resolve and vet the host of ``gitlab_url``. Returns ``(host, port, ips)``;
    raises ValueError if the host (or ANY address it resolves to) is not allowed."""
    from src.greybox_web.netguard import ip_denial, parse_ip
    from src.webapi.settings import get_settings
    settings = settings or get_settings()
    p = urlparse(gitlab_url)
    host = (p.hostname or "").lower().rstrip(".")
    if not host:
        raise ValueError("repository URL has no host")
    scheme = (p.scheme or "https").lower()
    port = p.port or (443 if scheme == "https" else 80)
    allowlisted = host in _allowed_git_hosts(settings)
    # Allowlisted hosts may be private (an internal GitLab); the always-denied classes
    # (metadata, link-local, multicast, reserved, unspecified) are refused regardless.
    allow_private = allowlisted or bool(settings.repo_allow_private_hosts)
    literal = parse_ip(host)
    if literal is not None:
        ips = [str(literal)]
    else:
        try:
            infos = _getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError(f"cannot resolve repository host {host!r}") from exc
        ips = sorted({i[4][0] for i in infos})
        if not ips:
            raise ValueError(f"cannot resolve repository host {host!r}")
    for ip in ips:
        reason = ip_denial(ip, allow_private=allow_private)
        if reason:
            raise ValueError(
                f"repository host {host!r} is not allowed ({reason}); ask an admin to "
                "add it to VIGILO_GITLAB_ALLOWED_HOSTS if it is your GitLab or GitHub Enterprise"
            )
    return host, port, ips


def _system_ca_file() -> str:
    import ssl
    paths = ssl.get_default_verify_paths()
    for candidate in (paths.cafile, paths.openssl_cafile, "/etc/ssl/certs/ca-certificates.crt"):
        if candidate and os.path.isfile(candidate):
            return candidate
    import certifi
    return certifi.where()


def git_ca_file(extra_ca: str) -> str:
    """A PEM file holding the system CAs plus ``extra_ca``, for ``http.sslCAInfo``:
    git then trusts an internal CA without losing the public ones. Rebuilt when
    either input changes (the name carries their paths, sizes and mtimes)."""
    import hashlib
    if not os.path.isfile(extra_ca):
        raise ValueError(f"VIGILO_GIT_CA_BUNDLE {extra_ca!r} does not exist")
    system = _system_ca_file()
    key = hashlib.sha256(repr([(p, os.stat(p).st_size, os.stat(p).st_mtime_ns)
                               for p in (system, extra_ca)]).encode()).hexdigest()[:16]
    out = os.path.join(tempfile.gettempdir(), f"vigilo-git-ca-{key}.pem")
    if not os.path.isfile(out):
        with open(system, "rb") as fh:
            data = fh.read().rstrip(b"\n") + b"\n"
        with open(extra_ca, "rb") as fh:
            data += fh.read()
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(out), prefix=".vigilo-git-ca-")
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, 0o644)
        os.replace(tmp, out)
    return out


def guarded_git_env(gitlab_url: str, settings=None) -> dict:
    """Environment for a git subprocess against ``gitlab_url``: vets the host, pins
    the vetted address (no DNS rebinding) and refuses redirects. Also applies the
    deployment's git CA bundle and proxy bypass for internal repository hosts."""
    from src.webapi.settings import get_settings
    settings = settings or get_settings()
    host, port, ips = resolve_git_host(gitlab_url, settings)
    env = {**os.environ, **GIT_PROTOCOL_ENV}
    cfg = [("http.followRedirects", "false")]
    if parse_ip_literal(host) is None:
        cfg.append(("http.curloptResolve", f"{host}:{port}:{','.join(ips)}"))
    if settings.git_ca_bundle:
        cfg.append(("http.sslCAInfo", git_ca_file(settings.git_ca_bundle)))
    if host in _csv_hosts(settings.git_no_proxy_hosts):
        cfg.append(("http.proxy", ""))   # empty: direct, whatever HTTP(S)_PROXY says
    env["GIT_CONFIG_COUNT"] = str(len(cfg))
    for i, (k, v) in enumerate(cfg):
        env[f"GIT_CONFIG_KEY_{i}"] = k
        env[f"GIT_CONFIG_VALUE_{i}"] = v
    return env


def parse_ip_literal(host: str):
    from src.greybox_web.netguard import parse_ip
    return parse_ip(host)


def _require_web_scheme(remote_url: str) -> str:
    scheme = (urlparse(remote_url).scheme or "https").lower()
    if scheme not in _ALLOWED_GIT_SCHEMES:
        raise ValueError(f"unsupported git URL scheme {scheme!r}; only https/http allowed")
    return scheme


def reject_embedded_credentials(url: str) -> None:
    """A repository URL must not carry ``user[:password]@``: credentials belong in the
    encrypted credential store, and the URL is later used as the trusted push/MR target
    and shown in the UI and logs."""
    p = urlparse(url)
    if p.username is not None or p.password is not None or "@" in (p.netloc or ""):
        raise ValueError(
            "the repository URL must not contain credentials (user:password@); "
            "attach a token as a credential instead"
        )


def build_clone_url(remote_url: str, token: str, username: str = "oauth2") -> str:
    """Return an HTTP(S) clone URL with the token injected as basic auth
    (``<username>:<token>``; the user name depends on the forge: ``oauth2`` for
    GitLab, ``x-access-token`` for GitHub). Rejects non-web schemes (file://, ext::,
    ssh://, …) and URLs with embedded credentials."""
    scheme = _require_web_scheme(remote_url)
    if token and scheme != "https":
        # A token sent over cleartext http can be sniffed or redirected: https only.
        raise ValueError("a repository URL that carries a token must use https://")
    reject_embedded_credentials(remote_url)
    if "://" in token:
        raise ValueError("the access token looks like a URL: paste the token itself "
                         "(GitLab/Forgejo: Settings > Access tokens; GitHub: Developer settings), "
                         "not a link")
    p = urlparse(remote_url)
    host = p.hostname or ""
    # Percent-encode: a raw '/', '@', ':', '#' or '?' in the token would end the
    # credentials early and git would read the rest as the host or port.
    netloc = f"{username}:{quote(token, safe='')}@{host}"
    if p.port:
        netloc += f":{p.port}"
    return urlunparse((scheme, netloc, p.path, "", "", ""))


def validate_remote_access(remote_url: str, token: str | None, runner=subprocess.run,
                           username: str = "oauth2") -> int:
    """Verify a forge repository is reachable + the token grants access, WITHOUT a
    full clone, via ``git ls-remote``. Returns the number of refs. Raises RuntimeError
    on failure (token scrubbed from the message)."""
    clone_url = build_clone_url(remote_url, token or "", username)
    env = guarded_git_env(remote_url)   # SSRF guard + DNS pin (raises ValueError)
    result = runner(
        ["git", "ls-remote", "--heads", clone_url],
        capture_output=True, text=True, timeout=45, env=env,
    )
    if result.returncode != 0:
        detail = (result.stderr or "").replace(clone_url, "<clone-url>")
        if token:
            detail = detail.replace(token, "<token>").replace(quote(token, safe=""), "<token>")
        raise RuntimeError(f"git ls-remote failed: {detail.strip()[:300]}")
    return len([ln for ln in (result.stdout or "").splitlines() if ln.strip()])


def clone_repo(clone_url: str, dest_dir: str, depth: int | None = None,
               runner=subprocess.run, env: dict | None = None) -> str:
    """Clone ``clone_url`` into ``dest_dir`` WITH its full history (every branch and
    tag) unless ``depth`` is given: the scan looks for secrets in old commits too, so
    a shallow clone would hide exactly what it is meant to find. Never echoes the URL
    (may contain a token) on failure."""
    cmd = ["git", "clone"]
    if depth:
        cmd += ["--depth", str(depth)]
    result = runner(
        [*cmd, clone_url, dest_dir],
        capture_output=True, text=True,
        env=env or {**os.environ, **GIT_PROTOCOL_ENV},
    )
    if result.returncode != 0:
        # Scrub: report stderr but not the token-bearing URL/command.
        detail = (result.stderr or "").replace(clone_url, "<clone-url>")
        raise RuntimeError(f"git clone failed: {detail.strip()[:400]}")
    return dest_dir


def scrub_origin_credentials(repo_dir: str, clean_url: str, runner=subprocess.run) -> None:
    """Point ``origin`` back at the credential-free URL. ``git clone <url-with-token>``
    stores that URL in ``.git/config`` — inside the working tree, where a later
    commit/push or an agent could pick it up. Pushing uses a per-run credential
    instead (redeemed just in time, see ``src.webapi.secret_store``).

    Raises when scrubbing fails: a checkout still holding the token must not be used."""
    runner(
        ["git", "-C", repo_dir, "remote", "set-url", "origin", clean_url],
        capture_output=True, text=True, timeout=30, check=True,
        env={**os.environ, **GIT_PROTOCOL_ENV},
    )


def ensure_vigilo_excludes(repo_dir: str) -> None:
    """Keep Vigilo-owned files out of every commit (``.git/info/exclude`` is untracked)."""
    from src.services.git_manager import ensure_vigilo_excludes as _ensure
    _ensure(repo_dir)


def write_remote_marker(repo_dir: str, remote_url: str) -> str:
    """Write ``.vigilo-remote-url`` (clean URL, no credentials). Informational only:
    push and merge-request targets come from the repository record, never from this
    file (it lives in the agent-writable checkout)."""
    path = os.path.join(repo_dir, REMOTE_MARKER)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(remote_url.strip() + "\n")
    return path


def prepare_repo(
    *,
    source_type: str,
    repo_dir: str,
    upload_path: str | None = None,
    remote_url: str | None = None,
    token: str | None = None,
    username: str | None = None,
) -> str:
    """Populate ``repo_dir`` from the given source. Returns the repo dir.

    For a forge source, ``username`` defaults to the forge's clone user name."""
    os.makedirs(repo_dir, exist_ok=True)
    if source_type == "upload":
        # upload_path may be an archive file OR a directory (uncompressed upload).
        if not upload_path or not os.path.exists(upload_path):
            raise ValueError(NO_UPLOADED_SOURCE)
        if os.path.isdir(upload_path):
            copy_tree(upload_path, repo_dir)
        else:
            extract_archive(upload_path, repo_dir)
        return repo_dir
    from src.services.forges import get_forge
    forge = get_forge(source_type)
    if forge is None:
        raise ValueError(f"unknown source_type: {source_type!r}")
    if not remote_url:
        raise ValueError(f"{source_type} source requires remote_url")
    clone_url = build_clone_url(remote_url, token or "", username or forge.clone_username)
    clone_repo(clone_url, repo_dir, env=guarded_git_env(remote_url))
    try:
        scrub_origin_credentials(repo_dir, remote_url)
    except Exception as exc:
        # The checkout may still carry the token in .git/config: delete it and fail.
        for entry in os.listdir(repo_dir):
            full = os.path.join(repo_dir, entry)
            if os.path.islink(full) or not os.path.isdir(full):
                os.unlink(full)
            else:
                shutil.rmtree(full, ignore_errors=True)
        raise RuntimeError("could not scrub credentials from the checkout; ingestion aborted") from exc
    write_remote_marker(repo_dir, remote_url)  # clean url, never the token
    ensure_vigilo_excludes(repo_dir)
    return repo_dir
