"""White-box repository URL SSRF guard (ingestion.resolve_git_host / guarded_git_env)."""
from __future__ import annotations

import socket
import types

import pytest

from src.webapi import ingestion
from src.webapi.settings import get_settings


def _dns(mapping):
    def fake(host, port, type=0, **kw):
        if host not in mapping:
            raise socket.gaierror("nx")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in mapping[host]]
    return fake


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.delenv("GITLAB_URL", raising=False)
    monkeypatch.setenv("VIGILO_JWT_SECRET", "test-secret-0123456789-abcdefghijklmnopqrstuvwxyz")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def _set(monkeypatch, **env):
    for k, v in env.items():
        monkeypatch.setenv(f"VIGILO_{k.upper()}", v)
    get_settings.cache_clear()


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/x.git", "https://[::1]/x.git", "http://169.254.169.254/latest/x.git",
    "http://10.1.2.3:8080/x.git", "http://192.168.0.5/x.git", "http://0.0.0.0/x.git",
    "http://224.0.0.1/x.git", "http://[::ffff:127.0.0.1]/x.git",
])
def test_ip_literals_denied(url):
    with pytest.raises(ValueError, match="not allowed"):
        ingestion.resolve_git_host(url)


def test_hostname_resolving_private_or_metadata_denied(monkeypatch):
    monkeypatch.setattr(ingestion, "_getaddrinfo", _dns({
        "evil.example": ["10.0.0.7"], "meta.example": ["169.254.169.254"],
        "mixed.example": ["93.184.216.34", "127.0.0.1"]}))
    for h in ("evil.example", "meta.example", "mixed.example"):   # ANY bad record denies
        with pytest.raises(ValueError):
            ingestion.resolve_git_host(f"https://{h}/x.git")


def test_unresolvable_denied(monkeypatch):
    monkeypatch.setattr(ingestion, "_getaddrinfo", _dns({}))
    with pytest.raises(ValueError, match="cannot resolve"):
        ingestion.resolve_git_host("https://nx.example/x.git")


def test_public_host_allowed_and_pinned(monkeypatch):
    monkeypatch.setattr(ingestion, "_getaddrinfo", _dns({"gl.example": ["93.184.216.34"]}))
    host, port, ips = ingestion.resolve_git_host("https://gl.example/x.git")
    assert (host, port, ips) == ("gl.example", 443, ["93.184.216.34"])
    env = ingestion.guarded_git_env("https://gl.example:8443/x.git")
    cfg = {env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"]
           for i in range(int(env["GIT_CONFIG_COUNT"]))}
    assert cfg["http.curloptResolve"] == "gl.example:8443:93.184.216.34"   # DNS rebinding pin
    assert cfg["http.followRedirects"] == "false"                           # no redirect bounce


def test_allowlisted_internal_gitlab_ok_but_metadata_never(monkeypatch):
    monkeypatch.setattr(ingestion, "_getaddrinfo", _dns({
        "gitlab.corp": ["10.9.9.9"], "sneaky.corp": ["169.254.169.254"]}))
    with pytest.raises(ValueError):
        ingestion.resolve_git_host("https://gitlab.corp/x.git")
    _set(monkeypatch, gitlab_allowed_hosts="GitLab.corp, sneaky.corp")
    assert ingestion.resolve_git_host("https://gitlab.corp/x.git")[2] == ["10.9.9.9"]
    with pytest.raises(ValueError, match="link_local|metadata"):
        ingestion.resolve_git_host("https://sneaky.corp/x.git")


def test_worker_gitlab_url_env_host_is_allowed(monkeypatch):
    monkeypatch.setattr(ingestion, "_getaddrinfo", _dns({"gl.int": ["172.16.4.4"]}))
    monkeypatch.setenv("GITLAB_URL", "https://gl.int/gitlab")
    assert ingestion.resolve_git_host("https://gl.int/g/p.git")


def test_validate_access_never_runs_git_for_denied_host():
    called = []
    runner = lambda *a, **k: called.append(1) or types.SimpleNamespace(returncode=0, stdout="", stderr="")
    with pytest.raises(ValueError):
        ingestion.validate_remote_access("http://169.254.169.254/x.git", None, runner)
    assert called == []


def test_validate_access_passes_pinned_env_to_git(monkeypatch):
    monkeypatch.setattr(ingestion, "_getaddrinfo", _dns({"gl.example": ["93.184.216.34"]}))
    seen = {}

    def runner(cmd, capture_output, text, timeout, env):
        seen.update(env)
        return types.SimpleNamespace(returncode=0, stdout="a\trefs/heads/m\n", stderr="")
    assert ingestion.validate_remote_access("https://gl.example/x.git", None, runner) == 1
    assert seen["GIT_CONFIG_COUNT"] == "2"


def _git_cfg(env):
    return {env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"]
            for i in range(int(env["GIT_CONFIG_COUNT"]))}


def test_git_ca_bundle_adds_internal_ca_to_system_cas(monkeypatch, tmp_path):
    monkeypatch.setattr(ingestion, "_getaddrinfo", _dns({"gl.example": ["93.184.216.34"]}))
    system = tmp_path / "system.pem"
    system.write_text("SYSTEM-CAS")
    internal = tmp_path / "internal.pem"
    internal.write_text("INTERNAL-CA\n")
    monkeypatch.setattr(ingestion, "_system_ca_file", lambda: str(system))
    monkeypatch.setattr(ingestion.tempfile, "tempdir", str(tmp_path / "out"))
    (tmp_path / "out").mkdir()
    assert "http.sslCAInfo" not in _git_cfg(ingestion.guarded_git_env("https://gl.example/x.git"))
    _set(monkeypatch, git_ca_bundle=str(internal))
    bundle = _git_cfg(ingestion.guarded_git_env("https://gl.example/x.git"))["http.sslCAInfo"]
    with open(bundle) as fh:
        assert fh.read() == "SYSTEM-CAS\nINTERNAL-CA\n"     # public CAs still trusted
    _set(monkeypatch, git_ca_bundle=str(tmp_path / "missing.pem"))
    with pytest.raises(ValueError, match="does not exist"):
        ingestion.guarded_git_env("https://gl.example/x.git")


def test_git_no_proxy_only_for_listed_hosts(monkeypatch):
    monkeypatch.setattr(ingestion, "_getaddrinfo", _dns({
        "forge.corp": ["10.1.1.1"], "gl.example": ["93.184.216.34"]}))
    _set(monkeypatch, gitlab_allowed_hosts="forge.corp", git_no_proxy_hosts=" Forge.corp ")
    assert _git_cfg(ingestion.guarded_git_env("https://forge.corp/x.git"))["http.proxy"] == ""
    assert "http.proxy" not in _git_cfg(ingestion.guarded_git_env("https://gl.example/x.git"))
    # Bypassing the proxy never bypasses the guard: an unlisted private host is refused.
    _set(monkeypatch, git_no_proxy_hosts="forge.corp", gitlab_allowed_hosts="")
    with pytest.raises(ValueError, match="not allowed"):
        ingestion.guarded_git_env("https://forge.corp/x.git")


@pytest.mark.parametrize("ip", ["169.254.169.254", "10.0.0.7"])
def test_github_app_api_host_is_vetted(monkeypatch, ip):
    """A GitHub App calls the host's REST API before git runs: same host policy."""
    from src.services.forges import github_app

    monkeypatch.setattr(ingestion, "_getaddrinfo", _dns({"ghe.evil": [ip]}))
    with pytest.raises(github_app.GitHubAppError, match="not allowed"):
        github_app.pinned_opener("https://ghe.evil/api/v3", ingestion.resolve_git_host)


def test_github_forge_mints_with_the_git_host_policy(monkeypatch):
    from src.services.forges import get_forge
    from src.services.forges import github_app

    seen = {}
    monkeypatch.setattr(github_app, "installation_token",
                        lambda secret, url, **kw: seen.update(kw) or "t")
    assert get_forge("github").access_token("github_app", "{}", "https://ghe.example/a/b") == "t"
    assert seen["resolve"] is ingestion.resolve_git_host and seen["ca_bundle"] is None
    assert seen["direct_hosts"] == frozenset()
    _set(monkeypatch, git_ca_bundle="/etc/vigilo/internal-ca.pem", git_no_proxy_hosts=" GHE.example ")
    get_forge("github").access_token("github_app", "{}", "https://ghe.example/a/b")
    assert seen["ca_bundle"] == "/etc/vigilo/internal-ca.pem"
    assert seen["direct_hosts"] == frozenset({"ghe.example"})


_PROXY_VARS = ("HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy")


@pytest.fixture
def no_env_proxy(monkeypatch):
    """Start from no proxy settings: urllib prefers lowercase variables, so a
    developer's or CI's own ``https_proxy`` / ``no_proxy`` would otherwise win."""
    for var in _PROXY_VARS:
        monkeypatch.delenv(var, raising=False)
    return monkeypatch


def _proxies_of(opener):
    import urllib.request
    return {k: v for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)
            for k, v in h.proxies.items()}


def test_github_app_requests_go_to_the_vetted_addresses_when_direct(no_env_proxy):
    """Direct (no proxy for the host): no second DNS lookup (rebinding), every vetted
    address tried in order, and TLS still checks the host name."""
    from src.services.forges import github_app

    monkeypatch = no_env_proxy
    monkeypatch.setattr(ingestion, "_getaddrinfo", _dns({"ghe.example": ["93.184.216.34"]}))
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("NO_PROXY", "ghe.example")
    url = "https://ghe.example/api/v3"
    assert _proxies_of(github_app.pinned_opener(url, ingestion.resolve_git_host)) == {}
    monkeypatch.delenv("NO_PROXY")
    assert _proxies_of(github_app.pinned_opener(
        url, ingestion.resolve_git_host, direct_hosts=frozenset({"ghe.example"}))) == {}

    connected, wrapped, closed = [], [], []

    class _Ctx:
        def wrap_socket(self, sock, server_hostname):
            wrapped.append(server_hostname)
            raise OSError("stop here")

    def fake_connect(addr, *a, **k):
        connected.append(addr)
        if addr[0] == "93.184.216.34":
            raise OSError("unreachable")
        return types.SimpleNamespace(close=lambda: closed.append(addr))

    monkeypatch.setattr(github_app.socket, "create_connection", fake_connect)
    conn = github_app._PinnedHTTPSConnection(
        "ghe.example", 443, pinned_ips=["93.184.216.34", "93.184.216.35"], context=_Ctx())
    with pytest.raises(OSError, match="stop here"):
        conn.connect()
    assert connected == [("93.184.216.34", 443), ("93.184.216.35", 443)]
    assert wrapped == ["ghe.example"] and closed == [("93.184.216.35", 443)]


def test_github_app_requests_use_the_proxy_like_git(no_env_proxy):
    from src.services.forges import github_app

    monkeypatch = no_env_proxy
    monkeypatch.setattr(ingestion, "_getaddrinfo", _dns({"ghe.example": ["93.184.216.34"]}))
    url = "https://ghe.example/api/v3"
    monkeypatch.setenv("ALL_PROXY", "http://all.example:3128")   # curl's fallback
    assert _proxies_of(github_app.pinned_opener(url, ingestion.resolve_git_host)) == {
        "https": "http://all.example:3128"}
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    assert _proxies_of(github_app.pinned_opener(url, ingestion.resolve_git_host)) == {
        "https": "http://proxy.example:3128"}


def test_github_app_git_no_proxy_host_covers_the_api_host(no_env_proxy):
    """VIGILO_GIT_NO_PROXY_HOSTS lists git hosts: github.com also sends api.github.com direct."""
    from src.services.forges import github_app

    no_env_proxy.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    seen = []
    no_env_proxy.setattr(github_app, "parse_app_secret", lambda secret: None)
    no_env_proxy.setattr(github_app, "pinned_opener",
                         lambda api, resolve, ca, direct: seen.append(direct) or 1 / 0)
    with pytest.raises(ZeroDivisionError):
        github_app.installation_token("{}", "https://github.com/a/b", resolve=lambda u: None,
                                      direct_hosts=frozenset({"github.com"}))
    assert "api.github.com" in seen[0]


def test_github_app_opener_refuses_other_hosts(monkeypatch):
    from src.services.forges import github_app

    monkeypatch.setattr(ingestion, "_getaddrinfo", _dns({"ghe.example": ["93.184.216.34"]}))
    opener = github_app.pinned_opener("https://ghe.example/api/v3", ingestion.resolve_git_host)
    with pytest.raises(Exception, match="not vetted"):
        opener.open("https://other.example/api/v3/app", timeout=1)


def _internal_ca_and_server_cert(tmp_path, host):
    """A CA (PEM file) and a certificate for ``host`` it signed (cert + key PEM file)."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    valid = dict(not_valid_before=now - datetime.timedelta(minutes=5),
                 not_valid_after=now + datetime.timedelta(hours=1))

    def _cert(subject, issuer, key, signing_key, *, ca):
        b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
             .public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(valid["not_valid_before"]).not_valid_after(valid["not_valid_after"])
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                 signing_key.public_key()), critical=False))
        if ca:
            b = b.add_extension(x509.KeyUsage(
                digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                key_encipherment=False, data_encipherment=False, key_agreement=False,
                encipher_only=False, decipher_only=False), critical=True)
        else:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        return b.sign(signing_key, hashes.SHA256())

    ca_key, srv_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Internal Test CA")])
    ca_cert = _cert(ca_name, ca_name, ca_key, ca_key, ca=True)
    srv_cert = _cert(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]), ca_name,
                     srv_key, ca_key, ca=False)
    pem = serialization.Encoding.PEM
    ca_file, srv_file = tmp_path / "internal-ca.pem", tmp_path / "server.pem"
    ca_file.write_bytes(ca_cert.public_bytes(pem))
    srv_file.write_bytes(srv_cert.public_bytes(pem) + srv_key.private_bytes(
        pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(ca_file), str(srv_file)


def _connect_proxy(seen):
    """A minimal CONNECT proxy on 127.0.0.1 that records each target and tunnels it
    to 127.0.0.1 (the test host names do not resolve)."""
    import select
    import socket as _socket
    import socketserver

    class _Tunnel(socketserver.BaseRequestHandler):
        def handle(self):
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                head += chunk
            target = head.split(b" ", 2)[1].decode()
            seen.append(target)
            upstream = _socket.create_connection(("127.0.0.1", int(target.rsplit(":", 1)[1])))
            self.request.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            socks = [self.request, upstream]
            while True:
                ready, _, _ = select.select(socks, [], [], 5)
                if not ready:
                    break
                for src in ready:
                    data = src.recv(65536)
                    if not data:
                        upstream.close()
                        return
                    (upstream if src is self.request else self.request).sendall(data)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Tunnel)
    server.daemon_threads = True
    return server


def test_github_app_requests_trust_the_git_ca_bundle(tmp_path, monkeypatch):
    """A GitHub Enterprise host signed by an internal CA: the token requests trust
    VIGILO_GIT_CA_BUNDLE like git does, and only then, also through the HTTPS proxy.
    Real TLS against a local server."""
    import http.server
    import json
    import ssl
    import threading

    from src.services.forges import github_app

    ca_file, srv_file = _internal_ca_and_server_cert(tmp_path, "ghe.example")

    class _Api(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Api)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(srv_file)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for var in _PROXY_VARS:
        monkeypatch.delenv(var, raising=False)
    resolve = lambda url: ("ghe.example", port, ["127.0.0.1"])  # noqa: E731 (vetted elsewhere)
    url = f"https://ghe.example:{port}/api/v3/app"
    seen: list[str] = []
    proxy = _connect_proxy(seen)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    try:
        with pytest.raises(Exception, match="CERTIFICATE_VERIFY_FAILED"):
            github_app.pinned_opener(url, resolve).open(url, timeout=5)
        with github_app.pinned_opener(url, resolve, ca_file).open(url, timeout=5) as resp:
            assert json.loads(resp.read()) == {"ok": True}
        with pytest.raises(github_app.GitHubAppError, match="could not be loaded"):
            github_app.pinned_opener(url, resolve, str(tmp_path / "missing.pem"))
        assert seen == []

        # Through the proxy: the vetted address is not used (the proxy resolves the
        # host, as for git), TLS inside the tunnel still checks name and CA.
        monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{proxy.server_address[1]}")
        unroutable = lambda url: ("ghe.example", port, ["192.0.2.1"])  # noqa: E731
        with github_app.pinned_opener(url, unroutable, ca_file).open(url, timeout=5) as resp:
            assert json.loads(resp.read()) == {"ok": True}
        assert seen == [f"ghe.example:{port}"]
        other = f"https://other.example:{port}/api/v3/app"
        with pytest.raises(Exception, match="not vetted"):
            github_app.pinned_opener(url, unroutable, ca_file).open(other, timeout=5)
        assert seen == [f"ghe.example:{port}"]   # never reached the proxy
        with pytest.raises(Exception, match="CERTIFICATE_VERIFY_FAILED"):
            github_app.pinned_opener(url, unroutable).open(url, timeout=5)
    finally:
        for srv in (server, proxy):
            srv.shutdown()
            srv.server_close()


@pytest.mark.parametrize(("source_type", "label"), [
    ("github", "GitHub repository"), ("gitlab", "GitLab repository"), ("upload", "Uploaded archive"),
])
def test_report_source_label_names_the_forge(source_type, label):
    from types import SimpleNamespace

    from src.webapi.routers.reports import _source_label

    assert _source_label(SimpleNamespace(source_type=source_type)) == label
    assert _source_label(None) == "Uploaded archive"
