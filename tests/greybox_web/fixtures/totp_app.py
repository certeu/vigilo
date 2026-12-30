"""A small synthetic app whose accounts sign in with a TOTP second step.

Two login styles are provided: an HTML form whose password step sets a pending
session cookie and renders a CSRF-protected ``otp`` form, and a JSON endpoint
that answers ``{"mfa_required": true}`` until the request carries a valid
``totp`` field. Every login then exposes ``/me`` behind the issued session.
"""
from __future__ import annotations

import hmac
import json
import re
import secrets
import threading
import time
from urllib.parse import parse_qsl

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, Response
from starlette.routing import Route

from scripts.generate_totp import generate_totp

ACCOUNTS = {
    "mira": {
        "email": "mira@totp.test",
        "password": "Mira-Totp-7Qx!2026",
        "totp_secret": "JBSWY3DPEHPK3PXP",
    },
}


def _valid_code(secret: str, code: str) -> bool:
    if not re.fullmatch(r"\d{6}", code or ""):
        return False
    now = time.time()
    return any(hmac.compare_digest(
        code, generate_totp(secret, timestamp=now + delta))
        for delta in (-30, 0, 30))


def build_app() -> Starlette:
    state = {"pending": {}, "sessions": {}, "tokens": {}}
    lock = threading.Lock()

    async def login_page(_request: Request) -> Response:
        return HTMLResponse(
            '<form method="post" action="/login">'
            '<input name="username"><input name="password" type="password">'
            '<button type="submit">Sign in</button></form>')

    async def login_submit(request: Request) -> Response:
        form = dict(parse_qsl((await request.body()).decode("utf-8", "replace")))
        label = next((k for k, a in ACCOUNTS.items()
                      if hmac.compare_digest(a["email"].split("@")[0],
                                             form.get("username", ""))), None)
        if label is None or not hmac.compare_digest(
                ACCOUNTS[label]["password"], form.get("password", "")):
            return HTMLResponse(
                '<p class="error">Invalid username or password.</p>'
                '<form method="post" action="/login">'
                '<input name="username"><input name="password" type="password">'
                '<button type="submit">Sign in</button></form>', status_code=401)
        pending_id, csrf = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
        with lock:
            state["pending"][pending_id] = {"label": label, "csrf": csrf}
        resp = HTMLResponse(
            '<form method="post" action="/login/totp">'
            f'<input type="hidden" name="csrf_token" value="{csrf}">'
            '<label>One-time code <input name="otp" type="text"></label>'
            '<button type="submit">Verify</button></form>')
        resp.set_cookie("totp_pending", pending_id, httponly=True, path="/")
        return resp

    async def login_totp(request: Request) -> Response:
        form = dict(parse_qsl((await request.body()).decode("utf-8", "replace")))
        pending_id = request.cookies.get("totp_pending", "")
        with lock:
            pending = state["pending"].get(pending_id)
        if pending is None or not hmac.compare_digest(
                str(form.get("csrf_token", "")), pending["csrf"]):
            return HTMLResponse("Forbidden", status_code=403)
        account = ACCOUNTS[pending["label"]]
        if not _valid_code(account["totp_secret"], str(form.get("otp", ""))):
            return HTMLResponse("Invalid code", status_code=401)
        session_id = secrets.token_urlsafe(24)
        with lock:
            state["pending"].pop(pending_id, None)
            state["sessions"][session_id] = pending["label"]
        resp = Response(status_code=303, headers={"Location": "/"})
        resp.set_cookie("session", session_id, httponly=True, path="/")
        return resp

    async def login_page_single(_request: Request) -> Response:
        return HTMLResponse(
            '<form method="post" action="/login-single">'
            '<input name="username"><input name="password" type="password">'
            '<input name="otp">'
            '<button type="submit">Sign in</button></form>')

    async def login_single(request: Request) -> Response:
        form = dict(parse_qsl((await request.body()).decode("utf-8", "replace")))
        label = next((k for k, a in ACCOUNTS.items()
                      if hmac.compare_digest(a["email"].split("@")[0],
                                             form.get("username", ""))), None)
        if label is None or not hmac.compare_digest(
                ACCOUNTS[label]["password"], form.get("password", "")) \
                or not _valid_code(ACCOUNTS[label]["totp_secret"],
                                   form.get("otp", "")):
            return HTMLResponse("Invalid username, password or code",
                                status_code=401)
        session_id = secrets.token_urlsafe(24)
        with lock:
            state["sessions"][session_id] = label
        resp = Response(status_code=303, headers={"Location": "/"})
        resp.set_cookie("session", session_id, httponly=True, path="/")
        return resp

    async def me(request: Request) -> Response:
        with lock:
            label = state["sessions"].get(request.cookies.get("session", ""))
        if label is None:
            return JSONResponse({"error": "authentication_required"}, status_code=401)
        return JSONResponse({"user": label})

    async def api_session(request: Request) -> Response:
        try:
            body = json.loads((await request.body()) or b"{}")
        except ValueError:
            return JSONResponse({"error": "invalid_json"}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"error": "invalid_json"}, status_code=400)
        label = next((k for k, a in ACCOUNTS.items()
                      if hmac.compare_digest(a["email"], str(body.get("email", "")))), None)
        if label is None or not hmac.compare_digest(
                ACCOUNTS[label]["password"], str(body.get("password", ""))):
            return JSONResponse({"error": "invalid_credentials"}, status_code=401)
        code = body.get("totp") or body.get("otp")
        if not code:
            return JSONResponse({"mfa_required": True})
        if not _valid_code(ACCOUNTS[label]["totp_secret"], str(code)):
            return JSONResponse({"error": "invalid_totp"}, status_code=401)
        token = secrets.token_urlsafe(24)
        with lock:
            state["tokens"][token] = label
        return JSONResponse({"access_token": token, "token_type": "Bearer"})

    async def api_me(request: Request) -> Response:
        auth = request.headers.get("authorization", "")
        token = auth.split(" ", 1)[1] if auth.lower().startswith("bearer ") else ""
        with lock:
            label = state["tokens"].get(token)
        if label is None:
            return JSONResponse({"error": "authentication_required"}, status_code=401)
        return JSONResponse({"user": label})

    return Starlette(routes=[
        Route("/login", login_page, methods=["GET"]),
        Route("/login", login_submit, methods=["POST"]),
        Route("/login/totp", login_totp, methods=["POST"]),
        Route("/login-single", login_page_single, methods=["GET"]),
        Route("/login-single", login_single, methods=["POST"]),
        Route("/me", me),
        Route("/api/session", api_session, methods=["POST"]),
        Route("/api/me", api_me),
    ])


def serve(port: int = 0, host: str = "127.0.0.1", blocking: bool = False):
    import uvicorn
    config = uvicorn.Config(build_app(), host=host, port=port, log_level="warning",
                            lifespan="off", access_log=False, server_header=False)
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True, name="totp-app")
    thread.start()
    while not server.started:
        time.sleep(0.01)
    url = f"http://{host}:{server.servers[0].sockets[0].getsockname()[1]}/"
    if blocking:
        thread.join()
    return server, url
