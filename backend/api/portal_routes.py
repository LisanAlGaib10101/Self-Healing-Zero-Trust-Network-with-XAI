"""
Captive portal pages and session API.

Hosts (Mininet, 10.0.0.0/24) reach the backend through the portal node at
10.0.0.254 and may only use the /portal pages (see backend/main.py). The
controller and the dashboard run on the same machine and use 127.0.0.1.

    GET  /portal                      sign-in page for the calling host
    POST /portal/login                username + password (form or JSON)
    POST /portal/logout
    GET  /portal/status               JSON: is this host signed in?

    GET  /api/portal/sessions         dashboard: active sessions + recent portal events
    GET  /api/internal/portal/sessions  controller poll (loopback only)

The controller reports revocations (block, step-up re-authentication) through
the existing /api/internal/ingest endpoint as PORTAL_REVOKE events.
"""

import asyncio
import html
import logging
import time
from typing import Optional
from urllib.parse import parse_qs

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from backend.services.portal import portal_store, portal_settings
from backend.services.sse_manager import sse_manager

logger = logging.getLogger(__name__)

page_router = APIRouter()   # mounted at /portal
api_router = APIRouter()    # mounted under /api

LOOPBACK = {"127.0.0.1", "::1", "localhost", "testclient"}


def _client_ip(request: Request) -> Optional[str]:
    return request.client.host if request.client else None


def _is_loopback(request: Request) -> bool:
    # No client address only happens for in-process callers (the test client);
    # uvicorn always sets it.
    ip = _client_ip(request)
    return ip is None or ip in LOOPBACK


async def _host_ip(request: Request, given: Optional[str]) -> str:
    """The host the request is for. A Mininet host is identified by its source
    address. A caller on this machine (tests, a manual check) may name one with
    the 'ip' field instead."""
    ip = _client_ip(request)
    if _is_loopback(request):
        ip = given
    if not ip or not portal_settings().in_host_subnet(ip):
        raise HTTPException(status_code=400, detail=f"{ip} is not a host on the lab network")
    return ip


async def _fields(request: Request) -> dict:
    ctype = request.headers.get("content-type", "")
    if "application/json" in ctype:
        try:
            data = await request.json()
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}
    # HTML forms and `curl -d` send application/x-www-form-urlencoded. Parsed
    # here so the backend needs no python-multipart.
    body = (await request.body()).decode(errors="replace")
    return {k: v[-1] for k, v in parse_qs(body, keep_blank_values=True).items()}


def _wants_html(request: Request) -> bool:
    return "text/html" in request.headers.get("accept", "")


async def broadcast(ev: Optional[dict]):
    if ev:
        await sse_manager.broadcast("portal", ev)


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------
_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Network sign-in</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
 body{{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;
      justify-content:center;align-items:center;min-height:100vh;margin:0}}
 .box{{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:28px 32px;width:320px}}
 h1{{font-size:20px;margin:0 0 4px}} p{{color:#94a3b8;font-size:14px}}
 label{{display:block;font-size:13px;margin-top:12px}}
 input{{width:100%;box-sizing:border-box;padding:8px;margin-top:4px;border-radius:6px;
       border:1px solid #475569;background:#0f172a;color:#e2e8f0}}
 button{{margin-top:18px;width:100%;padding:9px;border:0;border-radius:6px;background:#3b82f6;
        color:#fff;font-weight:600;cursor:pointer}}
 .msg{{padding:8px 10px;border-radius:6px;font-size:13px;margin-top:10px}}
 .ok{{background:#064e3b;color:#a7f3d0}} .err{{background:#450a0a;color:#fecaca}}
</style></head><body><div class="box">
<h1>Zero Trust network sign-in</h1>
<p>Host {ip}. Sign in to get network access.</p>
{body}
</div></body></html>"""


def _page(ip: str, message: str = "", ok: bool = False) -> str:
    s = portal_store.get(ip)
    msg = f'<div class="msg {"ok" if ok else "err"}">{html.escape(message)}</div>' if message else ""
    if s:
        left = max(0, int(s.expires_at - portal_store.now()))
        body = (f'{msg}<div class="msg ok">Signed in as <b>{html.escape(s.user)}</b>. '
                f'Session ends in {left}s.</div>'
                '<form method="post" action="/portal/logout"><button>Sign out</button></form>')
    else:
        body = (f'{msg}<form method="post" action="/portal/login">'
                '<label>Username<input name="username" autocomplete="username" required></label>'
                '<label>Password<input name="password" type="password" autocomplete="current-password" required></label>'
                '<button>Sign in</button></form>')
    return _PAGE.format(ip=html.escape(ip), body=body)


def _status(ip: str) -> dict:
    s = portal_store.get(ip)
    return {
        "ip": ip,
        "portal_enabled": portal_settings().enabled,
        "signed_in": s is not None,
        "user": s.user if s else None,
        "expires_at": s.expires_at if s else None,
        "expires_in": round(s.expires_at - portal_store.now(), 1) if s else None,
    }


@page_router.get("", response_class=HTMLResponse)
@page_router.get("/", response_class=HTMLResponse, include_in_schema=False)
async def portal_page(request: Request, ip: Optional[str] = None):
    host = await _host_ip(request, ip)
    return HTMLResponse(_page(host))


@page_router.get("/status")
async def portal_status(request: Request, ip: Optional[str] = None):
    host = await _host_ip(request, ip)
    return _status(host)


@page_router.post("/login")
async def portal_login(request: Request):
    f = await _fields(request)
    host = await _host_ip(request, f.get("ip"))
    username = str(f.get("username") or "")
    password = str(f.get("password") or "")
    # PBKDF2 takes ~0.1 s: keep it off the event loop.
    session, ev = await asyncio.to_thread(portal_store.login, host, username, password)
    await broadcast(ev)
    if _wants_html(request):
        msg = ("Signed in. Network access opens within a few seconds." if session
               else "Wrong username or password.")
        return HTMLResponse(_page(host, msg, ok=session is not None), status_code=200 if session else 401)
    if session is None:
        return JSONResponse(status_code=401, content={"ok": False, "ip": host, "detail": "Wrong username or password"})
    return {"ok": True, **_status(host),
            "note": f"Access opens within {portal_settings().sync_interval_seconds:g}s (controller sync)."}


@page_router.post("/logout")
async def portal_logout(request: Request):
    f = await _fields(request)
    host = await _host_ip(request, f.get("ip"))
    await broadcast(portal_store.logout(host))
    if _wants_html(request):
        return HTMLResponse(_page(host, "Signed out.", ok=True))
    return {"ok": True, **_status(host)}


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
@api_router.get("/portal/sessions")
async def portal_sessions():
    """Dashboard view: active sessions and the latest portal events."""
    s = portal_settings()
    return {
        "enabled": s.enabled,
        "portal_url": f"http://{s.portal_ip}:{s.portal_port}/portal",
        "session_ttl_seconds": s.session_ttl_seconds,
        "now": portal_store.now(),
        "sessions": [x.to_dict() for x in portal_store.active()],
        "events": list(reversed(portal_store.events[-50:])),
    }


@api_router.get("/internal/portal/sessions")
async def internal_portal_sessions(request: Request):
    """Polled by the controller."""
    if not _is_loopback(request):
        raise HTTPException(status_code=403, detail="Forbidden")
    return {"now": portal_store.now(), "sessions": [x.to_dict() for x in portal_store.active()]}


async def handle_revoke_event(data: dict):
    """PORTAL_REVOKE from the controller (via /api/internal/ingest)."""
    ip = data.get("ip")
    if not ip:
        return
    ev = portal_store.revoke(ip, str(data.get("reason") or "Revoked by controller"), data.get("session_id"))
    if ev is not None:
        ev["cause"] = data.get("cause")
        ev["risk"] = data.get("risk")
    await broadcast(ev)


async def expiry_loop(interval: float = 1.0):
    """Expire sessions and tell the dashboard."""
    while True:
        try:
            for ev in portal_store.expire():
                await broadcast(ev)
        except Exception as e:  # pragma: no cover
            logger.error(f"[PORTAL] expiry loop: {e}")
        await asyncio.sleep(interval)
