"""Web shell: xterm.js in the browser <-> WebSocket <-> asyncssh to a device (SSH settings + pinned host key).

Admins only. Opening a shell takes two steps: POST /api/shell/<device>/ticket (a normal write: session, X-NetOps
header, admin) returns a one-time ticket valid for 30 s. The WebSocket must present it, come from the same session,
and send an Origin whose host equals the host the page was served from (browsers always send Origin on WebSockets,
so a cross-site page can't open one). The device's host key must be pinned (hostkeys.py) and its SSH key must be in
the vault. Start, end, duration and reason go to the audit log. Idle and maximum session time are limited.
"""
import asyncio
import json
import logging
import os
import secrets
import time
from urllib.parse import urlsplit

import asyncssh
from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect

from . import auth, db, hostkeys, inventory, vault

log = logging.getLogger("netops.shell")

TICKET_TTL = 30                                                 # seconds a ticket stays valid
IDLE_MINUTES = int(os.environ.get("SHELL_IDLE_MINUTES", "15"))  # session ends after this long without input
MAX_MINUTES = int(os.environ.get("SHELL_MAX_MINUTES", "120"))   # and never runs longer than this
MAX_INPUT = 16384                                               # characters per input message
LIMIT_REASONS = ("idle timeout", "maximum session time")
_tickets: dict[str, dict] = {}


# ---------------------------------------------------------------- pure helpers (unit-tested)

def expected_host(headers) -> str:
    """The host the page was served from, as the browser saw it (with port). nginx sends X-Forwarded-Host with the
    port; Host is $host, which has none. Same rule as the WebAuthn origin in auth.py."""
    return headers.get("x-forwarded-host") or headers.get("host") or ""


def origin_ok(origin: str, host: str) -> bool:
    """The Origin's host[:port] must equal the page's host. A cross-site origin, 'null' or no Origin is refused."""
    if not origin or not host:
        return False
    try:
        parts = urlsplit(origin)
    except ValueError:
        return False
    if parts.scheme not in ("http", "https"):
        return False
    return parts.netloc.lower() == host.lower()


def issue_ticket(store: dict, user: str, session_id: str, device_id: str, now: float) -> str:
    """A one-time ticket bound to the session that asked for it. Expired tickets are dropped here."""
    for k, v in list(store.items()):
        if v["expires"] < now:
            del store[k]
    token = secrets.token_urlsafe(24)
    store[token] = {"user": user, "session": session_id, "device": device_id, "expires": now + TICKET_TTL}
    return token


def redeem_ticket(store: dict, token: str) -> dict | None:
    """Single use: the ticket is removed whether or not it is still valid (expiry is checked by handshake_refusal)."""
    return store.pop(token, None) if token else None


def handshake_refusal(entry: dict | None, sess: dict | None, origin: str, host: str, now: float) -> str | None:
    """Why the WebSocket must be refused, or None when it may open a shell."""
    if entry is None:
        return "no valid ticket"
    if entry["expires"] < now:
        return "ticket expired"
    if not sess:
        return "not logged in"
    if sess.get("id") != entry["session"]:
        return "different session than the ticket"
    if sess.get("role") != "admin":
        return "not an administrator"
    if not origin_ok(origin, host):
        return "origin does not match the host"
    return None


def parse_resize(m: dict) -> tuple[int, int] | None:
    """Terminal size from a resize message, or None when it is not a sane size."""
    try:
        c, r = int(m.get("c", 80)), int(m.get("r", 24))
    except (TypeError, ValueError):
        return None
    return (c, r) if 10 <= c <= 500 and 5 <= r <= 200 else None


def parse_message(text: str) -> dict | None:
    try:
        m = json.loads(text)
    except (TypeError, ValueError):
        return None
    return m if isinstance(m, dict) else None


def ended_by(idle_for: float, alive_for: float, idle_minutes: int = IDLE_MINUTES,
             max_minutes: int = MAX_MINUTES) -> str | None:
    """The reason a running session must end now (seconds in, seconds alive), or None."""
    if idle_for > idle_minutes * 60:
        return "idle timeout"
    if alive_for > max_minutes * 60:
        return "maximum session time"
    return None


# ---------------------------------------------------------------- device checks

def _check_device(dev) -> tuple[int, str] | None:
    """Why a shell can't open for this device right now (HTTP status, message), or None."""
    if dev is None or not dev.shell:
        return 404, "no shell target for this device"
    ssh = dev.ssh or {}
    if not ssh.get("user") or not ssh.get("key_vault"):
        return 409, "%s has no SSH user or key_vault set." % dev.name
    host, port = hostkeys.target(dev)
    if not hostkeys.pinned(host, port):
        return 409, "No pinned host key for %s: pin it on the device page first." % dev.name
    if not vault.unlocked():
        return 423, "Unlock the vault first."
    if not vault.has(ssh["key_vault"]):
        return 409, "The SSH key for %s isn't in the vault (Vault page)." % dev.name
    return None


async def _connect(dev) -> asyncssh.SSHClientConnection:
    host, port = hostkeys.target(dev)
    if not hostkeys.pinned(host, port):
        raise RuntimeError("no pinned host key for %s: pin it on the device page first" % dev.name)
    ssh = dev.ssh or {}
    key = vault.get(ssh["key_vault"])
    return await asyncssh.connect(host, port=port, username=ssh["user"],
                                  client_keys=[asyncssh.import_private_key(key)],
                                  known_hosts=hostkeys.known_hosts(), connect_timeout=15)


def _refuse(ip: str, user: str | None, device: str, reason: str) -> None:
    db.audit("shell-refused", user, "%s: %s" % (device or "-", reason), ip)


def _end(user: str | None, device: str, ip: str, reason: str, started: float) -> None:
    db.audit("shell-end", user, "%s: %s after %d s" % (device, reason, time.time() - started), ip)


# ---------------------------------------------------------------- HTTP (ticket + targets)

def targets() -> list[dict]:
    """Devices with a shell, and whether each can open one: host key pinned, SSH key configured and stored."""
    out = []
    for d in inventory.load():
        if not d.shell:
            continue
        ssh = d.ssh or {}
        host, port = hostkeys.target(d)
        key = ssh.get("key_vault") or ""
        out.append({"device": d.id, "name": d.name, "user": ssh.get("user"), "port": port,
                    "pinned": bool(hostkeys.pinned(host, port)),
                    "key_vault": bool(key), "key_stored": bool(key) and vault.has(key)})
    return out


def issue(device_id: str, request: Request) -> dict:
    s = auth.current_user(request)
    if not s:
        raise HTTPException(401, "not logged in")
    if s["role"] != "admin":
        raise HTTPException(403, "Only administrators can open a shell.")
    ip = auth._ip(request)
    dev = inventory.get(device_id)
    problem = _check_device(dev)
    if problem:
        status, msg = problem
        _refuse(ip, s["username"], device_id, "ticket: " + msg)
        raise HTTPException(status, msg)
    token = issue_ticket(_tickets, s["username"], s["id"], dev.id, time.time())
    return {"ticket": token, "ttl": TICKET_TTL, "idle_minutes": IDLE_MINUTES, "max_minutes": MAX_MINUTES}


router = APIRouter(prefix="/api/shell")


@router.get("/targets")
def api_targets(request: Request):
    s = auth.current_user(request)
    if not s or s["role"] != "admin":
        raise HTTPException(403, "Only administrators can open a shell.")
    return targets()


@router.post("/{device_id}/ticket")
def api_ticket(device_id: str, request: Request):
    return issue(device_id, request)


# ---------------------------------------------------------------- WebSocket

async def handle(ws: WebSocket) -> None:
    """Mounted by main.py at /api/shell/ws. Refusals are audited and the socket is closed with code 4403 (after
    accepting it, so the browser sees the code instead of a generic handshake failure; no shell is opened)."""
    ip = auth._ip(ws)
    entry = redeem_ticket(_tickets, ws.query_params.get("ticket", ""))
    sess = auth.current_user(ws)
    user = sess["username"] if sess else None
    device = entry["device"] if entry else ""
    reason = handshake_refusal(entry, sess, ws.headers.get("origin", ""), expected_host(ws.headers), time.time())
    dev = inventory.get(device) if reason is None else None
    if reason is None:
        problem = _check_device(dev)          # re-checked now: the pin, the key or the vault may have changed
        reason = problem[1] if problem else None
    if reason:
        _refuse(ip, user, device, reason)
        await ws.accept()
        await ws.close(code=4403)
        return

    await ws.accept()
    started = time.time()
    host, port = hostkeys.target(dev)
    db.audit("shell-start", user, "%s (%s@%s:%d)" % (dev.id, (dev.ssh or {}).get("user"), host, port), ip)
    try:
        conn = await _connect(dev)
    except Exception as e:  # noqa: BLE001 - every failure is shown to the admin and audited
        msg = getattr(e, "reason", None) or str(e) or type(e).__name__
        try:
            await ws.send_text("\r\n\x1b[31mConnection failed: %s\x1b[0m\r\n" % msg)
        except Exception:  # noqa: BLE001
            pass
        _end(user, dev.id, ip, "connect failed (%s)" % msg, started)
        await _close(ws)
        return

    reason, last_input = "closed", time.monotonic()
    try:
        proc = await conn.create_process(term_type="xterm-256color", term_size=(120, 32), encoding=None)

        async def pump_out():
            while True:
                data = await proc.stdout.read(32768)
                if not data:
                    return
                await ws.send_bytes(data)

        async def pump_in():
            nonlocal last_input
            while True:
                msg = await ws.receive()
                if msg["type"] == "websocket.disconnect":
                    return
                m = parse_message(msg.get("text") or "")
                if not m:
                    continue
                if m.get("t") == "in":
                    proc.stdin.write(str(m.get("d", ""))[:MAX_INPUT].encode())
                    last_input = time.monotonic()
                elif m.get("t") == "resize":
                    size = parse_resize(m)
                    if size:
                        proc.change_terminal_size(*size)

        async def watchdog():
            nonlocal reason
            while True:
                await asyncio.sleep(5)
                limit = ended_by(time.monotonic() - last_input, time.time() - started)
                if limit:
                    reason = limit
                    return

        tasks = [asyncio.create_task(c) for c in (pump_out(), pump_in(), watchdog())]
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
        for t in done:
            if not t.cancelled() and t.exception() and not isinstance(t.exception(), WebSocketDisconnect):
                reason = "error: %s" % t.exception()
        if reason in LIMIT_REASONS:
            try:
                await ws.send_text("\r\n\x1b[33mSession ended: %s.\x1b[0m\r\n" % reason)
            except Exception:  # noqa: BLE001
                pass
    finally:
        conn.close()
        _end(user, dev.id, ip, reason, started)
        await _close(ws)


async def _close(ws: WebSocket) -> None:
    try:
        await ws.close()
    except Exception:  # noqa: BLE001 - already gone
        pass
