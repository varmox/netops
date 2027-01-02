"""Pinned SSH host keys for the web shell and Ansible.

Two sources, merged: /secrets/known_hosts (set up by hand, optional) and data/known_hosts (pinned from the UI).
Pinning is two steps: scan shows the fingerprint, the admin compares it and confirms, the backend scans again and
stores the key only if it still has that fingerprint. No trust-on-first-use: a host without a pinned key gets no
shell and no Ansible run.
"""
import asyncio
import os
import re
from pathlib import Path

import asyncssh
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from . import auth, db, inventory, settings

MANUAL = Path(os.environ.get("KNOWN_HOSTS_FILE", "/secrets/known_hosts"))
PINNED = settings.DATA_DIR / "known_hosts"
ALGS = ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256"]
_FP = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")


def entry_host(host: str, port: int) -> str:
    return host if port == 22 else "[%s]:%d" % (host, port)


def merged_text() -> str:
    """Both files as one known_hosts text (what Ansible gets as its UserKnownHostsFile)."""
    parts = []
    for p in (MANUAL, PINNED):
        try:
            parts.append(p.read_text())
        except OSError:
            pass
    return "\n".join(x.strip() for x in parts if x.strip()) + "\n"


def known_hosts():
    """For asyncssh.connect(known_hosts=...)."""
    return asyncssh.import_known_hosts(merged_text())


def pinned(host: str, port: int = 22) -> list[str]:
    """SHA256 fingerprints of the keys pinned for host:port."""
    want = entry_host(host, port)
    out = []
    for line in merged_text().splitlines():
        f = line.split()
        if len(f) >= 3 and not line.startswith("#") and want in f[0].split(","):
            try:
                out.append(asyncssh.import_public_key(" ".join(f[1:3])).get_fingerprint("sha256"))
            except (ValueError, asyncssh.KeyImportError):
                pass
    return out


async def scan(host: str, port: int = 22) -> dict:
    key = await asyncio.wait_for(asyncssh.get_server_host_key(host, port, server_host_key_algs=ALGS), 15)
    if key is None:
        raise RuntimeError("no host key received")
    blob = key.export_public_key("openssh").decode().split()
    return {"host": host, "port": port, "type": key.get_algorithm(), "fingerprint": key.get_fingerprint("sha256"),
            "line": "%s %s %s" % (entry_host(host, port), blob[0], blob[1])}


async def pin(host: str, port: int, fingerprint: str) -> dict:
    s = await scan(host, port)
    if s["fingerprint"] != fingerprint:
        raise ValueError("The host now presents a different key (%s): not pinned" % s["fingerprint"])
    eh = entry_host(host, port)
    try:
        lines = [ln for ln in PINNED.read_text().splitlines() if ln.split() and eh not in ln.split()[0].split(",")]
    except OSError:
        lines = []
    lines.append(s["line"])
    PINNED.parent.mkdir(parents=True, exist_ok=True)
    tmp = PINNED.with_suffix(".tmp")
    tmp.write_text("\n".join(lines) + "\n")
    os.replace(tmp, PINNED)
    return s


def unpin(host: str, port: int) -> bool:
    eh = entry_host(host, port)
    try:
        lines = PINNED.read_text().splitlines()
    except OSError:
        return False
    keep = [ln for ln in lines if not (ln.split() and eh in ln.split()[0].split(","))]
    if len(keep) == len(lines):
        return False
    tmp = PINNED.with_suffix(".tmp")
    tmp.write_text("\n".join(keep) + ("\n" if keep else ""))
    os.replace(tmp, PINNED)
    return True


def target(dev) -> tuple[str, int]:
    return dev.host, int((dev.ssh or {}).get("port", 22))


# ---------------------------------------------------------------- API (writes: admin + X-NetOps, see main.guard)

router = APIRouter(prefix="/api/hostkeys")


def _user(request: Request) -> str | None:
    s = auth.current_user(request)
    return s["username"] if s else None


def _dev(device_id: str):
    dev = inventory.get(device_id)
    if not dev:
        raise HTTPException(404, "unknown device")
    return dev


@router.get("/{device_id}")
async def api_status(device_id: str):
    host, port = target(_dev(device_id))
    return {"host": host, "port": port, "pinned": pinned(host, port)}


@router.post("/{device_id}/scan")
async def api_scan(device_id: str):
    host, port = target(_dev(device_id))
    try:
        s = await scan(host, port)
    except (OSError, asyncio.TimeoutError, RuntimeError, asyncssh.Error) as e:
        raise HTTPException(502, "Could not read the host key from %s:%d: %s" % (host, port, e or "timeout")) from e
    return {k: s[k] for k in ("host", "port", "type", "fingerprint")}


class Pin(BaseModel):
    fingerprint: str


@router.post("/{device_id}/pin")
async def api_pin(device_id: str, body: Pin, request: Request):
    if not _FP.match(body.fingerprint):
        raise HTTPException(400, "bad fingerprint")
    dev = _dev(device_id)
    host, port = target(dev)
    try:
        s = await pin(host, port, body.fingerprint)
    except ValueError as e:
        raise HTTPException(409, str(e)) from e
    except (OSError, asyncio.TimeoutError, RuntimeError, asyncssh.Error) as e:
        raise HTTPException(502, "Could not read the host key: %s" % (e or "timeout")) from e
    db.audit("hostkey-pin", _user(request), "%s %s %s" % (dev.id, entry_host(host, port), s["fingerprint"]), auth._ip(request))
    return {"pinned": pinned(host, port)}


@router.delete("/{device_id}")
async def api_unpin(device_id: str, request: Request):
    dev = _dev(device_id)
    host, port = target(dev)
    if unpin(host, port):
        db.audit("hostkey-unpin", _user(request), "%s %s" % (dev.id, entry_host(host, port)), auth._ip(request))
    return {"pinned": pinned(host, port)}
