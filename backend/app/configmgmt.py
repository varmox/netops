"""Configuration management: Ansible check and apply runs, through the runner container (images/ansible/runner.py).

The backend never runs Ansible. It validates the request, reads the credentials the hosts need from the vault,
refuses hosts without a pinned SSH host key, and hands one job to the runner over a unix socket. A run lives in
data/ansible/runs/<id>/: meta.json is written here, log, recap.json, result.json and status.json by the runner.

Check: ansible-playbook --check --diff on the chosen hosts (the runner's check mode writes nothing on a RouterOS).
Apply follows the LANjäger rules: ANSIBLE_APPLY=true here (the runner checks its own copy too), a check of the same
playbook by the same session that finished at most 15 minutes ago, the playbook name typed as confirmation, and
hosts only from that check that were reached, had changes, and had no failed task. After an apply the same hosts
are checked again, and a failed apply pushes a notification.
"""
import asyncio
import http.client
import json
import logging
import os
import re
import shutil
import socket
import time
import uuid
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field

from . import alerts, auth, db, hostkeys, inventory, settings, vault

log = logging.getLogger("netops.configmgmt")
router = APIRouter(prefix="/api/config")

SOCKET = Path(os.environ.get("ANSIBLE_SOCKET", str(settings.DATA_DIR / "ansible" / "sock" / "runner.sock")))
RUNS = settings.DATA_DIR / "ansible" / "runs"
CHECK_VALID = 900               # an apply needs a check at most this many seconds old
KEEP_RUNS = 200                 # older finished run directories are removed when a new run starts
MAX_HOSTS = 100
RUNNER_DOWN = "Ansible runner not running (compose profile ansible)"
RUN_ID = re.compile(r"^[0-9a-f]{32}$")
PLAYBOOK = re.compile(r"^[a-z][a-z0-9_-]{0,40}\.yml$")
HOST = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
OK_STATUSES = ("in sync", "differs", "applied")
UNFINISHED = ("queued", "running", "unknown")
LOG_CHUNK = 256 * 1024

_tasks: set = set()             # keeps the background re-check tasks alive


def apply_enabled() -> bool:
    return os.environ.get("ANSIBLE_APPLY", "false").strip().lower() == "true"


class Refused(Exception):
    """A request the backend refuses, with the HTTP status to answer with."""

    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


# ---------------------------------------------------------------- the runner's socket

class _UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


def _runner(method: str, path: str, body: dict | None = None, timeout: float = 10) -> tuple[int, dict]:
    """One request to the runner. Raises Refused(503) when the runner isn't there. Bodies are never logged."""
    if not SOCKET.exists():
        raise Refused(503, RUNNER_DOWN)
    c = _UnixHTTP(str(SOCKET), timeout)
    try:
        c.request(method, path, body=None if body is None else json.dumps(body),
                  headers={"Content-Type": "application/json"})
        r = c.getresponse()
        data = r.read()
        return r.status, json.loads(data or b"{}")
    except (OSError, ValueError, http.client.HTTPException):
        raise Refused(503, RUNNER_DOWN) from None
    finally:
        c.close()


_inv_cache: dict = {"at": 0.0, "hosts": None}


def runner_inventory() -> dict[str, list[str]]:
    """{host: [groups]} as the runner's inventory script sees it. Cached for 30 s."""
    if _inv_cache["hosts"] is not None and time.time() - _inv_cache["at"] < 30:
        return _inv_cache["hosts"]
    code, body = _runner("GET", "/inventory")
    if code != 200:
        raise Refused(503, body.get("error") or "inventory unavailable")
    hosts = {h: list(v.get("groups") or []) for h, v in (body.get("hosts") or {}).items()}
    _inv_cache.update(at=time.time(), hosts=hosts)
    return hosts


def runner_playbooks() -> list[dict]:
    code, body = _runner("GET", "/playbooks")
    if code != 200:
        raise Refused(503, body.get("error") or "playbooks unavailable")
    return body.get("playbooks") or []


# ---------------------------------------------------------------- pure logic (unit-tested)

def match_hosts(pattern: str, hosts: dict[str, list[str]]) -> list[str]:
    """The hosts a play's `hosts:` pattern selects: `all`, or one group name. Anything else selects nothing."""
    if pattern == "all":
        return sorted(hosts)
    if not re.match(r"^[a-z][a-z0-9_]{0,40}$", pattern or ""):
        return []
    return sorted(h for h, groups in hosts.items() if pattern in groups)


def apply_hosts(result: dict | None) -> list[str]:
    """Hosts of a check that were reached, have changes to make and had no failed task."""
    out = []
    for h, st in ((result or {}).get("hosts") or {}).items():
        if st.get("changed") and not st.get("failed") and not st.get("unreachable"):
            out.append(h)
    return sorted(out)


def check_for_apply(check: dict | None, result: dict | None, *, playbook: str, session: str,
                    hosts: list[str], now: float) -> None:
    """Raises Refused(409) with the reason when these hosts may not be applied from this check."""
    if not check or check.get("mode") != "check" or check.get("playbook") != playbook:
        raise Refused(409, "Run a check of the same playbook first")
    if check.get("session") != session:
        raise Refused(409, "The check was made in another session: check again")
    if not result or result.get("status") in UNFINISHED + ("interrupted", "timeout", "refused"):
        raise Refused(409, "The check did not finish: wait for it, or check again")
    if now - (result.get("finished") or 0) > CHECK_VALID:
        raise Refused(409, "The check is older than 15 minutes: check again")
    eligible = apply_hosts(result)
    if not hosts or any(h not in eligible for h in hosts):
        raise Refused(409, "Apply only to hosts the check reached and found changes on (%s)"
                      % (", ".join(eligible) or "none"))


def view_of(rid: str, meta: dict) -> dict:
    """The run as the UI shows it: meta (without the session), the runner's result or its status, and the
    apply window for a check."""
    res = _read_json(RUNS / rid / "result.json")
    if res is not None:
        status = res.get("status") or "unknown"
    elif meta.get("refused"):
        status = "refused"
    else:
        st = _read_json(RUNS / rid / "status.json") or {}
        status = st.get("state") if st.get("state") in ("queued", "running") else "unknown"
    out = {k: meta.get(k) for k in ("id", "playbook", "mode", "limit", "user", "started", "trigger",
                                    "check_of", "recheck_of", "refused")}
    out.update(status=status, finished=(res or {}).get("finished"), rc=(res or {}).get("rc"),
               hosts=(res or {}).get("hosts") or {}, totals=(res or {}).get("totals") or {},
               changes=(res or {}).get("changes") or [], failures=(res or {}).get("failures") or [],
               error=(res or {}).get("error"))
    if meta.get("mode") == "check" and status in OK_STATUSES + ("failed", "unreachable", "no hosts"):
        out["apply_hosts"] = apply_hosts(res)
        out["apply_until"] = (res or {}).get("finished", 0) + CHECK_VALID
    return out


def _read_json(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def _write_json(path: Path, data: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data))
    os.replace(tmp, path)


def _read_meta(rid: str) -> dict:
    if not RUN_ID.match(rid or ""):
        raise Refused(404, "no such run")
    meta = _read_json(RUNS / rid / "meta.json")
    if meta is None:
        raise Refused(404, "no such run")
    return meta


def _runs_newest_first() -> list[dict]:
    metas = []
    if RUNS.is_dir():
        for d in RUNS.iterdir():
            if d.is_dir() and RUN_ID.match(d.name):
                m = _read_json(d / "meta.json")
                if m:
                    metas.append(m)
    return sorted(metas, key=lambda m: m.get("started") or 0, reverse=True)


def _prune() -> None:
    """Keeps the newest KEEP_RUNS run directories; unfinished ones are never removed."""
    for meta in _runs_newest_first()[KEEP_RUNS:]:
        rid = meta.get("id", "")
        if not RUN_ID.match(rid):
            continue
        if view_of(rid, meta)["status"] in UNFINISHED:
            continue
        shutil.rmtree(RUNS / rid, ignore_errors=True)


# ---------------------------------------------------------------- credentials and starting a run

def _credentials(hosts: list[str]) -> dict[str, dict]:
    """Per host: the SSH key (and optional password) from the vault, after the pinned-host-key check.
    Raises Refused for a missing pin or credential; vault.VaultLocked propagates (423 at the API)."""
    out: dict[str, dict] = {}
    for h in hosts:
        dev = inventory.get(h)
        if dev is None or not dev.ansible:
            raise Refused(409, "%s is not in the device inventory" % h)
        ssh = dev.ssh or {}
        port = int(ssh.get("port") or 22)
        if not hostkeys.pinned(dev.host, port):
            raise Refused(409, "%s has no pinned SSH host key: pin it first" % h)
        entry: dict = {}
        for field, key in (("key_vault", "ssh_key"), ("password_vault", "password")):
            name = ssh.get(field)
            if name:
                try:
                    entry[key] = vault.get(name)
                except KeyError:
                    raise Refused(409, "%s: the vault has no secret %s" % (h, name)) from None
        if not entry:
            raise Refused(409, "%s has no credential: set ssh.key_vault on the device" % h)
        out[h] = entry
    return out


def _targets(playbook: str, limit: list[str] | None) -> list[str]:
    book = next((b for b in runner_playbooks() if b.get("name") == playbook), None)
    if book is None:
        raise Refused(400, "unknown playbook")
    inv = runner_inventory()
    if limit is not None:
        unknown = [h for h in limit if h not in inv]
        if unknown:
            raise Refused(400, "unknown host: %s" % ", ".join(h[:64] for h in unknown[:5]))
    matched = set(match_hosts(book.get("hosts") or "", inv))
    wanted = sorted(set(limit)) if limit is not None else sorted(matched)
    targets = [h for h in wanted if h in matched]
    if not targets:
        raise Refused(400, "no host for this playbook in the selection")
    if len(targets) > MAX_HOSTS:
        raise Refused(400, "at most %d hosts per run" % MAX_HOSTS)
    return targets


def _start(*, user: str, session: str, ip: str, playbook: str, mode: str, hosts: list[str],
           check_of: str | None = None, trigger: str = "manual", recheck_of: str | None = None) -> str:
    """Starts one run. Raises Refused (and vault.VaultLocked). Returns the run id."""
    detail = "%s%s" % (playbook, " --limit " + ",".join(hosts) if hosts else "")
    try:
        creds = _credentials(hosts)
    except (Refused, vault.VaultLocked) as e:
        db.audit("ansible-" + mode, user, "%s (refused: %s)" % (detail, e), ip)
        raise
    rid = uuid.uuid4().hex
    RUNS.mkdir(parents=True, exist_ok=True)
    (RUNS / rid).mkdir()
    meta = {"id": rid, "playbook": playbook, "mode": mode, "limit": hosts, "user": user, "session": session,
            "started": time.time(), "trigger": trigger, "check_of": check_of, "recheck_of": recheck_of}
    _write_json(RUNS / rid / "meta.json", meta)
    body = {"id": rid, "playbook": playbook, "mode": mode, "limit": hosts, "allow_apply": mode == "apply",
            "known_hosts": hostkeys.merged_text(), "creds": creds}
    del creds
    try:
        code, resp = _runner("POST", "/run", body, timeout=15)
    except Refused as e:
        meta["refused"] = e.message
        _write_json(RUNS / rid / "meta.json", meta)
        db.audit("ansible-" + mode, user, "%s (refused: runner down)" % detail, ip)
        raise
    if code != 202:
        meta["refused"] = str(resp.get("error") or "runner refused the job")[:200]
        _write_json(RUNS / rid / "meta.json", meta)
        db.audit("ansible-" + mode, user, "%s (refused: %s)" % (detail, meta["refused"]), ip)
        raise Refused(code if code in (400, 403, 409) else 502, meta["refused"])
    db.audit("ansible-" + mode, user, "%s (run %s%s)" % (detail, rid, ", re-check" if trigger == "recheck" else ""),
             ip)
    try:
        _prune()
    except OSError:
        log.warning("could not prune old ansible runs")
    return rid


def _http(e: Refused) -> HTTPException:
    return HTTPException(e.code, e.message)


# ---------------------------------------------------------------- auth

def _user(request: Request) -> dict:
    s = auth.current_user(request)
    if not s:
        raise HTTPException(401, "not logged in")
    return s


def _admin(request: Request) -> dict:
    s = _user(request)
    if s["role"] != "admin":
        raise HTTPException(403, "Only administrators can run configuration checks and applies.")
    return s


# ---------------------------------------------------------------- API: read

@router.get("/playbooks")
def playbooks(request: Request):
    _user(request)
    try:
        books = runner_playbooks()
        inv = runner_inventory()
    except Refused as e:
        return {"runner": False, "apply": apply_enabled(), "error": e.message, "playbooks": [], "hosts": []}
    last: dict[str, dict] = {}
    for meta in _runs_newest_first():
        if meta.get("mode") == "check" and meta.get("playbook") not in last:
            last[meta["playbook"]] = view_of(meta["id"], meta)
    hosts = []
    for h in sorted(inv):
        dev = inventory.get(h)
        ssh = (dev.ssh or {}) if dev else {}
        key_vault = ssh.get("key_vault")
        hosts.append({"id": h, "name": dev.name if dev else h, "groups": inv[h],
                      "pinned": bool(dev and hostkeys.pinned(dev.host, int(ssh.get("port") or 22))),
                      "credential": bool(key_vault and vault.has(key_vault))})
    out = []
    for b in books:
        targets = match_hosts(b.get("hosts") or "", inv)
        last_check = last.get(b["name"])
        out.append({"name": b["name"], "description": b.get("description") or "", "pattern": b.get("hosts") or "",
                    "targets": targets,
                    "last_check": _compact(last_check) if last_check else None})
    return {"runner": True, "apply": apply_enabled(), "error": None, "playbooks": out, "hosts": hosts}


def _compact(v: dict) -> dict:
    return {"id": v["id"], "status": v["status"], "finished": v.get("finished"), "started": v.get("started"),
            "limit": v.get("limit") or []}


@router.get("/runs")
def runs(request: Request, limit: int = Query(50, ge=1, le=200)):
    _user(request)
    out = []
    for meta in _runs_newest_first()[:limit]:
        v = view_of(meta["id"], meta)
        out.append({k: v[k] for k in ("id", "playbook", "mode", "limit", "user", "started", "finished", "status",
                                       "totals", "trigger", "check_of", "recheck_of", "refused") if k in v})
    return {"runner": SOCKET.exists(), "apply": apply_enabled(), "runs": out}


@router.get("/runs/{rid}")
def run(rid: str, request: Request):
    _user(request)
    try:
        return view_of(rid, _read_meta(rid))
    except Refused as e:
        raise _http(e)


@router.get("/runs/{rid}/log")
def run_log(rid: str, request: Request, offset: int = Query(0, ge=0)):
    _user(request)
    try:
        meta = _read_meta(rid)
    except Refused as e:
        raise _http(e)
    text = ""
    new = offset
    try:
        with open(RUNS / rid / "log", "rb") as f:
            f.seek(offset)
            data = f.read(LOG_CHUNK)
        text, new = data.decode(errors="replace"), offset + len(data)
    except OSError:
        pass
    return {"offset": new, "text": text, "status": view_of(rid, meta)["status"]}


# ---------------------------------------------------------------- API: check and apply

class CheckBody(BaseModel):
    playbook: str = Field(min_length=1, max_length=64)
    limit: list[str] | None = None          # None = every host the playbook targets


class ApplyBody(BaseModel):
    check_id: str = Field(min_length=32, max_length=32)
    hosts: list[str] = Field(min_length=1, max_length=MAX_HOSTS)
    confirm: str = Field(max_length=64)


@router.post("/check", status_code=202)
def check(body: CheckBody, request: Request):
    s = _admin(request)
    if not PLAYBOOK.match(body.playbook):
        raise HTTPException(400, "unknown playbook")
    if body.limit is not None and (not body.limit or len(body.limit) > MAX_HOSTS
                                   or any(not HOST.match(h) for h in body.limit)):
        raise HTTPException(400, "pick at least one host (at most %d), or none for all" % MAX_HOSTS)
    try:
        hosts = _targets(body.playbook, body.limit)
        rid = _start(user=s["username"], session=s["id"], ip=auth._ip(request), playbook=body.playbook,
                     mode="check", hosts=hosts)
    except Refused as e:
        raise _http(e)
    except vault.VaultLocked:
        raise HTTPException(423, "Unlock the vault first.")
    return {"id": rid, "hosts": hosts}


@router.post("/apply", status_code=202)
async def apply(body: ApplyBody, request: Request):
    s = _admin(request)
    ip = auth._ip(request)
    if not apply_enabled():
        db.audit("ansible-apply", s["username"], "refused: apply is off (ANSIBLE_APPLY=false)", ip)
        raise HTTPException(403, "Apply is off on this box (ANSIBLE_APPLY=false).")
    try:
        rid, playbook, hosts = await asyncio.to_thread(_apply, body, s, ip)
    except Refused as e:
        if e.code in (400, 409):
            db.audit("ansible-apply", s["username"], "refused: %s" % e.message, ip)
        raise _http(e)
    except vault.VaultLocked:
        raise HTTPException(423, "Unlock the vault first.")
    task = asyncio.create_task(_after_apply(rid, playbook, hosts, s, ip))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return {"id": rid, "hosts": hosts}


def _apply(body: ApplyBody, s: dict, ip: str) -> tuple[str, str, list[str]]:
    """The blocking half of an apply (runs in a worker thread): checks, then starts the run."""
    chk = _read_meta(body.check_id)
    playbook = chk.get("playbook", "")
    if body.confirm != playbook:
        raise Refused(400, "Type the playbook name (%s) to confirm" % playbook)
    hosts = sorted(set(body.hosts))
    check_for_apply(chk, view_of(body.check_id, chk), playbook=playbook, session=s["id"], hosts=hosts,
                    now=time.time())
    rid = _start(user=s["username"], session=s["id"], ip=ip, playbook=playbook, mode="apply", hosts=hosts,
                 check_of=body.check_id)
    return rid, playbook, hosts


async def _after_apply(rid: str, playbook: str, hosts: list[str], s: dict, ip: str) -> None:
    """Waits for the apply, notifies when it did not succeed, then checks the same hosts again."""
    try:
        deadline = time.time() + 1500
        view = None
        while time.time() < deadline:
            await asyncio.sleep(3)
            view = await asyncio.to_thread(view_of, rid, _read_meta(rid))
            if view["status"] not in ("queued", "running", "unknown"):
                break
        status = (view or {}).get("status", "unknown")
        db.audit("ansible-apply-result", s["username"], "%s (run %s): %s" % (playbook, rid, status), ip)
        if status not in OK_STATUSES:
            detail = (view or {}).get("error") or ", ".join(hosts)
            await alerts.notify("Configuration apply failed: %s" % playbook,
                                "%s on %s. %s" % (status, ", ".join(hosts), detail)[:400], "warning")
        await asyncio.to_thread(_start, user=s["username"], session=s["id"], ip=ip, playbook=playbook,
                                mode="check", hosts=hosts, trigger="recheck", recheck_of=rid)
    except Exception:
        log.exception("after-apply handling failed for run %s", rid)
