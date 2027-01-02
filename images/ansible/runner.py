#!/usr/bin/env python3
"""NetOps Ansible runner: runs playbooks from the repo's ansible/ tree on request, over a unix socket.

Runs in the `ansible` container (compose profile `ansible`). Stdlib only. The backend is the only client.

  GET  /health                 {ok, apply, playbooks, running, queued, inventory_hosts, inventory_error}
  GET  /playbooks              {playbooks: [{name, description, hosts}]}  (hosts = the play's `hosts:` pattern)
  GET  /inventory              {hosts: {name: {groups: [...]}}}  (no variables: they can hold site values)
  POST /run                    job, see validate_job: 202 {id, state} | 400 | 403 apply off | 409 busy | 503
  GET  /status/<id>            status.json of a job
  GET  /log/<id>?offset=N      the job's log from byte N

Run directory on the shared volume: /runs/<id>/
  job.json      non-secret job fields (playbook, mode, limit), written when the job is accepted
  status.json   {id, state: queued|running|finished, rc, started, finished[, interrupted]}
  log           ansible-playbook output (the default stdout callback; human readable, diffs in check mode)
  recap.json    written by the netops_result callback at the play recap: per-host counts, changed tasks, failures
  result.json   written last by this runner: the normalized result the backend reads (status, hosts, changes).
                A run directory without result.json was interrupted by a restart; it is marked at startup.

Result parsing: the log is never parsed. The callback plugin (ansible/callback_plugins/netops_result.py) writes
the recap as JSON; parse_recap() normalizes it, classify() gives the status (see build_result).

Secrets (SSH keys, passwords) arrive in the request body only. They are written at run time to a per-job
directory on the tmpfs scratch (directory 0700, files 0600) and passed to ansible as an extra inventory file
with per-host variables (`-i <scratch>/creds.yml`), not as -e: -e would apply to every host. No secret goes on a
command line or into the environment, the job body is never logged, and the scratch directory is removed when
the job ends. SSH host keys are pinned: StrictHostKeyChecking=yes with UserKnownHostsFile in the scratch dir.

Apply needs allow_apply in the job AND ANSIBLE_APPLY=true in this process's environment. Check mode is
`ansible-playbook --check --diff`.
"""
import importlib.util
import json
import os
import queue
import re
import shutil
import signal
import socketserver
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ANSIBLE_DIR = Path(os.environ.get("NETOPS_ANSIBLE_DIR", "/ansible"))
SITE_VARS = Path(os.environ.get("NETOPS_SITE_VARS", "/config/ansible-vars.yml"))
SOCK = Path(os.environ.get("NETOPS_SOCKET", "/run/netops-ansible/runner.sock"))
RUNS = Path(os.environ.get("NETOPS_RUNS", "/runs"))
SCRATCH = Path(os.environ.get("NETOPS_SCRATCH", "/run/scratch"))
TIMEOUT = int(os.environ.get("ANSIBLE_JOB_TIMEOUT", "900"))
QUEUE_MAX = 4
INTERRUPTED_RC = 75
TIMEOUT_RC = 124
ERROR_RC = 70
INTERRUPT_MSG = "Interrupted by a restart: nothing to undo, run it again to see the current state"

ID_RE = re.compile(r"^[0-9a-f]{32}$")
PLAYBOOK_RE = re.compile(r"^[a-z][a-z0-9_-]{0,40}\.yml$")
HOST_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
DESCRIPTION_RE = re.compile(r"^#\s*description:\s*(.+?)\s*$", re.M | re.I)
HOSTS_RE = re.compile(r"^\s*(?:-\s+)?hosts:\s*([^\s#]+)\s*$", re.M)
MODES = ("check", "apply")
MAX_LIMIT = 100
MAX_KNOWN_HOSTS = 64 * 1024
MAX_KEY = 16 * 1024
MAX_PASSWORD = 1024
MAX_BODY = 1024 * 1024
MAX_CHANGES = 500
MAX_FAILURES = 200
LOG_CHUNK = 256 * 1024


class JobError(ValueError):
    """A request the runner refuses. The message is static text, safe to return to the client."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def apply_enabled() -> bool:
    return os.environ.get("ANSIBLE_APPLY", "false").strip().lower() == "true"


# ---------------------------------------------------------------- playbooks and inventory (from the tree)

def playbook_info(path: Path) -> dict:
    """Name, one-line description (`# description:` or the first header comment) and the play's hosts pattern."""
    text = path.read_text(errors="replace")
    m = DESCRIPTION_RE.search(text)
    desc = m.group(1) if m else ""
    if not desc:
        for line in text.splitlines():
            s = line.strip()
            if not s or s == "---":
                continue
            if s.startswith("#"):
                desc = s.lstrip("#").strip()
            break
    hm = HOSTS_RE.search(text)
    return {"name": path.name, "description": desc[:200], "hosts": hm.group(1) if hm else ""}


def list_playbooks() -> list[dict]:
    pdir = ANSIBLE_DIR / "playbooks"
    if not pdir.is_dir():
        return []
    return [playbook_info(p) for p in sorted(pdir.glob("*.yml")) if PLAYBOOK_RE.match(p.name) and p.is_file()]


def find_playbook(name) -> Path:
    if not isinstance(name, str) or not PLAYBOOK_RE.match(name):
        raise JobError("unknown playbook")
    pdir = (ANSIBLE_DIR / "playbooks").resolve()
    path = (pdir / name).resolve()
    if path.parent != pdir or not path.is_file():
        raise JobError("unknown playbook")
    return path


def load_netops():
    """The inventory script as a module (its load_inventory() reads the device files, needs PyYAML)."""
    path = ANSIBLE_DIR / "inventory" / "netops.py"
    spec = importlib.util.spec_from_file_location("netops_inventory", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("inventory script missing")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def host_groups(inv: dict) -> dict[str, list[str]]:
    """Ansible inventory JSON -> {host: [groups]} (pure)."""
    out: dict[str, list[str]] = {}
    for group, data in inv.items():
        if group == "_meta" or not isinstance(data, dict):
            continue
        for h in data.get("hosts", []):
            out.setdefault(h, []).append(group)
    return {h: sorted(gs) for h, gs in out.items()}


def inventory_hosts() -> dict[str, list[str]]:
    return host_groups(load_netops().load_inventory())


# ---------------------------------------------------------------- job validation (pure)

def validate_job(body, *, apply_allowed: bool, hosts: dict, playbooks: set) -> dict:
    """Checks a POST /run body and returns the normalized job. Raises JobError (static messages only)."""
    if not isinstance(body, dict):
        raise JobError("bad json")
    jid = body.get("id")
    if not isinstance(jid, str) or not ID_RE.match(jid):
        raise JobError("bad id")
    pb = body.get("playbook")
    if not isinstance(pb, str) or not PLAYBOOK_RE.match(pb) or pb not in playbooks:
        raise JobError("unknown playbook")
    mode = body.get("mode")
    if mode not in MODES:
        raise JobError("mode: check or apply")
    limit = body.get("limit")
    if not isinstance(limit, list) or not limit or len(limit) > MAX_LIMIT:
        raise JobError("limit: 1 to %d hosts" % MAX_LIMIT)
    for h in limit:
        if not isinstance(h, str) or not HOST_RE.match(h) or h not in hosts:
            raise JobError("unknown host in limit")
    limit = list(dict.fromkeys(limit))
    if mode == "apply":
        if body.get("allow_apply") is not True:
            raise JobError("apply needs a confirmed check", 403)
        if not apply_allowed:
            raise JobError("apply is off on the runner (ANSIBLE_APPLY=false)", 403)
    known = body.get("known_hosts")
    if not isinstance(known, str) or not known.strip() or len(known) > MAX_KNOWN_HOSTS:
        raise JobError("known_hosts: pinned host keys are required")
    creds = body.get("creds") or {}
    if not isinstance(creds, dict):
        raise JobError("creds must be an object")
    clean = {}
    for h, c in creds.items():
        if h not in limit:
            raise JobError("credentials for a host outside the job")
        if not isinstance(c, dict):
            raise JobError("bad credentials entry")
        entry = {}
        key = c.get("ssh_key")
        if key is not None:
            if not isinstance(key, str) or not key.strip() or len(key) > MAX_KEY:
                raise JobError("bad ssh key for a host")
            entry["ssh_key"] = key
        pw = c.get("password")
        if pw is not None:
            if (not isinstance(pw, str) or not pw or len(pw) > MAX_PASSWORD
                    or any(ord(ch) < 32 for ch in pw)):
                raise JobError("bad password for a host")
            entry["password"] = pw
        if entry:
            clean[h] = entry
    return {"id": jid, "playbook": pb, "mode": mode, "limit": limit, "known_hosts": known, "creds": clean}


# ---------------------------------------------------------------- per-job files and the ansible command

def write_private(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)


def creds_inventory(job: dict, known_path: Path, keys_dir: Path) -> dict:
    """The per-host variables as an inventory (JSON is YAML). Key files are written here, 0600, in the scratch dir."""
    hosts = {}
    for h in job["limit"]:
        c = job["creds"].get(h, {})
        hv = {"ansible_ssh_common_args": "-o StrictHostKeyChecking=yes -o BatchMode=yes -o UserKnownHostsFile=%s"
              % known_path}
        if "ssh_key" in c:
            key_path = keys_dir / ("%s.key" % h)
            write_private(key_path, c["ssh_key"].rstrip("\n") + "\n")
            hv["ansible_ssh_private_key_file"] = str(key_path)
        if "password" in c:
            hv["ansible_password"] = c["password"]
        hosts[h] = hv
    return {"all": {"hosts": hosts}}


def write_job_files(job: dict, scratch: Path) -> Path:
    """Known hosts and per-host credentials for one job. Returns the credentials inventory path."""
    known = scratch / "known_hosts"
    write_private(known, job["known_hosts"].strip() + "\n")
    keys = scratch / "keys"
    keys.mkdir(mode=0o700)
    creds = scratch / "creds.yml"
    write_private(creds, json.dumps(creds_inventory(job, known, keys), indent=1) + "\n")
    return creds


def ansible_command(mode: str, playbook: Path, creds: Path, limit: list[str]) -> list[str]:
    """argv for ansible-playbook. Holds paths and host names only, never a secret."""
    cmd = ["ansible-playbook", "-i", str(ANSIBLE_DIR / "inventory" / "netops.py"), "-i", str(creds),
           str(playbook), "--limit", ",".join(limit), "--diff"]
    if mode == "check":
        cmd.insert(1, "--check")
    if SITE_VARS.is_file():
        cmd += ["-e", "@%s" % SITE_VARS]
    return cmd


def job_env(recap: Path) -> dict:
    """The child's environment: no secrets. HOME and the temp dirs are on tmpfs."""
    return {
        "PATH": "/usr/local/bin:/usr/local/sbin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "HOME": "/tmp",
        "ANSIBLE_CONFIG": str(ANSIBLE_DIR / "ansible.cfg"),
        "ANSIBLE_LOCAL_TEMP": "/tmp/ansible-local",
        "ANSIBLE_SSH_CONTROL_PATH_DIR": "/tmp/ansible-cp",
        "ANSIBLE_CALLBACK_PLUGINS": str(ANSIBLE_DIR / "callback_plugins"),
        "ANSIBLE_CALLBACKS_ENABLED": "netops_result",
        "ANSIBLE_NOCOLOR": "1",
        "ANSIBLE_FORCE_COLOR": "0",
        "PYTHONDONTWRITEBYTECODE": "1",
        "NETOPS_RECAP": str(recap),
    }


# ---------------------------------------------------------------- results (pure)

def _count(v) -> int:
    try:
        return max(0, int(v))
    except (TypeError, ValueError):
        return 0


def parse_recap(raw) -> tuple[dict, list, list]:
    """recap.json (from the callback) -> (hosts, changes, failures). Tolerates missing or odd keys."""
    raw = raw if isinstance(raw, dict) else {}
    hosts = {}
    for h, st in sorted((raw.get("hosts") or {}).items()):
        if not isinstance(h, str) or not HOST_RE.match(h) or not isinstance(st, dict):
            continue
        hosts[h] = {"ok": _count(st.get("ok")), "changed": _count(st.get("changed")),
                    "failed": _count(st.get("failures")), "unreachable": _count(st.get("unreachable")),
                    "skipped": _count(st.get("skipped"))}
    changes = [{"host": str(c.get("host", ""))[:64], "task": str(c.get("task", ""))[:200]}
               for c in (raw.get("changes") or []) if isinstance(c, dict)][:MAX_CHANGES]
    failures = [{"host": str(c.get("host", ""))[:64], "task": str(c.get("task", ""))[:200],
                 "kind": "unreachable" if c.get("kind") == "unreachable" else "failed",
                 "msg": str(c.get("msg") or "")[:300]}
                for c in (raw.get("failures") or []) if isinstance(c, dict)][:MAX_FAILURES]
    return hosts, changes, failures


def classify(mode: str, rc, hosts: dict) -> str:
    """One status word per run. Order: interrupted, timeout, task failures, unreachable, other rc != 0, no hosts,
    changes (differs in check mode, applied in apply mode), in sync."""
    if rc == INTERRUPTED_RC:
        return "interrupted"
    if rc == TIMEOUT_RC:
        return "timeout"
    if any(h["failed"] for h in hosts.values()):
        return "failed"
    if any(h["unreachable"] for h in hosts.values()):
        return "unreachable"
    if rc != 0:
        return "failed"
    if not hosts:
        return "no hosts"
    if any(h["changed"] for h in hosts.values()):
        return "applied" if mode == "apply" else "differs"
    return "in sync"


def build_result(job: dict, raw, rc, started: float, finished: float, error: str | None = None) -> dict:
    hosts, changes, failures = parse_recap(raw)
    return {
        "id": job.get("id"), "playbook": job.get("playbook"), "mode": job.get("mode"),
        "limit": job.get("limit", []), "started": started, "finished": finished, "rc": rc,
        "status": classify(job.get("mode", "check"), rc, hosts), "error": error,
        "hosts": hosts, "changes": changes, "failures": failures,
        "totals": {"hosts": len(hosts), "changed": sum(h["changed"] for h in hosts.values()),
                   "failed": sum(h["failed"] for h in hosts.values()),
                   "unreachable": sum(h["unreachable"] for h in hosts.values())},
    }


def read_json(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def write_json(path: Path, data) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data))
    os.replace(tmp, path)


def mark_interrupted(runs: Path, now: float | None = None) -> list[str]:
    """Run directories without result.json (a previous process was killed) get an interrupted result."""
    done = []
    if not runs.is_dir():
        return done
    now = time.time() if now is None else now
    for d in sorted(runs.iterdir()):
        if not d.is_dir() or not ID_RE.match(d.name) or (d / "result.json").exists():
            continue
        job = read_json(d / "job.json") or {"id": d.name}
        started = (read_json(d / "status.json") or {}).get("started") or now
        write_json(d / "result.json", build_result(job, read_json(d / "recap.json"), INTERRUPTED_RC,
                                                   started, now, INTERRUPT_MSG))
        write_json(d / "status.json", {"id": d.name, "state": "finished", "rc": INTERRUPTED_RC,
                                       "started": started, "finished": now, "interrupted": True})
        try:
            with open(d / "log", "a") as f:
                f.write("\n[runner] %s\n" % INTERRUPT_MSG)
        except OSError:
            pass
        done.append(d.name)
    return done


def read_log(path: Path, offset: int) -> dict:
    try:
        with open(path, "rb") as f:
            f.seek(max(0, offset))
            data = f.read(LOG_CHUNK)
    except OSError:
        return {"offset": offset, "text": ""}
    return {"offset": offset + len(data), "text": data.decode(errors="replace")}


# ---------------------------------------------------------------- the job worker

def kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        proc.kill()
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        pass


class Runner:
    def __init__(self):
        self._lock = threading.Lock()
        self._state: dict[str, dict] = {}
        self._queue: queue.Queue = queue.Queue(maxsize=QUEUE_MAX)
        self._thread = threading.Thread(target=self._loop, name="job-worker", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def running_ids(self) -> list[str]:
        with self._lock:
            return [j for j, s in self._state.items() if s["state"] == "running"]

    def queued(self) -> int:
        return self._queue.qsize()

    def submit(self, body) -> tuple[int, dict]:
        try:
            names = {p["name"] for p in list_playbooks()}
            hosts = inventory_hosts()
            job = validate_job(body, apply_allowed=apply_enabled(), hosts=hosts, playbooks=names)
        except JobError as e:
            return e.status, {"error": str(e)}
        except Exception as e:  # an unreadable inventory: say so, without the device data
            return 503, {"error": "inventory: %s" % str(e)[:200]}
        jid = job["id"]
        with self._lock:
            d = RUNS / jid
            if jid in self._state or (d / "status.json").exists():
                return 409, {"error": "run id already used"}
            if self._queue.full():
                return 409, {"error": "runner busy: %d jobs queued" % QUEUE_MAX}
            d.mkdir(parents=True, exist_ok=True)
            write_json(d / "job.json", {"id": jid, "playbook": job["playbook"], "mode": job["mode"],
                                        "limit": job["limit"]})
            write_json(d / "status.json", {"id": jid, "state": "queued", "started": None})
            self._state[jid] = {"id": jid, "state": "queued"}
            self._queue.put_nowait(job)
        return 202, {"id": jid, "state": "queued"}

    def _loop(self) -> None:
        while True:
            job = self._queue.get()
            try:
                self._run(job)
            finally:
                job = None
                self._queue.task_done()

    def _run(self, job: dict) -> None:
        jid = job["id"]
        d = RUNS / jid
        started = time.time()
        with self._lock:
            self._state[jid] = {"id": jid, "state": "running"}
        write_json(d / "status.json", {"id": jid, "state": "running", "started": started})
        rc, error, scratch = None, None, None
        try:
            SCRATCH.mkdir(parents=True, exist_ok=True)
            scratch = Path(tempfile.mkdtemp(prefix="job-", dir=str(SCRATCH)))
            os.chmod(scratch, 0o700)
            creds = write_job_files(job, scratch)
            playbook = find_playbook(job["playbook"])
            cmd = ansible_command(job["mode"], playbook, creds, job["limit"])
            recap = d / "recap.json"
            with open(d / "log", "w") as log:
                log.write("$ %s\n" % " ".join(cmd))
                log.flush()
                proc = subprocess.Popen(cmd, cwd=str(ANSIBLE_DIR), env=job_env(recap), stdin=subprocess.DEVNULL,
                                        stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
                try:
                    rc = proc.wait(timeout=TIMEOUT)
                except subprocess.TimeoutExpired:
                    kill_group(proc)
                    rc = TIMEOUT_RC
                    log.write("\n[runner] timed out after %d s\n" % TIMEOUT)
        except Exception as e:  # the type only: an error text could carry a path or a value
            rc, error = ERROR_RC, "runner error: %s" % type(e).__name__
        finally:
            if scratch is not None:
                shutil.rmtree(scratch, ignore_errors=True)
            job.pop("creds", None)
            job.pop("known_hosts", None)
        finished = time.time()
        write_json(d / "result.json", build_result(job, read_json(d / "recap.json"), rc, started, finished, error))
        write_json(d / "status.json", {"id": jid, "state": "finished", "rc": rc, "started": started,
                                       "finished": finished})
        with self._lock:
            self._state[jid] = {"id": jid, "state": "finished"}


RUNNER = Runner()


# ---------------------------------------------------------------- HTTP over the unix socket

class Handler(BaseHTTPRequestHandler):
    server_version = "netops-ansible"
    sys_version = ""

    def log_message(self, fmt, *args):  # the backend logs what matters; no request lines, no bodies
        pass

    def _send(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/health":
            try:
                hosts, err = len(inventory_hosts()), None
            except Exception as e:
                hosts, err = None, str(e)[:200]
            return self._send(200, {"ok": True, "apply": apply_enabled(),
                                    "playbooks": [p["name"] for p in list_playbooks()],
                                    "running": RUNNER.running_ids(), "queued": RUNNER.queued(),
                                    "inventory_hosts": hosts, "inventory_error": err})
        if url.path == "/playbooks":
            return self._send(200, {"playbooks": list_playbooks()})
        if url.path == "/inventory":
            try:
                groups = inventory_hosts()
            except Exception as e:
                return self._send(503, {"error": "inventory: %s" % str(e)[:200]})
            return self._send(200, {"hosts": {h: {"groups": g} for h, g in groups.items()}})
        m = re.fullmatch(r"/status/([0-9a-f]{32})", url.path)
        if m:
            st = read_json(RUNS / m.group(1) / "status.json")
            return self._send(200, st) if st else self._send(404, {"error": "unknown run"})
        m = re.fullmatch(r"/log/([0-9a-f]{32})", url.path)
        if m:
            try:
                offset = max(0, int(parse_qs(url.query).get("offset", ["0"])[0]))
            except ValueError:
                return self._send(400, {"error": "bad offset"})
            return self._send(200, read_log(RUNS / m.group(1) / "log", offset))
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if urlsplit(self.path).path != "/run":
            return self._send(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self._send(400, {"error": "bad length"})
        if n <= 0 or n > MAX_BODY:
            return self._send(413, {"error": "body empty or too large"})
        try:
            body = json.loads(self.rfile.read(n))
        except ValueError:
            return self._send(400, {"error": "bad json"})
        code, out = RUNNER.submit(body)
        self._send(code, out)


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main() -> None:
    SOCK.parent.mkdir(parents=True, exist_ok=True)
    RUNS.mkdir(parents=True, exist_ok=True)
    gone = mark_interrupted(RUNS)
    if gone:
        print("marked interrupted: %s" % ", ".join(gone), flush=True)
    if SOCK.exists():
        SOCK.unlink()
    old = os.umask(0o177)          # the socket is created 0600: only the runner's own uid (the backend) connects
    try:
        srv = Server(str(SOCK), Handler)
    finally:
        os.umask(old)
    RUNNER.start()
    print("netops ansible runner on %s (apply: %s)" % (SOCK, "on" if apply_enabled() else "off"), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
