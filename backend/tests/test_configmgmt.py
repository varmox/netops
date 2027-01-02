"""Configuration management logic of app/configmgmt.py: host selection, apply eligibility, the credential
preconditions, run records and the runner client. Needs the backend's dependencies, so run it in the container:
  docker compose exec -T backend python - < backend/tests/test_configmgmt.py
(or locally, where the requirements are installed: python3 backend/tests/test_configmgmt.py)
"""
import json
import os
import sys
import tempfile
import time
from pathlib import Path

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..") if "__file__" in globals() else "/srv")

from app import configmgmt as cm  # noqa: E402
from app import db, hostkeys, inventory, vault  # noqa: E402

ok = 0
TMP = Path(tempfile.mkdtemp(prefix="netops-cm-test-"))
cm.RUNS = TMP / "runs"
cm.RUNS.mkdir()
SESSION = "s" * 64
OTHER = "o" * 64
RID = "1" * 32
CHECK_ID = "2" * 32
KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEYMATERIAL\n-----END OPENSSH PRIVATE KEY-----\n"


def check(name, cond):
    global ok
    assert cond, "FAILED: " + name
    ok += 1


def refused(fn, code=None, part=None):
    try:
        fn()
    except cm.Refused as e:
        if code is not None:
            assert e.code == code, "code %s, wanted %s (%s)" % (e.code, code, e.message)
        if part is not None:
            assert part in e.message, "%r lacks %r" % (e.message, part)
        return True
    return False


def write_run(rid, meta, result=None, status=None):
    d = cm.RUNS / rid
    d.mkdir(exist_ok=True)
    (d / "meta.json").write_text(json.dumps(meta))
    if result is not None:
        (d / "result.json").write_text(json.dumps(result))
    if status is not None:
        (d / "status.json").write_text(json.dumps(status))


def result_of(hosts, status="differs", finished=None):
    return {"status": status, "finished": finished or time.time(), "rc": 0, "hosts": hosts,
            "totals": {}, "changes": [], "failures": []}


HOSTS = {"router-main": {"ok": 2, "changed": 1, "failed": 0, "unreachable": 0, "skipped": 0},
         "web": {"ok": 3, "changed": 0, "failed": 0, "unreachable": 0, "skipped": 0},
         "edge": {"ok": 0, "changed": 2, "failed": 1, "unreachable": 0, "skipped": 0},
         "lab": {"ok": 0, "changed": 1, "failed": 0, "unreachable": 1, "skipped": 0}}

# ---- host selection
INV = {"router-main": ["mikrotik"], "web": ["linux", "edge"], "edge": ["linux", "edge"], "lab": ["linux"],
       "tv": ["generic"]}
check("all selects every host", cm.match_hosts("all", INV) == sorted(INV))
check("group selects members", cm.match_hosts("linux", INV) == ["edge", "lab", "web"])
check("unknown group selects nothing", cm.match_hosts("nope", INV) == [])
check("odd pattern selects nothing", cm.match_hosts("linux:mikrotik", INV) == [])
check("mikrotik group", cm.match_hosts("mikrotik", INV) == ["router-main"])

# ---- what an apply may touch
check("apply_hosts: changed, no failure, reachable",
      cm.apply_hosts(result_of(HOSTS)) == ["router-main"])
check("apply_hosts: none without a result", cm.apply_hosts(None) == [])

now = time.time()
chk_meta = {"id": CHECK_ID, "mode": "check", "playbook": "mikrotik_baseline.yml", "session": SESSION}
chk_view = dict(result_of(HOSTS, finished=now - 60), id=CHECK_ID)
ok_args = dict(playbook="mikrotik_baseline.yml", session=SESSION, hosts=["router-main"], now=now)
cm.check_for_apply(chk_meta, chk_view, **ok_args)
check("apply allowed for a fresh check, same session, reached host", True)
refused(lambda: cm.check_for_apply(chk_meta, chk_view, **dict(ok_args, session=OTHER)), 409, "another session")
refused(lambda: cm.check_for_apply(chk_meta, chk_view, **dict(ok_args, playbook="ping.yml")), 409, "same playbook")
refused(lambda: cm.check_for_apply(dict(chk_meta, mode="apply"), chk_view, **ok_args), 409, "Run a check")
refused(lambda: cm.check_for_apply(chk_meta, dict(chk_view, finished=now - 901), **ok_args), 409, "15 minutes")
refused(lambda: cm.check_for_apply(chk_meta, dict(chk_view, status="running"), **ok_args), 409, "did not finish")
refused(lambda: cm.check_for_apply(chk_meta, dict(chk_view, status="interrupted"), **ok_args), 409, "did not finish")
refused(lambda: cm.check_for_apply(chk_meta, chk_view, **dict(ok_args, hosts=["web"])), 409, "reached and found changes")
refused(lambda: cm.check_for_apply(chk_meta, chk_view, **dict(ok_args, hosts=["edge"])), 409, "reached and found changes")
refused(lambda: cm.check_for_apply(chk_meta, chk_view, **dict(ok_args, hosts=["lab"])), 409, "reached and found changes")
refused(lambda: cm.check_for_apply(chk_meta, chk_view, **dict(ok_args, hosts=[])), 409)
refused(lambda: cm.check_for_apply(None, chk_view, **ok_args), 409, "Run a check")

# ---- run views
write_run(RID, {"id": RID, "playbook": "ping.yml", "mode": "check", "limit": ["web"], "user": "admin",
                "session": SESSION, "started": now - 120, "trigger": "manual"},
          result_of({"web": HOSTS["web"]}, "in sync", now - 100))
view = cm.view_of(RID, cm._read_meta(RID))
check("view: status from the result", view["status"] == "in sync")
check("view: the session never leaves the backend", "session" not in view)
check("view: no apply window for an in-sync check", view.get("apply_hosts") == [])
write_run(CHECK_ID, chk_meta | {"playbook": "mikrotik_baseline.yml", "started": now - 70, "user": "admin",
                                "limit": ["router-main", "edge"]},
          result_of(HOSTS, "differs", now - 60))
view = cm.view_of(CHECK_ID, cm._read_meta(CHECK_ID))
check("view: apply hosts of a check", view["apply_hosts"] == ["router-main"])
check("view: apply window ends 15 min after the check", view["apply_until"] == int(now - 60) + 900 or
      abs(view["apply_until"] - (now - 60 + 900)) < 1)
RUNNING = "3" * 32
write_run(RUNNING, {"id": RUNNING, "playbook": "ping.yml", "mode": "check", "limit": ["web"], "started": now},
          status={"state": "running"})
check("view: running from status.json", cm.view_of(RUNNING, cm._read_meta(RUNNING))["status"] == "running")
REFUSED = "4" * 32
write_run(REFUSED, {"id": REFUSED, "playbook": "ping.yml", "mode": "check", "limit": ["web"], "started": now,
                    "refused": "runner busy"})
check("view: refused run", cm.view_of(REFUSED, cm._read_meta(REFUSED))["status"] == "refused")
refused(lambda: cm._read_meta("../../etc"), 404)
refused(lambda: cm._read_meta("9" * 32), 404)

# ---- credentials: pinned host key and vault first
dev_ok = inventory.Device(id="router-main", name="Router", type="mikrotik", host="192.168.1.1", ansible=True,
                          ssh={"user": "ansible", "port": 22, "key_vault": "router-main-ssh-key"})
dev_nokey = inventory.Device(id="web", name="Web", type="linux", host="192.168.1.20", ansible=True,
                             ssh={"user": "ops", "port": 22})
orig = (inventory.get, hostkeys.pinned, vault.get)
try:
    inventory.get = lambda h: {"router-main": dev_ok, "web": dev_nokey}.get(h)
    hostkeys.pinned = lambda host, port=22: ["SHA256:fake"] if host == "192.168.1.1" else []
    vault.get = lambda name: KEY if name == "router-main-ssh-key" else (_ for _ in ()).throw(KeyError(name))
    creds = cm._credentials(["router-main"])
    check("credentials: key from the vault for a pinned host", creds == {"router-main": {"ssh_key": KEY}})
    refused(lambda: cm._credentials(["web"]), 409, "pinned")
    hostkeys.pinned = lambda host, port=22: ["SHA256:fake"]
    refused(lambda: cm._credentials(["web"]), 409, "ssh.key_vault")
    dev_nokey.ssh = {"user": "ops", "key_vault": "web-key"}
    refused(lambda: cm._credentials(["web"]), 409, "no secret web-key")
    dev_nokey.ssh = {"user": "ops", "key_vault": "router-main-ssh-key"}
    vault.get = lambda name: (_ for _ in ()).throw(vault.VaultLocked("locked"))
    try:
        cm._credentials(["web"])
        raise AssertionError("VaultLocked should propagate")
    except vault.VaultLocked:
        check("credentials: a locked vault propagates", True)
    refused(lambda: cm._credentials(["nobody"]), 409, "not in the device inventory")
finally:
    inventory.get, hostkeys.pinned, vault.get = orig

# ---- starting a run: the job carries the secret, the run record does not
sent = {}
orig_runner, orig_audit, orig_merged, orig_prune = cm._runner, db.audit, hostkeys.merged_text, cm._prune
try:
    cm._runner = lambda method, path, body=None, timeout=10: (sent.update(body=body) or (202, {"id": body["id"]}))
    db.audit = lambda *a, **k: None
    hostkeys.merged_text = lambda: "router-main ssh-ed25519 AAAA\n"
    cm._prune = lambda: None
    inventory.get = lambda h: {"router-main": dev_ok}.get(h)
    hostkeys.pinned = lambda host, port=22: ["SHA256:fake"]
    vault.get = lambda name: KEY
    rid = cm._start(user="admin", session=SESSION, ip="127.0.0.1", playbook="mikrotik_baseline.yml", mode="check",
                    hosts=["router-main"])
    check("start: a run id is returned", len(rid) == 32)
    check("start: the job body carries the key and the pinned keys",
          sent["body"]["creds"] == {"router-main": {"ssh_key": KEY}} and sent["body"]["known_hosts"].startswith("router"))
    check("start: apply flag is off for a check", sent["body"]["allow_apply"] is False)
    record = (cm.RUNS / rid / "meta.json").read_text()
    check("start: the run record holds no key material", KEY not in record and "TESTKEY" not in record
          and "known_hosts" not in record)
    check("start: the record keeps the session only hashed-id-wise (internal)",
          json.loads(record)["session"] == SESSION)

    def down(*a, **k):
        raise cm.Refused(503, cm.RUNNER_DOWN)
    cm._runner = down
    refused(lambda: cm._start(user="admin", session=SESSION, ip="", playbook="mikrotik_baseline.yml", mode="check",
                              hosts=["router-main"]), 503, "compose profile ansible")
    failed_rid = sorted(p.name for p in cm.RUNS.iterdir() if p.is_dir() and
                        (json.loads((p / "meta.json").read_text()).get("refused") == cm.RUNNER_DOWN))
    check("start: a refused start is recorded on the run", len(failed_rid) >= 1)

    cm._runner = lambda method, path, body=None, timeout=10: (409, {"error": "runner busy: 4 jobs queued"})
    refused(lambda: cm._start(user="admin", session=SESSION, ip="", playbook="mikrotik_baseline.yml", mode="check",
                              hosts=["router-main"]), 409, "busy")
finally:
    cm._runner, db.audit, hostkeys.merged_text, cm._prune = orig_runner, orig_audit, orig_merged, orig_prune
    inventory.get, hostkeys.pinned, vault.get = orig

# ---- the runner client: missing socket is a 503 with the compose hint
cm.SOCKET = TMP / "no-such.sock"
refused(lambda: cm._runner("GET", "/health"), 503, "compose profile ansible")
check("runner client: missing socket means runner down", not cm.SOCKET.exists())

print("%d checks passed (configmgmt)" % ok)
