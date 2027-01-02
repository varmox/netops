"""Runner logic of images/ansible/runner.py: job validation, secret files, the ansible argv and environment, recap
parsing, status classification, interrupted runs, the playbook listing of the repo tree and the submit path.

Standard library only, so it runs on any machine with python3:  python3 backend/tests/test_runner.py
"""
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "images" / "ansible"))

import runner as r  # noqa: E402

ok = 0


def check(name, cond):
    global ok
    assert cond, "FAILED: " + name
    ok += 1


def job_error(fn, part=None, status=None):
    try:
        fn()
    except r.JobError as e:
        if part is not None:
            assert part in str(e), "message %r lacks %r" % (str(e), part)
        if status is not None:
            assert e.status == status, "status %s, wanted %s" % (e.status, status)
        return True
    return False


TMP = Path(tempfile.mkdtemp(prefix="netops-runner-test-"))
r.ANSIBLE_DIR = ROOT / "ansible"
r.RUNS = TMP / "runs"
r.SCRATCH = TMP / "scratch"
r.SITE_VARS = TMP / "no-such-vars.yml"
r.RUNS.mkdir()
r.SCRATCH.mkdir()
os.chmod(r.SCRATCH, 0o700)

HOSTS = {"router-main": ["mikrotik"], "web": ["linux", "edge"]}
PLAYBOOKS = {"mikrotik_baseline.yml", "ping.yml"}
JID = "a" * 32
KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETKEYMATERIAL\n-----END OPENSSH PRIVATE KEY-----\n"
PW = "hunter2-SECRET-PW"
KNOWN = "web ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKE\n"


def body(**kw):
    b = {"id": JID, "playbook": "ping.yml", "mode": "check", "limit": ["web"], "known_hosts": KNOWN,
         "creds": {"web": {"ssh_key": KEY}}}
    b.update(kw)
    return b


def validate(b, apply_allowed=False):
    return r.validate_job(b, apply_allowed=apply_allowed, hosts=HOSTS, playbooks=PLAYBOOKS)


# ---- job validation
job = validate(body())
check("valid check job", job["mode"] == "check" and job["limit"] == ["web"] and job["creds"]["web"]["ssh_key"] == KEY)
check("limit de-duplicated", validate(body(limit=["web", "web"]))["limit"] == ["web"])
check("bad id", job_error(lambda: validate(body(id="../etc")), "bad id"))
check("id must be 32 hex", job_error(lambda: validate(body(id="A" * 32)), "bad id"))
check("unknown playbook", job_error(lambda: validate(body(playbook="shell.yml")), "unknown playbook"))
check("playbook path traversal", job_error(lambda: validate(body(playbook="../ping.yml")), "unknown playbook"))
check("mode enum", job_error(lambda: validate(body(mode="delete")), "mode"))
check("limit required", job_error(lambda: validate(body(limit=[])), "limit"))
check("limit unknown host", job_error(lambda: validate(body(limit=["nope"])), "unknown host"))
check("limit must be a host name", job_error(lambda: validate(body(limit=["web,router-main"])), "unknown host"))
check("limit size", job_error(lambda: validate(body(limit=["web"] * 101)), "limit"))
check("apply needs allow_apply", job_error(lambda: validate(body(mode="apply"), apply_allowed=True), "confirmed", 403))
check("apply refused when runner has apply off",
      job_error(lambda: validate(body(mode="apply", allow_apply=True), apply_allowed=False), "ANSIBLE_APPLY", 403))
check("apply accepted when both sides allow", validate(body(mode="apply", allow_apply=True), apply_allowed=True)["mode"] == "apply")
check("known_hosts required", job_error(lambda: validate(body(known_hosts="  ")), "known_hosts"))
check("creds only for job hosts", job_error(lambda: validate(body(creds={"router-main": {"password": PW}})),
                                             "outside the job"))
check("password with control char refused", job_error(lambda: validate(body(creds={"web": {"password": "a\nb"}})),
                                                      "bad password"))
check("empty ssh key refused", job_error(lambda: validate(body(creds={"web": {"ssh_key": "  "}})), "bad ssh key"))

# ---- statuses and results
H = lambda **kw: {"ok": 0, "changed": 0, "failed": 0, "unreachable": 0, "skipped": 0, **kw}  # noqa: E731
check("in sync", r.classify("check", 0, {"a": H(ok=3)}) == "in sync")
check("differs in check", r.classify("check", 0, {"a": H(changed=2)}) == "differs")
check("applied in apply", r.classify("apply", 0, {"a": H(changed=2)}) == "applied")
check("failed task", r.classify("check", 2, {"a": H(failed=1), "b": H(ok=1)}) == "failed")
check("unreachable", r.classify("check", 4, {"a": H(unreachable=1)}) == "unreachable")
check("timeout", r.classify("check", r.TIMEOUT_RC, {}) == "timeout")
check("interrupted", r.classify("check", r.INTERRUPTED_RC, {}) == "interrupted")
check("no hosts", r.classify("check", 0, {}) == "no hosts")
check("other rc is failed", r.classify("check", 1, {"a": H(ok=1)}) == "failed")

recap = {"hosts": {"web": {"ok": 4, "changed": 1, "failures": 0, "unreachable": 0, "skipped": 2, "rescued": 0,
                           "ignored": 0},
                   "router-main": {"ok": 1, "changed": 0, "failures": 1, "unreachable": 0, "skipped": 0}},
         "changes": [{"host": "web", "task": "sshd: hardening drop-in"}, "junk"],
         "failures": [{"host": "router-main", "task": "identity", "kind": "failed", "msg": "x" * 500},
                      {"host": "web", "task": "ping", "kind": "unreachable", "msg": "timed out"}]}
hosts, changes, failures = r.parse_recap(recap)
check("recap maps failures to failed", hosts["router-main"]["failed"] == 1 and hosts["web"]["changed"] == 1)
check("recap keeps only dict changes", changes == [{"host": "web", "task": "sshd: hardening drop-in"}])
check("failure kinds and message cut", failures[0]["kind"] == "failed" and len(failures[0]["msg"]) == 300
      and failures[1]["kind"] == "unreachable")
check("recap tolerates garbage", r.parse_recap(None) == ({}, [], []) and r.parse_recap("x")[0] == {})
res = r.build_result({"id": JID, "playbook": "ping.yml", "mode": "check", "limit": ["web"]}, recap, 2, 1.0, 2.0)
check("build_result status and totals", res["status"] == "failed" and res["totals"] == {
    "hosts": 2, "changed": 1, "failed": 1, "unreachable": 0})

# ---- per-job secret files, argv and environment
scratch = Path(tempfile.mkdtemp(dir=str(r.SCRATCH)))
os.chmod(scratch, 0o700)
pw_job = validate(body(creds={"web": {"ssh_key": KEY, "password": PW}}))
creds_path = r.write_job_files(pw_job, scratch)
check("scratch dir 0700", stat.S_IMODE(os.stat(scratch).st_mode) == 0o700)
check("known_hosts 0600", stat.S_IMODE(os.stat(scratch / "known_hosts").st_mode) == 0o600)
key_file = scratch / "keys" / "web.key"
check("key file 0600 in 0700 dir", stat.S_IMODE(os.stat(key_file).st_mode) == 0o600
      and stat.S_IMODE(os.stat(scratch / "keys").st_mode) == 0o700)
check("creds file 0600", stat.S_IMODE(os.stat(creds_path).st_mode) == 0o600)
check("key material written to its file", key_file.read_text().startswith("-----BEGIN OPENSSH"))
inv = json.loads(creds_path.read_text())
hv = inv["all"]["hosts"]["web"]
check("per-host vars point at the key file", hv["ansible_ssh_private_key_file"] == str(key_file))
check("password is a per-host var", hv["ansible_password"] == PW)
check("host key checking pinned to the job's known_hosts",
      "StrictHostKeyChecking=yes" in hv["ansible_ssh_common_args"]
      and "UserKnownHostsFile=%s" % (scratch / "known_hosts") in hv["ansible_ssh_common_args"])

pb_path = r.find_playbook("ping.yml")
for mode in ("check", "apply"):
    argv = r.ansible_command(mode, pb_path, creds_path, ["web", "router-main"])
    check("%s argv: --check only in check mode" % mode, (argv[1] == "--check") == (mode == "check"))
    check("%s argv has no secret" % mode, not any(PW in a or "SECRETKEY" in a for a in argv))
    check("%s argv limit" % mode, argv[argv.index("--limit") + 1] == "web,router-main")
    check("%s argv has --diff" % mode, "--diff" in argv)
env = r.job_env(TMP / "recap.json")
check("child env carries no secret", not any(PW in v or "SECRETKEY" in v for v in env.values())
      and not any("PASS" in k or "KEY" in k for k in env))
check("child env points HOME and temp at tmpfs", env["HOME"] == "/tmp" and env["ANSIBLE_LOCAL_TEMP"].startswith("/tmp"))

# ---- playbook listing and lookup on the real tree
books = {b["name"]: b for b in r.list_playbooks()}
check("repo playbooks listed", {"mikrotik_baseline.yml", "linux_baseline.yml", "ping.yml"} <= set(books))
check("descriptions from the header", all(b["description"] for b in books.values()))
check("hosts pattern parsed", books["mikrotik_baseline.yml"]["hosts"] == "mikrotik"
      and books["ping.yml"]["hosts"] == "all" and books["linux_baseline.yml"]["hosts"] == "linux")
check("find_playbook accepts a listed name", r.find_playbook("ping.yml").name == "ping.yml")
check("find_playbook refuses traversal", job_error(lambda: r.find_playbook("../ping.yml"), "unknown playbook"))
check("find_playbook refuses a missing file", job_error(lambda: r.find_playbook("missing.yml"), "unknown playbook"))
check("host_groups", r.host_groups({"_meta": {}, "mikrotik": {"hosts": ["a"]},
                                    "edge": {"hosts": ["a", "b"]}}) == {"a": ["edge", "mikrotik"], "b": ["edge"]})

# ---- interrupted runs and logs
run_dir = r.RUNS / ("b" * 32)
run_dir.mkdir()
r.write_json(run_dir / "job.json", {"id": "b" * 32, "playbook": "ping.yml", "mode": "apply", "limit": ["web"]})
r.write_json(run_dir / "status.json", {"id": "b" * 32, "state": "running", "started": 100.0})
(run_dir / "log").write_text("TASK [x]\nchanged: [web]\n")
done_dir = r.RUNS / ("c" * 32)
done_dir.mkdir()
r.write_json(done_dir / "result.json", {"status": "in sync"})
marked = r.mark_interrupted(r.RUNS, now=200.0)
check("only unfinished runs are marked", marked == ["b" * 32])
res = r.read_json(run_dir / "result.json")
check("interrupted result", res["status"] == "interrupted" and res["rc"] == r.INTERRUPTED_RC
      and res["mode"] == "apply" and res["error"] == r.INTERRUPT_MSG)
check("interrupted status file", r.read_json(run_dir / "status.json")["interrupted"] is True)
check("interrupted note in the log", "[runner]" in (run_dir / "log").read_text())
check("second start marks nothing", r.mark_interrupted(r.RUNS, now=300.0) == [])
chunk = r.read_log(run_dir / "log", 0)
check("log from offset 0", chunk["text"].startswith("TASK") and chunk["offset"] == len(chunk["text"].encode()))
check("log from a later offset", r.read_log(run_dir / "log", 5)["text"].startswith("[x]"))
check("missing log is empty", r.read_log(TMP / "nope", 3) == {"offset": 3, "text": ""})

# ---- submit: the queue holds the job, nothing secret reaches the run directory
r.inventory_hosts = lambda: HOSTS
os.environ.pop("ANSIBLE_APPLY", None)
runner = r.Runner()
code, out = runner.submit(body(id="d" * 32, mode="apply", allow_apply=True))
check("submit: apply refused while ANSIBLE_APPLY is off", code == 403)
code, out = runner.submit(body(id="e" * 32, creds={"web": {"ssh_key": KEY, "password": PW}}))
check("submit accepted", code == 202 and out["state"] == "queued")
e_dir = r.RUNS / ("e" * 32)
check("submit: status queued", r.read_json(e_dir / "status.json")["state"] == "queued")
texts = "".join(p.read_text() for p in e_dir.iterdir() if p.is_file())
check("submit: no secret in the run directory", KEY not in texts and PW not in texts and "SECRETKEY" not in texts)
code, out = runner.submit(body(id="e" * 32))
check("submit: a reused id is refused", code == 409)
check("submit: job still queued in memory, not started", runner.queued() == 1)
code, out = runner.submit({"id": "f" * 32})
check("submit: a bad body is a 400", code == 400)

print("%d checks passed (runner)" % ok)
