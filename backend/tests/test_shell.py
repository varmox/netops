"""Web shell helpers: ticket lifecycle and session binding, handshake refusals, origin rule, resize bounds, input
parsing and session limits. Pure functions only, no network or SSH. Needs the backend's dependencies, so run:
  docker compose exec -T backend python - < backend/tests/test_shell.py"""
import os
import sys
import tempfile

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..") if "__file__" in globals() else "/srv")

from app import shell as s  # noqa: E402

ok = 0


def check(name, cond):
    global ok
    assert cond, "FAILED: " + name
    ok += 1


HOST = "netops.example"
ADMIN = {"id": "sess-a", "username": "admin", "role": "admin", "stage": "full"}

# origin rule: the Origin's host[:port] must equal the page's host
check("origin same host", s.origin_ok("https://netops.example", HOST))
check("origin case-insensitive", s.origin_ok("https://NetOps.Example", HOST))
check("origin with port", s.origin_ok("https://netops.example:8443", "netops.example:8443"))
check("origin port must match", not s.origin_ok("https://netops.example:8443", HOST))
check("cross-site origin refused", not s.origin_ok("https://evil.example", HOST))
check("null origin refused", not s.origin_ok("null", HOST))
check("no origin refused", not s.origin_ok("", HOST))
check("no host refused", not s.origin_ok("https://netops.example", ""))
check("non-http scheme refused", not s.origin_ok("file://netops.example", HOST))
check("expected host prefers x-forwarded-host (with port)",
      s.expected_host({"x-forwarded-host": "netops.example:8443", "host": HOST}) == "netops.example:8443")
check("expected host falls back to host", s.expected_host({"host": HOST}) == HOST)
check("expected host empty without headers", s.expected_host({}) == "")

# tickets: one-time, 30 s, bound to the session that asked for it
store, now = {}, 1000.0
t = s.issue_ticket(store, "admin", "sess-a", "router", now)
check("ticket is long and random", len(t) >= 32 and s.issue_ticket(store, "admin", "sess-a", "router", now) != t)
store.clear()
t = s.issue_ticket(store, "admin", "sess-a", "router", now)
entry = s.redeem_ticket(store, t)
check("ticket redeems with its device and session",
      entry is not None and entry["device"] == "router" and entry["session"] == "sess-a" and entry["user"] == "admin")
check("ticket is single use", s.redeem_ticket(store, t) is None)
check("empty token redeems nothing", s.redeem_ticket(store, "") is None)
check("unknown token redeems nothing", s.redeem_ticket(store, "nope") is None)

# handshake: every refusal reason
t = s.issue_ticket(store, "admin", "sess-a", "router", now)
entry = s.redeem_ticket(store, t)
check("valid handshake allowed", s.handshake_refusal(entry, ADMIN, "https://netops.example", HOST, now + 1) is None)
check("ticket valid until 30 s", s.handshake_refusal(entry, ADMIN, "https://netops.example", HOST, now + 29) is None)
check("ticket expires after 30 s",
      s.handshake_refusal(entry, ADMIN, "https://netops.example", HOST, now + 31) == "ticket expired")
check("no ticket refused", s.handshake_refusal(None, ADMIN, "https://netops.example", HOST, now) == "no valid ticket")
check("other session refused",
      "different session" in s.handshake_refusal(entry, dict(ADMIN, id="sess-b"), "https://netops.example", HOST, now))
check("not logged in refused", s.handshake_refusal(entry, None, "https://netops.example", HOST, now) == "not logged in")
check("viewer refused",
      s.handshake_refusal(entry, dict(ADMIN, role="viewer"), "https://netops.example", HOST, now)
      == "not an administrator")
check("cross-site origin refused at handshake",
      s.handshake_refusal(entry, ADMIN, "https://evil.example", HOST, now) == "origin does not match the host")

# issuing prunes expired tickets
store2 = {}
s.issue_ticket(store2, "admin", "sess-a", "router", now)
s.issue_ticket(store2, "admin", "sess-a", "router", now + 100)
check("expired tickets pruned on issue", len(store2) == 1)

# resize bounds: 10..500 columns, 5..200 rows
check("resize default size", s.parse_resize({}) == (80, 24))
check("resize lower bound ok", s.parse_resize({"c": 10, "r": 5}) == (10, 5))
check("resize upper bound ok", s.parse_resize({"c": 500, "r": 200}) == (500, 200))
check("resize columns too small", s.parse_resize({"c": 9, "r": 5}) is None)
check("resize columns too large", s.parse_resize({"c": 501, "r": 24}) is None)
check("resize rows too small", s.parse_resize({"c": 80, "r": 4}) is None)
check("resize rows too large", s.parse_resize({"c": 80, "r": 201}) is None)
check("resize string numbers", s.parse_resize({"c": "120", "r": "40"}) == (120, 40))
check("resize garbage refused", s.parse_resize({"c": "wide", "r": 24}) is None)
check("resize null refused", s.parse_resize({"c": None, "r": 24}) is None)

# client messages
check("input message parsed", s.parse_message('{"t": "in", "d": "ls"}') == {"t": "in", "d": "ls"})
check("bad json ignored", s.parse_message("not json") is None)
check("empty message ignored", s.parse_message("") is None and s.parse_message(None) is None)
check("non-object json ignored", s.parse_message("[1, 2]") is None)

# session limits
check("fresh session runs", s.ended_by(0, 0, 15, 120) is None)
check("idle limit", s.ended_by(15 * 60 + 1, 0, 15, 120) == "idle timeout")
check("idle limit not reached at exactly the limit", s.ended_by(15 * 60, 0, 15, 120) is None)
check("maximum session time", s.ended_by(0, 120 * 60 + 1, 15, 120) == "maximum session time")
check("idle reported first when both limits are hit", s.ended_by(901, 9000, 15, 120) == "idle timeout")
check("max reported when input is recent", s.ended_by(900, 9000, 15, 120) == "maximum session time")
check("defaults are 15 and 120 minutes unless overridden", s.IDLE_MINUTES > 0 and s.MAX_MINUTES >= s.IDLE_MINUTES)
check("ticket ttl is 30 s", s.TICKET_TTL == 30)

print("shell: %d checks passed" % ok)
