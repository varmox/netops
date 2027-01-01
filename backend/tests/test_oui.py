"""Pure-logic tests for MAC vendor lookup (no network). Run from backend/: python3 tests/test_oui.py (stdlib only)."""
import os
import sys
import tempfile
import time

os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from app import oui  # noqa: E402

ok = 0


def check(name, cond):
    global ok
    assert cond, "FAILED: " + name
    ok += 1


def force_check():
    """Make the next lookup look at the file again instead of waiting out RECHECK_SECONDS."""
    oui._state["checked"] = 0.0


def write_file(text, mtime):
    os.makedirs(os.path.dirname(oui.FILE), exist_ok=True)
    with open(oui.FILE, "w") as f:
        f.write(text)
    os.utime(oui.FILE, (mtime, mtime))


SAMPLE = "\n".join([
    "# Wireshark manuf sample",
    "",
    "00:00:0C\tCisco\tCisco Systems, Inc",
    "00:1B:C5\tShort",
    "00:1B:C5:00:00:00/28\tBlk28\tBlock 28 long",
    "00:1B:C5:00:00:00/36\tBlk36",
    "00-00-0D\tHP\tHP Long",
    "02:00:00\tRandTest",
    "garbage",
    "ZZ:00:00\tBad hex",
    "00:00:0E/99\tBad mask",
    "00:00:0F\t",
    "00:00\tToo short",
    "00:00:10\tTrailing comment # note",
])
NOW = int(time.time())

# ---- built-in fallback (no file yet)
check("no file yet", not os.path.exists(oui.FILE))
check("builtin: known OUI", oui.vendor("F0:27:2D:11:22:33") == "Apple")
check("builtin: status source", oui.status()["source"] == "builtin" and oui.status()["exists"] is False)
check("unknown OUI is empty", oui.vendor("A0:BB:CC:00:00:01") == "")

# ---- parsing
db, bad = oui.parse_manuf(SAMPLE)
check("parse: malformed lines counted", bad == 5)
check("parse: comments and blanks not malformed", bad == 5 and 24 in db)
check("parse: long name wins", db[24][0x00000C] == "Cisco Systems, Inc")
check("parse: short name when no long one", db[24][0x001BC5] == "Short")
check("parse: /28 block value", db[28][0x001BC50] == "Block 28 long")
check("parse: /36 block, short name", db[36][0x001BC5000] == "Blk36")
check("parse: dash separator and long name", db[24][0x00000D] == "HP Long")
check("parse: trailing comment stripped", db[24][0x000010] == "Trailing comment")

# ---- lookups with the file loaded
write_file(SAMPLE, NOW - 100)
force_check()
check("file: 24-bit long name, colon", oui.vendor("00:00:0c:12:34:56") == "Cisco Systems, Inc")
check("file: dash separators", oui.vendor("00-00-0C-12-34-56") == "Cisco Systems, Inc")
check("file: no separators", oui.vendor("00000C123456") == "Cisco Systems, Inc")
check("file: dotted format", oui.vendor("0000.0C12.3456") == "Cisco Systems, Inc")
check("file: /36 beats /28 and 24-bit", oui.vendor("00:1B:C5:00:00:05") == "Blk36")
check("file: /28 beats 24-bit", oui.vendor("00:1B:C5:05:00:01") == "Block 28 long")
check("file: 24-bit when no mask matches", oui.vendor("00:1B:C5:10:00:01") == "Short")
check("file: status source and counts",
      oui.status()["source"] == "manuf" and oui.status()["entries"][28] == 1 and oui.status()["entries"][36] == 1)
check("file: status malformed count", oui.status()["malformed"] == 5)
check("file: builtin still used as fallback", oui.vendor("F0:27:2D:11:22:33") == "Apple")
check("file: unknown is empty", oui.vendor("A0:BB:CC:00:00:01") == "")

# ---- MAC input handling
check("mac: None is empty", oui.vendor(None) == "")
check("mac: empty string is empty", oui.vendor("") == "")
check("mac: too short is empty", oui.vendor("00:00:0C") == "")
check("mac: too long is empty", oui.vendor("00:00:0C:12:34:56:78") == "")
check("mac: non-hex is empty", oui.vendor("00:00:0G:12:34:56") == "")
check("mac: non-string is empty", oui.vendor(12345) == "")

# ---- random (locally administered) MACs
check("random: 02 prefix", oui.is_random("02:00:00:00:00:01"))
check("random: 06 prefix", oui.is_random("06-11-22-33-44-55"))
check("random: universal MAC is not random", not oui.is_random("00:00:0C:12:34:56"))
check("random: F0 is universal", not oui.is_random("F0:27:2D:11:22:33"))
check("random: invalid input is not random", not oui.is_random("nonsense") and not oui.is_random(None))
check("random: vendor is empty even when prefix exists", oui.vendor("02:00:00:12:34:56") == "")

# ---- mtime reload, throttled to once per RECHECK_SECONDS
write_file("00:00:0C\tCisco2\tCisco Renamed\n", NOW - 50)
force_check()
check("reload: new name after mtime change", oui.vendor("00:00:0C:12:34:56") == "Cisco Renamed")
write_file("00:00:0C\tCisco3\tCisco Again\n", NOW - 20)
check("reload: throttled within 60 s", oui.vendor("00:00:0C:12:34:56") == "Cisco Renamed")
force_check()
check("reload: picked up after the check window", oui.vendor("00:00:0C:12:34:56") == "Cisco Again")

# ---- bad or empty files never raise; fall back to builtin
for bad_text in ("", "# only comments\n\n", "junk\njunk\n"):
    write_file(bad_text, NOW - 10)
    force_check()
    check("bad file falls back: %r" % bad_text[:12], oui.status()["source"] == "builtin")
    check("bad file still answers builtin", oui.vendor("F0:27:2D:11:22:33") == "Apple")

# ---- file removed: back to builtin
os.remove(oui.FILE)
force_check()
check("removed file: builtin again", oui.status()["source"] == "builtin" and oui.vendor("00:00:0C:12:34:56") == "")

print("oui: %d checks passed" % ok)
