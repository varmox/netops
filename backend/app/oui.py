"""MAC vendor lookup from the Wireshark manuf database, with the built-in table as the offline fallback.

The database is DATA_DIR/oui/manuf, refreshed from wireshark.org every 30 days by scheduler(). Lookups are
longest-prefix: a mask entry (/28, /36, ...) beats a 24-bit OUI, which beats the built-in table. Locally
administered ("random") MACs carry no vendor; is_random() lets callers label them.
"""
import asyncio
import logging
import os
import re
import tempfile
import time

from . import settings

log = logging.getLogger("netops.oui")

URL = "https://www.wireshark.org/download/automated/data/manuf"
FILE = settings.DATA_DIR / "oui" / "manuf"
MAX_BYTES = 20 * 1024 * 1024
MIN_OUI_ENTRIES = 10_000          # a 24-bit entry count below this means a truncated or wrong download
RECHECK_SECONDS = 60              # how often lookups look at the file's mtime
MAX_AGE_DAYS = 30
CHECK_SECONDS = 24 * 3600         # scheduler: daily check when fresh
RETRY_SECONDS = 6 * 3600          # scheduler: retry after a failed download

# Offline fallback: first 3 MAC octets, upper-case, no separators.
BUILTIN = {
    "F0272D": "Apple", "A4B197": "Apple", "DCA632": "Raspberry Pi", "B827EB": "Raspberry Pi",
    "E45F01": "Raspberry Pi", "2CF05D": "MikroTik", "4C5E0C": "MikroTik", "48A98A": "MikroTik",
    "001599": "Sonos", "347E5C": "Sonos", "B8E937": "Sonos", "FC65DE": "Amazon", "44650D": "Amazon",
    "1C53F9": "Samsung", "D0176A": "Samsung", "A0C9A0": "Murata", "F0EF86": "Google", "D4F547": "Google",
    "3C5AB4": "Google", "DCA4CA": "Apple", "001788": "Philips Hue", "00178E": "Philips", "E0286D": "AVM",
    "244CE3": "Amazon", "B0A737": "Roku", "CC9EA2": "LG", "00E04C": "Realtek", "DC4427": "LG",
}

_BUILTIN_INT = {int(k, 16): v for k, v in BUILTIN.items()}
_HEX = re.compile(r"[0-9A-Fa-f]+")
_state = {"loaded": False, "checked": 0.0, "mtime": None, "db": {}, "malformed": 0, "source": "builtin"}


def _hex12(mac) -> str | None:
    """MAC as 12 upper-case hex digits, or None. Accepts ':', '-', '.' separators or none."""
    if not isinstance(mac, str):
        return None
    digits = re.sub(r"[:\-.]", "", mac.strip())
    return digits.upper() if len(digits) == 12 and _HEX.fullmatch(digits) else None


def is_random(mac) -> bool:
    """True if the locally-administered bit (0x02 of the first octet) is set: a randomized "private" MAC."""
    d = _hex12(mac)
    return bool(d) and bool(int(d[:2], 16) & 0x02)


def _parse_entry(fields: list[str]):
    """One manuf line as (bits, prefix value, name), or None if malformed."""
    if len(fields) < 2:
        return None
    prefix, short = fields[0].strip(), fields[1].strip()
    name = (fields[2].strip() if len(fields) > 2 else "") or short
    if not name:
        return None
    addr, slash, mask = prefix.partition("/")
    digits = re.sub(r"[:\-.]", "", addr)
    if not _HEX.fullmatch(digits) or len(digits) > 12:
        return None
    if slash:
        if not mask.isdigit():
            return None
        bits = int(mask)
        if not 1 <= bits <= 48 or bits > 4 * len(digits):
            return None
    else:
        if len(digits) != 6:                      # a plain entry is a 24-bit OUI
            return None
        bits = 24
    full = int(digits.ljust(12, "0"), 16)
    return bits, full >> (48 - bits), name


def parse_manuf(text: str) -> tuple[dict[int, dict[int, str]], int]:
    """Parse manuf text into {prefix bits: {prefix value: name}} and a count of malformed lines."""
    db: dict[int, dict[int, str]] = {}
    malformed = 0
    for raw in text.splitlines():
        line = raw.split("#", 1)[0]               # '#' starts a comment
        if not line.strip():
            continue
        entry = _parse_entry(line.split("\t"))
        if entry is None:
            malformed += 1
            continue
        bits, value, name = entry
        db.setdefault(bits, {})[value] = name
    return db, malformed


def _mtime():
    try:
        return FILE.stat().st_mtime if FILE.is_file() else None
    except OSError:
        return None


def _load() -> None:
    """Read FILE into the lookup tables. Never raises: any problem falls back to BUILTIN."""
    mtime = _mtime()
    db, malformed, source = None, 0, "builtin"
    if mtime is not None:
        try:
            db, malformed = parse_manuf(FILE.read_text(encoding="utf-8", errors="replace"))
            if db.get(24):
                source = "manuf"
            else:
                log.warning("%s has no OUI entries, using the built-in table", FILE)
                db = None
        except Exception as e:
            log.warning("could not read %s (%s), using the built-in table", FILE, e)
            db = None
    if db is None:
        db, malformed = {24: dict(_BUILTIN_INT)}, 0
    _state.update(loaded=True, mtime=mtime, db=db, malformed=malformed, source=source)


def _current() -> None:
    """Reload when the file's mtime changed; checks at most once per RECHECK_SECONDS."""
    now = time.time()
    if _state["loaded"] and now - _state["checked"] < RECHECK_SECONDS:
        return
    _state["checked"] = now
    if not _state["loaded"] or _mtime() != _state["mtime"]:
        _load()


def vendor(mac: str | None) -> str:
    """Vendor name for a MAC (longest prefix wins), or "" if unknown, invalid or randomized."""
    d = _hex12(mac)
    if not d or is_random(mac):
        return ""
    _current()
    value = int(d, 16)
    for bits in sorted(_state["db"], reverse=True):
        name = _state["db"][bits].get(value >> (48 - bits))
        if name:
            return name
    return _BUILTIN_INT.get(value >> 24, "")


async def refresh() -> dict:
    """Download the manuf file, sanity-check it, write it atomically and reload. Returns {ok, entries, error}."""
    import httpx  # lazy: the module stays importable with the stdlib alone
    try:
        body = bytearray()
        async with httpx.AsyncClient(timeout=30, follow_redirects=True,
                                     headers={"User-Agent": "netops-oui/1"}) as c:
            async with c.stream("GET", URL) as r:
                r.raise_for_status()
                async for part in r.aiter_bytes():
                    body += part
                    if len(body) > MAX_BYTES:
                        raise ValueError("download is larger than 20 MB")
        db, malformed = parse_manuf(body.decode("utf-8", errors="replace"))
        n24 = len(db.get(24, {}))
        if n24 < MIN_OUI_ENTRIES:
            raise ValueError("only %d 24-bit entries, expected at least %d" % (n24, MIN_OUI_ENTRIES))
        FILE.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=FILE.parent, prefix=".manuf-")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(bytes(body))
            os.replace(tmp, FILE)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        _load()
        total = sum(len(d) for d in db.values())
        log.info("OUI database refreshed: %d entries (%d malformed lines skipped)", total, malformed)
        return {"ok": True, "entries": total, "error": None}
    except Exception as e:
        msg = str(e) or type(e).__name__
        log.warning("OUI database refresh failed: %s", msg)
        return {"ok": False, "entries": 0, "error": msg}


def status() -> dict:
    _current()
    try:
        exists = FILE.is_file()
        age = round((time.time() - FILE.stat().st_mtime) / 86400, 1) if exists else None
    except OSError:
        exists, age = False, None
    return {"file": str(FILE), "exists": exists, "age_days": age,
            "entries": {bits: len(d) for bits, d in sorted(_state["db"].items())},
            "malformed": _state["malformed"], "source": _state["source"]}


async def scheduler() -> None:
    """Fetch when the file is missing or older than 30 days; retry after 6 h on failure, else check daily."""
    while True:
        wait = CHECK_SECONDS
        try:
            st = status()
            if not st["exists"] or st["age_days"] > MAX_AGE_DAYS:
                res = await refresh()
                if not res["ok"]:
                    wait = RETRY_SECONDS
        except Exception:
            log.exception("OUI scheduler round failed")
            wait = RETRY_SECONDS
        await asyncio.sleep(wait)
