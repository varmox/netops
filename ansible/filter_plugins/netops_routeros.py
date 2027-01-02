"""RouterOS plan for the mikrotik_baseline playbook: the commands that would bring a router to the wanted state.

Pure Python, standard library only. The playbook gathers the current state with read-only commands (in check mode
too), passes their output here, and gets back a list of commands. Nothing here touches a router, so a plan is the
same in check and apply mode; only the playbook decides whether to run the commands.

Read commands, in the order the playbook runs them (stdout[i]):
  0  :put [/system identity get name]
  1  :put [/system ntp client get enabled]
  2  :put [/system ntp client get servers]                       (RouterOS 7; lists print ;-separated)
  3  :put [/ip dns get servers]
  4  /ip service print terse
  5  :put [/ip ssh get strong-crypto]
  6  :put [/ip neighbor discovery-settings get discover-interface-list]
Checked against RouterOS 7.x output.

Values that reach a command are validated first (ValueError): a bad value fails the plan before anything is sent.
"""
import re

IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,62}$")
ADDR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")        # DNS names, IPv4 and IPv6 addresses
SERVICE_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
IFLIST_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
# " 0  X  name=ftp port=21 ..." — flags between the index and name=; the name is bare (7.x) or quoted (older).
TERSE_SERVICE_RE = re.compile(r'^\s*\d+\s+((?:[A-Za-z]\s+)*)name="?([A-Za-z0-9-]+)"?')


def _check(rx, value, what):
    if not isinstance(value, str) or not rx.match(value):
        raise ValueError("bad %s: %r" % (what, value))


def _items(text):
    return sorted(x.strip() for x in re.split(r"[,;]", text or "") if x.strip())


def _true(text):
    return (text or "").strip().lower() in ("true", "yes")


def parse_services(text):
    """`/ip service print terse` -> {service name: disabled?}. The X flag marks a disabled service; dynamic
    entries (D: live connections, resolver, discover) are not configurable services and are skipped."""
    out = {}
    for line in (text or "").splitlines():
        m = TERSE_SERVICE_RE.match(line)
        if m:
            flags = m.group(1).split()
            if "D" not in flags:
                out[m.group(2)] = "X" in flags
    return out


def plan(stdout, want):
    """The RouterOS commands that change the router from `stdout` (the read output) towards `want`."""
    s = list(stdout or []) + [""] * 7
    cmds = []

    identity = want.get("identity") or ""
    if identity:
        _check(IDENT_RE, identity, "identity")
        if s[0].strip() != identity:
            cmds.append('/system identity set name="%s"' % identity)

    ntp = sorted(set(want.get("ntp_servers") or []))
    if ntp:
        for x in ntp:
            _check(ADDR_RE, x, "NTP server")
        if not _true(s[1]) or _items(s[2]) != ntp:
            cmds.append("/system ntp client set enabled=yes servers=%s" % ",".join(ntp))

    dns = sorted(set(want.get("dns_servers") or []))
    if dns:
        for x in dns:
            _check(ADDR_RE, x, "DNS server")
        if _items(s[3]) != dns:
            cmds.append("/ip dns set servers=%s" % ",".join(dns))

    present = parse_services(s[4])
    for name in sorted(set(want.get("services_off") or [])):
        _check(SERVICE_RE, name, "service")
        if present.get(name) is False:          # listed and enabled
            cmds.append('/ip service disable [find name="%s"]' % name)

    if want.get("strong_ssh") and not _true(s[5]):
        cmds.append("/ip ssh set strong-crypto=yes")

    lst = want.get("neighbor_list") or ""
    if lst:
        _check(IFLIST_RE, lst, "neighbour interface list")
        if s[6].strip() != lst:
            cmds.append("/ip neighbor discovery-settings set discover-interface-list=%s" % lst)
    return cmds


class FilterModule(object):
    def filters(self):
        return {"netops_routeros_plan": plan, "netops_routeros_services": parse_services}
