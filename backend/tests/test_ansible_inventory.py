"""The Ansible inventory script (ansible/inventory/netops.py) and the RouterOS plan filter
(ansible/filter_plugins/netops_routeros.py). Standard library only:  python3 backend/tests/test_ansible_inventory.py
The YAML loading of devices.yml is checked only when PyYAML is installed (it ships with ansible-core in the image).
"""
import importlib.util
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
ok = 0


def check(name, cond):
    global ok
    assert cond, "FAILED: " + name
    ok += 1


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


netops = load("netops_inventory", ROOT / "ansible" / "inventory" / "netops.py")
filt = load("netops_routeros", ROOT / "ansible" / "filter_plugins" / "netops_routeros.py")


def raises(fn, part=None):
    try:
        fn()
    except (ValueError, netops.InventoryError) as e:
        return part is None or part in str(e)
    return False


def dev(**kw):
    d = {"id": "router-main", "type": "mikrotik", "host": "192.168.1.1", "ansible": True,
         "ssh": {"user": "ansible", "key_vault": "router-main-ssh-key"}}
    d.update(kw)
    return d


# ---- inventory: which devices, groups and host variables
inv = netops.build([{"devices": [
    dev(),
    dev(id="web", type="linux", host="192.168.1.20", ssh={"user": "ops", "port": 2222}, ansible={"groups": ["edge"]}),
    dev(id="tv", type="generic", host="192.168.1.30", ansible=False),
    dev(id="plain", type="zyxel", host="192.168.1.40", ansible=None),
]}])
hv = inv["_meta"]["hostvars"]
check("only devices with ansible set", set(hv) == {"router-main", "web"})
check("type is a group", inv["mikrotik"]["hosts"] == ["router-main"] and inv["linux"]["hosts"] == ["web"])
check("extra groups added", inv["edge"]["hosts"] == ["web"])
check("ansible_host from host", hv["router-main"]["ansible_host"] == "192.168.1.1")
check("ansible_user from ssh.user", hv["web"]["ansible_user"] == "ops" and hv["router-main"]["ansible_user"] == "ansible")
check("port default 22, explicit port kept", hv["router-main"]["ansible_port"] == 22 and hv["web"]["ansible_port"] == 2222)
check("no vault reference leaks into host vars", not any("key_vault" in k or "vault" in str(v)
                                                       for h in hv.values() for k, v in h.items()))
check("no group for disabled devices", "generic" not in inv and "zyxel" not in inv)

inv2 = netops.build([{"devices": [dev(id="web", type="linux", ansible={"vars": {
    "linux_timezone": "Etc/UTC", "ansible_become_method": "su", "ansible_python_interpreter": "/usr/bin/python3"}})]}])
hv2 = inv2["_meta"]["hostvars"]["web"]
check("site vars copied", hv2["linux_timezone"] == "Etc/UTC" and hv2["ansible_become_method"] == "su")
check("python interpreter allowed", hv2["ansible_python_interpreter"] == "/usr/bin/python3")
def build1(**kw):
    return netops.build([{"devices": [dev(**kw)]}])


check("ansible_connection refused", raises(lambda: build1(id="web", ansible={"vars": {"ansible_connection": "local"}}),
                                           "not allowed"))
check("password variable refused", raises(lambda: build1(id="web", ansible={"vars": {"ansible_password": "x"}}),
                                          "not allowed"))
check("become password refused", raises(lambda: build1(id="web", ansible={"vars": {"ansible_become_password": "x"}}),
                                        "not allowed"))
check("token-like variable refused", raises(lambda: build1(id="web", ansible={"vars": {"netops_api_token": "x"}}),
                                            "not allowed"))
check("bad variable name refused", raises(lambda: build1(id="web", ansible={"vars": {"Bad-Name": 1}}), "not allowed"))
check("bad extra group refused", raises(lambda: build1(id="web", ansible={"groups": ["Edge-1"]}), "bad group"))
check("bad device id refused", raises(lambda: build1(id="../x"), "bad device id"))
check("duplicate id across files refused", raises(lambda: netops.build([
    {"devices": [dev(id="web")]}, {"devices": [dev(id="web")]}]), "duplicate"))
check("host required", raises(lambda: build1(id="web", host=""), "host is required"))
check("bad port refused", raises(lambda: build1(id="web", ssh={"port": 70000}), "bad ssh port"))
check("bool is not a port", raises(lambda: build1(id="web", ssh={"port": True}), "bad ssh port"))
check("bad ssh user refused", raises(lambda: build1(id="web", ssh={"user": "Root Sh"}), "bad ssh user"))
check("empty document", netops.build([{}, None]) == {"_meta": {"hostvars": {}}})
check("output is sorted JSON-able", list(inv.keys())[0] == "_meta" and isinstance(inv["mikrotik"]["hosts"], list))

# ---- YAML loading (needs PyYAML; skipped without it)
try:
    import yaml  # noqa: F401
    have_yaml = True
except ImportError:
    have_yaml = False
if have_yaml:
    tmp = Path(tempfile.mkdtemp(prefix="netops-inv-test-"))
    (tmp / "devices.d").mkdir()
    (tmp / "devices.yml").write_text(
        "devices:\n  - id: router-main\n    type: mikrotik\n    host: 192.168.1.1\n"
        "    ansible: true\n    ssh: {user: ansible, key_vault: k}\n")
    (tmp / "devices.d" / "lab.yml").write_text(
        "devices:\n  - id: lab-web\n    type: linux\n    host: 192.168.1.50\n    ansible: {groups: [lab]}\n")
    netops.DEVICES = str(tmp / "devices.yml")
    netops.DEVICES_DIR = str(tmp / "devices.d")
    loaded = netops.load_inventory()
    check("yaml: devices.yml and devices.d/ merged", set(loaded["_meta"]["hostvars"]) == {"router-main", "lab-web"})
    check("yaml: group from devices.d", loaded["lab"]["hosts"] == ["lab-web"])
    netops.DEVICES = str(tmp / "missing.yml")
    check("yaml: missing file is an error", raises(netops.load_inventory, "no device file"))
else:
    print("SKIP yaml loading (PyYAML not installed here)")

# ---- RouterOS plan: what would change, from the read commands' output
TERSE = (
    '0 X name="www" port=80 address=""\n'
    '1 X name="telnet" port=23\n'
    '2   name="ftp" port=21\n'
    '3   name="ssh" port=22\n'
    '4   name="api" port=8728\n'
    '5   name="api-ssl" port=8729\n'
)
state = filt.parse_services(TERSE)
check("services: disabled flag from the X column",
      state == {"www": True, "telnet": True, "ftp": False, "ssh": False, "api": False, "api-ssl": False})
want = {"identity": "router-main", "ntp_servers": ["ntp.example.net"], "dns_servers": ["192.168.1.10"],
        "services_off": ["telnet", "ftp", "www", "api-ssl"], "strong_ssh": True, "neighbor_list": "LAN"}
stdout = ["old-name", "false", "", "8.8.8.8", TERSE, "false", "ALL"]
cmds = filt.plan(stdout, want)
check("plan: identity set", '/system identity set name="router-main"' in cmds)
check("plan: ntp enabled with servers", "/system ntp client set enabled=yes servers=ntp.example.net" in cmds)
check("plan: dns replaced", "/ip dns set servers=192.168.1.10" in cmds)
check("plan: only enabled services disabled", '/ip service disable [find name="ftp"]' in cmds
      and '/ip service disable [find name="telnet"]' not in cmds and '/ip service disable [find name="www"]' not in cmds
      and '/ip service disable [find name="api-ssl"]' in cmds)
check("plan: strong ssh switched on", "/ip ssh set strong-crypto=yes" in cmds)
check("plan: neighbour list set", "/ip neighbor discovery-settings set discover-interface-list=LAN" in cmds)
check("plan: exactly the seven changes", len(cmds) == 7)

SETTLED_TERSE = ('0 X name="telnet" port=23\n1 X name="ftp" port=21\n2 X name="www" port=80\n'
                 '3 X name="api-ssl" port=8729\n')
settled = ["router-main", "true", "ntp.example.net", "192.168.1.10", SETTLED_TERSE, "true", "LAN"]
check("plan: a settled router gets no commands (idempotent)", filt.plan(settled, want) == [])
check("plan: deterministic", filt.plan(stdout, want) == filt.plan(stdout, want))
check("plan: empty want changes nothing", filt.plan(stdout, {}) == [])
check("plan: strong ssh never switched off", filt.plan(["", "true", "", "", "", "false", ""],
                                                      {"strong_ssh": False}) == [])
check("plan: api allowed means api not listed", filt.plan(["", "true", "", "", TERSE, "true", ""],
                                                           {"services_off": []}) == [])
check("plan: identity with a quote is refused", raises(
    lambda: filt.plan(stdout, {"identity": 'x"; /user add'}), "bad identity"))
# RouterOS 7.x output as it really prints: bare names, dynamic (D) entries, ;-separated lists
ROS7_TERSE = (" 0  X  name=ftp port=21 proto=tcp available-from= vrf=main max-sessions=20\n"
              " 1     name=ssh port=22 proto=tcp available-from=192.168.1.0/24 vrf=main max-sessions=20\n"
              " 2 D c name=ssh port=22 proto=tcp local=192.168.1.1 remote=192.168.1.9:60623\n"
              " 3  X  name=telnet port=23 proto=tcp available-from= vrf=main max-sessions=20\n"
              " 4 D   name=resolver port=53 proto=tcp\n"
              " 6     name=www port=80 proto=tcp available-from=192.168.1.0/24 vrf=main max-sessions=20\n"
              "11     name=api port=8728 proto=tcp available-from=192.168.1.10/32 vrf=main max-sessions=20\n")
svc = filt.parse_services(ROS7_TERSE)
check("ros7: bare names parsed", svc.get("ftp") is True and svc.get("www") is False and svc.get("api") is False)
check("ros7: dynamic entries skipped", "resolver" not in svc and svc.get("ssh") is False)
ros7 = ["router-main", "false", "", "192.168.1.53;192.168.1.54", ROS7_TERSE, "true", "LAN"]
check("ros7: ;-separated dns list matches", filt.plan(ros7, {"dns_servers": ["192.168.1.54", "192.168.1.53"]}) == [])
check("ros7: telnet/ftp already off, api kept", filt.plan(ros7, {"services_off": ["telnet", "ftp"], "strong_ssh": True,
                                                                "neighbor_list": "LAN"}) == [])
check("ros7: ntp enable uses servers=", filt.plan(ros7, {"ntp_servers": ["ntp.example.net"]})
      == ["/system ntp client set enabled=yes servers=ntp.example.net"])
check("plan: bad NTP server refused", raises(lambda: filt.plan(stdout, {"ntp_servers": ["a b"]}), "bad NTP"))
check("plan: bad service name refused", raises(lambda: filt.plan(stdout, {"services_off": ["a;b"]}), "bad service"))
check("plan: bad interface list refused", raises(lambda: filt.plan(stdout, {"neighbor_list": "LAN x"}),
                                                 "bad neighbour"))
check("plan: short output is padded, not an error", isinstance(filt.plan([], {"identity": "r1"}), list))
check("filters registered", set(filt.FilterModule().filters()) == {"netops_routeros_plan", "netops_routeros_services"})

print("%d checks passed (inventory and RouterOS plan)" % ok)
