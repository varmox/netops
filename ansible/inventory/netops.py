#!/usr/bin/env python3
"""Ansible dynamic inventory built from NetOps' device list. Nothing is written to disk.

Reads config/devices.yml and config/devices.d/*.yml (paths from NETOPS_DEVICES and NETOPS_DEVICES_DIR). Only devices
with a truthy `ansible:` key are included:

    - id: router-main
      type: mikrotik            # also the inventory group: mikrotik, linux, zyxel, generic
      host: 192.168.1.1
      ssh: {user: ansible, port: 22, key_vault: router-main-ssh-key}
      ansible:                  # true, or a dict:
        groups: [edge]          # extra groups (regex ^[a-z][a-z0-9_]{0,40}$)
        vars: {linux_timezone: Europe/Zurich}   # host variables; see ALLOWED_VARS

Host variables: ansible_host = host, ansible_user = ssh.user, ansible_port = ssh.port (default 22), then
`ansible.vars`. Variables named ansible_* are refused, except ansible_become* and ansible_python_interpreter, and
anything that looks like a secret (password, secret, token, pass) is refused everywhere: credentials come from the
vault, per job, never from this file.

Usage (Ansible calls it): ansible-inventory -i inventory/netops.py --list
The runner calls load_inventory() directly. The module itself imports only the standard library; PyYAML (a
dependency of ansible-core) is imported by load_inventory() alone, so build() can be tested without it.
"""
import glob
import json
import os
import re
import sys

DEVICES = os.environ.get("NETOPS_DEVICES", "/config/devices.yml")
DEVICES_DIR = os.environ.get("NETOPS_DEVICES_DIR", "/config/devices.d")
HOST_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
GROUP_RE = re.compile(r"^[a-z][a-z0-9_]{0,40}$")
VAR_RE = re.compile(r"^[a-z_][a-z0-9_]{0,63}$")
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
ALLOWED_ANSIBLE_VARS = {"ansible_python_interpreter"}
SECRET_WORDS = ("pass", "secret", "token", "key")


class InventoryError(ValueError):
    pass


def _var_allowed(name):
    if not isinstance(name, str) or not VAR_RE.match(name):
        return False
    if any(w in name for w in SECRET_WORDS):
        return False
    if name.startswith("ansible_"):
        return name in ALLOWED_ANSIBLE_VARS or name.startswith("ansible_become")
    return True


def build(docs):
    """Ansible inventory JSON from the parsed device documents (a list of dicts). Pure."""
    hostvars = {}
    groups = {}
    for doc in docs:
        devices = (doc or {}).get("devices") or []
        if not isinstance(devices, list):
            raise InventoryError("devices must be a list")
        for d in devices:
            if not isinstance(d, dict) or not d.get("ansible"):
                continue
            hid = d.get("id")
            if not isinstance(hid, str) or not HOST_RE.match(hid):
                raise InventoryError("bad device id %r" % (hid,))
            if hid in hostvars:
                raise InventoryError("duplicate device id %s" % hid)
            host = d.get("host")
            if not isinstance(host, str) or not host.strip():
                raise InventoryError("%s: host is required" % hid)
            ssh = d.get("ssh") if isinstance(d.get("ssh"), dict) else {}
            hv = {"ansible_host": host.strip(), "ansible_port": 22}
            if ssh.get("user") is not None:
                if not isinstance(ssh["user"], str) or not USER_RE.match(ssh["user"]):
                    raise InventoryError("%s: bad ssh user" % hid)
                hv["ansible_user"] = ssh["user"]
            if ssh.get("port") is not None:
                port = ssh["port"]
                if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                    raise InventoryError("%s: bad ssh port" % hid)
                hv["ansible_port"] = port
            cfg = d["ansible"] if isinstance(d["ansible"], dict) else {}
            extra = cfg.get("groups") or []
            if not isinstance(extra, list):
                raise InventoryError("%s: ansible.groups must be a list" % hid)
            for g in extra:
                if not isinstance(g, str) or not GROUP_RE.match(g):
                    raise InventoryError("%s: bad group %r" % (hid, g))
            site = cfg.get("vars") or {}
            if not isinstance(site, dict):
                raise InventoryError("%s: ansible.vars must be a dict" % hid)
            for k, v in site.items():
                if not _var_allowed(k):
                    raise InventoryError("%s: variable %r is not allowed here" % (hid, k))
                hv[k] = v
            dtype = d.get("type") or "generic"
            if not isinstance(dtype, str) or not GROUP_RE.match(dtype):
                raise InventoryError("%s: bad device type" % hid)
            hostvars[hid] = hv
            for g in dict.fromkeys([dtype] + extra):
                groups.setdefault(g, []).append(hid)
    inv = {"_meta": {"hostvars": hostvars}}
    for g in sorted(groups):
        inv[g] = {"hosts": sorted(set(groups[g]))}
    return inv


def load_docs():
    """The device documents: devices.yml, then devices.d/*.yml. Imports PyYAML (ships with ansible-core)."""
    import yaml
    if not os.path.isfile(DEVICES):
        raise InventoryError("no device file at %s" % DEVICES)
    paths = [DEVICES] + sorted(glob.glob(os.path.join(DEVICES_DIR, "*.yml")))
    docs = []
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            docs.append(yaml.safe_load(fh) or {})
    return docs


def load_inventory():
    return build(load_docs())


def main(argv):
    if "--host" in argv:
        print(json.dumps({}))
        return 0
    try:
        inv = load_inventory()
    except (InventoryError, OSError) as e:
        print("netops inventory: %s" % e, file=sys.stderr)
        return 1
    print(json.dumps(inv, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
