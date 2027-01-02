# Writes the play recap of a NetOps run to $NETOPS_RECAP as JSON: per-host counts (from Ansible's own stats),
# the tasks that changed or would change, and the failures. The human log stays Ansible's default stdout callback;
# the runner (images/ansible/runner.py) reads this file instead of parsing the log.
#
# Enabled by the runner's environment (ANSIBLE_CALLBACKS_ENABLED=netops_result). Without NETOPS_RECAP it does nothing.
import json
import os

from ansible.plugins.callback import CallbackBase


def _short(value, limit=300):
    return value[:limit] if isinstance(value, str) else ""


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "notification"
    CALLBACK_NAME = "netops_result"
    CALLBACK_NEEDS_ENABLED = True

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._changes = []
        self._failures = []

    def _changed(self, result):
        if result._result.get("changed"):
            self._changes.append({"host": result._host.get_name(), "task": result._task.get_name()})

    def v2_runner_on_ok(self, result):
        self._changed(result)

    def v2_runner_item_on_ok(self, result):
        self._changed(result)

    def v2_runner_on_failed(self, result, ignore_errors=False):
        if not ignore_errors:
            self._failures.append({"host": result._host.get_name(), "task": result._task.get_name(),
                                   "kind": "failed", "msg": _short(result._result.get("msg"))})

    def v2_runner_item_on_failed(self, result, ignore_errors=False):
        self.v2_runner_on_failed(result, ignore_errors)

    def v2_runner_on_unreachable(self, result):
        self._failures.append({"host": result._host.get_name(), "task": result._task.get_name(),
                               "kind": "unreachable", "msg": _short(result._result.get("msg"))})

    def v2_playbook_on_stats(self, stats):
        path = os.environ.get("NETOPS_RECAP")
        if not path:
            return
        hosts = {h: stats.summarize(h) for h in sorted(stats.processed.keys())}
        data = {"hosts": hosts, "changes": self._changes, "failures": self._failures}
        tmp = path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(data, fh)
        os.replace(tmp, path)
