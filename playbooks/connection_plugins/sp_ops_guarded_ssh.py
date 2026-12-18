"""Recheck the locally approved route on the native module connection."""

import json

from ansible.errors import AnsibleConnectionFailure
from ansible.plugins.connection.ssh import DOCUMENTATION as SSH_DOCUMENTATION, Connection as SshConnection

from playbooks.action_plugins.sp_ops_validate import (
    InvalidConfiguration,
    SshRoute,
    guarded_ssh_options,
    provision_snapshot,
    read_text,
    revalidate_route,
)

DOCUMENTATION = SSH_DOCUMENTATION.replace("name: ssh", "name: sp_ops_guarded_ssh", 1)


class Connection(SshConnection):
    """Keep Ansible's SSH and become handling, using only the guarded route."""

    transport = "sp_ops_guarded_ssh"

    def set_options(self, task_keys=None, var_options=None, direct=None):
        try:
            snapshot = provision_snapshot()
            plan = json.loads(read_text(snapshot / "route.json"))
            self.route = SshRoute(*plan["route"])
            self.destination = plan["destination"]
            self.approved_host = plan["host"]
            address, = self.destination["addresses"]
        except (InvalidConfiguration, ValueError, KeyError) as exc:
            raise AnsibleConnectionFailure("Provisioning requires a successful guarded preflight in this run.") from exc
        options = guarded_ssh_options(self.route, address, snapshot)
        options["pipelining"] = True
        options["ssh_transfer_method"] = "piped"
        self._play_context.no_log = True
        super().set_options(direct=options)

    def _build_command(self, binary, subsystem, *other_args):
        if subsystem != "ssh":
            raise AnsibleConnectionFailure("The guarded connection requires SSH and piped file transfers.")
        try:
            revalidate_route(self.approved_host, self.route, self.destination)
        except InvalidConfiguration as exc:
            raise AnsibleConnectionFailure(str(exc)) from exc
        return super()._build_command(binary, subsystem, *other_args)
