from __future__ import annotations

import json
import os
import sys
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

import click

if TYPE_CHECKING:
    from omnigent.inner.terminal import TerminalInstance
    from omnigent.spec.types import OSEnvSpec


def validate_native_claude_os_env(os_env: OSEnvSpec | None, *, resume: bool = False) -> None:
    """Accept only fresh, filtered Linux launches; never downgrade a request."""
    if os_env is None:
        return
    sandbox = os_env.sandbox
    if (
        sys.platform != "linux"
        or os_env.type != "caller_process"
        or os_env.fork
        or sandbox is None
        or sandbox.type != "linux_bwrap"
        or not sandbox.egress_rules
        or Path(os_env.cwd or ".").resolve() != Path.cwd().resolve()
        or resume
    ):
        raise click.ClickException(
            "Claude native requires a fresh Linux caller-process launch with linux_bwrap, "
            "explicit egress rules and the current workspace; "
            "refusing to launch without the requested isolation."
        )


def prepare_native_claude_sandbox(instance: TerminalInstance, bridge_dir: Path) -> None:
    """Grant one session's bridge and remove credential-bearing settings."""
    from omnigent.harnesses.claude_native.bridge import (
        _INVOCATION_SETTINGS_FILE,
        MANAGED_MCP_RELAY_SOCKET_DIR_ENV,
        build_mcp_config,
        isolate_permission_hook_config,
        prepare_relay_socket_dir,
    )
    from omnigent.host.harness_startup import env_wrapper_launch
    from omnigent.inner.sandbox import with_additional_read_roots, with_additional_write_roots

    policy = instance.sandbox_policy
    if policy is None or not policy.active:
        return
    if policy.backend_type != "linux_bwrap" or instance.model_access is None:
        raise ValueError("Claude native requires Linux containment and brokered model access")
    if any(
        argument in {"--resume", "-r", "--continue", "-c", "--fork-session"}
        for argument in instance.args
    ):
        raise ValueError("Sandboxed Claude requires a fresh native session")
    relay = json.loads((bridge_dir / "tool_relay.json").read_text())
    socket_path = relay.get("socket")
    if not isinstance(socket_path, str) or not Path(socket_path).is_socket():
        raise ValueError("Claude native requires its authenticated private relay socket")
    wrapper = env_wrapper_launch(instance.command, instance.args, {**os.environ, **instance.env})
    if wrapper is not None:
        if wrapper.environment.variables or wrapper.chdir is not None:
            raise ValueError(
                "Sandboxed Claude does not support environment-setting launch wrappers"
            )
        instance.command = wrapper.command
        instance.args = list(wrapper.args)
    instance.env.pop("OMNIGENT_BRIDGE_BIND_HOST", None)
    instance.env["OMNIGENT_NATIVE_CLAUDE_SANDBOX"] = "1"
    instance.env_unset.append("OMNIGENT_BRIDGE_BIND_HOST")
    socket_dir = prepare_relay_socket_dir()
    instance.relay_socket_dir = socket_dir
    instance.env[MANAGED_MCP_RELAY_SOCKET_DIR_ENV] = str(socket_dir)
    settings_paths = {bridge_dir / _INVOCATION_SETTINGS_FILE}
    options_end = instance.args.index("--") if "--" in instance.args else len(instance.args)
    for index, argument in enumerate(instance.args[: options_end - 1]):
        if argument == "--settings":
            path = Path(instance.args[index + 1])
            if not path.is_absolute():
                raise ValueError("Sandboxed Claude settings must be a sanitized private copy")
            settings_paths.add(path)
        elif argument == "--mcp-config":
            instance.args[index + 1] = json.dumps(
                build_mcp_config(bridge_dir, socket_dir=socket_dir)
            )
    for path in settings_paths:
        path = path.resolve()
        if not (
            path.is_relative_to(bridge_dir.resolve())
            or path.is_relative_to(instance.private_dir.resolve())
        ):
            raise ValueError("Sandboxed Claude settings must be a sanitized private copy")
        settings = json.loads(path.read_text())
        settings.pop("apiKeyHelper", None)
        settings.pop("env", None)
        path.write_text(json.dumps(settings))
    instance.args[options_end:options_end] = ["--setting-sources", ""]
    permission_config = isolate_permission_hook_config(
        bridge_dir, notification_socket_dir=socket_dir
    )
    instance.parent_config_dir = permission_config.parent
    policy = with_additional_read_roots(
        policy, [Path(socket_path), Path(sys.prefix), Path(__file__).resolve().parents[2]]
    )
    policy = with_additional_write_roots(policy, [bridge_dir, socket_dir])
    instance.sandbox_policy = replace(
        policy,
        credential_source_paths=[
            *(policy.credential_source_paths or []),
            permission_config.parent,
        ],
    )
