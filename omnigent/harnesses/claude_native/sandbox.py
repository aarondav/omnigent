from __future__ import annotations

import json
import os
import shutil
import sys
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

import click

if TYPE_CHECKING:
    from omnigent.inner.terminal import TerminalInstance
    from omnigent.spec.types import OSEnvSpec


def reject_native_claude_spec_os_env(os_env: OSEnvSpec | None) -> None:
    """Preserve the generated Files-panel environment, but refuse launch overrides."""
    from omnigent.inner.datamodel import OSEnvSandboxSpec, OSEnvSpec
    from omnigent.native.native_terminal import reject_unsupported_native_os_env

    if os_env is not None and os_env not in (
        OSEnvSpec(cwd=".", sandbox=OSEnvSandboxSpec(type="none")),
        OSEnvSpec(sandbox=OSEnvSandboxSpec(type="none")),
    ):
        reject_unsupported_native_os_env(os_env)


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
        _ensure_secure_dir,
        build_mcp_config,
        isolate_permission_hook_config,
        prepare_relay_socket_dir,
    )
    from omnigent.host.harness_startup import env_wrapper_launch
    from omnigent.inner.claude_model_access import _validate_claude_managed_config
    from omnigent.inner.sandbox import with_additional_read_roots, with_additional_write_roots
    from omnigent.native import native_bridge_common, policy_allow_cache
    from omnigent.native.bridge_paths import readonly_bridge_dir
    from omnigent.onboarding.ambient import claude_code_managed_mcp_paths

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
    from omnigent.native.trusted_code import reject_native_trusted_code_writes

    wrapper = env_wrapper_launch(instance.command, instance.args, {**os.environ, **instance.env})
    if wrapper is not None:
        if wrapper.environment.variables or wrapper.chdir is not None:
            raise ValueError(
                "Sandboxed Claude does not support environment-setting launch wrappers"
            )
    reject_native_trusted_code_writes(policy, wrapper.command if wrapper else instance.command)
    _validate_claude_managed_config(
        list(
            dict.fromkeys(
                path.parent for path in claude_code_managed_mcp_paths() if path.parent.is_dir()
            )
        ),
        instance.model_access.source_env_names,
        reject_own_sandbox=True,
    )
    readonly_dir = readonly_bridge_dir(bridge_dir)
    if any(
        readonly_dir.is_relative_to(root.resolve()) or root.resolve().is_relative_to(readonly_dir)
        for root in [*policy.write_roots, *policy.write_files]
    ):
        raise ValueError("Claude native trusted inputs overlap a sandbox write grant")
    relay = json.loads((bridge_dir / "tool_relay.json").read_text())
    socket_path = relay.get("socket")
    if not isinstance(socket_path, str) or not Path(socket_path).is_socket():
        raise ValueError("Claude native requires its authenticated private relay socket")
    if wrapper is not None:
        instance.command = wrapper.command
        instance.args = list(wrapper.args)
    instance.env.pop("OMNIGENT_BRIDGE_BIND_HOST", None)
    instance.env["OMNIGENT_NATIVE_CLAUDE_SANDBOX"] = "1"
    instance.env_unset.append("OMNIGENT_BRIDGE_BIND_HOST")
    socket_dir = prepare_relay_socket_dir()
    instance.relay_socket_dir = socket_dir
    instance.env[MANAGED_MCP_RELAY_SOCKET_DIR_ENV] = str(socket_dir)
    baseline = (bridge_dir / _INVOCATION_SETTINGS_FILE).resolve()
    settings_paths = {baseline}
    settings_arguments: dict[int, tuple[Path, str]] = {}
    options_end = instance.args.index("--") if "--" in instance.args else len(instance.args)
    for index, argument in enumerate(instance.args[:options_end]):
        if argument == "--settings" or argument.startswith("--settings="):
            value_index = index + 1 if argument == "--settings" else index
            prefix = "" if argument == "--settings" else "--settings="
            path = Path(instance.args[value_index].removeprefix(prefix))
            if not path.is_absolute():
                raise ValueError("Sandboxed Claude settings must be a sanitized private copy")
            settings_paths.add(path.resolve())
            settings_arguments[value_index] = (path.resolve(), prefix)
        elif argument == "--mcp-config":
            instance.args[index + 1] = json.dumps(
                build_mcp_config(bridge_dir, socket_dir=socket_dir)
            )
    sanitized: dict[Path, str] = {}
    for path in sorted(settings_paths):
        if not (
            path.is_relative_to(bridge_dir.resolve())
            or path.is_relative_to(instance.private_dir.resolve())
        ):
            raise ValueError("Sandboxed Claude settings must be a sanitized private copy")
        settings = json.loads(path.read_text())
        settings.pop("apiKeyHelper", None)
        settings.pop("env", None)
        # The outer sandbox contains the whole agent; Claude must not nest its own.
        settings.setdefault("sandbox", {})["enabled"] = False
        path.write_text(json.dumps(settings))
        sanitized[path] = json.dumps(settings)
    permission_config = isolate_permission_hook_config(
        bridge_dir, notification_socket_dir=socket_dir
    )
    instance.parent_config_dir = permission_config.parent
    _ensure_secure_dir(readonly_dir)
    for filename in (
        "bridge.json",
        "tool_relay.json",
        "tool_relay.env",
        "state.json",
        "tmux.json",
    ):
        source = bridge_dir / filename
        if source.is_file():
            shutil.copyfile(source, readonly_dir / filename)
    policy_allow_cache.invalidate(bridge_dir)
    protected_settings: dict[Path, Path] = {}
    for index, (path, serialized) in enumerate(sanitized.items()):
        destination = readonly_dir / (
            _INVOCATION_SETTINGS_FILE if path == baseline else f"caller-settings-{index}.json"
        )
        for filename in (
            "tool_relay.env",
            "tool_relay.json",
            "policy_allow_until",
            "policy_allow_until.revoked",
        ):
            serialized = serialized.replace(
                json.dumps(str(bridge_dir / filename))[1:-1],
                json.dumps(str(readonly_dir / filename))[1:-1],
            )
        destination.write_text(serialized)
        protected_settings[path] = destination
    for index, (path, prefix) in settings_arguments.items():
        instance.args[index] = prefix + str(protected_settings[path])
    instance.args[options_end:options_end] = ["--setting-sources", ""]
    native_bridge_common.write_owner_pid_marker(readonly_dir)
    policy = with_additional_read_roots(
        policy,
        [readonly_dir, Path(socket_path), Path(sys.prefix), Path(__file__).resolve().parents[2]],
    )
    policy = with_additional_write_roots(policy, [bridge_dir, socket_dir])
    instance.sandbox_policy = replace(
        policy,
        credential_source_paths=[
            *(policy.credential_source_paths or []),
            permission_config.parent,
        ],
    )
