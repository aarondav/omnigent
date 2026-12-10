"""Internal native Codex containment; production launch entry points remain refused."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import stat
import struct
import sys
import tomllib
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import psutil
import tomlkit

from omnigent.harnesses.claude_native.bridge import (
    ClaudeNativeToolRelay,
    _ensure_secure_dir,
    isolate_permission_hook_config,
    start_tool_relay,
)
from omnigent.inner.codex_executor import (
    _brokered_codex_config_overrides,
    materialize_codex_provider_config,
    write_required_brokered_model_catalog,
)
from omnigent.inner.codex_worker import (
    BROKERED_CODEX_ENV,
    CODEX_GATEWAY_TOKEN_ENV,
    CodexWorkerLaunch,
    prepare_codex_catalog_probe,
    prepare_codex_worker,
)
from omnigent.inner.datamodel import OSEnvSpec
from omnigent.inner.sandbox import cleanup_private_tmpdir, create_private_tmpdir, resolve_sandbox
from omnigent.native.bridge_paths import readonly_bridge_dir
from omnigent.native.trusted_code import reject_native_trusted_code_writes
from omnigent.util.json_types import JsonObject

from .app_server import (
    _APP_SERVER_READY_TIMEOUT_SECONDS,
    _POLICY_HOOK_MODULE,
    _TRUSTED_HOOK_STATUSES,
    CodexNativeAppServer,
    _contained_socket_checks,
    _ContainedSocketError,
    _our_hooks_from_list,
    _write_codex_policy_hooks_file,
)
from .bridge import (
    CodexNativeBridgeState,
    read_bridge_state,
    write_bridge_state,
    write_mcp_bridge_config,
)


def _validate_managed_policy() -> None:
    from omnigent.mcp_disabled_servers import CODEX_MANAGED_CONFIG_PATH

    try:
        policy = tomllib.loads(CODEX_MANAGED_CONFIG_PATH.read_text())
    except FileNotFoundError:
        return
    except (OSError, ValueError):
        raise ValueError("Cannot read managed Codex policy; refusing contained launch") from None
    if (
        policy.get("sandbox_mode", "danger-full-access") != "danger-full-access"
        or policy.get("default_permissions", ":danger-full-access") != ":danger-full-access"
        or "danger-full-access" not in policy.get("allowed_sandbox_modes", ["danger-full-access"])
    ):
        raise ValueError(
            "Managed Codex policy forbids danger-full-access inside the Omnigent sandbox; "
            "refusing the launch."
        )


@dataclass
class _ContainedCodexNativeAppServer(CodexNativeAppServer):
    """Keep initial startup, respawns and remote TUI commands in the same boundary."""

    _worker: CodexWorkerLaunch | None = field(default=None, repr=False)
    _relay: ClaudeNativeToolRelay | None = field(default=None, repr=False)
    _runtime: Path | None = field(default=None, repr=False)
    _daemon_dir: Path | None = field(default=None, repr=False)
    _peer: tuple[int, float] | None = field(default=None, repr=False)
    _socket_inode: tuple[int, int] | None = field(default=None, repr=False)

    def _check_socket(self, connection: socket.socket | None) -> None:
        info = self.socket_path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or (info.st_dev, info.st_ino) != self._socket_inode:
            raise _ContainedSocketError("Contained Codex control socket was substituted")
        if connection is None:
            return
        pid, uid, _ = struct.unpack(
            "3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        try:
            peer = psutil.Process(pid)
            identity = (pid, peer.create_time())
            if uid != os.getuid() or self.proc is None or self.proc.returncode is not None:
                raise _ContainedSocketError(
                    "Contained Codex control socket has an unexpected peer"
                )
            if self._peer is not None:
                if identity != self._peer:
                    raise _ContainedSocketError("Contained Codex control socket peer changed")
            elif self.proc.pid not in [pid, *(parent.pid for parent in peer.parents())]:
                raise _ContainedSocketError(
                    "Contained Codex control socket peer is not the spawned app-server"
                )
            self._peer = identity
        except psutil.Error as error:
            raise _ContainedSocketError(
                "Cannot authenticate contained Codex control socket peer"
            ) from error

    @property
    def terminal_argv(self) -> list[str]:
        return [
            self.codex_path,
            *[arg for override in self.config_overrides for arg in ("-c", override)],
            "--remote",
            f"unix://{self.socket_path}",
        ]

    async def start(self) -> None:
        if self._worker is None:
            raise ValueError("Contained Codex launch is closed")
        listen_path = self.socket_path
        try:
            # Only the parent persists trust. The CLI never gets a writable config.
            for attempt in range(2):
                listen_path.unlink(missing_ok=True)
                self._peer = None
                self._socket_inode = None
                await self._spawn_app_server_process(f"unix://{listen_path}")
                async with asyncio.timeout(_APP_SERVER_READY_TIMEOUT_SECONDS):
                    while not (listen_path.is_symlink() or listen_path.exists()):
                        await asyncio.sleep(0.05)
                    if listen_path.is_symlink():
                        target = Path(os.readlink(listen_path))
                        if (
                            target.parent == Path(f"/tmp/codex-daemon-{os.getuid()}")
                            and self._daemon_dir is not None
                        ):
                            actual_socket = self._daemon_dir / target.name
                        else:
                            actual_socket = listen_path.resolve()
                    else:
                        actual_socket = listen_path
                    if not any(
                        actual_socket.is_relative_to(root)
                        for root in (self._runtime, self._daemon_dir)
                        if root is not None
                    ):
                        raise ValueError(
                            f"Codex control socket is outside the private runtime: {actual_socket}"
                        )
                    self.socket_path = actual_socket
                    while True:
                        try:
                            info = actual_socket.lstat()
                            break
                        except FileNotFoundError:
                            await asyncio.sleep(0.05)
                    if not stat.S_ISSOCK(info.st_mode):
                        raise ValueError("Contained Codex control socket is not a real socket")
                    self._socket_inode = (info.st_dev, info.st_ino)
                    _contained_socket_checks[actual_socket] = self._check_socket
                    client = await self._wait_until_ready()
                state = read_bridge_state(self.bridge_dir)
                if state is not None:
                    write_bridge_state(
                        self.bridge_dir, replace(state, socket_path=str(actual_socket))
                    )
                try:
                    listed = await client.request("hooks/list", {"cwds": [str(self.cwd)]})
                    hooks = _our_hooks_from_list(listed, str(self.cwd), _POLICY_HOOK_MODULE)
                    if not hooks:
                        raise ValueError("Contained Codex did not load the required policy hooks")
                    untrusted = [
                        h for h in hooks if h.get("trustStatus") not in _TRUSTED_HOOK_STATUSES
                    ]
                    if not untrusted:
                        return
                    if attempt or any(
                        not h.get("key") or not h.get("currentHash") for h in untrusted
                    ):
                        raise ValueError("Contained Codex policy hooks could not be trusted")
                    path = self.codex_home / "config.toml"
                    document = tomlkit.parse(path.read_text())
                    document.setdefault("hooks", {}).setdefault("state", {}).update(
                        {str(h["key"]): {"trusted_hash": h["currentHash"]} for h in untrusted}
                    )
                    path.write_text(tomlkit.dumps(document))
                finally:
                    await client.close()
                await super().close()
                _contained_socket_checks.pop(self.socket_path, None)
                self.socket_path.unlink(missing_ok=True)
                listen_path.unlink(missing_ok=True)
        except BaseException:
            await self.close()
            raise

    async def close(self) -> None:
        try:
            await super().close()
        finally:
            _contained_socket_checks.pop(self.socket_path, None)
            if self._worker is not None:
                self._worker.close()
                self._worker = None
            if self._relay is not None:
                self._relay.close()
                self._relay = None
            cleanup_private_tmpdir(self._runtime)
            self._runtime = None


def _build_sandboxed_codex_native_server(
    *,
    codex_path: str,
    cwd: Path,
    bridge_dir: Path,
    source_home: Path,
    session_id: str,
    model: str,
    base_url: str,
    os_env: OSEnvSpec,
    tool_executor: Callable[[str, JsonObject], Awaitable[object]],
    tools: list[JsonObject],
    policy_client: httpx.AsyncClient,
    env: Mapping[str, str],
) -> _ContainedCodexNativeAppServer:
    """Build the actual native app-server wrapper without enabling production callers."""
    spec = os_env.sandbox
    if (
        sys.platform != "linux"
        or os_env.type != "caller_process"
        or os_env.fork
        or spec is None
        or spec.type != "linux_bwrap"
        or not spec.egress_rules
        or spec.credential_proxy is None
        or (cwd / (os_env.cwd or ".")).resolve() != cwd.resolve()
    ):
        raise ValueError("Native Codex requires a fresh filtered Linux caller-process sandbox")
    _validate_managed_policy()
    endpoint = urlsplit(base_url)
    if (
        endpoint.scheme != "https"
        or not endpoint.hostname
        or endpoint.port not in (None, 443)
        or endpoint.username
        or endpoint.password
        or endpoint.query
        or endpoint.fragment
        or f"POST {endpoint.hostname}{endpoint.path.rstrip('/')}/responses"
        not in spec.egress_rules
    ):
        raise ValueError("Native Codex requires an exact brokered HTTPS Responses route")
    readonly = readonly_bridge_dir(bridge_dir)
    parent = bridge_dir.with_name(f"{bridge_dir.name}-parent")
    policy = resolve_sandbox(os_env, cwd)
    reject_native_trusted_code_writes(policy, codex_path)
    protected = [bridge_dir, readonly, parent, source_home]
    for grant in [cwd, *(policy.read_roots or []), *policy.write_roots, *policy.write_files]:
        if any(
            grant.resolve().is_relative_to(p.resolve())
            or p.resolve().is_relative_to(grant.resolve())
            for p in protected
        ):
            raise ValueError("Native Codex parent inputs overlap a sandbox grant")
    if bridge_dir.exists() or readonly.exists() or parent.exists():
        raise ValueError("Native Codex requires fresh private bridge directories")
    runtime = create_private_tmpdir()
    relay = None
    worker = None
    try:
        _ensure_secure_dir(bridge_dir)
        write_mcp_bridge_config(bridge_dir)
        config = bridge_dir / "bridge.json"
        routing = json.loads(config.read_text())
        routing.update(active_session_id=session_id, conversation_id=session_id)
        config.write_text(json.dumps(routing))
        relay = start_tool_relay(
            bridge_dir=bridge_dir,
            tools=tools,
            tool_executor=tool_executor,
            loop=asyncio.get_running_loop(),
            policy_client=policy_client,
            session_id=session_id,
            sandboxed=True,
        )
        relay_info = json.loads((bridge_dir / "tool_relay.json").read_text())
        relay_socket = Path(relay_info["socket"])
        isolate_permission_hook_config(bridge_dir)
        _ensure_secure_dir(readonly)
        for name in ("bridge.json", "tool_relay.json"):
            shutil.copyfile(bridge_dir / name, readonly / name)
        control_dir = runtime / "control"
        control_dir.mkdir(mode=0o700)
        home = readonly / "codex-home"
        home.mkdir(mode=0o700)
        runtime_dirs = [
            home / name
            for name in ("sessions", "log", "tmp", ".tmp", "shell_snapshots", "app-server-control")
        ]
        for directory in runtime_dirs:
            directory.mkdir(mode=0o700)
        installation = home / "installation_id"
        installation.write_text(str(uuid.uuid4()))
        source = source_home / "config.toml"
        user = tomllib.loads(source.read_text()) if source.exists() else {}
        document = tomlkit.document()
        if isinstance(user.get("model_reasoning_effort"), str):
            document["model_reasoning_effort"] = user["model_reasoning_effort"]
        document.update(
            sandbox_mode="danger-full-access",
            default_permissions=":danger-full-access",
            sqlite_home=str(runtime),
        )
        (home / "config.toml").write_text(tomlkit.dumps(document))
        overrides = _brokered_codex_config_overrides(model=model, base_url=base_url)
        overrides = [
            s.replace('env_key="OPENAI_API_KEY"', f'env_key="{CODEX_GATEWAY_TOKEN_ENV}"')
            for s in overrides
        ]
        overrides = materialize_codex_provider_config(home, overrides)
        overrides.extend(
            ['sandbox_mode="danger-full-access"', 'default_permissions=":danger-full-access"']
        )
        _write_codex_policy_hooks_file(home, readonly, sys.executable)
        from .app_server import _inject_mcp_server_config

        _inject_mcp_server_config(home, readonly, mcp_servers={})
        socket_path = runtime / "app-server.sock"
        write_bridge_state(
            bridge_dir,
            CodexNativeBridgeState(
                session_id, str(socket_path), "pending", str(home), cwd=str(cwd)
            ),
        )
        shutil.copyfile(bridge_dir / "state.json", readonly / "state.json")
        child_spec = replace(
            os_env,
            sandbox=replace(
                spec,
                read_paths=[
                    *(spec.read_paths or []),
                    str(readonly),
                    str(relay_socket),
                    str(Path(sys.prefix)),
                    str(Path(__file__).resolve().parents[2]),
                ],
                write_paths=[
                    *(spec.write_paths or []),
                    str(runtime),
                    *(str(p) for p in runtime_dirs),
                    str(control_dir),
                ],
                write_files=[*(spec.write_files or []), str(installation)],
            ),
        )
        probe = prepare_codex_catalog_probe(
            codex_path=codex_path,
            cwd=cwd,
            codex_home=runtime,
            os_env=child_spec,
            spawn_env_names=["PATH", "LANG", "LC_ALL", "HOME", "CODEX_HOME"],
        )
        try:
            write_required_brokered_model_catalog(home, codex_path=probe.launch_path)
        finally:
            probe.close()
        worker_env = {**env, BROKERED_CODEX_ENV: "1"}
        worker = prepare_codex_worker(
            codex_path=codex_path,
            cwd=cwd,
            codex_home=runtime,
            control_socket_dir=control_dir,
            os_env=child_spec,
            spawn_env_names=list(worker_env),
            worker_env=worker_env,
        )
        worker_env["CODEX_HOME"] = str(home)
        return _ContainedCodexNativeAppServer(
            codex_path=worker.launch_path,
            socket_path=socket_path,
            codex_home=home,
            env=worker_env,
            config_overrides=overrides,
            cwd=cwd,
            bridge_dir=bridge_dir,
            session_id=session_id,
            reconcile_process_registry=False,
            _worker=worker,
            _relay=relay,
            _runtime=runtime,
            _daemon_dir=control_dir,
        )
    except BaseException:
        if worker is not None:
            worker.close()
        if relay is not None:
            relay.close()
        cleanup_private_tmpdir(runtime)
        raise
