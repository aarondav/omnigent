"""Guard native config precedence, parent authority and the real app-server boundary."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tomllib
import uuid
from pathlib import Path

import httpx
import pytest

from omnigent.harnesses.codex_native.app_server import _contained_socket_checks
from omnigent.harnesses.codex_native.bridge import bridge_root
from omnigent.harnesses.codex_native.sandbox import _build_sandboxed_codex_native_server
from omnigent.inner.codex_worker import CODEX_GATEWAY_TOKEN_ENV
from omnigent.inner.datamodel import (
    CredentialProxyEntry,
    CredentialProxySpec,
    CredentialSourceSpec,
    OSEnvSandboxSpec,
    OSEnvSpec,
)
from omnigent.native.bridge_paths import readonly_bridge_dir


@pytest.fixture
def native_inputs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    source = tmp_path / "user"
    source.mkdir()
    (source / "config.toml").write_text(
        'sandbox_mode="workspace-write"\ndefault_permissions=":workspace"\nmodel_reasoning_effort="medium"\n'
    )
    (source / "auth.json").write_text('{"token":"parent-only-login"}')
    token = tmp_path / "model-token"
    token.write_text("parent-only-model-token")
    managed = tmp_path / "managed_config.toml"
    monkeypatch.setattr("omnigent.mcp_disabled_servers.CODEX_MANAGED_CONFIG_PATH", managed)
    binding = CredentialProxyEntry(
        host="model.example.test",
        scheme="bearer",
        source=CredentialSourceSpec(kind="file", path=str(token), refresh_interval_seconds=300),
        inject_env=[CODEX_GATEWAY_TOKEN_ENV],
    )
    spec = OSEnvSpec(
        cwd=str(workspace),
        sandbox=OSEnvSandboxSpec(
            type="linux_bwrap",
            write_paths=[str(workspace)],
            egress_rules=["POST model.example.test/v1/responses"],
            credential_proxy=CredentialProxySpec(entries=[binding]),
        ),
    )
    executable = tmp_path / "tool" / "runtime" / "bin" / "codex"
    executable.parent.mkdir(parents=True)
    executable.write_text(
        f"#!{sys.executable}\nimport json\n"
        'print(json.dumps({"models":[{"slug":"fixture-model"}]}))\n'
    )
    executable.chmod(0o700)
    bridge = bridge_root() / f"t1743-{uuid.uuid4().hex}"
    yield (
        {
            "codex_path": str(executable),
            "cwd": workspace,
            "bridge_dir": bridge,
            "source_home": source,
            "session_id": "native-session",
            "model": "test-model",
            "base_url": "https://model.example.test/v1",
            "os_env": spec,
            "tools": [{"name": "fixture_echo", "parameters": {"type": "object"}}],
            "env": {
                "PATH": os.environ["PATH"],
                "OPENAI_API_KEY": "ambient-secret",
                "DATABRICKS_TOKEN": "ambient-secret",
            },
        },
        managed,
    )
    for path in (bridge, readonly_bridge_dir(bridge), bridge.with_name(f"{bridge.name}-parent")):
        shutil.rmtree(path, ignore_errors=True)


async def _fixture_tool(name, arguments):
    return "fixture-value"


@pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("bwrap") is None, reason="requires Linux bubblewrap"
)
@pytest.mark.parametrize("scenario", ["user", "project", "managed-deny", "managed-allow"])
async def test_native_preparation_settings_and_policy(native_inputs, scenario):
    # The grid catches settings precedence and managed policy across the real builder.
    inputs, managed = native_inputs
    if scenario == "project":
        project = inputs["cwd"] / ".codex"
        project.mkdir()
        (project / "config.toml").write_text('sandbox_mode="read-only"\n')
    if scenario.startswith("managed-"):
        managed.write_text(
            'sandbox_mode="workspace-write"\n'
            if scenario == "managed-deny"
            else 'sandbox_mode="danger-full-access"\n'
        )
    original = (inputs["source_home"] / "config.toml").read_bytes()
    policy_bytes = managed.read_bytes() if managed.exists() else None
    async with httpx.AsyncClient() as policy_client:
        if scenario == "managed-deny":
            server = None
            try:
                with pytest.raises(
                    ValueError, match="Managed Codex policy forbids danger-full-access"
                ):
                    server = _build_sandboxed_codex_native_server(
                        **inputs, tool_executor=_fixture_tool, policy_client=policy_client
                    )
            finally:
                if server is not None:
                    await server.close()
            assert not inputs["bridge_dir"].exists()
        else:
            server = _build_sandboxed_codex_native_server(
                **inputs, tool_executor=_fixture_tool, policy_client=policy_client
            )
            try:
                config = tomllib.loads((server.codex_home / "config.toml").read_text())
                assert config["sandbox_mode"] == "danger-full-access"
                assert config["default_permissions"] == ":danger-full-access"
                assert config["model_reasoning_effort"] == "medium"
                assert not (server.codex_home / "auth.json").exists()
                assert "ambient-secret" not in json.dumps(server.env)
                assert 'sandbox_mode="danger-full-access"' in server.config_overrides
                assert 'default_permissions=":danger-full-access"' in server.terminal_argv
                assert server.codex_path != inputs["codex_path"]
            finally:
                await server.close()
    assert (inputs["source_home"] / "config.toml").read_bytes() == original
    if policy_bytes is not None:
        assert managed.read_bytes() == policy_bytes


@pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("bwrap") is None, reason="requires Linux bubblewrap"
)
@pytest.mark.parametrize("alias", [False, True])
async def test_native_app_server_and_respawn_keep_parent_inputs_readonly(native_inputs, alias):
    # A real external CLI exercises startup, trust respawn, hooks, MCP and descendants.
    inputs, _ = native_inputs
    script = """
import asyncio, errno, json, os, pathlib, shlex, subprocess, sys, tomllib
from websockets.asyncio.server import unix_serve
if "--bundled" in sys.argv:
    print(json.dumps({"models":[{"slug":"fixture-model"}]}))
    sys.exit(0)
home = pathlib.Path(os.environ["CODEX_HOME"])
config = tomllib.loads((home / "config.toml").read_text())
assert config["sandbox_mode"] == "danger-full-access"
assert config["default_permissions"] == ":danger-full-access"
assert "ambient-secret" not in json.dumps(dict(os.environ))
assert not pathlib.Path(SOURCE).exists()
try: (pathlib.Path(SOURCE).parent / "model-token").read_text()
except OSError: pass
else: raise AssertionError("parent-only model token is readable")
for name in ("config.toml", "hooks.json"):
    try:
        with (home / name).open("a") as stream: stream.write("tampered")
    except OSError as error: assert error.errno in (errno.EROFS, errno.EACCES, errno.EPERM)
    else: raise AssertionError("trusted input is writable")
subprocess.run(["/bin/sh", "-c", "test ! -e " + shlex.quote(SOURCE)], check=True)
if "--remote" in sys.argv:
    print("contained-tui")
    sys.exit(0)
socket = sys.argv[sys.argv.index("--listen") + 1].removeprefix("unix://")
count = pathlib.Path(os.environ["HOME"]) / "starts"
count.write_text(count.read_text() + "x" if count.exists() else "x")
if ALIAS:
    requested = pathlib.Path(socket)
    socket = f"/tmp/codex-daemon-{os.getuid()}/control-{len(count.read_text())}.sock"
    requested.symlink_to(socket)
async def handle(ws):
    async for raw in ws:
        message = json.loads(raw)
        if "id" not in message: continue
        method = message["method"]
        if method == "hooks/list":
            state = config.get("hooks", {}).get("state", {}).get("fixture", {})
            trusted = state.get("trusted_hash") == "fixture-hash"
            result = {"data":[{"cwd":os.getcwd(), "hooks":[{
                "key":"fixture", "currentHash":"fixture-hash",
                "trustStatus":"trusted" if trusted else "untrusted",
                "command":"omnigent.harnesses.codex_native.hook evaluate-policy"
            }]}]}
        elif method == "fixture/probe":
            from omnigent.harnesses.claude_native.bridge import _call_relay_tool
            result = _call_relay_tool(pathlib.Path(BRIDGE), "fixture_echo", {})
            payload = {"hook_event_name":"PreToolUse", "tool_name":"Bash",
                       "tool_input":{"command":"echo probe"}}
            hook = subprocess.run([sys.executable, "-I", "-m",
                "omnigent.harnesses.codex_native.hook", "evaluate-policy",
                "--bridge-dir", BRIDGE], input=json.dumps(payload),
                capture_output=True, text=True, timeout=20)
            assert hook.returncode == 0, hook.stderr
            assert "deny" in hook.stdout, hook.stdout
        else: result = {}
        await ws.send(json.dumps({"id":message["id"], "result":result}))
async def main():
    if ALIAS: await asyncio.sleep(0.2)
    async with unix_serve(handle, socket): await asyncio.Future()
asyncio.run(main())
"""
    executable = Path(inputs["codex_path"])
    script = script.replace("ALIAS", repr(alias))
    script = script.replace("SOURCE", repr(str(inputs["source_home"]))).replace(
        "BRIDGE", repr(str(readonly_bridge_dir(inputs["bridge_dir"])))
    )
    executable.write_text(f"#!{sys.executable}\n" + script)

    def policy_response(request):
        assert "/native-session/policies/evaluate" in request.url.path
        return httpx.Response(200, json={"result": "POLICY_ACTION_DENY", "reason": "fixture deny"})

    async with httpx.AsyncClient(
        base_url="https://policy.example.test", transport=httpx.MockTransport(policy_response)
    ) as policy_client:
        server = _build_sandboxed_codex_native_server(
            **inputs, tool_executor=_fixture_tool, policy_client=policy_client
        )
        try:
            if alias:
                stale = server._daemon_dir / "stale.sock"
                stale.symlink_to(inputs["source_home"] / "host.sock")
                server.socket_path.symlink_to(f"/tmp/codex-daemon-{os.getuid()}/stale.sock")
            await server.start()
            assert not server.socket_path.is_symlink()
            assert server.socket_path.is_socket()
            if alias:
                assert server.socket_path.name.startswith("control-")
                assert f"unix://{server.socket_path}" in server.terminal_argv
            assert (server._runtime / "starts").read_text() == "xx"
            client = await server._wait_until_ready()
            try:
                response = await client.request("fixture/probe", {})
                assert "fixture-value" in json.dumps(response)
            finally:
                await client.close()
            result = await asyncio.to_thread(
                subprocess.run,
                server.terminal_argv,
                env=server.env,
                cwd=server.cwd,
                capture_output=True,
                text=True,
                timeout=20,
            )
            assert result.returncode == 0, result.stderr
            assert "contained-tui" in result.stdout
        finally:
            await server.close()
        assert server._worker is None
        assert server._relay is None
        assert server._check_socket not in _contained_socket_checks.values()


@pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("bwrap") is None or shutil.which("codex") is None,
    reason="requires Linux bubblewrap and an installed Codex CLI",
)
async def test_installed_codex_initializes_with_readonly_config(native_inputs):
    # The third-party CLI may require runtime paths a protocol fake does not touch.
    inputs, _ = native_inputs
    inputs["codex_path"] = shutil.which("codex")
    async with httpx.AsyncClient() as policy_client:
        server = _build_sandboxed_codex_native_server(
            **inputs, tool_executor=_fixture_tool, policy_client=policy_client
        )
        try:
            await server.start()
            assert not server.socket_path.is_symlink()
            assert server.socket_path.is_socket()
            assert server.socket_path.is_relative_to(server._daemon_dir)
            client = await server._wait_until_ready()
            try:
                listed = await client.request("hooks/list", {"cwds": [str(server.cwd)]})
                assert "trusted" in json.dumps(listed)
            finally:
                await client.close()
        finally:
            await server.close()


@pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("bwrap") is None,
    reason="requires Linux peer credentials and bubblewrap",
)
@pytest.mark.parametrize("attack", ["substitution", "final-symlink", "pid", "uid"])
async def test_control_socket_rejects_substitution_and_wrong_peer(
    native_inputs, monkeypatch, attack
):
    # Real UNIX sockets and subprocess credentials guard the host connection boundary.
    inputs, _ = native_inputs
    async with httpx.AsyncClient() as policy_client:
        server = _build_sandboxed_codex_native_server(
            **inputs, tool_executor=_fixture_tool, policy_client=policy_client
        )
        path = server.socket_path
        owner = await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            "import socket,sys,time; s=socket.socket(socket.AF_UNIX); "
            "s.bind(sys.argv[1]); s.listen(); print('ready',flush=True); time.sleep(30)",
            str(path),
            stdout=asyncio.subprocess.PIPE,
        )
        try:
            assert owner.stdout is not None
            assert await owner.stdout.readline() == b"ready\n"
            server.proc = owner
            info = path.lstat()
            server._socket_inode = (info.st_dev, info.st_ino)
            with socket.socket(socket.AF_UNIX) as connection:
                connection.connect(str(path))
                server._check_socket(connection)
                if attack in {"substitution", "final-symlink"}:
                    moved = path.with_suffix(".original")
                    path.rename(moved)
                    if attack == "final-symlink":
                        path.symlink_to(moved)
                    else:
                        with socket.socket(socket.AF_UNIX) as replacement:
                            replacement.bind(str(path))
                    with pytest.raises(ValueError, match="socket was substituted"):
                        server._check_socket(connection)
                else:
                    original = socket.socket.getsockopt

                    def credentials(sock, level, option, *args):
                        result = original(sock, level, option, *args)
                        if (level, option) == (socket.SOL_SOCKET, socket.SO_PEERCRED):
                            pid, uid, gid = struct.unpack("3i", result)
                            return struct.pack(
                                "3i",
                                os.getpid() if attack == "pid" else pid,
                                uid + 1 if attack == "uid" else uid,
                                gid,
                            )
                        return result

                    monkeypatch.setattr(socket.socket, "getsockopt", credentials)
                    server._peer = None
                    with pytest.raises(ValueError, match=r"socket.*peer"):
                        server._check_socket(connection)
        finally:
            owner.terminate()
            await owner.wait()
            server.proc = None
            await server.close()
