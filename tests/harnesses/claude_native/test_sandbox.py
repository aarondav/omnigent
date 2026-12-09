"""Native preparation must expose only sanitized config and session-scoped sockets."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

from omnigent.harnesses.claude_native.sandbox import prepare_native_claude_sandbox
from omnigent.inner.claude_model_access import ClaudeModelAccess
from omnigent.inner.sandbox import SandboxPolicy, create_exec_launcher
from omnigent.inner.terminal import TerminalInstance


@pytest.mark.skipif(sys.platform != "linux", reason="native containment is Linux-only")
@pytest.mark.parametrize("resume", [False, True])
def test_private_native_preparation_sanitizes_every_settings_copy(
    tmp_path: Path, resume: bool
) -> None:
    """A baseline settings copy or a directory-wide socket grant would leak parent authority."""
    from omnigent.harnesses.claude_native import bridge as bridge_api
    from omnigent.harnesses.claude_native import forwarder
    from omnigent.harnesses.claude_native.bridge import prepare_bridge_dir

    bridge = prepare_bridge_dir(f"sandbox-settings-{uuid.uuid4().hex}", workspace=tmp_path)
    private = tmp_path / "terminal"
    private.mkdir(mode=0o700)
    parent_relay = tmp_path / "parent-relay"
    parent_relay.mkdir(mode=0o700)
    relay_socket = parent_relay / "relay.sock"
    baseline = bridge / "claude-settings.json"
    composed = private / "claude-caller-settings.json"
    payload = {
        "apiKeyHelper": "printf parent-only-key",
        "env": {"SECRET": "parent-only-env"},
        "language": "English",
    }
    for path in (baseline, composed):
        path.write_text(json.dumps(payload))
    permission = bridge / "permission_hook.json"
    permission.write_text('{"headers":{"Authorization":"Bearer parent-only-hook"}}')
    (bridge / "tool_relay.json").write_text(json.dumps({"socket": str(relay_socket)}))
    args = [
        "-u",
        "ANTHROPIC_AUTH_TOKEN",
        "claude",
        "--settings",
        str(baseline),
        "--settings",
        str(composed),
        "--mcp-config",
        "{}",
    ]
    if resume:
        args.extend(["--resume", "old-session"])
    instance = TerminalInstance(
        name="claude",
        session_key="main",
        command="env",
        args=args,
        private_dir=private,
        socket_path=private / "tmux.sock",
        sandbox_policy=SandboxPolicy("linux_bwrap", True, [], [tmp_path], [], False),
        model_access=ClaudeModelAccess(
            "https://model.test", "x-api-key", lambda: "parent-only-key"
        ),
    )
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(relay_socket))
        if resume:
            with pytest.raises(ValueError, match="fresh native session"):
                prepare_native_claude_sandbox(instance, bridge)
            assert instance.command == "env"
            assert instance.relay_socket_dir is None
            shutil.rmtree(bridge)
            return
        try:
            prepare_native_claude_sandbox(instance, bridge)
            assert instance.command == "claude"
            assert "-u" not in instance.args
            assert instance.args[-2:] == ["--setting-sources", ""]
            for path in (baseline, composed):
                assert json.loads(path.read_text()) == {"language": "English"}
            policy = instance.sandbox_policy
            assert policy is not None
            assert relay_socket in policy.read_roots
            assert parent_relay not in policy.read_roots
            assert not permission.exists()
            assert instance.parent_config_dir is not None
            assert instance.parent_config_dir in policy.credential_source_paths
            assert instance.relay_socket_dir != parent_relay
            assert instance.relay_socket_dir in policy.write_roots
            mcp = json.loads(instance.args[instance.args.index("--mcp-config") + 1])
            assert str(instance.relay_socket_dir) in json.dumps(mcp)
            session_id = bridge_api.read_active_session_id(bridge)
            bridge_id = bridge_api.read_bridge_id(bridge)
            bridge_api.write_tmux_target(
                bridge, socket_path=private / "tmux.sock", tmux_target="main"
            )
            forwarder._write_subagent_forward_state(
                bridge,
                forwarder.SubagentForwardState(
                    subagents={"agent": forwarder.SubagentEntry("agent", "real-child")}
                ),
            )
            for filename, forged in {
                "bridge.json": {"active_session_id": "other-session", "bridge_id": "other-bridge"},
                "tmux.json": {"socket_path": "/other/socket", "tmux_target": "other"},
                "state.json": {"claude_session_id": "other-native"},
                "subagent_forwarder.json": {
                    "subagents": {"agent": {"child_conversation_id": "other-child"}}
                },
            }.items():
                (bridge / filename).write_text(json.dumps(forged))
            assert bridge_api.read_active_session_id(bridge) == session_id
            assert bridge_api.read_bridge_id(bridge) == bridge_id
            assert bridge_api.read_tmux_target(bridge) == {
                "socket_path": str(private / "tmux.sock"),
                "tmux_target": "main",
            }
            assert bridge_api.read_claude_session_id(bridge) is None
            assert (
                forwarder._read_subagent_forward_state(bridge)
                .subagents["agent"]
                .child_conversation_id
                == "real-child"
            )
            bridge_api.write_active_session_id(bridge, "after-clear")
            assert bridge_api.read_active_session_id(bridge) == "after-clear"
            assert (
                json.loads((bridge / "bridge.json").read_text())["active_session_id"]
                == "after-clear"
            )
            assert json.loads((instance.parent_config_dir / "bridge.json").read_text())[
                "workspace"
            ] == str(tmp_path)
            assert "_parent_notification_socket_dir" not in (bridge / "bridge.json").read_text()
        finally:
            if instance.relay_socket_dir is not None:
                shutil.rmtree(instance.relay_socket_dir)
            if instance.parent_config_dir is not None:
                shutil.rmtree(instance.parent_config_dir)
            shutil.rmtree(bridge)


@pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("bwrap") is None, reason="requires Linux bubblewrap"
)
async def test_contained_native_relay_hides_sibling_files_and_parent_hook_credentials(
    tmp_path: Path,
) -> None:
    """A real mount namespace must expose the authenticated socket, not its parent directory."""
    from omnigent.harnesses.claude_native.bridge import (
        build_mcp_config,
        prepare_bridge_dir,
        start_tool_relay,
    )

    prerequisite = subprocess.run(
        ["bwrap", "--ro-bind", "/", "/", "--unshare-user", "--unshare-net", "true"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    if prerequisite.returncode:
        pytest.skip(f"bubblewrap namespaces unavailable: {prerequisite.stderr.strip()}")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    bridge = prepare_bridge_dir(f"sandbox-probe-{uuid.uuid4().hex}", workspace=workspace)
    private = tmp_path / "terminal"
    private.mkdir(mode=0o700)
    settings = bridge / "claude-settings.json"
    settings.write_text('{"apiKeyHelper":"printf parent-only-key"}')
    permission = bridge / "permission_hook.json"
    permission.write_text('{"headers":{"Authorization":"Bearer parent-only-hook"}}')

    async def fixture_tool(name, arguments):
        return "fixture"

    relay = start_tool_relay(
        bridge_dir=bridge,
        tools=[{"name": "fixture_echo", "parameters": {"type": "object"}}],
        tool_executor=fixture_tool,
        loop=asyncio.get_running_loop(),
        sandboxed=True,
    )
    relay_info = json.loads((bridge / "tool_relay.json").read_text())
    socket_path = Path(relay_info["socket"])
    neighbor = socket_path.parent / "parent-only-file"
    neighbor.write_text("not granted")
    instance = TerminalInstance(
        name="claude",
        session_key="main",
        command="claude",
        args=["--settings", str(settings)],
        private_dir=private,
        socket_path=private / "tmux.sock",
        sandbox_policy=SandboxPolicy("linux_bwrap", True, [], [workspace], [], False),
        model_access=ClaudeModelAccess(
            "https://model.test", "x-api-key", lambda: "parent-only-key"
        ),
    )
    launcher = None
    try:
        prepare_native_claude_sandbox(instance, bridge)
        mcp_config = build_mcp_config(bridge, socket_dir=instance.relay_socket_dir)
        mcp_entry = mcp_config["mcpServers"]["omnigent"]
        launcher = create_exec_launcher(
            sys.executable, instance.sandbox_policy, cwd=str(workspace)
        )
        probe = (
            "import json,os,pathlib,subprocess,sys; "
            "from urllib.request import Request; from urllib.error import HTTPError\n"
            "from omnigent.native.relay_transport import open_relay_request\n"
            f"assert not pathlib.Path({str(neighbor)!r}).exists()\n"
            f"assert not pathlib.Path({str(permission)!r}).exists()\n"
            f"assert not pathlib.Path({str(instance.parent_config_dir)!r}).exists()\n"
            f"settings = json.loads(pathlib.Path({str(settings)!r}).read_text())\n"
            "assert 'apiKeyHelper' not in settings\n"
            f"relay = json.loads(pathlib.Path({str(bridge / 'tool_relay.json')!r}).read_text())\n"
            "request = Request(relay['url']+'/tool', data=b'{}')\n"
            "try:\n"
            "    with open_relay_request(relay, request, timeout=5):\n"
            "        raise AssertionError('unauthenticated relay request was accepted')\n"
            "except HTTPError as error:\n"
            "    assert error.code == 401\n"
            "request.add_header('Authorization', 'Bearer '+relay['token'])\n"
            "with open_relay_request(relay, request, timeout=5) as response:\n"
            "    assert response.status == 200\n"
            f"entry = {mcp_entry!r}\n"
            "command = [entry['command'], *entry['args']]\n"
            "process = subprocess.Popen(command, stdin=subprocess.PIPE,\n"
            "    stdout=subprocess.PIPE, text=True, env={**os.environ, **entry['env']})\n"
            "def exchange(identifier, method, params):\n"
            "    message = {'jsonrpc':'2.0','id':identifier,'method':method,'params':params}\n"
            "    process.stdin.write(json.dumps(message)+'\\n'); process.stdin.flush()\n"
            "    return json.loads(process.stdout.readline())\n"
            "try:\n"
            "    init = {'protocolVersion':'2024-11-05','capabilities':{},\n"
            "        'clientInfo':{'name':'fixture','version':'1'}}\n"
            "    assert 'result' in exchange(1, 'initialize', init)\n"
            "    tools = exchange(2, 'tools/list', {})['result']['tools']\n"
            "    assert tools[0]['name'] == 'fixture_echo'\n"
            "    call = {'name':'fixture_echo','arguments':{}}\n"
            "    assert 'fixture' in json.dumps(exchange(3, 'tools/call', call))\n"
            "finally:\n"
            "    process.terminate(); process.wait(timeout=5)\n"
            "print('CONTAINED_RELAY_OK')\n"
        )
        result = await asyncio.to_thread(
            subprocess.run,
            [launcher, "-I", "-c", probe],
            env={
                "PATH": os.environ["PATH"],
                "OMNIGENT_HARNESS_TMP_PARENT": str(instance.relay_socket_dir),
            },
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert result.stdout.strip() == "CONTAINED_RELAY_OK"
    finally:
        relay.close()
        if launcher is not None:
            Path(launcher).unlink(missing_ok=True)
        if instance.relay_socket_dir is not None:
            shutil.rmtree(instance.relay_socket_dir)
        if instance.parent_config_dir is not None:
            shutil.rmtree(instance.parent_config_dir)
        shutil.rmtree(bridge)
