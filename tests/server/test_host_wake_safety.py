"""Guard shared hosts against unsafe background resumes, duplicate wakes and routing changes."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any, ClassVar

import pytest
from sqlalchemy import update

from omnigent.db.db_models import SqlHost
from omnigent.db.utils import get_or_create_engine, now_epoch
from omnigent.server import feature_flags
from omnigent.server.feature_flags import Feature, FeatureFlags, serve_feature_flags
from omnigent.server.managed_hosts import (
    REQUESTED_HOST_ID_LABEL_KEY,
    ManagedHostLaunch,
    ManagedLaunchTracker,
    ManagedSandboxConfig,
    ManagedSandboxDeployment,
    launch_managed_host,
    resume_managed_host,
)
from omnigent.server.routes._sessions.orchestration import (
    _maybe_wake_stale_resumable_managed_sandbox,
)
from omnigent.stores.conversation_store.sqlalchemy_store import SqlAlchemyConversationStore
from omnigent.stores.host_store import HOST_LIVENESS_TTL_S, HostStore
from tests.server.helpers import FakeSandboxLauncher, HostStartInvocation


class _WakeProvider(FakeSandboxLauncher):
    """Model provider state and host registration without provisioning external resources."""

    provider: ClassVar[str] = "example"

    def __init__(self, hosts: HostStore, running: bool | Exception | None) -> None:
        def connect(start: HostStartInvocation) -> None:
            hosts.upsert_on_connect(
                host_id=start.host_id,
                name=start.host_name,
                user_id="owner@example.com",
                managed_token=start.token,
            )

        super().__init__(can_resume=True, on_host_start=connect)
        self.running = running
        self.keyed = False
        self.resume_entered = threading.Event()
        self.resume_gate: threading.Event | None = None

    @property
    def start_count(self) -> int:
        return len(self.host_starts)

    def is_running(self, sandbox_id: str) -> bool | None:
        if isinstance(self.running, Exception):
            raise self.running
        return self.running

    def resume(self, sandbox_id: str) -> None:
        self.resume_entered.set()
        if self.resume_gate is not None:
            assert self.resume_gate.wait(10), "provider resume was never released"
        super().resume(sandbox_id)

    def start_host(
        self, sandbox_id: str, *, host_config: dict[str, object] | None = None, **kwargs: Any
    ) -> str:
        settings = (host_config or {}).get("host", {})
        assert isinstance(settings, dict)
        self.keyed = settings.get("slice_key_enabled", False)
        return super().start_host(sandbox_id, host_config=host_config, **kwargs)


@pytest.fixture
def resume_features() -> Iterator[None]:
    previous = feature_flags._serving_feature_flags
    flags = FeatureFlags(enabled_features=frozenset({Feature.MANAGED_RESUME_SINGLE_FLIGHT}))
    serve_feature_flags(lambda: flags)
    try:
        yield
    finally:
        feature_flags._serving_feature_flags = previous


async def _launch(
    db_uri: str, *, running: bool | Exception | None, keyed: bool = False
) -> tuple[HostStore, _WakeProvider, ManagedSandboxDeployment, ManagedHostLaunch]:
    hosts = HostStore(db_uri)
    provider = _WakeProvider(hosts, running)
    deployment = ManagedSandboxDeployment.single(
        ManagedSandboxConfig(
            server_url="https://server.example.com",
            launcher_factory=lambda: provider,
            token_ttl_s=3600,
            provider=provider.provider,
        )
    )
    launch = await launch_managed_host(
        config=deployment,
        owner="owner@example.com",
        host_store=hosts,
        host_id="a" * 32 if keyed else None,
    )
    assert hosts.is_online(launch.host_id)
    return hosts, provider, deployment, launch


def _age_heartbeat(db_uri: str, host_id: str) -> None:
    with get_or_create_engine(db_uri).begin() as connection:
        connection.execute(
            update(SqlHost)
            .where(SqlHost.host_id == host_id)
            .values(updated_at=now_epoch() - HOST_LIVENESS_TTL_S - 1)
        )


@pytest.mark.usefixtures("resume_features")
async def test_requestless_wake_preserves_a_running_host_with_a_stale_heartbeat(
    db_uri: str,
) -> None:
    hosts, provider, deployment, launch = await _launch(db_uri, running=True)
    original = provider.host_starts[0].token
    _age_heartbeat(db_uri, launch.host_id)
    assert not hosts.is_online(launch.host_id)
    conversations = SqlAlchemyConversationStore(db_uri)
    conv = conversations.create_conversation(
        agent_id=None, host_id=launch.host_id, workspace=launch.workspace
    )
    state = SimpleNamespace(
        host_store=hosts, sandbox_config=deployment, managed_launches=ManagedLaunchTracker()
    )

    await _maybe_wake_stale_resumable_managed_sandbox(
        session_id=conv.id, conv=conv, app_state=state, conversation_store=conversations
    )

    credential_survived = hosts.resolve_launch_token(launch.host_id, original) is not None
    assert (provider.start_count, credential_survived) == (1, True), (
        "background wake restarted a running host and replaced its credential"
    )


@pytest.mark.parametrize(
    "running",
    [None, RuntimeError("provider status unavailable")],
    ids=["no-status-hook", "status-error"],
)
@pytest.mark.usefixtures("resume_features")
async def test_requestless_resume_preserves_a_live_host_when_provider_status_is_unknown(
    db_uri: str, running: Exception | None
) -> None:
    hosts, provider, deployment, launch = await _launch(db_uri, running=running)
    original = provider.host_starts[0].token

    await resume_managed_host(launch.host_id, hosts, deployment, force=True, skip_if_running=True)

    credential_survived = hosts.resolve_launch_token(launch.host_id, original) is not None
    assert (provider.start_count, credential_survived) == (1, True), (
        "unknown provider status restarted a live host and replaced its credential"
    )


@pytest.mark.parametrize(
    ("running", "skip_if_running"),
    [(False, True), (True, False)],
    ids=["confirmed-stop", "explicit-recovery"],
)
@pytest.mark.usefixtures("resume_features")
async def test_confirmed_stop_or_explicit_recovery_still_starts_the_host(
    db_uri: str, running: bool, skip_if_running: bool
) -> None:
    hosts, provider, deployment, launch = await _launch(db_uri, running=running)
    original = provider.host_starts[0].token

    await resume_managed_host(
        launch.host_id, hosts, deployment, force=True, skip_if_running=skip_if_running
    )

    assert provider.start_count == 2
    assert hosts.resolve_launch_token(launch.host_id, original) is None
    assert hosts.is_online(launch.host_id)


@pytest.mark.parametrize("single_flight", [False, True], ids=["default", "lease-enabled"])
async def test_overlapping_sessions_resume_their_shared_host_once(
    db_uri: str, single_flight: bool, resume_features: None
) -> None:
    if not single_flight:
        serve_feature_flags(lambda: FeatureFlags())
    # Provider status can lag a successful resume; registration proves this wake succeeded.
    hosts, provider, deployment, launch = await _launch(db_uri, running=False)
    _age_heartbeat(db_uri, launch.host_id)
    conversations = SqlAlchemyConversationStore(db_uri)
    siblings = [
        conversations.create_conversation(
            agent_id=None, host_id=launch.host_id, workspace=launch.workspace
        )
        for _ in range(2)
    ]
    provider.resume_gate = threading.Event()
    first = asyncio.create_task(
        resume_managed_host(
            launch.host_id,
            hosts,
            deployment,
            session_id=siblings[0].id,
            force=True,
            skip_if_running=True,
        )
    )
    second: asyncio.Task[None] | None = None
    try:
        assert await asyncio.to_thread(provider.resume_entered.wait, 10)
        second = asyncio.create_task(
            resume_managed_host(
                launch.host_id,
                hosts,
                deployment,
                session_id=siblings[1].id,
                force=True,
                skip_if_running=True,
            )
        )
        await asyncio.sleep(0)
    finally:
        provider.resume_gate.set()
        await asyncio.gather(first, *([second] if second is not None else []))

    assert (len(provider.resumed), provider.start_count) == (1, 2), (
        "queued sibling resumed and restarted the same host again"
    )
    assert hosts.is_online(launch.host_id)


@pytest.mark.parametrize("keyed", [False, True], ids=["default-route", "host-route"])
@pytest.mark.usefixtures("resume_features")
async def test_wake_keeps_the_hosts_launch_route_despite_sibling_labels(
    db_uri: str, keyed: bool
) -> None:
    hosts, provider, deployment, launch = await _launch(db_uri, running=False, keyed=keyed)
    assert provider.keyed is keyed
    _age_heartbeat(db_uri, launch.host_id)
    conversations = SqlAlchemyConversationStore(db_uri)
    creator = conversations.create_conversation(
        agent_id=None,
        host_id=launch.host_id,
        workspace=launch.workspace,
        labels={REQUESTED_HOST_ID_LABEL_KEY: launch.host_id} if keyed else {},
    )
    sibling = conversations.create_conversation(
        agent_id=None,
        host_id=launch.host_id,
        workspace=launch.workspace,
        labels={} if keyed else {REQUESTED_HOST_ID_LABEL_KEY: launch.host_id},
    )
    state = SimpleNamespace(
        host_store=hosts, sandbox_config=deployment, managed_launches=ManagedLaunchTracker()
    )

    await _maybe_wake_stale_resumable_managed_sandbox(
        session_id=sibling.id, conv=sibling, app_state=state, conversation_store=conversations
    )

    assert len(provider.resumed) == 1
    assert provider.start_count == 2
    assert provider.keyed is keyed, "sibling labels changed the host's routing mode"
    creator_after = conversations.get_conversation(creator.id)
    assert creator_after is not None and creator_after.host_id == launch.host_id
