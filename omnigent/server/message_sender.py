"""Resolve model-only sender context without changing stored messages or authority."""

from __future__ import annotations

from typing import Any

from omnigent.harness_aliases import canonicalize_harness
from omnigent.harness_plugins import harness_capabilities
from omnigent.inner.native_attachments import framework_text_notice_block, is_harness_command
from omnigent.runtime.prompt import names_sender, sender_context_enabled, sender_notice

# Harnesses whose executors read framework notices: OpenAI Agents as system
# context, the Claude SDK and Claude Code through their prompt-hook context.
# Others would drop the block or reject it, so they get the message as typed.
_NOTICE_HARNESSES = frozenset({"openai-agents", "claude-sdk", "claude-native"})


def _notice_harness(harness: str | None) -> str | None:
    """The harness name in the spelling the sets here use, e.g. ``claude_sdk`` → ``claude-sdk``."""
    canonical = canonicalize_harness(harness)
    return canonical.replace("_", "-") if canonical else None


def claude_native_content_with_sender(
    content: list[dict[str, Any]], sender: str | None
) -> list[dict[str, Any]]:
    """Add the sender beside a Claude Code message; its typed text stays as sent.

    Commands the terminal runs itself get no context, so a notice can't linger
    for the next prompt typed directly in the terminal.
    """
    return runner_message_content(content, sender, "claude-native")


def _with_notice(
    content: list[dict[str, Any]], notice: str, harness: str | None
) -> list[dict[str, Any]]:
    """Add *notice* beside the message as a framework block, which clients can never author.

    Harness commands get the message exactly as typed.
    """
    harness = _notice_harness(harness)
    if is_harness_command(content, harness):
        return content
    return [*content, framework_text_notice_block(notice)]


def runner_message_content(
    content: list[dict[str, Any]], sender: str | None, harness: str | None
) -> list[dict[str, Any]]:
    """Name the sender beside the message for the harness that runs it."""
    if _notice_harness(harness) not in _NOTICE_HARNESSES or not names_sender(content, sender):
        return content
    return _with_notice(content, sender_notice(sender), harness)


def runner_delivery_content(
    content: list[dict[str, Any]], delivery: object, harness: str | None
) -> list[dict[str, Any]]:
    """Add a saved delivery's notice beside its message; without one, the message goes as sent."""
    from omnigent.factory.connection_deliveries import ConnectionDelivery

    found = ConnectionDelivery.from_saved(delivery)
    capabilities = harness_capabilities().get(_notice_harness(harness) or "")
    if found is None or capabilities is None or not capabilities.connection_delivery_notices:
        return content
    return _with_notice(content, found.notice(), harness)


async def session_sender_context(app: Any, conversation: Any) -> bool:
    """Resolve the project boundary once for a send or history page."""
    return await sender_context_enabled(getattr(app.state, "factory", None), conversation)
