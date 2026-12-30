"""Hidden context for a session with waiting messages."""

from collections.abc import Collection, Mapping, Sequence
from typing import Any

from omnigent.entities import ConversationItem
from omnigent.harness_aliases import canonicalize_harness
from omnigent.harness_plugins import harness_capabilities
from omnigent.inner.native_attachments import framework_text_notice_block, is_harness_command
from omnigent.runtime.queue_limits import (
    AGENT_CAP,
    PEOPLE_CAP,
    PERSON_CAP,
    WaitingInput,
    WaitingInputs,
    input_class_from_model,
)

_CAP_LINES = {
    PERSON_CAP: f"One person's queue reached its limit ({PERSON_CAP} of {PERSON_CAP}).",
    PEOPLE_CAP: f"People's messages reached the session limit ({PEOPLE_CAP} of {PEOPLE_CAP}).",
    AGENT_CAP: f"Messages from other agents reached their limit ({AGENT_CAP} of {AGENT_CAP}).",
}


def supports_queue_notice(harness: str | None) -> bool:
    capabilities = harness_capabilities().get(canonicalize_harness(harness) or "")
    return capabilities is not None and capabilities.queue_backlog_notice


def wait_text(seconds: float) -> str:
    """Show seconds under a minute, then whole minutes."""
    whole = max(0, int(seconds))
    return f"{whole} s" if whole < 60 else f"{whole // 60} min"


def queue_snapshot(
    saved: Sequence[ConversationItem],
    native: Sequence[WaitingInput],
    delivering: str | None,
) -> dict[str, Any]:
    """Send only identifiers and times. The delivered input still occupies a cap slot."""
    counts = WaitingInputs()
    waiting: dict[str, float] = {}
    for item in saved:
        if item.status != "failed":
            counts.add(input_class_from_model(item.data), item.created_by)
            counts.stable_ids.add(item.id)
            if item.status == "in_progress":
                waiting[item.id] = item.created_at
    for entry in native:
        identity = entry.stable_id or entry.pending_id
        if identity and identity not in counts.stable_ids:
            counts.stable_ids.add(identity)
            counts.add(entry.sender_class, entry.created_by)
            if entry.input_enqueued_at_ms is not None:
                waiting[identity] = entry.input_enqueued_at_ms / 1000
    cap = None
    if counts.people >= PEOPLE_CAP:
        cap = PEOPLE_CAP
    elif max(counts.by_sender.values(), default=0) >= PERSON_CAP:
        cap = PERSON_CAP
    elif counts.agents >= AGENT_CAP:
        cap = AGENT_CAP
    created_at = waiting.pop(delivering, None) if delivering else None
    return {"id": delivering, "created_at": created_at, "waiting": waiting, "cap": cap}


def queue_note(
    waiting: Mapping[str, float],
    *,
    delivering: Collection[str],
    cap: int | None,
    now: float,
) -> str | None:
    """Describe only the inputs left after this handoff."""
    remaining = [created for key, created in waiting.items() if key not in delivering]
    if not remaining:
        return None
    age = wait_text(now - min(remaining))
    lines = [f"Queue: {len(remaining)} waiting at delivery, the oldest for {age}."]
    if cap in _CAP_LINES:
        lines.append(_CAP_LINES[cap])
    lines.extend(
        (
            "Group related replies. Acknowledge delays once. Delegate only when allowed.",
            "Defer optional checks and avoid extra messages. Never discard waiting work.",
        )
    )
    return "\n".join(lines)


def queue_content(harness: str | None, content: Any, note: str) -> Any:
    """Attach the notice to a copy of the latest prompt, never to runner history."""
    if isinstance(content, str):
        content = [{"type": "input_text", "text": content}]
    if not isinstance(content, list) or not content:
        return content
    last = content[-1]
    if last.get("role") == "user":
        blocks = queue_content(harness, last["content"], note)
        return [*content[:-1], {**last, "content": blocks}]
    if "role" in last or is_harness_command(content, canonicalize_harness(harness)):
        return content
    return [*content, {**framework_text_notice_block(note), "queue_backlog": True}]
