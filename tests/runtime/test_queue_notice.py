"""Queue context at handoff."""

import time

import pytest

from omnigent.entities import ConversationItem, MessageData
from omnigent.inner.native_attachments import framework_notices
from omnigent.runner.app_support import _TurnMessage
from omnigent.runtime.queue_limits import WaitingInput
from omnigent.runtime.queue_notice import queue_note, queue_snapshot
from omnigent.stores.conversation_store import PENDING_INPUT_RESPONSE_ID


@pytest.mark.parametrize(
    "sender,total,age,line",
    [
        ("person", 19, -1, "0 s."),
        ("person", 20, 59.9, "59 s.\nOne person's queue reached its limit (20 of 20)."),
        ("person", 100, 60, "1 min.\nPeople's messages reached the session limit (100 of 100)."),
        ("agent", 50, 149, "2 min.\nMessages from other agents reached their limit (50 of 50)."),
    ],
)
def test_queue_snapshot_counts_receipts_only_toward_caps(sender, total, age, line):
    saved = [
        ConversationItem(
            id=identity,
            status=status,
            response_id=PENDING_INPUT_RESPONSE_ID,
            created_at=created,
            created_by="sender",
            type="message",
            data=MessageData(
                role="user",
                content=[],
                user_authored=True,
                origin="session_message" if sender == "agent" else None,
            ),
        )
        for identity, status, created in [
            ("receipt", "incomplete", 1),
            ("current", "in_progress", 2),
            ("next", "in_progress", 201),
            ("done", "completed", 0),
            ("failed", "failed", 0),
        ]
    ]
    native = [
        WaitingInput(sender, "sender", identity, input_enqueued_at_ms=1000)
        for identity in ("receipt", "next")
    ]
    native.extend(
        WaitingInput(
            sender,
            "sender" if total < 100 else str(index),
            None,
            f"pending-{index}",
            int((200 - age) * 1000),
        )
        for index in range(total - 4)
    )
    snapshot = queue_snapshot(saved, native, "current")
    waiting = snapshot["waiting"]
    assert snapshot["created_at"] == 2
    assert set(waiting) == {"next", *(entry.pending_id for entry in native[2:])}
    note = queue_note(waiting, delivering=(), cap=snapshot["cap"], now=200)
    assert note == (
        f"Queue: {total - 3} waiting at delivery, the oldest for {line}\n"
        "Group related replies. Acknowledge delays once. Delegate only when allowed.\n"
        "Defer optional checks and avoid extra messages. Never discard waiting work."
    )
    assert queue_note(waiting, delivering=set(waiting), cap=snapshot["cap"], now=200) is None


def test_buffered_turn_uses_the_newest_snapshot():
    event = {"content": "hello"}
    first = _TurnMessage({"stable_id": "A", "_queue_snapshot": {"waiting": {"stale": 1}}}, None)
    buffered = _TurnMessage({"stable_id": "B", "input_enqueued_at_ms": None}, None)
    latest = _TurnMessage(
        {"_queue_snapshot": {"id": "M", "waiting": {"A": 1, "later": time.time() - 90}}},
        None,
    )
    assert first.with_queue_notice("pi-native", event, [buffered, latest]) is event
    delivered = first.with_queue_notice("claude-sdk", event, [buffered, latest])
    [note] = framework_notices(delivered["content"])
    assert note.startswith("Queue: 3 waiting at delivery, the oldest for 1 min.\n")
    assert event == {"content": "hello"}
