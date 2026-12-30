"""Queue context at handoff."""

import pytest

from omnigent.runtime.queue_notice import queue_note


@pytest.mark.parametrize(
    "age,cap,line",
    [
        (None, None, None),
        (-1, None, "0 s."),
        (59.9, 20, "59 s.\nOne person's queue reached its limit (20 of 20)."),
        (60, 100, "1 min.\nPeople's messages reached the session limit (100 of 100)."),
        (149, 50, "2 min.\nMessages from other agents reached their limit (50 of 50)."),
    ],
)
def test_queue_note_excludes_the_delivered_batch(age, cap, line):
    waiting = {"first": 0, "second": 1}
    if age is not None:
        waiting.update(oldest=200 - age, newest=201)
    assert queue_note(waiting, delivering={"first", "second"}, cap=cap, now=200) == (
        f"Queue: 2 waiting, the oldest for {line}" if line else None
    )
