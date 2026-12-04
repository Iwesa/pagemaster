"""The pager LCD shows a refused demo alert for 4 seconds instead of silently showing NO MESSAGES.

The inline script of ``frontend/index.html`` runs in Node against a stub DOM and a fake clock
(``lcd_harness.js``), so the text is what the page really renders. Skipped when Node is missing.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
INDEX = HERE.parents[1] / "frontend" / "index.html"
HARNESS = HERE / "lcd_harness.js"
NODE = shutil.which("node")

needs_node = pytest.mark.skipif(NODE is None, reason="Node.js is not installed")


def _run(alert_result: str) -> dict[str, str | int]:
    assert NODE is not None
    done = subprocess.run(
        [NODE, str(HARNESS), str(INDEX), alert_result],
        capture_output=True, text=True, timeout=60, check=False,
    )
    assert done.returncode == 0, done.stderr
    parsed: dict[str, str | int] = json.loads(done.stdout.strip().splitlines()[-1])
    return parsed


@needs_node
@pytest.mark.parametrize("status", ["409", "429"])
def test_busy_answers_show_demo_busy_for_four_seconds(status: str) -> None:
    shown = _run(status)
    assert shown["label"] == "AUTH-DB" and shown["alertPosts"] == 1
    assert shown["afterClick"] == "DEMO BUSY, TRY AGAIN"
    assert shown["before4s"] == "DEMO BUSY, TRY AGAIN"  # still there at 3.9 s, even across polls
    assert shown["after4s"] == "NO MESSAGES"  # gone just after 4 s


@needs_node
@pytest.mark.parametrize("status", ["400", "401", "500", "503", "network"])
def test_any_other_failure_shows_send_failed_for_four_seconds(status: str) -> None:
    shown = _run(status)
    assert shown["afterClick"] == "SEND FAILED"
    assert shown["before4s"] == "SEND FAILED"
    assert shown["after4s"] == "NO MESSAGES"


@needs_node
def test_a_successful_alert_shows_no_notice() -> None:
    shown = _run("202")
    assert shown["afterClick"] == "NO MESSAGES" and shown["before4s"] == "NO MESSAGES"


def test_page_source_carries_the_texts_and_the_timing() -> None:
    html = INDEX.read_text(encoding="utf-8")
    assert '"DEMO BUSY, TRY AGAIN"' in html and '"SEND FAILED"' in html
    assert "NOTICE_MS = 4000" in html and "status === 409 || status === 429" in html
    assert "innerHTML" not in html
