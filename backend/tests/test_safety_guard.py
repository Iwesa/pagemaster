"""scripts/safety_guard.py, the command behind .kiro/hooks/safety-guard.json (PreTaskExec).

Each test builds a throwaway git repository with a committed baseline, makes an uncommitted
change and runs the real script there. Exit 2 blocks the task, exit 0 lets it run.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "safety_guard.py"
GUARDRAILS = "backend/app/services/guardrails.py"
TEST_FILE = "backend/tests/test_guardrails.py"
CONFIG = "backend/app/config.py"

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="needs git")

Repo = Callable[[str, str], None]


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


@pytest.fixture()
def repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "guard@example.invalid")
    _git(tmp_path, "config", "user.name", "guard test")
    _git(tmp_path, "config", "core.autocrlf", "false")
    for rel, text in (
        (GUARDRAILS, "LIMIT = 160\n"),
        (TEST_FILE, "def test_limit() -> None:\n    assert True\n"),
        (CONFIG, "DEBUG = False\n"),
    ):
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "baseline")
    return tmp_path


def _append(repo: Path, rel: str, line: str) -> None:
    with (repo / rel).open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def _run(repo: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT)], cwd=repo, capture_output=True, text=True, check=False, timeout=30
    )


def test_clean_tree_exits_0(repo: Path) -> None:
    result = _run(repo)
    assert result.returncode == 0, result.stderr


def test_guardrails_changed_without_a_test_change_exits_2(repo: Path) -> None:
    _append(repo, GUARDRAILS, "MAX_OPTIONS = 2")
    result = _run(repo)
    assert result.returncode == 2
    assert GUARDRAILS in result.stderr and "backend/tests/" in result.stderr


def test_guardrails_plus_a_test_change_exits_0(repo: Path) -> None:
    _append(repo, GUARDRAILS, "MAX_OPTIONS = 2")
    _append(repo, TEST_FILE, "def test_max_options() -> None:\n    assert True")
    result = _run(repo)
    assert result.returncode == 0, result.stderr


def test_added_line_with_a_secret_looking_string_exits_2(repo: Path) -> None:
    # Built at run time so this test file never holds a literal secret-looking string.
    fake = "x7Kq" * 6
    _append(repo, CONFIG, 'api_key = "' + fake + '"')
    result = _run(repo)
    assert result.returncode == 2
    assert f"possible secret added in {CONFIG}" in result.stderr
    assert fake not in result.stderr  # the guard names the file, never the value
