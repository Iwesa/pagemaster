#!/usr/bin/env python3
"""Run the Hypothesis property tests (run by .kiro/hooks/pbt-on-save.json).

The IDE runs hook commands with whatever ``python`` is on PATH, which may not have the
test dependencies. This launcher uses the project virtualenv (``.venv``) when it exists,
on Windows or POSIX, and the current interpreter otherwise. Extra arguments go to pytest.
Standard library only. Exit status is pytest's.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENV_PYTHONS = (ROOT / ".venv" / "Scripts" / "python.exe", ROOT / ".venv" / "bin" / "python")
PYTEST_ARGS = ("backend/tests/test_properties.py", "-v", "--tb=short", "--hypothesis-profile=dev")


def interpreter() -> str:
    return next((str(p) for p in VENV_PYTHONS if p.is_file()), sys.executable)


def main(argv: list[str]) -> int:
    return subprocess.run([interpreter(), "-m", "pytest", *PYTEST_ARGS, *argv], cwd=ROOT, check=False).returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
