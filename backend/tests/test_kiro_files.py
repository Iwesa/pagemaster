"""Files under .kiro/ are read by the IDE (hooks, steering, specs) and must be plain UTF-8."""
from __future__ import annotations

from pathlib import Path

KIRO = Path(__file__).resolve().parents[2] / ".kiro"


def test_no_kiro_file_starts_with_a_utf8_bom() -> None:
    assert [str(p) for p in KIRO.rglob("*") if p.is_file() and p.read_bytes().startswith(b"\xef\xbb\xbf")] == []
