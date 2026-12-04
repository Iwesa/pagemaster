"""Files under .kiro/ are read by the IDE (hooks, steering, specs) and must be plain UTF-8."""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KIRO = ROOT / ".kiro"


def test_no_kiro_file_starts_with_a_utf8_bom() -> None:
    assert [str(p) for p in KIRO.rglob("*") if p.is_file() and p.read_bytes().startswith(b"\xef\xbb\xbf")] == []


def test_pbt_on_save_hook_matches_both_path_separators_and_runs_the_launcher() -> None:
    (hook,) = json.loads((KIRO / "hooks" / "pbt-on-save.json").read_text(encoding="utf-8"))["hooks"]
    matcher = re.compile(hook["matcher"])
    for path in (
        "backend/app/services/sanitizer.py",
        "backend\\app\\agents\\graph.py",
        "C:\\repo\\backend\\app\\mcp\\server.py",
    ):
        assert matcher.search(path), path
    for path in ("backend/app/api/routes.py", "backend/tests/test_properties.py", "backend/app/services/x.sql"):
        assert not matcher.search(path), path
    assert hook["action"]["command"] == "python scripts/run_pbt.py"
    assert (ROOT / "scripts" / "run_pbt.py").is_file()
