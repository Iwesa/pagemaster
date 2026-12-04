"""README.md and docs/KIRO_WRITEUP.md cite files, tests, commits and routes: all of them must exist.

The checking logic is ``scripts/verify_docs.py`` (run it directly with ``python scripts/verify_docs.py``).
Commit checks are skipped in a shallow clone, where old commits are legitimately absent.
"""
from __future__ import annotations

import importlib.util
import shutil
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]

pytestmark = pytest.mark.skipif(
    shutil.which("git") is None or not (ROOT / ".git").exists(),
    reason="needs a git checkout",
)


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("verify_docs", ROOT / "scripts" / "verify_docs.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up here
    spec.loader.exec_module(module)
    return module


def test_readme_and_kiro_writeup_cite_only_things_that_exist() -> None:
    module = load()
    report = module.verify_docs(module.DEFAULT_DOCS)
    assert report.failures == []
    for kind in ("path", "test", "route", "identifier"):
        assert report.checked.get(kind, 0) > 0, f"no {kind} references were checked"


def test_the_checker_flags_invented_references(tmp_path: Path) -> None:
    module = load()
    # Built at run time: the checker also searches this test file, which must not contain them.
    setting = "NO_SUCH_" + "SETTING_ANYWHERE"
    function = "made_up_" + "function_name"
    doc = tmp_path / "bad.md"
    doc.write_text(
        "\n".join(
            [
                "See `backend/app/not_a_module.py` and `docs/NOPE.md`.",
                "Test `test_this_was_never_written` and class `TestMadeUp`.",
                "Route `GET /api/does/not/exist`.",
                "Setting `" + setting + "` and `" + function + "`.",
                'Commit `deadbee0` is not real. Commit `8beac97` "a subject it never had" on 1999-01-01.',
            ]
        ),
        encoding="utf-8",
    )
    report = module.verify_docs([str(doc)])
    joined = "\n".join(report.failures)
    for needle in (
        "backend/app/not_a_module.py",
        "docs/NOPE.md",
        "test_this_was_never_written",
        "/api/does/not/exist",
        setting,
        function,
        "a subject it never had",
        "1999-01-01",
    ):
        assert needle in joined, needle
    if not module.Verifier().shallow:
        assert "deadbee0" in joined


def test_the_checker_accepts_real_references(tmp_path: Path) -> None:
    module = load()
    doc = tmp_path / "good.md"
    doc.write_text(
        "\n".join(
            [
                "Files `backend/app/agents/ports.py`, `ports.py` and `.kiro/steering/*.md`.",
                "Test `test_property_4_tripwire_soundness` in `backend/tests/test_properties.py`.",
                "Route `POST /webhooks/alerts` and prefix `/api/demo`.",
                "Setting `DEMO_MODE`, function `format_pager_payload`, class `TripwireValidator`.",
                'Commit `8beac97` "two-way SMS incident response" dated 2026-11-14.',
            ]
        ),
        encoding="utf-8",
    )
    report = module.verify_docs([str(doc)])
    if module.Verifier().shallow:
        pytest.skip("commit 8beac97 is not in a shallow clone")
    assert report.failures == []
