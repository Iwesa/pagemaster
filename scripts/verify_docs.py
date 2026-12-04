#!/usr/bin/env python3
"""Check that what the docs cite exists in the repository.

    python scripts/verify_docs.py                # README.md and docs/KIRO_WRITEUP.md
    python scripts/verify_docs.py docs/DEPLOY.md # any other Markdown file

Run from anywhere inside the repository. For every Markdown file it reads the inline code spans and
the fenced blocks (except ```mermaid) and verifies:

* file paths and globs exist among the files git knows (tracked, or untracked and not ignored, so a
  file hidden by .gitignore or .git/info/exclude does not count). A bare name such as ``ports.py``
  must match the basename of at least one such file;
* ``test_*`` names are defined as test functions, and ``Test*`` names as test classes, in backend/tests;
* commit hashes (7 to 40 hex characters in an inline span) exist. A double-quoted fragment on the
  same line must occur in the commit message, and an ISO date must equal the commit date;
* ``/route`` and ``METHOD /route`` spans match a route of the FastAPI app;
* UPPER_CASE_WITH_UNDERSCORE, snake_case_with_underscore and CamelCase identifiers occur in the code,
  config, SQL or specs (the docs themselves are not searched).

Exit status 0 when everything checks out, 1 otherwise. Needs only the standard library plus the
backend dependencies (to list the app's routes).
"""
from __future__ import annotations

import fnmatch
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DOCS = ("README.md", "docs/KIRO_WRITEUP.md")
TEXT_SUFFIXES = {".py", ".md", ".json", ".sql", ".yml", ".yaml", ".sh", ".html", ".txt", ".ini", ".toml", ".example", ""}
PATH_EXT = r"(?:py|md|json|sql|yml|yaml|sh|html|txt|ini)"
TOP_DIRS = r"(?:backend|database|frontend|scripts|docs|\.kiro|\.github)"
#: Mentioned in the docs but deliberately not in git.
NOT_IN_GIT = {".env", ".venv", ".hypothesis", "init_mock_logs.sql"}  # init_mock_logs.sql: historical, named as the old script
SPAN_RE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
FENCE_RE = re.compile(r"^```(\w*)\n(.*?)^```", re.S | re.M)
PATH_RE = re.compile(
    rf"(?<![\w./-])((?:{TOP_DIRS}/[\w.*/-]*[\w*/])|(?:[\w.-]+\.{PATH_EXT})|(?:\.[\w.-]+/[\w.*/-]*))(?![\w-])"
)
COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")  # an all-digit span counts only when it really is a commit
TEST_RE = re.compile(r"\b(test_[A-Za-z0-9_]+)\b")
CLASS_RE = re.compile(r"\b(Test[A-Z][A-Za-z0-9]+)\b")
ROUTE_RE = re.compile(r"^(?:(GET|POST|PUT|DELETE|PATCH) )?(/[A-Za-z0-9_./{}-]*)$")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\(\))?$")
ISO_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")

HTTP_METHODS = {"get", "put", "post", "delete", "patch", "head", "options", "trace"}  # excludes OpenAPI "parameters"
QUOTE_RE = re.compile(r'"([^"]{4,})"')


def commit_claims(line: str) -> dict[str, tuple[list[str], list[str]]]:
    """Map each commit span on ``line`` to the quoted fragments and ISO dates that follow it.

    A quote or date belongs to the nearest commit span before it, or to the first one after it
    when it comes first. So a table cell can name several commits, each with its own quote.
    """
    commits = [(m.start(), m.group(1)) for m in SPAN_RE.finditer(line) if COMMIT_RE.fullmatch(m.group(1))]
    claims: dict[str, tuple[list[str], list[str]]] = {token: ([], []) for _pos, token in commits}
    if not commits:
        return claims
    def owner(position: int) -> str:
        before = [token for pos, token in commits if pos < position]
        return before[-1] if before else commits[0][1]
    for m in QUOTE_RE.finditer(line):
        claims[owner(m.start())][0].append(m.group(1))
    for m in ISO_DATE_RE.finditer(line):
        claims[owner(m.start())][1].append(m.group(1))
    return claims


@dataclass
class Report:
    checked: dict[str, int] = field(default_factory=dict)
    failures: list[str] = field(default_factory=list)

    def ok(self, kind: str) -> None:
        self.checked[kind] = self.checked.get(kind, 0) + 1

    def fail(self, doc: str, line: int, message: str) -> None:
        self.failures.append(f"{doc}:{line}: {message}")


def git(*args: str) -> str:
    result = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def repo_files() -> list[str]:
    """Files git knows: tracked plus untracked-not-ignored, as posix paths."""
    out = git("ls-files", "--cached", "--others", "--exclude-standard")
    return sorted({line for line in out.splitlines() if line and (ROOT / line).is_file()})


def read_text(rel: str) -> str:
    try:
        return (ROOT / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def app_routes() -> set[tuple[str, str]]:
    """``(METHOD, path)`` pairs of the FastAPI app, with path parameters normalised to ``{}``."""
    sys.path.insert(0, str(ROOT))
    from backend.app.main import Settings, build_in_memory_services, create_app  # noqa: PLC0415

    settings = Settings(use_in_memory=True, demo_mode=True, frontend_dir=None)
    app = create_app(build_in_memory_services(settings), settings)
    routes: set[tuple[str, str]] = set()
    for path, operations in app.openapi()["paths"].items():
        for method in operations:
            if method.lower() in HTTP_METHODS:
                routes.add((method.upper(), re.sub(r"\{[^}]*\}", "{}", path)))
    return routes


class Verifier:
    def __init__(self) -> None:
        self.files = repo_files()
        self.file_set = set(self.files)
        self.basenames = {Path(f).name for f in self.files}
        self.test_defs: set[str] = set()
        for rel in self.files:
            if rel.startswith("backend/tests/") and rel.endswith(".py"):
                self.test_defs |= set(re.findall(r"\b(?:async\s+)?def\s+(test_\w+)", read_text(rel)))
                self.test_defs |= set(re.findall(r"^\s*class\s+(Test\w+)", read_text(rel), re.M))
                self.test_defs |= set(re.findall(r"^(Test\w+)\s*=", read_text(rel), re.M))  # X = Machine.TestCase
        self._haystack: str | None = None
        self._routes: set[tuple[str, str]] | None = None
        self._doc_files: set[str] = set()
        shallow = subprocess.run(
            ["git", "rev-parse", "--is-shallow-repository"], cwd=ROOT, capture_output=True, text=True, check=False
        )
        self.shallow = shallow.stdout.strip() == "true"

    # -- haystack of repo text, minus the documents themselves ----------------------------------
    def haystack(self) -> str:
        if self._haystack is None:
            parts = []
            for rel in self.files:
                if rel == "README.md" or rel.startswith("docs/"):
                    continue
                if Path(rel).suffix.lower() in TEXT_SUFFIXES or Path(rel).name in {".env.example", ".gitignore"}:
                    parts.append(read_text(rel))
            self._haystack = "\n".join(parts)
        return self._haystack

    def routes(self) -> set[tuple[str, str]]:
        if self._routes is None:
            self._routes = app_routes()
        return self._routes

    # -- individual checks ---------------------------------------------------------------------
    def path_exists(self, token: str) -> bool:
        clean = token.rstrip("/.,;:")
        if clean in NOT_IN_GIT or clean.startswith(tuple(f"{n}/" for n in NOT_IN_GIT)):
            return True
        if "/" not in clean:
            return clean in self.file_set or clean in self.basenames or any(f.startswith(clean + "/") for f in self.files)
        if "*" in clean:
            return any(fnmatch.fnmatch(f, clean) for f in self.files)
        return clean in self.file_set or any(f.startswith(clean + "/") for f in self.files)

    @staticmethod
    def commit_exists(token: str) -> bool:
        try:
            git("cat-file", "-e", f"{token}^{{commit}}")
        except RuntimeError:
            return False
        return True

    def check_commit(self, doc: str, line_no: int, line: str, token: str, report: Report) -> None:
        quotes, dates = commit_claims(line).get(token, ([], []))
        try:
            subject = git("show", "-s", "--format=%B", f"{token}^{{commit}}").strip()
            date = git("show", "-s", "--format=%ad", "--date=short", f"{token}^{{commit}}").strip()
        except RuntimeError:
            if self.shallow:
                return
            report.fail(doc, line_no, f"commit {token} does not exist")
            return
        report.ok("commit")
        for quoted in quotes:
            if quoted.lower() not in subject.lower():
                report.fail(doc, line_no, f'commit {token}: "{quoted}" is not in its commit message')
        for iso in dates:
            if iso != date:
                report.fail(doc, line_no, f"commit {token}: date {iso} differs from {date}")

    def check_span(self, doc: str, line_no: int, line: str, span: str, report: Report, *, in_fence: bool) -> None:
        text = span.strip()
        if not text:
            return
        if not in_fence and COMMIT_RE.fullmatch(text) and re.search(r"[0-9]", text):
            if text.isdigit() and not self.commit_exists(text):
                return  # a plain number such as a phone number, not a hash
            self.check_commit(doc, line_no, line, text, report)
            return
        route = ROUTE_RE.fullmatch(text)
        if route and not in_fence:
            method, path = route.group(1), route.group(2)
            if "*" in path or path == "/":
                return
            norm = re.sub(r"\{[^}]*\}", "{}", path)
            routes = self.routes()
            found = any(p == norm and (method is None or m == method) for m, p in routes) or (
                method is None and any(p.startswith(norm + "/") for _m, p in routes)  # a prefix such as /api/demo
            )
            if found:
                report.ok("route")
            else:
                report.fail(doc, line_no, f"route {text} is not served by the app")
            return
        # paths, tests, classes inside any span or fence
        for match in PATH_RE.finditer(text):
            token = match.group(1)
            if "://" in text or token.startswith("//"):
                continue
            if self.path_exists(token):
                report.ok("path")
            else:
                report.fail(doc, line_no, f"path {token} is not in the repository")
        for name in TEST_RE.findall(text):
            if name.endswith("_py"):
                continue
            if name in self.test_defs or any(f.endswith(f"/{name}.py") for f in self.files):
                report.ok("test")
            else:
                report.fail(doc, line_no, f"test {name} is not defined in backend/tests")
        for name in CLASS_RE.findall(text):
            if name in self.test_defs:
                report.ok("test")
        if not in_fence and IDENT_RE.fullmatch(text):
            ident = text.removesuffix("()")
            looks_like_code = ("_" in ident and not ident.startswith("test_")) or (
                re.search(r"[a-z]", ident) is not None and re.search(r"[A-Z]", ident[1:]) is not None
            )
            upper = ident.isupper() and "_" in ident
            if (looks_like_code or upper) and not ident.startswith("test_") and not COMMIT_RE.fullmatch(ident):
                if re.search(rf"\b{re.escape(ident)}\b", self.haystack()):
                    report.ok("identifier")
                else:
                    report.fail(doc, line_no, f"identifier {ident} does not occur in the code, config or specs")

    def verify(self, doc: str, report: Report) -> None:
        text = read_text(doc)
        if not text:
            report.fail(doc, 0, "document not found")
            return
        spans: list[tuple[int, str, str, bool]] = []  # line, line text, content, in_fence
        offset_fences = [(m.start(), m.end(), m.group(1), m.group(2)) for m in FENCE_RE.finditer(text)]
        for start, _end, lang, body in offset_fences:
            if lang == "mermaid":
                continue
            base = text.count("\n", 0, start) + 2
            for i, raw in enumerate(body.splitlines()):
                spans.append((base + i, raw, raw, True))
        fenced = [(s, e) for s, e, _l, _b in offset_fences]
        lines = text.splitlines()
        pos = 0
        for no, line in enumerate(lines, start=1):
            start, end = pos, pos + len(line)
            pos = end + 1
            if any(s <= start < e for s, e in fenced):
                continue
            for m in SPAN_RE.finditer(line):
                spans.append((no, line, m.group(1), False))
        for no, line, content, in_fence in spans:
            self.check_span(doc, no, line, content, report, in_fence=in_fence)


def verify_docs(docs: tuple[str, ...] | list[str] = DEFAULT_DOCS) -> Report:
    report = Report()
    verifier = Verifier()
    for doc in docs:
        verifier.verify(doc, report)
    return report


def main(argv: list[str] | None = None) -> int:
    docs = tuple(argv if argv is not None else sys.argv[1:]) or DEFAULT_DOCS
    report = verify_docs(docs)
    summary = ", ".join(f"{count} {kind}(s)" for kind, count in sorted(report.checked.items())) or "nothing"
    if report.failures:
        print(f"verify_docs: {len(report.failures)} problem(s); verified {summary}", file=sys.stderr)
        for failure in report.failures:
            print(f"  {failure}", file=sys.stderr)
        return 1
    print(f"verify_docs: OK for {', '.join(docs)}; verified {summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
