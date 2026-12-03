"""Pre-task safety guard (run by .kiro/hooks/safety-guard.json).

Exit 2 (block, message on stderr) when, in the uncommitted diff against HEAD:
* backend/app/services/guardrails.py or tripwire.py changed with no change under backend/tests/, or
* an added line in a non-test file looks like a secret.
Exit 0 otherwise, including when git is unavailable.
"""
from __future__ import annotations

import re
import subprocess
import sys

GUARDED = ("backend/app/services/guardrails.py", "backend/app/services/tripwire.py")
SECRET_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{20,}"),
    re.compile(
        r"""(?ix)\b(api[_-]?key|secret|password|passwd|token)\b\s*[:=]\s*["'][^"'\s]{12,}["']"""
    ),
)


def git(*args: str) -> str:
    result = subprocess.run(["git", *args], capture_output=True, text=True, check=False)
    return result.stdout if result.returncode == 0 else ""


def main() -> int:
    changed = {p.strip().replace("\\", "/") for p in git("diff", "HEAD", "--name-only").splitlines()}
    changed |= {p.strip() for p in git("ls-files", "--others", "--exclude-standard").splitlines()}
    problems: list[str] = []

    touched = [p for p in GUARDED if p in changed]
    if touched and not any(p.startswith("backend/tests/") for p in changed):
        problems.append(f"{', '.join(touched)} changed with no matching change under backend/tests/.")

    current_file = ""
    for line in git("diff", "HEAD", "-U0").splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            if current_file.startswith("backend/tests/") or current_file.endswith(".example"):
                continue
            if any(p.search(line) for p in SECRET_PATTERNS):
                problems.append(f"possible secret added in {current_file}.")
    if problems:
        print("safety-guard blocked the task:\n- " + "\n- ".join(sorted(set(problems))), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
