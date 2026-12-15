#!/usr/bin/env python3
"""Looks for personal details in the repository before publishing.

    python3 tools/check_publish.py             # every file Git knows or would add
    python3 tools/check_publish.py --history   # also every earlier revision and the authors

Your own search terms (name, handle, company, domain, project names) go line by line into the file
.private-patterns in the project folder. Git ignores that file, so it is never published.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWED_MAIL = re.compile(r"@(?:[a-z0-9-]+\.)*(?:example\.(?:org|net|com)|example|invalid|test)$|@users\.noreply\.github\.com$", re.I)
CHECKS = [
    ("Path inside a user folder", re.compile(r"/(?:Users|home)/(?!YOURNAME\b)[A-Za-z0-9._-]+")),
    ("Email address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")),
    ("Address from a private network", re.compile(r"\b(?:192\.168|10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")),
    ("Identifier, such as tenant or client", re.compile(r"\b(?!0{8}-)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)),
    ("Private key", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
    ("Access token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b")),
]


def git(*arguments):
    return subprocess.run(["git", "-C", str(ROOT), *arguments], capture_output=True, check=True).stdout.decode("utf-8", "replace")


def own_patterns():
    path = ROOT / ".private-patterns"
    if not path.is_file():
        return []
    words = [line.strip() for line in path.read_text(encoding="utf-8").splitlines()]
    return [re.compile(re.escape(word), re.I) for word in words if word and not word.startswith("#")]


def findings(text, private):
    for number, line in enumerate(text.splitlines(), start=1):
        for label, pattern in CHECKS:
            for match in pattern.finditer(line):
                if label == "Email address" and ALLOWED_MAIL.search(match.group()):
                    continue
                yield number, label, match.group()
        for pattern in private:
            match = pattern.search(line)
            if match:
                yield number, "Own search term", match.group()


def main():
    private = own_patterns()
    names = [name for name in git("ls-files", "-co", "--exclude-standard", "-z").split("\0") if name]
    problems = 0
    for name in names:
        path = ROOT / name
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for number, label, value in findings(text, private):
            problems += 1
            print(f"{name}:{number}  {label}: {value}")
    print(f"{len(names)} files checked, {len(private)} own search terms, {problems} hits.")
    if not private:
        print("Note: without .private-patterns the check only finds general patterns, not your name.")

    if "--history" in sys.argv[1:]:
        authors = sorted(set(git("log", "--all", "--format=%an <%ae>%n%cn <%ce>").splitlines()))
        print("\nAuthors and committers in the history:")
        for author in authors:
            hidden = bool(ALLOWED_MAIL.search(author.rsplit("<", 1)[-1].rstrip(">")))
            if not hidden:
                problems += 1
            print(f"  {author}" + ("" if hidden else "   <- would be published"))
        old = 0
        added = [line[1:] for line in git("log", "--all", "-p", "--format=%B").splitlines() if line.startswith("+")]
        for number, label, value in sorted(set((0, label, value) for _n, label, value in findings("\n".join(added), private))):
            old += 1
            print(f"  earlier revision  {label}: {value}")
        problems += old
        print(f"History: {len(authors)} authors, {old} distinct hits in earlier revisions and commit messages.")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
