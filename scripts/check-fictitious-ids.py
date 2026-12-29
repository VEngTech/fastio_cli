#!/usr/bin/env python3
"""Fail when a tracked file holds an id that is not an approved made-up one.

Finds 17-20 digit numbers (with or without `_` separators) and opaque ids
(hyphenated or raw). Approved values are in scripts/fictitious-ids.txt.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALLOWED_FILE = "scripts/fictitious-ids.txt"
SKIP = {"Cargo.lock", ALLOWED_FILE}

NUMERIC = re.compile(
    r"(?<![A-Za-z0-9])(?<!\d\.)\d(?:_?\d){16,19}(?=_?[ui](?:64|128)\b|(?![A-Za-z0-9]))"
)
# Two to six groups of five. A full id has six groups and may end in four.
HYPHENATED = re.compile(
    r"(?<![a-z0-9])(?:[a-z0-9]{5}(?:-[a-z0-9]{5}){4}-[a-z0-9]{4,5}(?![a-z0-9])|"
    r"[a-z0-9]{5}(?:-[a-z0-9]{5}){1,4}(?!-?[a-z0-9]))",
    re.IGNORECASE,
)
RAW = re.compile(r"(?<![a-z0-9])[a-z0-9]{29,30}(?![a-z0-9])", re.IGNORECASE)
SHELF = re.compile(r"(?<![A-Za-z0-9])ks[0-9a-f]{20}(?![A-Za-z0-9])")
# A shortened id: up to six groups, then an ellipsis.
SHORTENED = re.compile(
    r"(?<![a-z0-9])[a-z0-9]{5}(?:-?[a-z0-9]{5}){0,5}(?:-?[a-z0-9]{4})?(?=-?(?:\u2026|\.\.\.))",
    re.IGNORECASE,
)
# A URL escape such as `%3A`, which would otherwise join onto an id.
ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}")
# A digit before a letter: true of random ids, not of `arm64` or `http2`.
INNER_DIGIT = re.compile(r"\d[a-z]")


def ids_in(line):
    """Return every id-shaped value in `line`, lowercase, without separators."""
    line = ESCAPE.sub(" ", line)
    found = {match.group().replace("_", "") for match in NUMERIC.finditer(line)}
    found.update(match.group() for match in SHELF.finditer(line))
    for pattern in (HYPHENATED, RAW, SHORTENED):
        for match in pattern.finditer(line):
            groups = match.group().lower().split("-")
            value = "".join(groups)
            if not re.search(r"[a-z]", value):
                continue
            # Before an ellipsis the groups are one id, so join them; elsewhere
            # they may be words, as in `http2-proxy`.
            parts = [value] if pattern is SHORTENED else groups
            if len(groups) == 6 or any(INNER_DIGIT.search(part) for part in parts):
                found.add(value)
    return sorted(found)


def main():
    """Print each unapproved id with its location; return the exit status."""
    allowed = set()
    for line in (ROOT / ALLOWED_FILE).read_text(encoding="utf-8").splitlines():
        value = line.split("#", 1)[0].strip()
        if value:
            allowed.add(value.replace("-", "").lower())

    listed = os.fsdecode(
        subprocess.run(
            ["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True
        ).stdout
    )
    names = [name for name in listed.split("\0") if name and name not in SKIP]
    if not names:
        print("error: no tracked files found", file=sys.stderr)
        return 1

    found = 0
    for name in names:
        path = ROOT / name
        if path.is_symlink() or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for number, line in enumerate(text.splitlines(), 1):
            for value in ids_in(line):
                if value not in allowed:
                    found += 1
                    print(f"{ascii(name)[1:-1]}:{number}: unapproved id {value}")
    if found:
        print(
            f"\n{found} unapproved id(s). Use a made-up id from {ALLOWED_FILE}; "
            "never paste one from a real account. If it is not an id, add it to "
            "that file under 'Not ids'.",
            file=sys.stderr,
        )
        return 1
    print(f"ok: {len(names)} files checked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
