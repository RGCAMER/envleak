"""The baseline file: findings you have already accepted.

Real repos have test fixtures full of fake keys. A baseline lets a team adopt
envleak without turning CI red on day one, while still failing on anything new.
"""

from __future__ import annotations

import os
from typing import Iterable, Set

DEFAULT_PATH = ".envleakignore"


def load(path: str) -> Set[str]:
    if not os.path.isfile(path):
        return set()
    entries: Set[str] = set()
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            text = line.strip()
            if not text or text.startswith("#"):
                continue
            entries.add(text)
    return entries


def dump(path: str, fingerprints: Iterable[str]) -> None:
    header = (
        "# envleak baseline. Each line is a fingerprint of a finding the team has accepted.\n"
        "# Regenerate with: envleak --update-baseline\n"
    )
    body = "\n".join(sorted(set(fingerprints)))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(header + body + ("\n" if body else ""))
