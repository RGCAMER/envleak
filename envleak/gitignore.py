"""A small .gitignore matcher.

Scanning a repo should look at the files git actually tracks, plus the files
that are about to be tracked. Ignoring node_modules and .venv is not a detail:
without it a scan is slow and full of vendor noise.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass
from typing import Iterable, List, Sequence

DEFAULT_IGNORES = (
    ".git/",
    "node_modules/",
    ".venv/",
    "venv/",
    "__pycache__/",
    "dist/",
    "build/",
    "*.min.js",
    "*.lock",
    "package-lock.json",
    "*.png",
    "*.jpg",
    "*.jpeg",
    "*.gif",
    "*.webp",
    "*.ico",
    "*.pdf",
    "*.zip",
    "*.gz",
    "*.woff",
    "*.woff2",
    "*.ttf",
    "*.so",
    "*.dll",
    "*.exe",
    "*.pyc",
)


@dataclass(frozen=True)
class Pattern:
    raw: str
    negate: bool = False
    dir_only: bool = False
    anchored: bool = False
    has_slash: bool = False

    def matches(self, path: str, is_dir: bool) -> bool:
        if self.dir_only and not is_dir:
            # a dir-only pattern also matches anything inside that directory
            parts = path.split("/")
            for index in range(1, len(parts)):
                if self._match_one("/".join(parts[:index]), True):
                    return True
            return False
        return self._match_one(path, is_dir)

    def _match_one(self, path: str, is_dir: bool) -> bool:
        pattern = self.raw
        if pattern.endswith("/"):
            pattern = pattern.rstrip("/")
        if self.has_slash or self.anchored:
            candidate = path.strip("/")
            return fnmatch.fnmatchcase(candidate, pattern.lstrip("/")) or fnmatch.fnmatchcase(
                "/" + candidate, pattern
            )
        return fnmatch.fnmatchcase(path.rsplit("/", 1)[-1], pattern)


def parse_line(line: str) -> "Pattern | None":
    text = line.rstrip("\n")
    if not text.strip() or text.lstrip().startswith("#"):
        return None
    text = text.strip()
    negate = text.startswith("!")
    if negate:
        text = text[1:]
    dir_only = text.endswith("/")
    anchored = text.startswith("/")
    text = text.strip("/")
    return Pattern(
        raw=text,
        negate=negate,
        dir_only=dir_only,
        anchored=anchored,
        has_slash="/" in text,
    )


def parse(lines: Iterable[str]) -> List[Pattern]:
    out = []
    for line in lines:
        pattern = parse_line(line)
        if pattern is not None:
            out.append(pattern)
    return out


def load(root: str, extra_files: Sequence[str] = (".gitignore", ".git/info/exclude")) -> List[Pattern]:
    patterns = parse(DEFAULT_IGNORES)
    for relative in extra_files:
        path = os.path.join(root, relative)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                patterns.extend(parse(handle.readlines()))
        except OSError:
            continue
    return patterns


def is_ignored(path: str, is_dir: bool, patterns: Sequence[Pattern]) -> bool:
    """Last matching pattern wins, like git."""
    ignored = False
    for pattern in patterns:
        if pattern.matches(path, is_dir):
            ignored = not pattern.negate
    return ignored
