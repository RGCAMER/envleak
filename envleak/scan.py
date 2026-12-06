"""Scan files, staged changes and git history for secrets."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from dataclasses import dataclass
from typing import Iterable, Iterator, List, Optional, Sequence, Tuple

from . import gitignore
from .rules import ASSIGNMENT, RULES, is_placeholder, looks_random, mask

MAX_FILE_BYTES = 2 * 1024 * 1024
BINARY_SNIFF = 8000


@dataclass
class Finding:
    rule: str
    name: str
    severity: str
    path: str
    line: int
    match: str
    fingerprint: str = ""
    commit: str = ""
    source: str = "tree"

    def __post_init__(self) -> None:
        if not self.fingerprint:
            digest = hashlib.sha256(f"{self.rule}:{self.path}:{self.match}".encode("utf-8")).hexdigest()
            self.fingerprint = digest[:16]

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "name": self.name,
            "severity": self.severity,
            "path": self.path,
            "line": self.line,
            "match": mask(self.match),
            "fingerprint": self.fingerprint,
            "commit": self.commit,
            "source": self.source,
        }


def _looks_binary(chunk: bytes) -> bool:
    if b"\x00" in chunk:
        return True
    text = chunk.decode("utf-8", errors="ignore")
    if not text:
        return True
    printable = sum(1 for char in text if char.isprintable() or char in "\n\r\t")
    return printable / max(1, len(text)) < 0.85


def scan_text(text: str, path: str, source: str = "tree", commit: str = "", line_offset: int = 0) -> List[Finding]:
    findings: List[Finding] = []
    seen = set()
    for number, line in enumerate(text.splitlines(), start=1):
        named_values = set()
        for rule in RULES:
            for match in rule.pattern.finditer(line):
                value = match.group(0)
                key = (rule.id, value)
                if key in seen or is_placeholder(value):
                    continue
                named_values.add(value)
                seen.add(key)
                findings.append(
                    Finding(
                        rule=rule.id,
                        name=rule.name,
                        severity=rule.severity,
                        path=path,
                        line=number + line_offset,
                        match=value,
                        source=source,
                        commit=commit,
                    )
                )
        for match in ASSIGNMENT.finditer(line):
            value = match.group("value")
            if is_placeholder(value) or not looks_random(value):
                continue
            if any(named in value for named in named_values):
                continue  # already reported by a specific rule
            key = ("EL100", value)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    rule="EL100",
                    name="high-entropy-assignment",
                    severity="warning",
                    path=path,
                    line=number + line_offset,
                    match=value,
                    source=source,
                    commit=commit,
                )
            )
    return findings


def scan_file(path: str, display_path: Optional[str] = None, source: str = "tree") -> List[Finding]:
    display = display_path or path
    try:
        size = os.path.getsize(path)
        if size > MAX_FILE_BYTES:
            return []
        with open(path, "rb") as handle:
            chunk = handle.read(BINARY_SNIFF)
            if _looks_binary(chunk):
                return []
            handle.seek(0)
            data = handle.read()
    except OSError:
        return []
    return scan_text(data.decode("utf-8", errors="replace"), display, source=source)


def iter_files(root: str, patterns: Sequence[gitignore.Pattern]) -> Iterator[Tuple[str, str]]:
    """Yield (absolute path, repo-relative path) for files worth scanning."""
    for current, dirnames, filenames in os.walk(root):
        relative_dir = os.path.relpath(current, root).replace(os.sep, "/")
        relative_dir = "" if relative_dir == "." else relative_dir + "/"
        dirnames[:] = sorted(
            name for name in dirnames if not gitignore.is_ignored(relative_dir + name, True, patterns)
        )
        for filename in sorted(filenames):
            relative = relative_dir + filename
            if gitignore.is_ignored(relative, False, patterns):
                continue
            yield os.path.join(current, filename), relative


def scan_tree(root: str, patterns: Optional[Sequence[gitignore.Pattern]] = None) -> List[Finding]:
    patterns = list(patterns) if patterns is not None else gitignore.load(root)
    findings: List[Finding] = []
    for absolute, relative in iter_files(root, patterns):
        findings.extend(scan_file(absolute, relative))
    return findings


def _git(root: str, args: Sequence[str]) -> str:
    result = subprocess.run(
        ["git"] + list(args),
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return result.stdout.decode("utf-8", errors="replace")


def scan_staged(root: str) -> List[Finding]:
    """Scan only the lines a commit is about to add."""
    diff = _git(root, ["diff", "--cached", "--unified=0", "--no-color", "--no-ext-diff"])
    return _scan_diff(diff, source="staged")


def scan_history(root: str, since: str = "", max_commits: int = 0) -> List[Finding]:
    args = ["log", "-p", "--all", "--unified=0", "--no-color", "--no-ext-diff", "--format=commit %H"]
    if since:
        args.append(f"--since={since}")
    if max_commits:
        args.append(f"-n{max_commits}")
    diff = _git(root, args)
    return _scan_diff(diff, source="history")


def _scan_diff(diff: str, source: str) -> List[Finding]:
    findings: List[Finding] = []
    path = ""
    commit = ""
    line_number = 0
    for raw in diff.splitlines():
        if raw.startswith("commit "):
            commit = raw.split(" ", 1)[1].strip()
            continue
        if raw.startswith("+++ "):
            target = raw[4:].strip()
            path = "" if target == "/dev/null" else target[2:] if target.startswith("b/") else target
            continue
        if raw.startswith("@@"):
            match = re.search(r"\+(\d+)", raw)
            line_number = int(match.group(1)) - 1 if match else 0
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            line_number += 1
            if not path:
                continue
            findings.extend(scan_text(raw[1:], path, source=source, commit=commit, line_offset=line_number - 1))
        elif raw.startswith("-") or raw.startswith(" "):
            continue
    return findings


def dedupe(findings: Iterable[Finding]) -> List[Finding]:
    seen = set()
    out = []
    for finding in findings:
        key = (finding.fingerprint, finding.path, finding.line, finding.source, finding.commit)
        if key in seen:
            continue
        seen.add(key)
        out.append(finding)
    return out
