"""Install a pre-commit hook so the leak never reaches the remote."""

from __future__ import annotations

import os
import stat
import subprocess

HOOK_NAME = "pre-commit"
MARKER = "# installed by envleak"
SCRIPT = """#!/bin/sh
{marker}
# Blocks a commit that adds a secret. Remove with: envleak hook uninstall
if command -v envleak >/dev/null 2>&1; then
    exec envleak --staged --fail-on error
fi
exec python3 -m envleak --staged --fail-on error
""".format(marker=MARKER)


def hooks_dir(root: str) -> str:
    result = subprocess.run(
        ["git", "rev-parse", "--git-dir"],
        cwd=root,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError("not a git repository")
    git_dir = result.stdout.decode().strip()
    return os.path.join(root, git_dir, "hooks")


def install(root: str = ".", force: bool = False) -> str:
    directory = hooks_dir(root)
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, HOOK_NAME)
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            existing = handle.read()
        if MARKER not in existing and not force:
            raise FileExistsError(f"{path} already exists and was not written by envleak (use --force)")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(SCRIPT)
    mode = os.stat(path).st_mode
    os.chmod(path, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


def uninstall(root: str = ".") -> bool:
    path = os.path.join(hooks_dir(root), HOOK_NAME)
    if not os.path.exists(path):
        return False
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        existing = handle.read()
    if MARKER not in existing:
        raise RuntimeError(f"{path} was not installed by envleak; remove it yourself")
    os.unlink(path)
    return True


def status(root: str = ".") -> str:
    try:
        path = os.path.join(hooks_dir(root), HOOK_NAME)
    except RuntimeError as exc:
        return str(exc)
    if not os.path.exists(path):
        return "not installed"
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return "installed" if MARKER in handle.read() else "another hook is installed"
