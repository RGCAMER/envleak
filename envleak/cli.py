"""envleak command line entry point."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import __version__, baseline, gitignore, hook
from .report import render_json, render_rules, render_sarif, render_text
from .scan import Finding, dedupe, iter_files, scan_history, scan_staged, scan_tree

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2

SEVERITY_RANK = {"error": 3, "warning": 2, "info": 1}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envleak",
        description="Find secrets in files, staged changes and git history before they leave the machine.",
    )
    parser.add_argument("paths", nargs="*", help="Files or folders to scan (default: the current folder).")
    parser.add_argument("--staged", action="store_true", help="Scan only what the next commit adds.")
    parser.add_argument("--history", action="store_true", help="Scan every patch in git history.")
    parser.add_argument("--since", default="", metavar="DATE", help="Limit --history to commits after DATE.")
    parser.add_argument("--json", action="store_true", help="JSON output.")
    parser.add_argument("--sarif", action="store_true", help="SARIF 2.1.0 output for code scanning.")
    parser.add_argument("--baseline", default=baseline.DEFAULT_PATH, help="Baseline file (default: .envleakignore).")
    parser.add_argument("--no-baseline", action="store_true", help="Ignore the baseline file.")
    parser.add_argument("--update-baseline", action="store_true", help="Write every current finding to the baseline.")
    parser.add_argument(
        "--fail-on",
        choices=("error", "warning", "info", "never"),
        default="error",
        help="Lowest severity that makes the exit code 1 (default: error).",
    )
    parser.add_argument("--quiet", action="store_true", help="Print only the summary line.")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")
    parser.add_argument("--list-rules", action="store_true", help="Print the rule table and exit.")
    parser.add_argument("--version", action="version", version=f"envleak {__version__}")
    return parser


def _count_files(root: str, patterns) -> int:
    return sum(1 for _ in iter_files(root, patterns))


def run_scan(args) -> int:
    roots = [os.path.abspath(path) for path in (args.paths or ["."])]
    for root in roots:
        if not os.path.exists(root):
            print(f"envleak: {root} does not exist", file=sys.stderr)
            return EXIT_USAGE
    findings: List[Finding] = []
    files_scanned = 0
    for root in roots:
        if args.staged or args.history:
            if args.staged:
                findings.extend(scan_staged(root))
            if args.history:
                findings.extend(scan_history(root, since=args.since))
        else:
            patterns = gitignore.load(root)
            files_scanned += _count_files(root, patterns)
            findings.extend(scan_tree(root, patterns))
    findings = dedupe(findings)
    findings.sort(key=lambda item: (-SEVERITY_RANK[item.severity], item.path, item.line))

    baseline_path = os.path.abspath(args.baseline)
    known = set() if args.no_baseline else baseline.load(baseline_path)
    if args.update_baseline:
        baseline.dump(baseline_path, [finding.fingerprint for finding in findings])
        print(f"envleak: baseline updated with {len(findings)} finding(s) in {baseline_path}")
        return EXIT_OK
    suppressed = [finding for finding in findings if finding.fingerprint in known]
    active = [finding for finding in findings if finding.fingerprint not in known]

    if args.json:
        print(render_json(active, files_scanned))
    elif args.sarif:
        print(render_sarif(active))
    else:
        color = sys.stdout.isatty() and not args.no_color
        print(render_text(active, files_scanned, color=color, quiet=args.quiet))
        if suppressed and not args.quiet:
            print(f"({len(suppressed)} known finding(s) suppressed by {os.path.basename(baseline_path)})")

    if args.fail_on == "never":
        return EXIT_OK
    threshold = SEVERITY_RANK[args.fail_on]
    if any(SEVERITY_RANK[finding.severity] >= threshold for finding in active):
        return EXIT_FINDINGS
    return EXIT_OK


def run_hook(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(prog="envleak hook", description="Manage the pre-commit hook.")
    parser.add_argument("action", choices=("install", "uninstall", "status"))
    parser.add_argument("--force", action="store_true", help="Overwrite an existing pre-commit hook.")
    parser.add_argument("--root", default=".", help="Repository root (default: .).")
    args = parser.parse_args(argv)
    try:
        if args.action == "install":
            path = hook.install(args.root, force=args.force)
            print(f"envleak: installed {path}")
            return EXIT_OK
        if args.action == "uninstall":
            removed = hook.uninstall(args.root)
            print("envleak: hook removed" if removed else "envleak: no hook to remove")
            return EXIT_OK
        print(f"envleak: {hook.status(args.root)}")
        return EXIT_OK
    except (RuntimeError, FileExistsError) as exc:
        print(f"envleak: {exc}", file=sys.stderr)
        return EXIT_USAGE


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "hook":
        return run_hook(argv[1:])
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        print(render_rules())
        return EXIT_OK
    if args.json and args.sarif:
        parser.error("--json and --sarif are mutually exclusive")
    return run_scan(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
