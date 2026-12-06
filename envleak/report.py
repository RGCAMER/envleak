"""Output rendering for envleak."""

from __future__ import annotations

import json
from typing import Dict, List

from . import __version__
from .rules import RULES, mask
from .scan import Finding

COLORS = {
    "error": "\033[31m",
    "warning": "\033[33m",
    "info": "\033[36m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "reset": "\033[0m",
}

HINTS: Dict[str, str] = {
    "EL001": "Rotate the key in IAM, then load it from the environment.",
    "EL002": "Revoke the token on GitHub, then pass it through the environment.",
    "EL003": "Revoke the fine-grained token, then pass it through the environment.",
    "EL004": "Revoke the Slack token and store it as a secret in your CI.",
    "EL005": "Roll the Stripe key in the dashboard; live keys must never sit in a repo.",
    "EL006": "Revoke the key and read it from the environment at runtime.",
    "EL007": "Restrict and rotate the key in Google Cloud console.",
    "EL008": "Remove the key from the repo, generate a new pair, and never commit the private half.",
    "EL009": "Tokens expire, but a leaked one is still a session; revoke it.",
    "EL010": "Revoke the SendGrid key and load it from the environment.",
    "EL011": "Revoke the Twilio key in the console.",
    "EL100": "If this is a real credential, move it to an environment variable and rotate it.",
}

SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}


def _paint(text: str, color: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{COLORS[color]}{text}{COLORS['reset']}"


def counts(findings: List[Finding]) -> Dict[str, int]:
    out = {"error": 0, "warning": 0, "info": 0}
    for finding in findings:
        out[finding.severity] = out.get(finding.severity, 0) + 1
    return out


def render_text(findings: List[Finding], files_scanned: int, color: bool = False, quiet: bool = False) -> str:
    lines: List[str] = []
    totals = counts(findings)
    if not quiet:
        lines.append(
            _paint(f"envleak {__version__}: {files_scanned} file(s) scanned, {len(findings)} finding(s)", "bold", color)
        )
        lines.append("")
        for finding in findings:
            label = _paint(f"{finding.severity:<7}", finding.severity, color)
            where = f"{finding.path}:{finding.line}" if finding.line else finding.path
            commit = f" ({finding.commit[:8]})" if finding.commit else ""
            lines.append(f"  {label} {finding.rule} {where}{commit}  {finding.name}")
            lines.append(_paint(f"          found: {mask(finding.match)}", "dim", color))
            hint = HINTS.get(finding.rule)
            if hint:
                lines.append(_paint(f"          fix:   {hint}", "dim", color))
            lines.append(_paint(f"          id:    {finding.fingerprint}", "dim", color))
        lines.append("")
    summary = f"{totals['error']} error(s), {totals['warning']} warning(s), {totals['info']} info"
    if not findings:
        summary = f"clean: {files_scanned} file(s) scanned, no secrets found"
    lines.append(_paint(summary, "bold" if totals["error"] else "dim", color))
    return "\n".join(lines)


def render_json(findings: List[Finding], files_scanned: int) -> str:
    payload = {
        "tool": "envleak",
        "version": __version__,
        "files_scanned": files_scanned,
        "counts": counts(findings),
        "findings": [finding.to_dict() for finding in findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_sarif(findings: List[Finding]) -> str:
    rules = [
        {
            "id": rule.id,
            "name": rule.name,
            "shortDescription": {"text": rule.description},
            "defaultConfiguration": {"level": SARIF_LEVEL[rule.severity]},
            "helpUri": "https://github.com/RGCAMER/envleak#rules",
        }
        for rule in RULES
    ]
    results = [
        {
            "ruleId": finding.rule,
            "level": SARIF_LEVEL[finding.severity],
            "message": {"text": f"{finding.name} found in {finding.path}:{finding.line} ({mask(finding.match)})"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.path},
                        "region": {"startLine": max(1, finding.line)},
                    }
                }
            ],
            "partialFingerprints": {"envleak/v1": finding.fingerprint},
        }
        for finding in findings
    ]
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "envleak",
                        "version": __version__,
                        "informationUri": "https://github.com/RGCAMER/envleak",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_rules() -> str:
    rows = ["RULE   SEVERITY  NAME                        DESCRIPTION"]
    for rule in RULES:
        rows.append(f"{rule.id}  {rule.severity:<9} {rule.name:<27} {rule.description}")
    rows.append("EL100  warning   high-entropy-assignment     Credential-named assignment with a random-looking value")
    return "\n".join(rows)
