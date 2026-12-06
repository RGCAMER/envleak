"""Secret patterns and the entropy check behind them."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    description: str
    severity: str
    pattern: "re.Pattern[str]"


RULES: List[Rule] = [
    Rule(
        "EL001",
        "aws-access-key",
        "AWS access key id",
        "error",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    Rule(
        "EL002",
        "github-token",
        "GitHub token",
        "error",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ),
    Rule(
        "EL003",
        "github-fine-grained-token",
        "GitHub fine-grained token",
        "error",
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
    ),
    Rule(
        "EL004",
        "slack-token",
        "Slack token",
        "error",
        re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    Rule(
        "EL005",
        "stripe-key",
        "Stripe secret key",
        "error",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    ),
    Rule(
        "EL006",
        "openai-key",
        "OpenAI-style API key",
        "error",
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    Rule(
        "EL007",
        "google-api-key",
        "Google API key",
        "error",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    Rule(
        "EL008",
        "private-key",
        "Private key block",
        "error",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    Rule(
        "EL009",
        "jwt",
        "JSON web token",
        "warning",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    Rule(
        "EL010",
        "sendgrid-key",
        "SendGrid API key",
        "error",
        re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
    ),
    Rule(
        "EL011",
        "twilio-key",
        "Twilio API key",
        "warning",
        re.compile(r"\bSK[0-9a-fA-F]{32}\b"),
    ),
]

# key = value lines where the key name promises a credential
ASSIGNMENT = re.compile(
    r"""(?P<key>[A-Za-z0-9_.-]*(?:secret|token|passwd|password|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|auth)[A-Za-z0-9_.-]*)"""
    r"""\s*[:=]\s*"""
    r"""(?P<quote>["']?)(?P<value>[^\s"',;#]{8,})(?P=quote)""",
    re.IGNORECASE,
)
PLACEHOLDER = re.compile(
    r"(\$\{|\$[A-Za-z_]|<[^>]*>|your[_-]?|change[_-]?me|placeholder|example|redacted|dummy|sample|xxxx|\*{3,}|^none$|^null$|^true$|^false$|^0$)",
    re.IGNORECASE,
)
GENERIC_CANDIDATE = re.compile(r"^[A-Za-z0-9_\-+/=.]{16,}$")


def shannon_entropy(value: str) -> float:
    """Bits per character. Random keys score high, prose scores low."""
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def is_placeholder(value: str) -> bool:
    return bool(PLACEHOLDER.search(value))


def looks_random(value: str, threshold: float = 3.5) -> bool:
    """True for strings that look generated rather than typed."""
    if len(value) < 16 or not GENERIC_CANDIDATE.match(value):
        return False
    if not re.search(r"[A-Za-z]", value) or not re.search(r"\d", value):
        return False
    if re.search(r"(.)\1{4,}", value):  # aaaaa, 11111
        return False
    return shannon_entropy(value) >= threshold


def rule_for(rule_id: str) -> Optional[Rule]:
    for rule in RULES:
        if rule.id == rule_id:
            return rule
    return None


def mask(value: str) -> str:
    """Never print a secret whole, even in a terminal or a CI log."""
    text = value or ""
    if len(text) <= 10:
        return "*" * len(text)
    return f"{text[:4]}...{text[-4:]}"
