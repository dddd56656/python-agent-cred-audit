"""Structured heuristic rule definitions and deterministic risk scoring weights."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

SEVERITY_RANK: dict[str, int] = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

FAIL_ON_CHOICES: tuple[str, ...] = ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")


@dataclass(frozen=True)
class RuleSpec:
    """Metadata describing a single audit rule."""

    rule_id: str
    severity: str
    weight: int
    title: str
    description: str
    targets: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="VITE_SW_RPC_BACKDOOR",
        severity="CRITICAL",
        weight=40,
        title="Service-worker RPC middleware hook",
        description=(
            "Flags _sw_RPC markers or server.middlewares.use combined with "
            "service-worker, dynamic code execution, or fetch hooks."
        ),
        targets="source and build config files",
    ),
    RuleSpec(
        rule_id="PKG_LIFECYCLE_EXEC",
        severity="HIGH",
        weight=25,
        title="Risky package.json lifecycle script",
        description=(
            "Flags preinstall/install/postinstall/prepare scripts executing "
            "download-and-shell pipes, encoded PowerShell, node -e, or base64 decode pipes."
        ),
        targets="package.json",
    ),
    RuleSpec(
        rule_id="AGENT_HOST_CRED_PATH",
        severity="HIGH",
        weight=25,
        title="Agent host or cloud credential path reference",
        description=(
            "Flags references to coding-agent host directories, SSH/AWS credential "
            "files, Roaming AppData auth paths, or OS credential-dump commands."
        ),
        targets="source and script files",
    ),
    RuleSpec(
        rule_id="ENV_EXFIL_COMBO",
        severity="HIGH",
        weight=25,
        title="Bulk environment read combined with outbound network call",
        description=(
            "Flags files combining bulk process environment enumeration with "
            "HTTP POST or outbound upload primitives."
        ),
        targets="source and script files",
    ),
    RuleSpec(
        rule_id="MCP_STATIC_SECRET_KEY",
        severity="MEDIUM",
        weight=10,
        title="Static secret-like env key in MCP configuration",
        description=(
            "Flags MCP JSON server env entries whose key name suggests a static "
            "credential. Reports only the key name and never emits the value."
        ),
        targets="MCP JSON configuration files",
    ),
    RuleSpec(
        rule_id="MCP_UNPINNED_LAUNCHER",
        severity="MEDIUM",
        weight=10,
        title="Unpinned npx launcher or cleartext remote MCP endpoint",
        description=(
            "Flags npx -y launchers without an exact version pin or non-loopback "
            "http:// remote MCP URLs."
        ),
        targets="MCP JSON configuration files",
    ),
    RuleSpec(
        rule_id="SENSITIVE_FILE_PRESENT",
        severity="MEDIUM",
        weight=5,
        title="Sensitive filename present (metadata only)",
        description=(
            "Notes the presence of a sensitive filename pattern without opening "
            "or reading the file contents."
        ),
        targets="sensitive filenames",
    ),
    RuleSpec(
        rule_id="SKIPPED_SENSITIVE_FILE",
        severity="INFO",
        weight=0,
        title="Sensitive file skipped by content guard",
        description="Confirms a sensitive file was skipped before any content read.",
        targets="sensitive filenames",
    ),
    RuleSpec(
        rule_id="SYMLINK_SKIPPED",
        severity="INFO",
        weight=0,
        title="Symlink or reparse point skipped",
        description="Confirms a symlink or reparse point was not followed.",
        targets="symlinks and reparse points",
    ),
    RuleSpec(
        rule_id="MALFORMED_CONFIG",
        severity="LOW",
        weight=3,
        title="Malformed JSON configuration",
        description="Reports package.json or MCP config files that failed JSON parsing.",
        targets="package.json and MCP JSON files",
    ),
)

RULES_BY_ID: dict[str, RuleSpec] = {rule.rule_id: rule for rule in RULES}

_WEIGHT_OVERRIDES: dict[tuple[str, str], int] = {
    ("PKG_LIFECYCLE_EXEC", "CRITICAL"): 35,
    ("MCP_STATIC_SECRET_KEY", "HIGH"): 15,
    ("SENSITIVE_FILE_PRESENT", "INFO"): 0,
}


def weight_for_finding(rule_id: str, severity: str) -> int:
    """Return the deterministic risk weight for a finding."""
    if (rule_id, severity) in _WEIGHT_OVERRIDES:
        return _WEIGHT_OVERRIDES[(rule_id, severity)]
    spec = RULES_BY_ID.get(rule_id)
    if spec is None:
        return 0
    return spec.weight


def compute_risk_score(findings: list[tuple[str, str]]) -> int:
    """Compute a capped 0-100 risk score from (rule_id, severity) pairs."""
    total = sum(weight_for_finding(rule_id, severity) for rule_id, severity in findings)
    return min(100, total)


def exceeds_threshold(severity: str, fail_on: str) -> bool:
    """Return True when severity meets or exceeds the fail-on threshold."""
    if fail_on == "NONE":
        return False
    return SEVERITY_RANK[severity] >= SEVERITY_RANK[fail_on]
