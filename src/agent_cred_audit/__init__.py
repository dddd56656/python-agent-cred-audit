"""Read-only agent host credential-theft auditor and MCP proxy threat-model harness."""

from .auditor import AuditReport, Finding, audit_directory
from .proxy_sim import EphemeralOidcProxy, ProxyDecision, StaticSecretProxy, run_proxy_comparison
from .rules import FAIL_ON_CHOICES, RULES, RuleSpec

__version__ = "0.1.0"

__all__ = [
    "AuditReport",
    "EphemeralOidcProxy",
    "FAIL_ON_CHOICES",
    "Finding",
    "ProxyDecision",
    "RULES",
    "RuleSpec",
    "StaticSecretProxy",
    "__version__",
    "audit_directory",
    "run_proxy_comparison",
]
