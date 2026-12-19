"""Command-line interface for agent-cred-audit."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Sequence

from .auditor import AuditReport, audit_directory
from .proxy_sim import run_proxy_comparison
from .rules import FAIL_ON_CHOICES, RULES, exceeds_threshold


class _CliUsageError(Exception):
    """Raised for invalid CLI arguments so exit code 1 is distinct from --fail-on (2)."""


class _StrictParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise _CliUsageError(message)


def _positive_int(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Expected positive integer, got {raw!r}") from exc
    if value < 1:
        raise argparse.ArgumentTypeError(f"Value must be >= 1, got {value}")
    return value


def _write_stdout(text: str) -> None:
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write((text + "\n").encode("utf-8"))
        buf.flush()
    else:
        sys.stdout.write(text + "\n")
        sys.stdout.flush()


def _emit_json(payload: dict[str, Any]) -> None:
    _write_stdout(json.dumps(payload, indent=2, ensure_ascii=False))


def _format_audit_text(report: AuditReport) -> str:
    lines = [
        f"Target: {report.target}",
        f"Risk score: {report.risk_score}/100 (max severity: {report.max_severity})",
        (
            f"Files scanned: {report.files_scanned} | skipped: {report.files_skipped} "
            f"| truncated: {report.truncated}"
        ),
        (
            "Severity counts: "
            + ", ".join(f"{k}={v}" for k, v in report.severity_counts.items())
        ),
    ]
    if report.findings:
        lines.append("Findings:")
        for item in report.findings:
            loc = f"{item.rel_path}:{item.line}" if item.line is not None else item.rel_path
            lines.append(f"  [{item.severity}] {item.rule_id} {loc} - {item.message}")
    else:
        lines.append("Findings: none")
    return "\n".join(lines)


def _format_proxy_text(result: dict[str, Any]) -> str:
    base = result["baseline_authorized_call"]
    summary = result["summary"]
    lines = [
        f"MCP Proxy Threat-Model Comparison (ttl_seconds={result['ttl_seconds']})",
        f"Baseline authorized call: static={base['static']}, ephemeral={base['ephemeral']}",
        (
            f"Attack scenarios ({summary['total_attack_scenarios']}): "
            f"static exposed={summary['static_exposed']} blocked={summary['static_blocked']} | "
            f"ephemeral exposed={summary['ephemeral_exposed']} blocked={summary['ephemeral_blocked']}"
        ),
    ]
    for item in result["scenarios"]:
        lines.append(
            f"  - {item['scenario']}: "
            f"static={item['static']['outcome']} ({item['static']['reason']}) | "
            f"ephemeral={item['ephemeral']['outcome']} ({item['ephemeral']['reason']})"
        )
    lines.append(f"Note: {result['scope_note']}")
    return "\n".join(lines)


def _format_rules_text() -> str:
    lines = ["Configured audit rules:"]
    for rule in RULES:
        lines.append(
            f"  - {rule.rule_id} [{rule.severity}, weight={rule.weight}] "
            f"({rule.targets}): {rule.title}"
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = _StrictParser(
        prog="agent-cred-audit",
        description=(
            "Read-only agent host credential-theft heuristic auditor and "
            "synthetic zero-static-secret MCP proxy threat-model harness."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    audit_p = sub.add_parser("audit", help="Run a read-only heuristic audit on a directory.")
    audit_p.add_argument("--target", required=True, help="Directory to audit.")
    audit_p.add_argument(
        "--format",
        choices=("json", "text"),
        default="text",
        help="Output format (default: text).",
    )
    audit_p.add_argument(
        "--max-files",
        type=_positive_int,
        default=1000,
        help="Maximum regular files to read (default: 1000).",
    )
    audit_p.add_argument(
        "--max-bytes",
        type=_positive_int,
        default=262_144,
        help="Maximum bytes per file (default: 262144).",
    )
    audit_p.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="NONE",
        help="Exit code 2 when any finding meets or exceeds this severity (default: NONE).",
    )

    proxy_p = sub.add_parser(
        "proxy-demo",
        help="Run the deterministic static-vs-ephemeral MCP proxy threat-model comparison.",
    )
    proxy_p.add_argument(
        "--ttl-seconds",
        type=_positive_int,
        default=30,
        help="Capability token TTL in seconds (default: 30).",
    )
    proxy_p.add_argument(
        "--format",
        choices=("json", "text"),
        default="text",
        help="Output format (default: text).",
    )

    rules_p = sub.add_parser("list-rules", help="List configured heuristic audit rules.")
    rules_p.add_argument(
        "--format",
        choices=("json", "text"),
        default="text",
        help="Output format (default: text).",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except _CliUsageError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1

    try:
        if args.command == "audit":
            report = audit_directory(
                args.target,
                max_files=args.max_files,
                max_bytes=args.max_bytes,
            )
            if args.format == "json":
                _emit_json(report.to_dict())
            else:
                _write_stdout(_format_audit_text(report))
            if any(exceeds_threshold(f.severity, args.fail_on) for f in report.findings):
                return 2
            return 0

        if args.command == "proxy-demo":
            result = run_proxy_comparison(ttl_seconds=args.ttl_seconds)
            if args.format == "json":
                _emit_json(result)
            else:
                _write_stdout(_format_proxy_text(result))
            return 0

        if args.command == "list-rules":
            if args.format == "json":
                _emit_json({"rules": [rule.to_dict() for rule in RULES]})
            else:
                _write_stdout(_format_rules_text())
            return 0

        sys.stderr.write(f"error: unknown command {args.command!r}\n")
        return 1
    except (FileNotFoundError, NotADirectoryError, ValueError, OSError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1
