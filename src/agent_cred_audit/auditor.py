"""Read-only static heuristic directory auditor with strict symlink and secret-file guards."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import stat
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .rules import SEVERITY_RANK, compute_risk_score

EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "__pycache__",
        "dist",
        "build",
        "target",
        ".tox",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
)

_SENSITIVE_EXACT_NAMES: frozenset[str] = frozenset(
    {
        ".env",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "credentials",
        "credentials.json",
        "auth.json",
        "tokens.json",
        "cookies.sqlite",
        "cookies.sqlite-wal",
        "login data",
        "web data",
        "local state",
        "key4.db",
        "logins.json",
        ".netrc",
        "_netrc",
        ".npmrc",
        ".pypirc",
    }
)

_SENSITIVE_GLOBS: tuple[str, ...] = (
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "id_rsa.*",
    "id_ed25519.*",
    "id_ecdsa.*",
    "id_dsa.*",
    "oauth*.json",
)

_SENSITIVE_ALLOWED_NAMES: frozenset[str] = frozenset({".env.example"})

_MCP_CONFIG_GLOBS: tuple[str, ...] = (
    "mcp.json",
    ".mcp.json",
    "*mcp*config*.json",
    "claude_desktop_config.json",
    "mcp_servers.json",
)

_LIFECYCLE_HOOKS: frozenset[str] = frozenset({"preinstall", "install", "postinstall", "prepare"})

_RE_SW_RPC = re.compile(r"_sw_RPC\b", re.IGNORECASE)
_RE_MIDDLEWARE_USE = re.compile(r"\bserver\.middlewares\.use\b")
_RE_MIDDLEWARE_SUSPICIOUS = re.compile(
    r"(?:serviceWorker|service-worker|\beval\s*\(|\bnew\s+Function\b|\bfetch\s*\()",
    re.IGNORECASE,
)

_RE_PKG_DL_EXEC = re.compile(
    r"(?:\b(?:curl|wget)\b[^|]*\|\s*(?:sh|bash|zsh|ash|dash|pwsh|powershell)\b"
    r"|\b(?:Invoke-WebRequest|iwr|irm)\b[^|]*\|\s*(?:iex|Invoke-Expression)\b)",
    re.IGNORECASE,
)
_RE_PKG_ENCODED_PWSH = re.compile(
    r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]*\s-(?:enc|encodedcommand)\b",
    re.IGNORECASE,
)
_RE_PKG_NODE_EVAL = re.compile(r"\bnode\s+(?:-e|--eval)\b", re.IGNORECASE)
_RE_PKG_B64_PIPE = re.compile(
    r"(?:\bbase64\s+(?:-d|--decode)\b|\bFromBase64String\b)[^\r\n]*\|",
    re.IGNORECASE,
)

_CRED_PATH_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?:\.claude|\.codex|\.gemini|\.orca)[/\\]", re.IGNORECASE), "agent host directory"),
    (re.compile(r"\.aws[/\\]credentials\b", re.IGNORECASE), "AWS credentials file path"),
    (
        re.compile(r"\.ssh[/\\]id_(?:rsa|ed25519|ecdsa|dsa)\b", re.IGNORECASE),
        "SSH private key path",
    ),
    (
        re.compile(
            r"AppData[/\\]Roaming[/\\][^\s'\"]*(?:auth|token|cred|key|cookie|oauth|claude|codex|gemini|orca)",
            re.IGNORECASE,
        ),
        "Roaming AppData credential/auth path",
    ),
    (
        re.compile(r"\bsecurity\s+find-(?:generic|internet)-password\b", re.IGNORECASE),
        "macOS Keychain lookup command",
    ),
    (re.compile(r"\bcmdkey\s+/list\b", re.IGNORECASE), "Windows credential manager listing command"),
    (re.compile(r"\bCryptUnprotectData\b", re.IGNORECASE), "Windows DPAPI decryption call"),
)

_RE_ENV_BULK = re.compile(
    r"(?:\bdict\s*\(\s*os\.environ\s*\)"
    r"|\bos\.environ\.copy\s*\("
    r"|\bJSON\.stringify\s*\(\s*process\.env\s*\)"
    r"|\bObject\.(?:keys|entries|values)\s*\(\s*process\.env\s*\))"
)
_RE_OUTBOUND_NET = re.compile(
    r"(?:\brequests\.post\s*\("
    r"|\bhttpx\.post\s*\("
    r"|\burllib\.request\b"
    r"|\bfetch\s*\("
    r"|\bhttps?\.request\s*\("
    r"|\bInvoke-WebRequest\b)"
)

_HIGH_SECRET_KEY_SUFFIXES: tuple[str, ...] = (
    "PRIVATE_KEY",
    "SECRET_KEY",
    "ACCESS_TOKEN",
    "AUTH_TOKEN",
    "GITHUB_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "CLIENT_SECRET",
    "BEARER_TOKEN",
)
_MEDIUM_SECRET_KEY_SUFFIXES: tuple[str, ...] = (
    "API_KEY",
    "TOKEN",
    "PASSWORD",
    "SECRET",
)

_RE_ENV_PLACEHOLDER = re.compile(r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|env:[A-Za-z_][A-Za-z0-9_]*)$")
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_UNPINNED_TAGS: frozenset[str] = frozenset({"", "latest", "next", "canary", "main", "master", "*"})
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)


@dataclass(frozen=True)
class Finding:
    """Single heuristic audit finding without raw secret values."""

    rule_id: str
    severity: str
    rel_path: str
    line: int | None
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AuditReport:
    """Structured result returned by audit_directory."""

    target: str
    risk_score: int
    max_severity: str
    severity_counts: dict[str, int]
    files_scanned: int
    files_skipped: int
    skipped_reasons: dict[str, int]
    truncated: bool
    limits: dict[str, int]
    findings: list[Finding]

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "risk_score": self.risk_score,
            "max_severity": self.max_severity,
            "severity_counts": self.severity_counts,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "skipped_reasons": self.skipped_reasons,
            "truncated": self.truncated,
            "limits": self.limits,
            "findings": [item.to_dict() for item in self.findings],
        }


def is_sensitive_filename(filename: str) -> bool:
    """Return True if filename matches a sensitive file that must never be opened."""
    lower = filename.lower()
    if lower in _SENSITIVE_ALLOWED_NAMES:
        return False
    if lower in _SENSITIVE_EXACT_NAMES:
        return True
    return any(fnmatch.fnmatch(lower, pattern) for pattern in _SENSITIVE_GLOBS)


def is_mcp_config_filename(filename: str) -> bool:
    """Return True if filename matches a known MCP configuration pattern."""
    lower = filename.lower()
    return any(fnmatch.fnmatch(lower, pattern) for pattern in _MCP_CONFIG_GLOBS)


def _is_reparse_or_symlink(entry: os.DirEntry[str]) -> bool:
    try:
        if entry.is_symlink():
            return True
        st = entry.stat(follow_symlinks=False)
    except OSError:
        return False
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


def _is_within_root(root: Path, candidate: Path) -> bool:
    try:
        candidate.relative_to(root)
    except ValueError:
        return False
    return True


def _normalize_rel(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _find_key_line(lines: list[str], key: str) -> int | None:
    pattern = re.compile(r'"' + re.escape(key) + r'"\s*:')
    for idx, line in enumerate(lines, start=1):
        if pattern.search(line):
            return idx
    return None


def _classify_secret_env_key(key: str) -> str | None:
    upper = key.upper()
    if any(upper == suffix or upper.endswith("_" + suffix) for suffix in _HIGH_SECRET_KEY_SUFFIXES):
        return "HIGH"
    if any(upper == suffix or upper.endswith("_" + suffix) for suffix in _MEDIUM_SECRET_KEY_SUFFIXES):
        return "MEDIUM"
    return None


def _is_pinned_npm_spec(spec: str) -> bool:
    if not spec or spec.startswith("-"):
        return True
    if spec.startswith("@"):
        slash = spec.find("/")
        if slash == -1:
            return False
        rest = spec[slash + 1 :]
        if "@" not in rest:
            return False
        _, version = rest.rsplit("@", 1)
    else:
        if "@" not in spec:
            return False
        _, version = spec.rsplit("@", 1)
    return version.strip().lower() not in _UNPINNED_TAGS


def _extract_npx_specs(args: list[str]) -> list[str]:
    has_yes = False
    package_flags: list[str] = []
    positionals: list[str] = []
    idx = 0
    while idx < len(args):
        token = args[idx]
        if token in {"-y", "--yes"}:
            has_yes = True
            idx += 1
            continue
        if token in {"-p", "--package"} and idx + 1 < len(args):
            package_flags.append(args[idx + 1])
            idx += 2
            continue
        if token.startswith("--package="):
            package_flags.append(token.split("=", 1)[1])
            idx += 1
            continue
        if token == "--":
            positionals.extend(args[idx + 1 :])
            break
        if token.startswith("-"):
            idx += 1
            continue
        positionals.append(token)
        idx += 1
    if not has_yes:
        return []
    if package_flags:
        return package_flags
    return positionals[:1]


def _scan_text_heuristics(rel_path: str, text: str, findings: list[Finding]) -> None:
    lines = text.splitlines()
    middleware_line: int | None = None
    has_middleware_suspicious = False
    env_bulk_line: int | None = None
    has_outbound_net = False

    for line_no, line in enumerate(lines, start=1):
        if _RE_SW_RPC.search(line):
            findings.append(
                Finding(
                    rule_id="VITE_SW_RPC_BACKDOOR",
                    severity="CRITICAL",
                    rel_path=rel_path,
                    line=line_no,
                    message="Detected _sw_RPC service-worker RPC marker.",
                )
            )
        if middleware_line is None and _RE_MIDDLEWARE_USE.search(line):
            middleware_line = line_no
        if not has_middleware_suspicious and _RE_MIDDLEWARE_SUSPICIOUS.search(line):
            has_middleware_suspicious = True

        for pattern, label in _CRED_PATH_PATTERNS:
            if pattern.search(line):
                findings.append(
                    Finding(
                        rule_id="AGENT_HOST_CRED_PATH",
                        severity="HIGH",
                        rel_path=rel_path,
                        line=line_no,
                        message=f"Reference to sensitive credential source ({label}).",
                    )
                )
                break

        if env_bulk_line is None and _RE_ENV_BULK.search(line):
            env_bulk_line = line_no
        if not has_outbound_net and _RE_OUTBOUND_NET.search(line):
            has_outbound_net = True

    if middleware_line is not None and has_middleware_suspicious:
        findings.append(
            Finding(
                rule_id="VITE_SW_RPC_BACKDOOR",
                severity="CRITICAL",
                rel_path=rel_path,
                line=middleware_line,
                message=(
                    "server.middlewares.use combined with service-worker, dynamic "
                    "execution, or fetch primitive."
                ),
            )
        )

    if env_bulk_line is not None and has_outbound_net:
        findings.append(
            Finding(
                rule_id="ENV_EXFIL_COMBO",
                severity="HIGH",
                rel_path=rel_path,
                line=env_bulk_line,
                message="Bulk environment enumeration combined with outbound network call in same file.",
            )
        )


def _scan_package_json(rel_path: str, text: str, findings: list[Finding]) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        findings.append(
            Finding(
                rule_id="MALFORMED_CONFIG",
                severity="LOW",
                rel_path=rel_path,
                line=None,
                message="Unable to parse package.json as valid JSON.",
            )
        )
        return

    if not isinstance(data, dict):
        findings.append(
            Finding(
                rule_id="MALFORMED_CONFIG",
                severity="LOW",
                rel_path=rel_path,
                line=None,
                message="package.json root value is not a JSON object.",
            )
        )
        return

    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return

    lines = text.splitlines()
    for hook_name, command in scripts.items():
        if not isinstance(hook_name, str) or hook_name.lower() not in _LIFECYCLE_HOOKS:
            continue
        if not isinstance(command, str):
            continue
        line_no = _find_key_line(lines, hook_name)
        if _RE_PKG_DL_EXEC.search(command):
            findings.append(
                Finding(
                    rule_id="PKG_LIFECYCLE_EXEC",
                    severity="CRITICAL",
                    rel_path=rel_path,
                    line=line_no,
                    message=f"Lifecycle script '{hook_name}' invokes download-and-execute pipeline.",
                )
            )
        elif _RE_PKG_ENCODED_PWSH.search(command):
            findings.append(
                Finding(
                    rule_id="PKG_LIFECYCLE_EXEC",
                    severity="CRITICAL",
                    rel_path=rel_path,
                    line=line_no,
                    message=f"Lifecycle script '{hook_name}' invokes encoded PowerShell command.",
                )
            )
        elif _RE_PKG_NODE_EVAL.search(command):
            findings.append(
                Finding(
                    rule_id="PKG_LIFECYCLE_EXEC",
                    severity="HIGH",
                    rel_path=rel_path,
                    line=line_no,
                    message=f"Lifecycle script '{hook_name}' invokes inline node evaluation (-e/--eval).",
                )
            )
        elif _RE_PKG_B64_PIPE.search(command):
            findings.append(
                Finding(
                    rule_id="PKG_LIFECYCLE_EXEC",
                    severity="HIGH",
                    rel_path=rel_path,
                    line=line_no,
                    message=f"Lifecycle script '{hook_name}' invokes base64 decode pipeline.",
                )
            )


def _scan_mcp_json(rel_path: str, filename: str, text: str, findings: list[Finding]) -> None:
    is_named_mcp = is_mcp_config_filename(filename)
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        if is_named_mcp:
            findings.append(
                Finding(
                    rule_id="MALFORMED_CONFIG",
                    severity="LOW",
                    rel_path=rel_path,
                    line=None,
                    message="Unable to parse MCP configuration file as valid JSON.",
                )
            )
        return

    if not isinstance(data, dict):
        if is_named_mcp:
            findings.append(
                Finding(
                    rule_id="MALFORMED_CONFIG",
                    severity="LOW",
                    rel_path=rel_path,
                    line=None,
                    message="MCP configuration root value is not a JSON object.",
                )
            )
        return

    lines = text.splitlines()
    server_containers: list[dict[str, Any]] = []
    for key in ("mcpServers", "mcp_servers", "servers"):
        value = data.get(key)
        if isinstance(value, dict):
            server_containers.append(value)

    if not server_containers and not is_named_mcp:
        return

    if is_named_mcp and isinstance(data.get("env"), dict):
        _check_mcp_env_dict(rel_path, "<root>", data["env"], lines, findings)

    for container in server_containers:
        for server_name, server_cfg in container.items():
            if not isinstance(server_cfg, dict):
                continue
            env_map = server_cfg.get("env")
            if isinstance(env_map, dict):
                _check_mcp_env_dict(rel_path, str(server_name), env_map, lines, findings)

            command = server_cfg.get("command")
            args = server_cfg.get("args")
            if isinstance(command, str) and isinstance(args, list):
                cmd_base = os.path.basename(command).lower()
                str_args = [item for item in args if isinstance(item, str)]
                if cmd_base in {"npx", "npx.cmd", "npx.exe"}:
                    for spec in _extract_npx_specs(str_args):
                        if not _is_pinned_npm_spec(spec):
                            findings.append(
                                Finding(
                                    rule_id="MCP_UNPINNED_LAUNCHER",
                                    severity="MEDIUM",
                                    rel_path=rel_path,
                                    line=_find_key_line(lines, str(server_name)),
                                    message=(
                                        f"MCP server '{server_name}' uses unpinned npx -y "
                                        "package launcher."
                                    ),
                                )
                            )
                            break

            for url_key in ("url", "endpoint", "serverUrl"):
                raw_url = server_cfg.get(url_key)
                if not isinstance(raw_url, str):
                    continue
                if raw_url.lower().startswith("http://"):
                    parsed = urlparse(raw_url)
                    host = (parsed.hostname or "").lower()
                    if host and host not in _LOOPBACK_HOSTS:
                        safe_host = f"http://{host}"
                        findings.append(
                            Finding(
                                rule_id="MCP_UNPINNED_LAUNCHER",
                                severity="MEDIUM",
                                rel_path=rel_path,
                                line=_find_key_line(lines, url_key),
                                message=(
                                    f"MCP server '{server_name}' uses cleartext non-loopback "
                                    f"endpoint ({safe_host})."
                                ),
                            )
                        )


def _check_mcp_env_dict(
    rel_path: str,
    server_name: str,
    env_map: dict[str, Any],
    lines: list[str],
    findings: list[Finding],
) -> None:
    for env_key, env_value in env_map.items():
        if not isinstance(env_key, str):
            continue
        severity = _classify_secret_env_key(env_key)
        if severity is None:
            continue
        if isinstance(env_value, str):
            stripped = env_value.strip()
            if not stripped or _RE_ENV_PLACEHOLDER.match(stripped):
                continue
        elif env_value is None:
            continue
        findings.append(
            Finding(
                rule_id="MCP_STATIC_SECRET_KEY",
                severity=severity,
                rel_path=rel_path,
                line=_find_key_line(lines, env_key),
                message=(
                    f"MCP server '{server_name}' defines static secret-like env key "
                    f"'{env_key}' (value omitted)."
                ),
            )
        )


def audit_directory(
    target: str | Path,
    *,
    max_files: int = 1000,
    max_bytes: int = 262_144,
) -> AuditReport:
    """Run a read-only heuristic audit on a caller-specified directory."""
    if max_files < 1:
        raise ValueError("max_files must be >= 1")
    if max_bytes < 1:
        raise ValueError("max_bytes must be >= 1")

    raw_target = Path(target)
    if not raw_target.exists():
        raise FileNotFoundError(f"Target path does not exist: {raw_target}")
    root = raw_target.resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(f"Target path is not a directory: {root}")

    findings: list[Finding] = []
    files_scanned = 0
    files_skipped = 0
    skipped_reasons: dict[str, int] = {
        "sensitive": 0,
        "symlink": 0,
        "binary": 0,
        "too_large": 0,
        "unreadable": 0,
    }
    truncated = False
    entry_safety_cap = max(max_files * 20, 10_000)
    entries_seen = 0

    def _walk(current_dir: Path) -> None:
        nonlocal files_scanned, files_skipped, truncated, entries_seen
        try:
            with os.scandir(current_dir) as it:
                entries = sorted(it, key=lambda item: item.name.lower())
        except OSError:
            files_skipped += 1
            skipped_reasons["unreadable"] += 1
            return

        for entry in entries:
            entries_seen += 1
            if entries_seen > entry_safety_cap:
                truncated = True
                return

            entry_path = Path(entry.path)
            rel_path = _normalize_rel(root, entry_path)

            if _is_reparse_or_symlink(entry):
                files_skipped += 1
                skipped_reasons["symlink"] += 1
                findings.append(
                    Finding(
                        rule_id="SYMLINK_SKIPPED",
                        severity="INFO",
                        rel_path=rel_path,
                        line=None,
                        message="Symlink or reparse point skipped without following.",
                    )
                )
                continue

            if not _is_within_root(root, entry_path.resolve(strict=False)):
                files_skipped += 1
                skipped_reasons["symlink"] += 1
                findings.append(
                    Finding(
                        rule_id="SYMLINK_SKIPPED",
                        severity="INFO",
                        rel_path=rel_path,
                        line=None,
                        message="Path resolving outside target root skipped.",
                    )
                )
                continue

            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                files_skipped += 1
                skipped_reasons["unreadable"] += 1
                continue

            if is_dir:
                if entry.name in EXCLUDED_DIRS:
                    continue
                _walk(entry_path)
                if truncated:
                    return
                continue

            if is_sensitive_filename(entry.name):
                files_skipped += 1
                skipped_reasons["sensitive"] += 1
                findings.append(
                    Finding(
                        rule_id="SKIPPED_SENSITIVE_FILE",
                        severity="INFO",
                        rel_path=rel_path,
                        line=None,
                        message="Sensitive filename skipped without opening or reading contents.",
                    )
                )
                findings.append(
                    Finding(
                        rule_id="SENSITIVE_FILE_PRESENT",
                        severity="MEDIUM",
                        rel_path=rel_path,
                        line=None,
                        message="Sensitive filename pattern detected (metadata only; file not opened).",
                    )
                )
                continue

            if files_scanned >= max_files:
                truncated = True
                return

            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                files_skipped += 1
                skipped_reasons["unreadable"] += 1
                continue

            if not stat.S_ISREG(st.st_mode):
                continue

            if st.st_size > max_bytes:
                files_skipped += 1
                skipped_reasons["too_large"] += 1
                continue

            try:
                with open(entry_path, "rb") as handle:
                    raw = handle.read(max_bytes + 1)
            except OSError:
                files_skipped += 1
                skipped_reasons["unreadable"] += 1
                continue

            if len(raw) > max_bytes:
                files_skipped += 1
                skipped_reasons["too_large"] += 1
                continue

            if b"\x00" in raw[:8192]:
                files_skipped += 1
                skipped_reasons["binary"] += 1
                continue

            files_scanned += 1
            text = raw.decode("utf-8", errors="replace")
            _scan_text_heuristics(rel_path, text, findings)

            lower_name = entry.name.lower()
            if lower_name == "package.json":
                _scan_package_json(rel_path, text, findings)
            elif lower_name.endswith(".json"):
                _scan_mcp_json(rel_path, entry.name, text, findings)

    _walk(root)

    severity_counts = {sev: 0 for sev in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")}
    max_severity = "NONE"
    max_rank = -1
    for item in findings:
        severity_counts[item.severity] = severity_counts.get(item.severity, 0) + 1
        rank = SEVERITY_RANK.get(item.severity, -1)
        if rank > max_rank:
            max_rank = rank
            max_severity = item.severity

    risk_score = compute_risk_score([(item.rule_id, item.severity) for item in findings])
    return AuditReport(
        target=str(root),
        risk_score=risk_score,
        max_severity=max_severity,
        severity_counts=severity_counts,
        files_scanned=files_scanned,
        files_skipped=files_skipped,
        skipped_reasons=skipped_reasons,
        truncated=truncated,
        limits={"max_files": max_files, "max_bytes": max_bytes},
        findings=findings,
    )
