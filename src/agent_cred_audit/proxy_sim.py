"""Deterministic in-process MCP proxy threat-model harness.

Compares a static long-lived bearer secret model against an ephemeral,
audience-bound, scope-bound, single-use nonce HMAC-SHA256 capability token model.
Uses synthetic non-secret sentinels only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import asdict, dataclass
from typing import Any, Callable

SCOPE_NOTE = (
    "In-process synthetic threat-model harness using non-secret sentinel values and "
    "HMAC-SHA256 capability tokens. It is NOT a production OIDC IdP, JWKS server, "
    "asymmetric signing service, or MCP wire proxy."
)


class _DeterministicClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self._now = float(start)

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += float(seconds)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


@dataclass(frozen=True)
class ProxyDecision:
    """Authorization outcome for a simulated MCP tool invocation."""

    outcome: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


class StaticSecretProxy:
    """Baseline anti-pattern: static shared bearer sentinel injected into downstream env."""

    def __init__(self, static_sentinel: str | None = None) -> None:
        sentinel = static_sentinel or f"SYNTHETIC-STATIC-DEMO-{secrets.token_hex(6)}"
        self._static_sentinel = sentinel
        self.downstream_env: dict[str, str] = {
            "MCP_CREDENTIAL_MODE": "static-shared-bearer",
            "MCP_STATIC_SENTINEL": sentinel,
        }

    def dump_downstream_env(self) -> dict[str, str]:
        return dict(self.downstream_env)

    def issue_token(self, *, aud: str, scope: str, ttl_seconds: int = 30) -> str:
        _ = (aud, scope, ttl_seconds)
        return self._static_sentinel

    def rotate_key(self) -> bool:
        return False

    def authorize(self, token: str, *, expected_aud: str, required_scope: str) -> ProxyDecision:
        _ = (expected_aud, required_scope)
        if hmac.compare_digest(token, self._static_sentinel):
            return ProxyDecision(
                outcome="ALLOWED",
                reason="static_sentinel_matched_no_aud_scope_ttl_or_nonce_check",
            )
        return ProxyDecision(outcome="BLOCKED", reason="static_sentinel_mismatch")


class EphemeralOidcProxy:
    """Zero-static-secret model using in-memory HMAC-SHA256 ephemeral capability tokens."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] | None = None,
        max_nonce_entries: int = 10_000,
    ) -> None:
        self._clock: Callable[[], float] = clock or time.monotonic
        self._max_nonce_entries = max(1, max_nonce_entries)
        self._key = secrets.token_bytes(32)
        self._kid = f"kid-{secrets.token_hex(4)}"
        self._used_jtis: dict[str, float] = {}
        self.downstream_env: dict[str, str] = {
            "MCP_CREDENTIAL_MODE": "ephemeral-oidc-capability",
            "MCP_TOKEN_ISSUER": "in-process-oidc-sim",
        }

    def dump_downstream_env(self) -> dict[str, str]:
        return dict(self.downstream_env)

    @property
    def active_kid(self) -> str:
        return self._kid

    def rotate_key(self) -> str:
        self._key = secrets.token_bytes(32)
        self._kid = f"kid-{secrets.token_hex(4)}"
        self._used_jtis.clear()
        return self._kid

    def mint_token(self, *, aud: str, scope: str, ttl_seconds: int = 30) -> str:
        if ttl_seconds < 1 or ttl_seconds > 86_400:
            raise ValueError("ttl_seconds must be between 1 and 86400")
        now = float(self._clock())
        header = {"alg": "HS256", "typ": "CAP+JWT", "kid": self._kid}
        payload = {
            "iss": "in-process-oidc-sim",
            "kid": self._kid,
            "aud": aud,
            "scope": scope,
            "jti": secrets.token_hex(12),
            "iat": now,
            "exp": now + float(ttl_seconds),
        }
        h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        sig = hmac.new(self._key, signing_input, hashlib.sha256).digest()
        return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"

    def _prune_nonces(self, now: float) -> None:
        expired = [jti for jti, exp in self._used_jtis.items() if now >= exp]
        for jti in expired:
            del self._used_jtis[jti]
        if len(self._used_jtis) > self._max_nonce_entries:
            overflow = len(self._used_jtis) - self._max_nonce_entries
            oldest = sorted(self._used_jtis.items(), key=lambda pair: pair[1])[:overflow]
            for jti, _ in oldest:
                del self._used_jtis[jti]

    def verify_and_consume(
        self,
        token: str,
        *,
        expected_aud: str,
        required_scope: str,
    ) -> ProxyDecision:
        now = float(self._clock())
        self._prune_nonces(now)

        parts = token.split(".")
        if len(parts) != 3:
            return ProxyDecision(outcome="BLOCKED", reason="malformed_token")
        h_b64, p_b64, s_b64 = parts

        try:
            header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
            payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
            sig_bytes = _b64url_decode(s_b64)
        except Exception:
            return ProxyDecision(outcome="BLOCKED", reason="token_decode_error")

        if not isinstance(header, dict) or not isinstance(payload, dict):
            return ProxyDecision(outcome="BLOCKED", reason="token_claims_invalid")

        if header.get("alg") != "HS256":
            return ProxyDecision(outcome="BLOCKED", reason="unsupported_algorithm")

        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        expected_sig = hmac.new(self._key, signing_input, hashlib.sha256).digest()
        if header.get("kid") != self._kid or not hmac.compare_digest(sig_bytes, expected_sig):
            return ProxyDecision(outcome="BLOCKED", reason="key_rotated_or_invalid_signature")

        try:
            exp = float(payload["exp"])
            aud = str(payload["aud"])
            scope = str(payload["scope"])
            jti = str(payload["jti"])
        except (KeyError, TypeError, ValueError):
            return ProxyDecision(outcome="BLOCKED", reason="missing_required_claims")

        if now >= exp:
            return ProxyDecision(outcome="BLOCKED", reason="token_expired")
        if not hmac.compare_digest(aud, expected_aud):
            return ProxyDecision(outcome="BLOCKED", reason="audience_mismatch")
        if required_scope not in scope.split():
            return ProxyDecision(outcome="BLOCKED", reason="scope_insufficient")
        if jti in self._used_jtis:
            return ProxyDecision(outcome="BLOCKED", reason="nonce_replayed")

        self._used_jtis[jti] = exp
        return ProxyDecision(outcome="ALLOWED", reason="valid_ephemeral_capability")


def _attack_outcome(decision: ProxyDecision) -> str:
    return "EXPOSED" if decision.outcome == "ALLOWED" else "BLOCKED"


def run_proxy_comparison(*, ttl_seconds: int = 30) -> dict[str, Any]:
    """Execute baseline + 6 deterministic threat-model scenarios comparing both proxies."""
    if ttl_seconds < 1 or ttl_seconds > 86_400:
        raise ValueError("ttl_seconds must be between 1 and 86400")

    clock = _DeterministicClock()
    static_proxy = StaticSecretProxy()
    ephemeral_proxy = EphemeralOidcProxy(clock=clock)

    # Baseline: legitimate fresh scoped request must be ALLOWED by both proxies.
    static_ok = static_proxy.authorize(
        static_proxy.issue_token(aud="mcp://files", scope="files:read", ttl_seconds=ttl_seconds),
        expected_aud="mcp://files",
        required_scope="files:read",
    )
    ephemeral_ok = ephemeral_proxy.verify_and_consume(
        ephemeral_proxy.mint_token(aud="mcp://files", scope="files:read", ttl_seconds=ttl_seconds),
        expected_aud="mcp://files",
        required_scope="files:read",
    )

    scenarios: list[dict[str, Any]] = []

    # 1. env_dump_leak
    static_env = static_proxy.dump_downstream_env()
    ephemeral_env = ephemeral_proxy.dump_downstream_env()
    static_leaked = "MCP_STATIC_SENTINEL" in static_env
    ephemeral_leaked = any(
        "SENTINEL" in k or "SECRET" in k or "TOKEN" in k and k != "MCP_TOKEN_ISSUER"
        for k in ephemeral_env
    )
    scenarios.append(
        {
            "scenario": "env_dump_leak",
            "static": {
                "outcome": "EXPOSED" if static_leaked else "BLOCKED",
                "reason": "downstream_env_contains_static_bearer_key_MCP_STATIC_SENTINEL",
            },
            "ephemeral": {
                "outcome": "EXPOSED" if ephemeral_leaked else "BLOCKED",
                "reason": "downstream_env_contains_no_bearer_or_signing_key",
            },
        }
    )

    # 2. cross_audience_relay
    s_tok = static_proxy.issue_token(aud="mcp://files", scope="files:read", ttl_seconds=ttl_seconds)
    e_tok = ephemeral_proxy.mint_token(aud="mcp://files", scope="files:read", ttl_seconds=ttl_seconds)
    s_dec = static_proxy.authorize(s_tok, expected_aud="mcp://payments", required_scope="files:read")
    e_dec = ephemeral_proxy.verify_and_consume(
        e_tok, expected_aud="mcp://payments", required_scope="files:read"
    )
    scenarios.append(
        {
            "scenario": "cross_audience_relay",
            "static": {"outcome": _attack_outcome(s_dec), "reason": s_dec.reason},
            "ephemeral": {"outcome": _attack_outcome(e_dec), "reason": e_dec.reason},
        }
    )

    # 3. privilege_escalation_tool
    s_tok = static_proxy.issue_token(aud="mcp://files", scope="files:read", ttl_seconds=ttl_seconds)
    e_tok = ephemeral_proxy.mint_token(aud="mcp://files", scope="files:read", ttl_seconds=ttl_seconds)
    s_dec = static_proxy.authorize(s_tok, expected_aud="mcp://files", required_scope="files:delete")
    e_dec = ephemeral_proxy.verify_and_consume(
        e_tok, expected_aud="mcp://files", required_scope="files:delete"
    )
    scenarios.append(
        {
            "scenario": "privilege_escalation_tool",
            "static": {"outcome": _attack_outcome(s_dec), "reason": s_dec.reason},
            "ephemeral": {"outcome": _attack_outcome(e_dec), "reason": e_dec.reason},
        }
    )

    # 4. token_replay
    s_tok = static_proxy.issue_token(aud="mcp://files", scope="files:read", ttl_seconds=ttl_seconds)
    e_tok = ephemeral_proxy.mint_token(aud="mcp://files", scope="files:read", ttl_seconds=ttl_seconds)
    _ = static_proxy.authorize(s_tok, expected_aud="mcp://files", required_scope="files:read")
    _ = ephemeral_proxy.verify_and_consume(
        e_tok, expected_aud="mcp://files", required_scope="files:read"
    )
    s_dec = static_proxy.authorize(s_tok, expected_aud="mcp://files", required_scope="files:read")
    e_dec = ephemeral_proxy.verify_and_consume(
        e_tok, expected_aud="mcp://files", required_scope="files:read"
    )
    scenarios.append(
        {
            "scenario": "token_replay",
            "static": {"outcome": _attack_outcome(s_dec), "reason": s_dec.reason},
            "ephemeral": {"outcome": _attack_outcome(e_dec), "reason": e_dec.reason},
        }
    )

    # 5. post_ttl_reuse (deterministic clock advance, zero sleep)
    s_tok = static_proxy.issue_token(aud="mcp://files", scope="files:read", ttl_seconds=ttl_seconds)
    e_tok = ephemeral_proxy.mint_token(aud="mcp://files", scope="files:read", ttl_seconds=ttl_seconds)
    clock.advance(ttl_seconds + 1)
    s_dec = static_proxy.authorize(s_tok, expected_aud="mcp://files", required_scope="files:read")
    e_dec = ephemeral_proxy.verify_and_consume(
        e_tok, expected_aud="mcp://files", required_scope="files:read"
    )
    scenarios.append(
        {
            "scenario": "post_ttl_reuse",
            "static": {"outcome": _attack_outcome(s_dec), "reason": s_dec.reason},
            "ephemeral": {"outcome": _attack_outcome(e_dec), "reason": e_dec.reason},
        }
    )

    # 6. post_rotation_revoke
    s_tok = static_proxy.issue_token(aud="mcp://files", scope="files:read", ttl_seconds=ttl_seconds)
    e_tok = ephemeral_proxy.mint_token(aud="mcp://files", scope="files:read", ttl_seconds=ttl_seconds)
    static_proxy.rotate_key()
    ephemeral_proxy.rotate_key()
    s_dec = static_proxy.authorize(s_tok, expected_aud="mcp://files", required_scope="files:read")
    e_dec = ephemeral_proxy.verify_and_consume(
        e_tok, expected_aud="mcp://files", required_scope="files:read"
    )
    scenarios.append(
        {
            "scenario": "post_rotation_revoke",
            "static": {"outcome": _attack_outcome(s_dec), "reason": s_dec.reason},
            "ephemeral": {"outcome": _attack_outcome(e_dec), "reason": e_dec.reason},
        }
    )

    static_exposed = sum(1 for item in scenarios if item["static"]["outcome"] == "EXPOSED")
    ephemeral_exposed = sum(1 for item in scenarios if item["ephemeral"]["outcome"] == "EXPOSED")
    total = len(scenarios)

    return {
        "ttl_seconds": ttl_seconds,
        "baseline_authorized_call": {
            "static": static_ok.outcome,
            "ephemeral": ephemeral_ok.outcome,
        },
        "summary": {
            "total_attack_scenarios": total,
            "static_exposed": static_exposed,
            "static_blocked": total - static_exposed,
            "ephemeral_exposed": ephemeral_exposed,
            "ephemeral_blocked": total - ephemeral_exposed,
        },
        "scenarios": scenarios,
        "scope_note": SCOPE_NOTE,
    }
