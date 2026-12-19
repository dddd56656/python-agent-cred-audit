"""Unit tests for the synthetic static-vs-ephemeral MCP proxy harness."""

from __future__ import annotations

import json
import unittest

from agent_cred_audit.proxy_sim import (
    EphemeralOidcProxy,
    StaticSecretProxy,
    _DeterministicClock,
    run_proxy_comparison,
)


class ProxySimTests(unittest.TestCase):
    def test_comparison_runs_all_six_scenarios(self) -> None:
        result = run_proxy_comparison(ttl_seconds=30)
        self.assertEqual(
            result["baseline_authorized_call"],
            {"static": "ALLOWED", "ephemeral": "ALLOWED"},
        )
        self.assertEqual(
            result["summary"],
            {
                "total_attack_scenarios": 6,
                "static_exposed": 6,
                "static_blocked": 0,
                "ephemeral_exposed": 0,
                "ephemeral_blocked": 6,
            },
        )
        names = [item["scenario"] for item in result["scenarios"]]
        self.assertEqual(
            names,
            [
                "env_dump_leak",
                "cross_audience_relay",
                "privilege_escalation_tool",
                "token_replay",
                "post_ttl_reuse",
                "post_rotation_revoke",
            ],
        )
        for item in result["scenarios"]:
            self.assertEqual(item["static"]["outcome"], "EXPOSED")
            self.assertEqual(item["ephemeral"]["outcome"], "BLOCKED")
        self.assertIn("NOT a production OIDC IdP", result["scope_note"])
        # Must remain strictly JSON serializable.
        json.dumps(result)

    def test_static_secret_proxy_behavior(self) -> None:
        proxy = StaticSecretProxy()
        env = proxy.dump_downstream_env()
        self.assertIn("MCP_STATIC_SENTINEL", env)
        self.assertTrue(env["MCP_STATIC_SENTINEL"].startswith("SYNTHETIC-STATIC-DEMO-"))
        token = proxy.issue_token(aud="mcp://files", scope="files:read")
        self.assertFalse(proxy.rotate_key())
        self.assertEqual(
            proxy.authorize(token, expected_aud="mcp://other", required_scope="admin:all").outcome,
            "ALLOWED",
        )
        self.assertEqual(
            proxy.authorize("wrong-value", expected_aud="mcp://files", required_scope="files:read").outcome,
            "BLOCKED",
        )

    def test_ephemeral_proxy_enforces_claims_ttl_nonce_and_rotation(self) -> None:
        clock = _DeterministicClock(start=100.0)
        proxy = EphemeralOidcProxy(clock=clock, max_nonce_entries=2)

        self.assertNotIn("MCP_STATIC_SENTINEL", proxy.dump_downstream_env())

        t1 = proxy.mint_token(aud="mcp://files", scope="files:read", ttl_seconds=10)
        self.assertEqual(
            proxy.verify_and_consume(t1, expected_aud="mcp://files", required_scope="files:read").outcome,
            "ALLOWED",
        )
        replay = proxy.verify_and_consume(t1, expected_aud="mcp://files", required_scope="files:read")
        self.assertEqual((replay.outcome, replay.reason), ("BLOCKED", "nonce_replayed"))

        t_aud = proxy.mint_token(aud="mcp://files", scope="files:read", ttl_seconds=10)
        bad_aud = proxy.verify_and_consume(
            t_aud, expected_aud="mcp://billing", required_scope="files:read"
        )
        self.assertEqual((bad_aud.outcome, bad_aud.reason), ("BLOCKED", "audience_mismatch"))

        t_scope = proxy.mint_token(aud="mcp://files", scope="files:read", ttl_seconds=10)
        bad_scope = proxy.verify_and_consume(
            t_scope, expected_aud="mcp://files", required_scope="files:write"
        )
        self.assertEqual((bad_scope.outcome, bad_scope.reason), ("BLOCKED", "scope_insufficient"))

        t_exp = proxy.mint_token(aud="mcp://files", scope="files:read", ttl_seconds=10)
        clock.advance(10.0)
        expired = proxy.verify_and_consume(
            t_exp, expected_aud="mcp://files", required_scope="files:read"
        )
        self.assertEqual((expired.outcome, expired.reason), ("BLOCKED", "token_expired"))

        t_rot = proxy.mint_token(aud="mcp://files", scope="files:read", ttl_seconds=60)
        old_kid = proxy.active_kid
        new_kid = proxy.rotate_key()
        self.assertNotEqual(old_kid, new_kid)
        rotated = proxy.verify_and_consume(
            t_rot, expected_aud="mcp://files", required_scope="files:read"
        )
        self.assertEqual(
            (rotated.outcome, rotated.reason),
            ("BLOCKED", "key_rotated_or_invalid_signature"),
        )

    def test_ephemeral_proxy_rejects_malformed_and_tampered_tokens(self) -> None:
        proxy = EphemeralOidcProxy()
        self.assertEqual(
            proxy.verify_and_consume("not-a-jwt", expected_aud="a", required_scope="b").reason,
            "malformed_token",
        )
        tok = proxy.mint_token(aud="mcp://files", scope="files:read", ttl_seconds=30)
        h, p, s = tok.split(".")
        tampered = f"{h}.{p}.AAAA"
        self.assertEqual(
            proxy.verify_and_consume(
                tampered, expected_aud="mcp://files", required_scope="files:read"
            ).reason,
            "key_rotated_or_invalid_signature",
        )
        with self.assertRaises(ValueError):
            proxy.mint_token(aud="mcp://files", scope="files:read", ttl_seconds=0)
        with self.assertRaises(ValueError):
            run_proxy_comparison(ttl_seconds=0)

    def test_nonce_table_prunes_and_caps(self) -> None:
        clock = _DeterministicClock(start=1000.0)
        proxy = EphemeralOidcProxy(clock=clock, max_nonce_entries=2)
        for _ in range(4):
            tok = proxy.mint_token(aud="mcp://files", scope="files:read", ttl_seconds=20)
            res = proxy.verify_and_consume(tok, expected_aud="mcp://files", required_scope="files:read")
            self.assertEqual(res.outcome, "ALLOWED")
        # Trigger next prune after 4 inserts (max is 2).
        tok_final = proxy.mint_token(aud="mcp://files", scope="files:read", ttl_seconds=20)
        self.assertEqual(
            proxy.verify_and_consume(
                tok_final, expected_aud="mcp://files", required_scope="files:read"
            ).outcome,
            "ALLOWED",
        )
        # After advancing past expiry, pruning clears all stored nonces.
        clock.advance(21.0)
        fresh = proxy.mint_token(aud="mcp://files", scope="files:read", ttl_seconds=20)
        self.assertEqual(
            proxy.verify_and_consume(
                fresh, expected_aud="mcp://files", required_scope="files:read"
            ).outcome,
            "ALLOWED",
        )
        self.assertEqual(len(proxy._used_jtis), 1)


if __name__ == "__main__":
    unittest.main()
