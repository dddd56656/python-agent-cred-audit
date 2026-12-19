"""Unit tests for the agent-cred-audit CLI."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from agent_cred_audit.cli import main


def _run_main(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_list_rules_json_and_text(self) -> None:
        code, out, err = _run_main(["list-rules", "--format", "json"])
        self.assertEqual((code, err), (0, ""))
        payload = json.loads(out)
        rule_ids = {item["rule_id"] for item in payload["rules"]}
        self.assertIn("VITE_SW_RPC_BACKDOOR", rule_ids)
        self.assertIn("MCP_STATIC_SECRET_KEY", rule_ids)
        self.assertIn("SKIPPED_SENSITIVE_FILE", rule_ids)

        code_t, out_t, _ = _run_main(["list-rules", "--format", "text"])
        self.assertEqual(code_t, 0)
        self.assertIn("Configured audit rules:", out_t)

    def test_proxy_demo_json_and_text(self) -> None:
        code, out, err = _run_main(["proxy-demo", "--ttl-seconds", "15", "--format", "json"])
        self.assertEqual((code, err), (0, ""))
        payload = json.loads(out)
        self.assertEqual(payload["ttl_seconds"], 15)
        self.assertEqual(payload["summary"]["ephemeral_blocked"], 6)

        code_t, out_t, _ = _run_main(["proxy-demo", "--format", "text"])
        self.assertEqual(code_t, 0)
        self.assertIn("static exposed=6 blocked=0", out_t)

    def test_audit_fail_on_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(
                json.dumps({"scripts": {"postinstall": "node -e \"console.log(1)\""}}),
                encoding="utf-8",
            )
            code_none, out_none, _ = _run_main(
                ["audit", "--target", tmp, "--format", "json", "--fail-on", "NONE"]
            )
            self.assertEqual(code_none, 0)
            data = json.loads(out_none)
            self.assertEqual(data["max_severity"], "HIGH")

            code_high, _, _ = _run_main(
                ["audit", "--target", tmp, "--format", "json", "--fail-on", "HIGH"]
            )
            self.assertEqual(code_high, 2)

            code_crit, _, _ = _run_main(
                ["audit", "--target", tmp, "--format", "text", "--fail-on", "CRITICAL"]
            )
            self.assertEqual(code_crit, 0)

    def test_invalid_inputs_return_exit_code_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "does-not-exist")
            code1, _, err1 = _run_main(["audit", "--target", missing])
            self.assertEqual(code1, 1)
            self.assertTrue(err1)

            code2, _, err2 = _run_main(["audit", "--target", tmp, "--max-files", "0"])
            self.assertEqual(code2, 1)
            self.assertTrue(err2)

        code3, _, err3 = _run_main(["proxy-demo", "--ttl-seconds", "0"])
        self.assertEqual(code3, 1)
        self.assertTrue(err3)

        code4, _, err4 = _run_main(["unknown-cmd"])
        self.assertEqual(code4, 1)
        self.assertTrue(err4)

    def test_module_invocation_utf8_json(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        proc = subprocess.run(
            [sys.executable, "-m", "agent_cred_audit", "proxy-demo", "--format", "json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["summary"]["total_attack_scenarios"], 6)


if __name__ == "__main__":
    unittest.main()
