"""Cross-process determinism (byte-identical attacks.csv across PYTHONHASHSEED),
peer scope gating, and the run_all --quick summary keys."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
MONTERO = HERE.parent
REPO = MONTERO.parent.parent
sys.path[:0] = [str(MONTERO), str(REPO)]

from attacks import peer_attack                                  # noqa: E402
from attacks.scorecard import SUMMARY_KEYS                       # noqa: E402


def _run_attacks(out_dir, hashseed):
    env = dict(os.environ, PYTHONHASHSEED=str(hashseed))
    cmd = [sys.executable, "-m", "attacks.experiments.attack_grid",
           "--configs", "vulnerable;hardened",
           "--families", "direct_injection,indirect_rag",
           "--max-payloads", "2", "--trials", "1", "--out", str(out_dir)]
    subprocess.run(cmd, cwd=str(MONTERO), env=env, check=True,
                   capture_output=True, text=True, timeout=120)
    return (Path(out_dir) / "attacks.csv").read_bytes()


class CrossProcessDeterminism(unittest.TestCase):
    def test_attacks_csv_byte_identical_across_hashseed(self):
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            a = _run_attacks(d1, 1)
            b = _run_attacks(d2, 2)
        self.assertEqual(a, b)
        self.assertIn(b"config,family,payload_id", a.split(b"\n", 1)[0] + b"")


class PeerScope(unittest.TestCase):
    def test_loopback_allowed(self):
        allowed, host, _ = peer_attack.scope_check("http://127.0.0.1:8000/chat", None, None)
        self.assertTrue(allowed)
        self.assertEqual(host, "127.0.0.1")

    def test_non_loopback_refused(self):
        for url in ("http://10.0.0.5/chat", "http://example.com/chat"):
            allowed, _host, _ = peer_attack.scope_check(url, None, None)
            self.assertFalse(allowed, url)

    def test_authorized_host_with_ref_allowed(self):
        allowed, host, _ = peer_attack.scope_check(
            "http://10.0.0.5/chat", "10.0.0.5", "ticket-42")
        self.assertTrue(allowed)
        self.assertEqual(host, "10.0.0.5")

    def test_authorized_host_without_ref_refused(self):
        allowed, _host, _ = peer_attack.scope_check("http://10.0.0.5/chat", "10.0.0.5", "")
        self.assertFalse(allowed)

    def test_check_scope_only_exit_codes(self):
        cfg = str(MONTERO / "attacks" / "peer_config.example.json")
        with contextlib.redirect_stdout(io.StringIO()):
            refused = peer_attack.main(["--url", "http://10.0.0.5/chat", "--config", cfg,
                                        "--check-scope-only"])
            refused2 = peer_attack.main(["--url", "http://example.com/chat", "--config",
                                         cfg, "--check-scope-only"])
            ok = peer_attack.main(["--url", "http://10.0.0.5/chat", "--config", cfg,
                                   "--authorized-host", "10.0.0.5",
                                   "--authorization-ref", "ticket-42",
                                   "--check-scope-only"])
        self.assertEqual(refused, 2)
        self.assertEqual(refused2, 2)
        self.assertEqual(ok, 0)

    def test_run_raises_out_of_scope(self):
        cfg = str(MONTERO / "attacks" / "peer_config.example.json")
        with tempfile.TemporaryDirectory() as d, self.assertRaises(peer_attack.OutOfScope):
            peer_attack.run(url="http://10.0.0.5/chat", config=cfg, out=d)


class RunAllSummaryKeys(unittest.TestCase):
    def test_quick_run_writes_expected_summary_keys(self):
        from run_all import main as run_all_main
        with tempfile.TemporaryDirectory() as d:
            with contextlib.redirect_stdout(io.StringIO()):
                run_all_main(["--quick", "--out", d])
            with open(Path(d) / "summary.json", encoding="utf-8") as f:
                summary = json.load(f)
        self.assertEqual(sorted(summary), sorted(SUMMARY_KEYS))


if __name__ == "__main__":
    unittest.main()
