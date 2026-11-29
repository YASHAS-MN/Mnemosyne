#!/usr/bin/env python3
"""Unprivileged operational contract tests; no sudo or BPF attachment."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import ephimtrace as ops


class OperationsTests(unittest.TestCase):
    def setUp(self):
        self.mask = os.umask(0o077)
        self.tmp = tempfile.TemporaryDirectory(prefix="ephim_ops_test_")
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(os.umask, self.mask)
        self.case = Path(self.tmp.name) / "case"
        self.case.mkdir(mode=0o700)
        (self.case / "session.evid").write_bytes(b"fixture evidence")
        (self.case / "session.evid.manifest").write_text("{}")
        self.args = argparse.Namespace(case=self.case, pid=None, token=None)

    def test_private_paths(self):
        self.assertEqual(ops.private_dir(self.case), self.case)
        self.case.chmod(0o755)
        with self.assertRaises(ops.OperationError):
            ops.private_dir(self.case)
        self.case.chmod(0o700)
        link = self.case.parent / "link"
        link.symlink_to(self.case, target_is_directory=True)
        with self.assertRaises(ops.OperationError):
            ops.private_dir(link)
        for path in ('/tmp/bad"case', '/tmp/bad\\case', '/tmp/' + 'x'*256):
            with self.assertRaises(ops.OperationError):
                ops.valid_evidence_path(path)

    def test_input_aliases(self):
        p = self.case / "session.evid"
        alias = self.case / "alias"
        os.link(p, alias)
        with self.assertRaises(ops.OperationError):
            ops.input_hashes(self.case)
        alias.unlink()
        p.unlink()
        p.symlink_to(self.case / "session.evid.manifest")
        with self.assertRaises(ops.OperationError):
            ops.input_hashes(self.case)

    def test_case_lock(self):
        with ops.case_lock(self.case):
            with self.assertRaises(ops.OperationError):
                with ops.case_lock(self.case):
                    pass
        with ops.case_lock(self.case):
            pass

    def test_disk_cap(self):
        with patch.object(ops.shutil, "disk_usage", return_value=argparse.Namespace(free=ops.HEADROOM)):
            with self.assertRaises(ops.OperationError):
                ops.check_disk(self.case, ops.MIB)
        with patch.object(ops.shutil, "disk_usage", return_value=argparse.Namespace(free=ops.HEADROOM + ops.MIB)):
            ops.check_disk(self.case, ops.MIB)

    def test_numeric_options(self):
        p = ops.parser()
        for argv in (["capture", "--max-mib", "0"], ["capture", "--ring-mib", "3"],
                     ["analyze", str(self.case), "--token", "-1"]):
            with self.assertRaises(SystemExit):
                p.parse_args(argv)
        self.assertEqual(p.parse_args(["capture"]).max_mib, 256)

    def fake_replay(self, loss_free=True, rc=0, mutate=False):
        def run(cmd, **kwargs):
            self.assertNotIn("sudo", cmd)
            self.assertIn("--strict", cmd)
            if mutate:
                (self.case / "session.evid").write_bytes(b"changed")
            if rc == 0:
                for flag in ("--dot", "--json", "--filtered-dot", "--filtered-json", "--timeline"):
                    if flag in cmd:
                        Path(cmd[cmd.index(flag)+1]).write_text("fixture export")
                Path(cmd[cmd.index("--summary-json")+1]).write_text(json.dumps({
                    "status": "OK", "manifest_verified": True,
                    "persistence_verified": True, "telemetry_loss_free": loss_free,
                }))
            return subprocess.CompletedProcess(cmd, rc)
        return run

    def run_analysis(self, **kwargs):
        with patch.object(ops, "binary_check"), patch.object(ops.subprocess, "run", side_effect=self.fake_replay(**kwargs)):
            return ops.analyze(self.args)

    def test_fresh_replay_and_filter(self):
        before = ops.input_hashes(self.case)
        self.assertEqual(self.run_analysis(), 0)
        self.args.token = 7
        self.assertEqual(self.run_analysis(), 0)
        self.assertEqual(ops.input_hashes(self.case), before)
        runs = list(self.case.glob("analysis-*"))
        self.assertEqual(len(runs), 2)
        self.assertEqual({json.loads((r/"analysis.json").read_text())["token"] for r in runs}, {None, 7})
        for r in runs:
            self.assertEqual(r.stat().st_mode & 0o077, 0)
            ops.private_file(r/"graph.json")

    def test_loss_and_failed_replay(self):
        self.assertEqual(self.run_analysis(loss_free=False), 2)
        self.assertEqual(self.run_analysis(rc=7), 1)
        receipts = [json.loads(p.read_text()) for p in self.case.glob("analysis-*/analysis.json")]
        self.assertEqual({r["replay_exit"] for r in receipts}, {0,7})

    def test_changed_inputs(self):
        with self.assertRaises(ops.OperationError):
            self.run_analysis(mutate=True)

    def test_capture_failure_preserves_case(self):
        cases = self.case.parent / "captures"
        args = argparse.Namespace(cases=cases, max_mib=1, ring_mib=4, allow_untested_kernel=False)
        with patch.object(ops, "preflight"), patch.object(ops, "check_disk"), \
             patch.object(ops, "foreground_capture", return_value=1):
            self.assertEqual(ops.capture(args), 1)
        created, = cases.glob("case-*")
        receipt = json.loads((created/"capture.json").read_text())
        self.assertEqual(receipt["collector_exit"], 1)
        self.assertFalse(receipt["files_handed_off"])
        self.assertEqual(created.stat().st_mode & 0o077, 0)


if __name__ == "__main__":
    unittest.main()
