#!/usr/bin/env python3
"""Offline report publication, integrity and safe serialization contract tests."""
import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import ephimtrace as ops
import report

MALICIOUS = '</script><script>globalThis.pwned=true</script><img src=x onerror=alert(1)> & \u2028'
BIG = 2**63 + 123


def graph_fixture():
    ns = [
        {"id":"proc_10_100","type":"NODE_PROCESS","pid":10,"start_time_ns":100,
         "comm":MALICIOUS,"is_alive":True,"state_record":None},
        {"id":"memfd_7","type":"NODE_MEMFD","name":"payload","object_token":7,
         "is_destroyed":False,"state_record":None},
    ]
    es = [{"type":"EDGE_MEMFD_EXEC_SUCCESS","src":ns[0]["id"],"dst":ns[1]["id"],
           "timestamp_ns":BIG,"record":{"seq_num":0,"byte_offset":64,"event_type":19}}]
    return {"version":"1.0","nodes":ns,"edges":es,"node_count":2,"edge_count":1}


class ReportTests(unittest.TestCase):
    def setUp(self):
        mask = os.umask(0o077)
        self.addCleanup(os.umask,mask)
        self.tmp = tempfile.TemporaryDirectory(prefix="ephim_report_test_")
        self.addCleanup(self.tmp.cleanup)
        self.case = Path(self.tmp.name)/"case-fixture"
        self.case.mkdir(mode=0o700)
        (self.case/"session.evid").write_bytes(b"fixture")
        (self.case/"session.evid.manifest").write_text("{}")
        self.binary = Path(self.tmp.name)/"replay"
        self.binary.write_bytes(b"mock replay")
        p=patch.object(ops,"REPLAY",self.binary)
        p.start()
        self.addCleanup(p.stop)
        p=patch.object(ops,"binary_check")
        p.start()
        self.addCleanup(p.stop)

    def fake_replay(self, rc=0, loss_free=True, mutate=False, bad_summary=False):
        def run(cmd, **kwargs):
            self.assertIn("--strict",cmd)
            self.assertNotIn("sudo",cmd)
            if mutate:
                (self.case/"session.evid").write_bytes(b"changed")
            if rc==0:
                graph=graph_fixture()
                summary={"status":"OK","manifest_verified":True,"persistence_verified":not bad_summary,
                         "exports_aborted":False,"records_verified":1,"records_replayed":1,
                         "corrupt_records":0,"seq_gaps":0,"incomplete_records":0,"nodes":2,"edges":1,
                         "telemetry_loss_free":loss_free,
                         "telemetry_capture_status":"COMPLETE_LOSSLESS" if loss_free else "LOSSY",
                         "ring_buffer_total_drops":0 if loss_free else 1}
                for flag,content in (("--dot","digraph {}"),("--json",json.dumps(graph)),
                                     ("--timeline","fixture"),("--summary-json",json.dumps(summary))):
                    Path(cmd[cmd.index(flag)+1]).write_text(content)
            return subprocess.CompletedProcess(cmd,rc)
        return run

    def generate(self, **kwargs):
        with patch.object(report.subprocess,"run",side_effect=self.fake_replay(**kwargs)), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return report.generate(self.case,ops)

    def outputs(self):
        return sorted(self.case.glob("report-*"))

    def test_publication_and_hashes(self):
        before=ops.input_hashes(self.case)
        self.assertEqual(self.generate(),0)
        self.assertEqual(self.generate(),0)
        self.assertEqual(ops.input_hashes(self.case),before)
        self.assertEqual(len(self.outputs()),2)
        for out in self.outputs():
            self.assertEqual(out.stat().st_mode&0o077,0)
            manifest=dict(line.split("  ",1)[::-1] for line in (out/"SHA256SUMS").read_text().splitlines())
            self.assertEqual(set(manifest),set(report.DERIVED))
            for name,digest in manifest.items():
                self.assertEqual(ops.digest(out/name),digest)
                ops.private_file(out/name)
            f=json.loads((out/"findings.json").read_text())
            self.assertEqual(f["source"]["evidence_sha256"],before)
            self.assertEqual(f["source"]["graph_sha256"],manifest["graph.json"])
            self.assertEqual(f["findings"][0]["support_records"][0]["seq_num"],0)
            g=json.loads((out/"ioc_graph.json").read_text())
            self.assertEqual(g["edges"][0]["timestamp_ns"],BIG)
            self.assertEqual(g["edges"][0]["source_edge_index"],0)
            self.assertEqual(g["source"]["graph_sha256"],manifest["graph.json"])
            self.assertFalse((out/".SHA256SUMS.pending").exists())

    def test_safe_html_and_exact_integers(self):
        payload={"name":MALICIOUS,"timestamp_ns":BIG,"flag":True}
        html=report.render_html(payload)
        self.assertNotIn(MALICIOUS,html)
        self.assertNotIn("<img src=x",html)
        self.assertEqual(html.count("<script"),2)
        embedded=re.search(r'<script id="report-data" type="application/json">(.*?)</script>',html,re.S).group(1)
        self.assertEqual(json.loads(embedded),{"name":MALICIOUS,"timestamp_ns":str(BIG),"flag":True})
        for tag in ("style","script"):
            text=re.search(r"<"+tag+r">(.*?)</"+tag+r">",html,re.S).group(1)
            h=base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()
            self.assertIn("sha256-"+h,html)
        self.assertIn("default-src 'none'",html)
        self.assertIn("connect-src 'none'",html)

    def test_loss_report_is_explicit(self):
        self.assertEqual(self.generate(loss_free=False),2)
        out,=self.outputs()
        f=json.loads((out/"findings.json").read_text())
        self.assertIs(f["quality"]["telemetry_loss_free"],False)
        self.assertTrue((out/"SHA256SUMS").exists())

    def test_failed_or_inconsistent_replay_not_published(self):
        with self.assertRaises(ops.OperationError):
            self.generate(rc=7)
        with self.assertRaises(ops.OperationError):
            self.generate(bad_summary=True)
        for out in self.outputs():
            self.assertFalse((out/"SHA256SUMS").exists())
            self.assertFalse((out/"report.html").exists())

    def test_mutation_not_published(self):
        with self.assertRaises(ops.OperationError):
            self.generate(mutate=True)
        out,=self.outputs()
        self.assertFalse((out/"SHA256SUMS").exists())

    def test_case_resolution_and_cli(self):
        prior=self.case/"analysis-fixture"
        prior.mkdir()
        self.assertEqual(report.resolve_case(prior,ops),self.case)
        self.assertEqual(report.resolve_case(self.case,ops),self.case)
        args=ops.parser().parse_args(["report",str(prior)])
        self.assertEqual(args.source,prior)
        prior.chmod(0o755)
        with self.assertRaises(ops.OperationError):
            report.resolve_case(prior,ops)


if __name__=="__main__":
    unittest.main()
