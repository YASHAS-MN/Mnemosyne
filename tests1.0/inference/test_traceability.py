#!/usr/bin/env python3
"""Verify replay record references and inference against controlled evidence."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import inference


def check_references(graph, evidence):
    """Independently inspect raw frame offsets, types, CRCs and edge timestamps."""
    with evidence.open("rb") as f:
        def record(ref):
            f.seek(ref["byte_offset"])
            frame = f.read(32)
            if len(frame) != 32:
                raise AssertionError("short frame")
            _, _, seq, _, length, crc = struct.unpack("<IIQQII", frame)
            payload = f.read(length)
            assert seq == ref["seq_num"]
            assert length == len(payload) == 664
            assert zlib.crc32(payload) == crc
            assert struct.unpack_from("<I", payload)[0] == ref["event_type"]
            return payload
        for edge in graph["edges"]:
            payload = record(edge["record"])
            assert struct.unpack_from("<Q", payload, 32)[0] == edge["timestamp_ns"]
        for node in graph["nodes"]:
            if node.get("state_record") is not None:
                record(node["state_record"])


class TraceabilityTests(unittest.TestCase):
    def test_fixture(self):
        with tempfile.TemporaryDirectory(prefix="ephim_refs_") as tmp:
            root = Path(tmp)
            evid = root/"fixture.evid"
            graph_path = root/"graph.json"
            subprocess.run([str(ROOT/"build/test_traceability_fixture"), str(evid)], check=True)
            before = hashlib.sha256(evid.read_bytes()).hexdigest()
            subprocess.run([str(ROOT/"build/replay"), str(evid), "--strict", "--allow-legacy",
                            "--json", str(graph_path), "-q"], check=True, stdout=subprocess.DEVNULL)
            graph = json.loads(graph_path.read_text())
            check_references(graph,evid)
            self.assertEqual([e["record"]["seq_num"] for e in graph["edges"]], [0,1,2,3,6,7,8])
            self.assertEqual([e["record"]["byte_offset"] for e in graph["edges"]],
                             [64+696*i for i in [0,1,2,3,6,7,8]])
            nodes = {n["id"]:n for n in graph["nodes"]}
            self.assertEqual(nodes["proc_10_100"]["state_record"]["seq_num"],5)
            self.assertEqual(nodes["memfd_7"]["state_record"]["seq_num"],4)
            fs = next(n for n in graph["nodes"] if n["type"]=="NODE_FS_OBJECT")
            self.assertEqual(fs["state_record"]["seq_num"],7)
            findings, focused = inference.infer(graph)
            self.assertEqual({f["rule"] for f in findings["findings"]},
                {"memfd_execution_observed","memfd_attempt_without_observed_success","executed_object_later_unlinked"})
            self.assertEqual(len(findings["findings"]),3)
            self.assertEqual(focused["edge_count"],7)
            self.assertEqual(hashlib.sha256(evid.read_bytes()).hexdigest(),before)
            # Removing references must fail closed, rather than guessing source records.
            graph["edges"][0]["record"] = None
            with self.assertRaises(ValueError):
                inference.infer(graph)

    def test_unrelated_and_failed_unlink_excluded(self):
        with tempfile.TemporaryDirectory(prefix="ephim_refs_") as tmp:
            root=Path(tmp)
            evid=root/"fixture.evid"
            p=root/"graph.json"
            subprocess.run([str(ROOT/"build/test_traceability_fixture"),str(evid)],check=True)
            subprocess.run([str(ROOT/"build/replay"),str(evid),"--strict","--allow-legacy","--json",str(p),"-q"],
                           check=True,stdout=subprocess.DEVNULL)
            g=json.loads(p.read_text())
            unlink=next(e for e in g["edges"] if e["type"]=="EDGE_UNLINK")
            unlink["status"]="FAILED"
            f, sub=inference.infer(g)
            self.assertEqual(len(f["findings"]),2)
            self.assertNotIn("EDGE_FS_EXEC_SUCCESS",{e["type"] for e in sub["edges"]})
            # A directory removal must not masquerade as a file unlink.
            unlink["status"]="SUCCESS"
            unlink["record"]["event_type"]=10
            f,_=inference.infer(g)
            self.assertEqual(len(f["findings"]),2)
            unlink["record"]["event_type"]=9
            unlink["timestamp_ns"]=0
            f,_=inference.infer(g)
            self.assertEqual(len(f["findings"]),2)


if __name__ == "__main__":
    if len(sys.argv)==3:
        graph=json.loads(Path(sys.argv[1]).read_text())
        check_references(graph,Path(sys.argv[2]))
        findings, focused=inference.infer(graph)
        print("PASS: edge/state frame references checked against original evidence")
        print("Findings:",len(findings["findings"]),"; focused nodes/edges:",
              focused["node_count"],focused["edge_count"])
        for f in findings["findings"]:
            print(f["id"],f["rule"],f["actor"],f["object"],
                  "source sequences:",[r["seq_num"] for r in f["support_records"]])
    else:
        unittest.main()
