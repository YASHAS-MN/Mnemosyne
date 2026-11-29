#!/usr/bin/env python3
"""Headless tests of the investigator presentation and strict replay admission."""
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import investigator_model as m
import ephimtrace as ops


def fixture():
    nodes = [
        {"id":"proc_5_100","type":"NODE_PROCESS","pid":5,"comm":"worker","is_alive":False},
        {"id":"proc_5_200","type":"NODE_PROCESS","pid":5,"comm":"other","is_alive":True},
        {"id":"memfd_7","type":"NODE_MEMFD","object_token":7,"name":"payload","inode_no":42,"is_destroyed":True},
        {"id":"fs_1_2","type":"NODE_FS_OBJECT","path":"/tmp/worker","inode_no":2,"dev_id":1,"is_unlinked":True},
    ]
    edges = [
        {"src":"proc_5_100","dst":"memfd_7","type":"EDGE_MEMFD_EXEC_SUCCESS","timestamp_ns":2**54+3},
        {"src":"proc_5_100","dst":"memfd_7","type":"EDGE_MEMFD_WRITE","timestamp_ns":2**54+1,"bytes":17},
        {"src":"proc_5_100","dst":"memfd_7","type":"EDGE_MEMFD_EXEC_ATTEMPT","timestamp_ns":2**54+2},
        {"src":"proc_5_100","dst":"fs_1_2","type":"EDGE_UNLINK","timestamp_ns":2**54+4,"status":"SUCCESS"},
        {"src":"proc_5_200","dst":"proc_5_100","type":"EDGE_FORK","timestamp_ns":1},
    ]
    return {"version":"1.0","nodes":nodes,"edges":edges,"node_count":len(nodes),"edge_count":len(edges)}


class InvestigatorTests(unittest.TestCase):
    def test_distinct_generations_and_search(self):
        g = m.Graph(fixture())
        self.assertEqual(g.search("5", "NODE_PROCESS"), ["proc_5_100","proc_5_200"])
        self.assertEqual(g.search("payload 42"), ["memfd_7"])
        self.assertEqual(g.search("/tmp/worker"), ["fs_1_2"])
        self.assertEqual(g.search("not present"), [])
        self.assertEqual(g.timeline("proc_5_200"), [4])

    def test_exact_direction_order_and_multiplicity(self):
        g = m.Graph(fixture())
        self.assertEqual(g.timeline("memfd_7"), [1,2,0])
        self.assertEqual(g.timeline("proc_5_100"), [4,1,2,0,3])
        self.assertEqual(dict(g.neighbors("proc_5_100")), {
            "memfd_7":[3,0,0], "fs_1_2":[1,0,0], "proc_5_200":[0,1,0]})
        self.assertEqual(dict(g.neighbors("memfd_7"))["proc_5_100"], [0,3,0])

    def test_observation_semantics(self):
        g = m.Graph(fixture())
        self.assertEqual(m.observed_state(g.nodes["proc_5_200"]), "Exit not observed")
        self.assertEqual(m.observed_state(g.nodes["memfd_7"]), "Destroyed")
        self.assertEqual(m.observed_state(g.nodes["fs_1_2"]), "Unlink observed")
        self.assertNotIn("is_alive", m.node_details(g.nodes["proc_5_200"]))
        self.assertEqual(m.edge_details(g.edges[1])["requested_bytes"], 17)
        self.assertEqual(g.edges[1]["bytes"], 17)
        self.assertNotIn("result", m.edge_details({"type":"EDGE_CONNECT","result":0}))

    def test_reject_invalid_graph(self):
        for change in ("duplicate", "dangling", "count", "timestamp", "version"):
            obj = fixture()
            if change == "duplicate":
                obj["nodes"][1] = copy.deepcopy(obj["nodes"][0])
            elif change == "dangling":
                obj["edges"][0]["dst"] = "absent"
            elif change == "count":
                obj["edge_count"] += 1
            elif change == "timestamp":
                obj["edges"][0]["timestamp_ns"] = "1"
            else:
                obj["version"] = "999"
            with self.subTest(change=change), self.assertRaises(ops.OperationError):
                m.Graph(obj)

    def test_strict_admission_and_loss(self):
        old = os.umask(0o077)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                case = Path(tmp)
                (case/"session.evid").write_bytes(b"fixture")
                (case/"session.evid.manifest").write_text("{}")
                out = case/"analysis-fixture"
                out.mkdir()
                receipt = {"replay_exit":0,"inputs_unchanged":True,"pid":None,"token":None,
                           "input_sha256":ops.input_hashes(case)}
                summary = {"status":"OK","manifest_verified":True,"persistence_verified":True,
                           "exports_aborted":False,"telemetry_loss_free":True,"nodes":4,"edges":5}
                (out/"analysis.json").write_text(json.dumps(receipt))
                (out/"summary.json").write_text(json.dumps(summary))
                (out/"graph.json").write_text(json.dumps(fixture()))
                self.assertEqual(len(m.load_analysis(case,out,0)[0].nodes),4)
                summary["telemetry_loss_free"] = False
                (out/"summary.json").write_text(json.dumps(summary))
                self.assertEqual(m.load_analysis(case,out,2)[1]["telemetry_loss_free"],False)
                with self.assertRaises(ops.OperationError):
                    m.load_analysis(case,out,0)
                with self.assertRaises(ops.OperationError):
                    m.load_analysis(case,out,7)
                summary["persistence_verified"] = False
                (out/"summary.json").write_text(json.dumps(summary))
                with self.assertRaises(ops.OperationError):
                    m.load_analysis(case,out,2)
                summary["persistence_verified"] = True
                (out/"summary.json").write_text(json.dumps(summary))
                (case/"session.evid").write_bytes(b"changed")
                with self.assertRaises(ops.OperationError):
                    m.load_analysis(case,out,2)
        finally:
            os.umask(old)


if __name__ == "__main__":
    unittest.main()
