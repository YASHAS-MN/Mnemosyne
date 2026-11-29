"""Read-only presentation model for the EphimTrace desktop investigator."""
import json
from pathlib import Path
import subprocess
import sys

import ephimtrace as ops

MAX_GRAPH_BYTES = 64 * 1024 * 1024
NODE_TYPES = ("NODE_PROCESS", "NODE_MEMFD", "NODE_FS_OBJECT", "NODE_NET_ENDPOINT")
EDGE_TYPES = ("EDGE_FORK", "EDGE_MEMFD_CREATE", "EDGE_FD_INSTALLED", "EDGE_FD_CLOSED",
              "EDGE_MEMFD_WRITE", "EDGE_MEMFD_EXEC_ATTEMPT", "EDGE_MEMFD_EXEC_SUCCESS",
              "EDGE_UNLINK", "EDGE_CONNECT", "EDGE_FS_EXEC_SUCCESS")


def read_json(path, limit):
    st = ops.private_file(path)
    ops.require(st.st_size <= limit, f"File exceeds desktop preview limit: {path.name}")
    with path.open("rb") as f:
        data = f.read(limit + 1)
    ops.require(len(data) <= limit, f"File exceeds desktop preview limit: {path.name}")
    obj = json.loads(data)
    ops.require(isinstance(obj, dict), f"Expected JSON object: {path.name}")
    return obj


def label(node):
    kind = node["type"]
    if kind == "NODE_PROCESS":
        return f'{node.get("comm", "?")} | PID {node.get("pid", "?")}'
    if kind == "NODE_MEMFD":
        return f'{node.get("name", "?")} | token {node.get("object_token", "?")}'
    if kind == "NODE_FS_OBJECT":
        return f'{node.get("path", "?")} | inode {node.get("inode_no", "?")}'
    return f'{node.get("ip_str", "?")}:{node.get("port", "?")}'


def observed_state(node):
    if node["type"] == "NODE_PROCESS":
        return "Exit not observed" if node.get("is_alive") is True else "Exit observed" if node.get("is_alive") is False else "Unknown"
    if node["type"] == "NODE_MEMFD":
        return "Destroyed" if node.get("is_destroyed") is True else "Destruction not observed" if node.get("is_destroyed") is False else "Unknown"
    if node["type"] == "NODE_FS_OBJECT":
        return "Unlink observed" if node.get("is_unlinked") is True else "Unlink not observed" if node.get("is_unlinked") is False else "Unknown"
    return "Endpoint observation"


def node_details(node):
    # Preserve exported attributes, but do not render legacy booleans as live facts.
    data = dict(node)
    data["observed_state"] = observed_state(node)
    for key in ("is_alive", "is_destroyed", "is_unlinked"):
        data.pop(key, None)
    if node["type"] == "NODE_PROCESS":
        data["last_recorded_label"] = data.pop("comm", None)
    return data


def edge_details(edge):
    data = dict(edge)
    if data["type"] == "EDGE_MEMFD_WRITE":
        data["requested_bytes"] = data.pop("bytes", None)
        data["write_outcome"] = "not captured"
    if data["type"] == "EDGE_CONNECT":
        data.pop("result", None)
        data["connection_outcome"] = "not established by entry observation"
    return data


class Graph:
    """Index existing graph; never invent nodes or relationships."""
    def __init__(self, obj):
        ops.require(obj.get("version") == "1.0", "Unsupported graph export version.")
        nodes, edges = obj.get("nodes"), obj.get("edges")
        ops.require(isinstance(nodes, list) and isinstance(edges, list), "Invalid graph arrays.")
        ops.require(obj.get("node_count") == len(nodes) and obj.get("edge_count") == len(edges),
                    "Graph counts disagree with arrays.")
        self.nodes = {}
        self.incident = {}
        self.search_text = {}
        for n in nodes:
            ops.require(isinstance(n, dict) and isinstance(n.get("id"), str)
                        and n.get("type") in NODE_TYPES and n["id"] not in self.nodes,
                        "Invalid or duplicate graph node.")
            key = n["id"]
            self.nodes[key] = n
            self.incident[key] = []
            self.search_text[key] = " ".join(str(n.get(k, "")) for k in
                ("id", "comm", "name", "path", "pid", "object_token", "inode_no",
                 "dev_id", "mnt_ns_id", "ip_str", "creator_pid")).casefold()
        self.edges = edges
        for i, e in enumerate(edges):
            ops.require(isinstance(e, dict) and isinstance(e.get("src"), str)
                        and isinstance(e.get("dst"), str) and e.get("src") in self.nodes
                        and e.get("dst") in self.nodes and e.get("type") in EDGE_TYPES
                        and type(e.get("timestamp_ns")) is int and e["timestamp_ns"] >= 0,
                        "Invalid graph relationship.")
            self.incident[e["src"]].append(i)
            if e["src"] != e["dst"]:
                self.incident[e["dst"]].append(i)

    def search(self, query="", kind="All"):
        terms = query.casefold().split()
        return [key for key, n in self.nodes.items()
                if (kind == "All" or n["type"] == kind)
                and all(term in self.search_text[key] for term in terms)]

    def timeline(self, key):
        return sorted(self.incident[key], key=lambda i: (self.edges[i]["timestamp_ns"], i))

    def neighbors(self, key):
        # Count original directed edges. No transitive inference or fabricated edge.
        result = {}
        for i in self.incident[key]:
            e = self.edges[i]
            other = e["dst"] if e["src"] == key else e["src"]
            pair = result.setdefault(other, [0, 0, 0])
            pair[2 if other == key else 0 if e["src"] == key else 1] += 1
        return sorted(result.items(), key=lambda item: (-sum(item[1]), item[0]))


def load_analysis(case, out, rc):
    ops.require(rc in (0, 2), f"Replay wrapper failed (exit {rc}).")
    out = ops.private_dir(out)
    ops.require(out.parent == case and out.name.startswith("analysis-"),
                "Unexpected analysis output directory.")
    receipt = read_json(out / "analysis.json", 64 * 1024)
    summary = read_json(out / "summary.json", 64 * 1024)
    ops.require(receipt.get("replay_exit") == 0 and receipt.get("inputs_unchanged") is True
                and receipt.get("pid") is None and receipt.get("token") is None,
                "Analysis receipt does not establish a successful full replay.")
    ops.require(summary.get("status") == "OK" and summary.get("manifest_verified") is True
                and summary.get("persistence_verified") is True
                and summary.get("exports_aborted") is False,
                "Strict replay summary does not establish verified persistence.")
    ops.require((rc == 0) == (summary.get("telemetry_loss_free") is True),
                "Wrapper exit and loss status disagree.")
    with ops.case_lock(case):
        ops.require(receipt.get("input_sha256") == ops.input_hashes(case),
                    "Evidence changed after replay; do not use the exported graph.")
        graph = Graph(read_json(out / "graph.json", MAX_GRAPH_BYTES))
    ops.require(summary.get("nodes") == len(graph.nodes) and summary.get("edges") == len(graph.edges),
                "Summary and full graph counts disagree.")
    return graph, summary, out


def open_case(path):
    case = ops.private_dir(path)
    # Re-run verified full replay rather than trusting arbitrary preexisting exports.
    cmd = [sys.executable, str(ops.ROOT / "tools/ephimtrace.py"), "analyze", str(case)]
    proc = subprocess.run(cmd, cwd=ops.ROOT, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True)
    ops.require(proc.returncode in (0, 2),
                f"Analysis failed (exit {proc.returncode}).\n{proc.stdout[-5000:]}")
    lines = [line[len("Analysis: "):] for line in proc.stdout.splitlines()
             if line.startswith("Analysis: ")]
    ops.require(len(lines) == 1, "No unique analysis directory reported.")
    return load_analysis(case, Path(lines[0]), proc.returncode)
