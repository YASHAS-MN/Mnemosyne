"""Deterministic findings from a full replay graph; no malicious-intent verdicts."""
from collections import defaultdict

RULE_VERSION = "1.0"
MEMFD_CONTEXT = {"EDGE_MEMFD_CREATE", "EDGE_MEMFD_WRITE", "EDGE_FD_INSTALLED",
                 "EDGE_FD_CLOSED", "EDGE_MEMFD_EXEC_ATTEMPT", "EDGE_MEMFD_EXEC_SUCCESS"}
EDGE_EVENTS = {
    "EDGE_FORK": {6}, "EDGE_MEMFD_CREATE": {2,12}, "EDGE_FD_INSTALLED": {15},
    "EDGE_FD_CLOSED": {16}, "EDGE_MEMFD_WRITE": {17},
    "EDGE_MEMFD_EXEC_ATTEMPT": {18}, "EDGE_MEMFD_EXEC_SUCCESS": {19},
    "EDGE_UNLINK": {9,10}, "EDGE_CONNECT": {5}, "EDGE_FS_EXEC_SUCCESS": {7},
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def record_valid(ref, allowed):
    return (isinstance(ref, dict) and type(ref.get("seq_num")) is int
            and ref["seq_num"] >= 0 and type(ref.get("byte_offset")) is int
            and ref["byte_offset"] >= 64 and (ref["byte_offset"]-64) % 696 == 0
            and type(ref.get("event_type")) is int and ref["event_type"] in allowed)


def infer(graph):
    """Return structured findings and a lossless subset of their supporting/context edges.

    Input must be a freshly verified full replay graph; the caller establishes
    session integrity. Indices are zero-based within that exact graph JSON.
    """
    require(isinstance(graph, dict) and graph.get("version") == "1.0", "Unsupported graph version")
    ns, es = graph.get("nodes"), graph.get("edges")
    require(isinstance(ns, list) and isinstance(es, list)
            and len(ns) == graph.get("node_count") and len(es) == graph.get("edge_count"),
            "Graph counts disagree")
    nodes = {}
    for n in ns:
        require(isinstance(n, dict) and isinstance(n.get("id"), str) and n["id"] not in nodes,
                "Invalid or duplicate node")
        nodes[n["id"]] = n
    incident = defaultdict(list)
    forks = defaultdict(list)
    memfd_pairs = defaultdict(list)
    fs_exec = defaultdict(list)
    fs_unlink = defaultdict(list)
    for i, e in enumerate(es):
        require(isinstance(e, dict) and isinstance(e.get("src"), str)
                and isinstance(e.get("dst"), str) and e["src"] in nodes and e["dst"] in nodes
                and e.get("type") in EDGE_EVENTS and type(e.get("timestamp_ns")) is int
                and e["timestamp_ns"] >= 0, "Invalid graph edge")
        require(record_valid(e.get("record"), EDGE_EVENTS[e["type"]]),
                "Missing or invalid evidence reference; rerun replay using this release")
        incident[e["dst"]].append(i)
        if e["type"] == "EDGE_FORK":
            forks[e["dst"]].append(i)
        elif e["type"] in ("EDGE_MEMFD_EXEC_ATTEMPT","EDGE_MEMFD_EXEC_SUCCESS"):
            require(nodes[e["src"]]["type"] == "NODE_PROCESS" and
                    nodes[e["dst"]]["type"] == "NODE_MEMFD", "Invalid memfd execution endpoints")
            memfd_pairs[(e["src"],e["dst"])].append(i)
        elif e["type"] == "EDGE_FS_EXEC_SUCCESS":
            require(nodes[e["src"]]["type"] == "NODE_PROCESS" and
                    nodes[e["dst"]]["type"] == "NODE_FS_OBJECT", "Invalid FS execution endpoints")
            fs_exec[e["dst"]].append(i)
        elif e["type"] == "EDGE_UNLINK" and e.get("status") == "SUCCESS" and e["record"]["event_type"] == 9:
            fs_unlink[e["dst"]].append(i)

    def order(indices):
        return sorted(set(indices), key=lambda i: (es[i]["timestamp_ns"], i))

    findings = []
    focused = set()
    def add(rule, description, actor, obj, support, context, uncertainty):
        support = order(support)
        context = order(set(context)-set(support))
        focused.update(support)
        focused.update(context)
        state_refs = []
        for key, allowed in ((actor, {8}), (obj, {13,9,10})):
            ref = nodes[key].get("state_record")
            if ref is not None:
                require(record_valid(ref, allowed), "Invalid lifecycle reference")
                state_refs.append({"node_id":key,"record":ref})
        findings.append({
            "id": f"F{len(findings)+1:06d}", "rule":rule, "description":description,
            "actor":actor, "object":obj, "support_edge_indices":support,
            "context_edge_indices":context, "support_records":[es[i]["record"] for i in support],
            "state_records":state_refs, "uncertainty":uncertainty,
        })

    # Same process generation and session-local object, not a claim of one-to-one
    # attempt/success matching. Missing success does not establish failure.
    for (actor,obj), indices in sorted(memfd_pairs.items()):
        success = [i for i in indices if es[i]["type"] == "EDGE_MEMFD_EXEC_SUCCESS"]
        attempts = [i for i in indices if es[i]["type"] == "EDGE_MEMFD_EXEC_ATTEMPT"]
        context = [i for i in incident[obj] if es[i]["type"] in MEMFD_CONTEXT]
        related_actors = {es[i]["src"] for i in context}
        # Direct fork context only, both endpoints must already be involved.
        context += [i for child in related_actors for i in forks[child]
                    if es[i]["src"] in related_actors]
        add("memfd_execution_observed" if success else "memfd_attempt_without_observed_success",
            "Successful memory-backed execution observed" if success else
            "Memory-backed execution attempt observed; success not observed for this process/object pair",
            actor,obj,success+attempts,context,
            ["Attempts and successes are not paired one-to-one.",
             "Write sizes are requested, not confirmed.",
             "Executable contents and malicious intent are not established."])

    # One finding per process generation / FS object. Strictly later successful
    # unlink, not rmdir. Same graph identity is not proof the process was still
    # running or that an inode was never reused.
    for obj in sorted(fs_exec):
        if not fs_unlink[obj]:
            continue
        by_actor = defaultdict(list)
        for i in fs_exec[obj]:
            by_actor[es[i]["src"]].append(i)
        for actor, indices in sorted(by_actor.items()):
            first = min(es[i]["timestamp_ns"] for i in indices)
            later = [i for i in fs_unlink[obj] if es[i]["timestamp_ns"] > first]
            if not later:
                continue
            last = max(es[i]["timestamp_ns"] for i in later)
            eligible = [i for i in indices if es[i]["timestamp_ns"] < last]
            add("executed_object_later_unlinked",
                "Execution followed by successful unlink of the same reconstructed filesystem identity",
                actor,obj,eligible+later,[],
                ["Does not establish that the process was still running at unlink time.",
                 "Filesystem identity is subject to reuse and capture limitations.",
                 "Malicious intent is not established."])

    selected = order(focused)
    selected_nodes = {es[i][k] for i in selected for k in ("src","dst")}
    return (
        {"schema_version":RULE_VERSION, "classification":"investigative indicators, not confirmed compromise",
         "graph_reference":"zero-based edge indices in source full graph JSON",
         "findings":findings},
        {"schema_version":RULE_VERSION, "nodes":[nodes[k] for k in sorted(selected_nodes)],
         "edges":[dict(es[i], source_edge_index=i) for i in selected],
         "source_node_count":len(ns), "source_edge_count":len(es),
         "node_count":len(selected_nodes), "edge_count":len(selected),
         "selection":"supporting and explicitly related context edges; original graph unchanged"}
    )
