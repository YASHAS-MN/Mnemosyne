"""Generate a portable offline report from freshly verified original evidence."""
import base64
from collections import Counter
import hashlib
import json
import os
import shlex
from pathlib import Path
import subprocess
import sys
import tempfile

import inference

ASSETS = Path(__file__).resolve().parent / "report_assets"
MAX_GRAPH_BYTES = 64 * 1024 * 1024
DERIVED = ("graph.dot", "graph.json", "timeline.md", "summary.json", "analysis.json",
           "findings.json", "ioc_graph.json", "report.html")


def read_object(path, limit, ops):
    st = ops.private_file(path)
    ops.require(st.st_size <= limit, f"{path.name} exceeds report size limit ({limit} bytes).")
    with path.open("rb") as inp:
        data = inp.read(limit + 1)
    ops.require(len(data) <= limit, f"{path.name} exceeds report size limit.")
    obj = json.loads(data)
    ops.require(isinstance(obj, dict), f"Expected JSON object: {path.name}")
    return obj


def browser_data(value):
    """Protect 64-bit integers from JavaScript's IEEE-754 rounding.
    Raw JSON exports retain their original integer types.
    """
    if type(value) is int:
        return str(value)
    if isinstance(value, list):
        return [browser_data(v) for v in value]
    if isinstance(value, dict):
        return {k: browser_data(v) for k, v in value.items()}
    return value


def safe_json(value):
    # No evidence-derived text can terminate the inert JSON script element.
    return (json.dumps(browser_data(value), ensure_ascii=True, separators=(",", ":"),
                       allow_nan=False)
            .replace("&", r"\u0026").replace("<", r"\u003c").replace(">", r"\u003e"))


def csp_hash(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


def render_html(payload):
    # Static trusted assets only. Never treat source strings as markup or code.
    css = (ASSETS / "style.css").read_text(encoding="utf-8")
    js = (ASSETS / "viewer.js").read_text(encoding="utf-8")
    template = (ASSETS / "report.html").read_text(encoding="utf-8")
    policy = ("default-src 'none'; script-src " + csp_hash(js) +
              "; style-src " + csp_hash(css) +
              "; base-uri 'none'; form-action 'none'; object-src 'none'; connect-src 'none'")
    # Replace static slots before inserting data: evidence strings are never
    # interpreted as template placeholders.
    return (template.replace("@@CSP@@", policy).replace("@@CSS@@", css)
            .replace("@@JS@@", js).replace("@@DATA@@", safe_json(payload)))


def write_text(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as out:
        out.write(value)


def resolve_case(path, ops):
    candidate = ops.private_dir(path)
    if not (candidate / "session.evid").exists() and candidate.name.startswith("analysis-"):
        # The selected prior analysis is only a case locator, not trusted input.
        return ops.private_dir(candidate.parent)
    return candidate


def verify_summary(summary, graph, ops):
    ops.require(summary.get("status") == "OK"
                and summary.get("manifest_verified") is True
                and summary.get("persistence_verified") is True
                and summary.get("exports_aborted") is False
                and summary.get("records_verified") == summary.get("records_replayed")
                and type(summary.get("records_verified")) is int
                and summary["records_verified"] >= 0
                and all(type(summary.get(k)) is int and summary[k] == 0
                        for k in ("corrupt_records", "seq_gaps", "incomplete_records"))
                and summary.get("nodes") == graph.get("node_count")
                and summary.get("edges") == graph.get("edge_count")
                and type(summary.get("telemetry_loss_free")) is bool,
                "Strict replay summary is incomplete or inconsistent.")


def generate(case, ops):
    ops.binary_check(ops.REPLAY)
    ops.valid_evidence_path(case / "session.evid")
    with ops.case_lock(case):
        before = ops.input_hashes(case)
        replay_hash = ops.digest(ops.REPLAY)
        out = Path(tempfile.mkdtemp(prefix="report-", dir=case))
        print(f"Report directory: {out}", flush=True)
        cmd = [str(ops.REPLAY), str(case / "session.evid"), "--strict", "--incoming",
               "--dot", str(out / "graph.dot"), "--json", str(out / "graph.json"),
               "--timeline", str(out / "timeline.md"), "--summary-json", str(out / "summary.json")]
        rc = subprocess.run(cmd, cwd=ops.ROOT).returncode
        ops.require(rc == 0, f"Strict replay failed ({rc}); no completed report published.")
        ops.require(before == ops.input_hashes(case) and replay_hash == ops.digest(ops.REPLAY),
                    "Source evidence or replay binary changed during generation.")
        for name in DERIVED[:4]:
            ops.private_file(out / name)
        summary = read_object(out / "summary.json", 128 * 1024, ops)
        graph = read_object(out / "graph.json", MAX_GRAPH_BYTES, ops)
        verify_summary(summary, graph, ops)
        findings, focused = inference.infer(graph)
        graph_hash = ops.digest(out / "graph.json")
        # These are reference hashes, not signatures or independent attestations.
        source = {"evidence_sha256": before, "graph_sha256": graph_hash,
                  "replay_sha256": replay_hash, "rule_version": inference.RULE_VERSION}
        quality = {k: summary.get(k) for k in (
            "records_verified", "records_replayed", "manifest_verified", "persistence_verified",
            "telemetry_loss_free", "telemetry_capture_status", "ring_buffer_total_drops",
            "corrupt_records", "seq_gaps", "incomplete_records")}
        findings["source"] = source
        findings["quality"] = quality
        focused["source"] = source
        focused["quality"] = quality
        ops.write_receipt(out / "analysis.json", {
            "schema_version": "1.0", "replay_exit": rc, "input_sha256": before,
            "inputs_unchanged": True, "pid": None, "token": None,
            "source": source, "quality": quality,
        })
        ops.write_receipt(out / "findings.json", findings)
        ops.write_receipt(out / "ioc_graph.json", focused)
        payload = {"source": source, "quality": quality, "findings": findings["findings"],
                   "focused": focused, "graph": graph,
                   "rule_counts": dict(Counter(f["rule"] for f in findings["findings"])),
                   "case_label": case.name}
        write_text(out / "report.html", render_html(payload))
        ops.require(before == ops.input_hashes(case) and replay_hash == ops.digest(ops.REPLAY),
                    "Source changed before report completion; do not use incomplete artifacts.")
        for name in DERIVED:
            ops.private_file(out / name)
        # Publish last. No completed marker on a failed generation.
        manifest = out / ".SHA256SUMS.pending"
        write_text(manifest, "".join(f"{ops.digest(out / n)}  {n}\n" for n in DERIVED))
        # Atomically expose the completion marker only after the hash file closes.
        # The other files are not a crash-durable multi-file transaction.
        os.link(manifest, out / "SHA256SUMS")
        manifest.unlink()
        print(f"Findings: {len(findings['findings'])}; focused nodes/edges: "
              f"{focused['node_count']}/{focused['edge_count']}")
        print(f"Open: {out / 'report.html'}")
        print(f"Verify: cd {shlex.quote(str(out))} && sha256sum -c SHA256SUMS")
        if quality["telemetry_loss_free"] is not True:
            print("Report generated with reported loss or unknown completeness.", file=sys.stderr)
            return 2
        print("Report generated; original evidence hashes unchanged; zero reported instrumented losses.")
        return 0


def report(args, ops):
    return generate(resolve_case(args.source, ops), ops)
