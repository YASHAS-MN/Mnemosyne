# Offline investigation reports

EphimTrace v0.1 generates a portable, interactive HTML document and reusable structured findings. This is a derived analysis of a captured session, not a live detection service or a substitute for original evidence.

## Generate

Use your normal account, from a trusted source/build checkout:

```sh
make build/replay
python3 tools/ephimtrace.py report "$HOME/ephimtrace-cases/case-tvhbfg9b"
```

Replace the example case with the exact case path printed during capture. A prior `analysis-*` directory may also be supplied; it serves only as a case locator. The command always replays the original evidence in strict mode into a fresh private `report-*` directory; it never trusts a prior editable graph or overwrites its exports. It compares evidence, manifest and replay-binary SHA256 before/after generation.

Open the exact `report.html` path printed by the command in a modern browser with JavaScript enabled. No server, internet, CDN, npm, Python GUI or browser extension is required for viewing. The browser UI is HTML/CSS/vanilla JS with an interactive native SVG graph (rather than the originally proposed Cytoscape.js dependency, which was not available to vendor during implementation). The page includes no external assets; CSP restricts scripts and styles to the exact bundled code and blocks network requests. Use a trusted browser; the report is still a sensitive derived artifact.

## Investigation workflow

- Findings: deterministic memory-backed execution, attempts without observed success, and execution followed by successful unlink of the same reconstructed FS identity. A finding is an indicator for investigation, not a confirmed IoC or verdict.
- Indicator graph: all indicators or a selected finding; click a node or relationship, expand an entity to one hop in the full graph, filter type/direction, zoom and drag blank canvas to pan. Up to 24 nodes and 48 directed endpoint-pair bundles per drawing, supporting edges prioritized; omitted counts are explicit. All edges between a directed endpoint pair are bundled visually, irrespective of type. Click an arrow to highlight it and populate the selection-only inspector with its endpoints and chronologically ordered events; click a node for identity and recorded state. No persistent annotation list or overlapping canvas labels. Exact attributes are collapsed by default; the timeline retains every selected edge. All matching edges remain in the timeline; use the full graph for unrelated activity.
- Timeline: focused, finding-specific, entity-specific, selected group or full graph; search/filter/paginate. Inspect a record to see original frame sequence, physical byte offset and event type. Display time is relative to the earliest reconstructed edge in the full graph (T=0), stable across filters. Units adapt from ns/µs/ms to seconds/minutes/hours, with up to three truncated decimal places. Process start times may precede T=0. Exact kernel-relative nanoseconds remain in the details and raw exports; this is neither wall-clock time nor capture start. Not every raw event becomes a graph edge.
- Entities: full inventory, search by name, PID, token, inode, device, namespace or identity; inspect and pivot to graph.
- Evidence & integrity: source hashes, verification and loss status, limits. No threat classification, no claim that missing success is failure, no claim a process remained alive until unlink.

## Reuse and verify

Each completed report directory contains:

- `graph.json`, `graph.dot`, `timeline.md`, `summary.json`: full strict replay outputs.
- `analysis.json`: verification receipt and source digests.
- `findings.json`: rule version, source graph/evidence/replay hashes, quality, structured findings, support/context graph indices and raw frame references.
- `ioc_graph.json`: selected original nodes and edges, full-graph edge indices, source digests and quality.
- `report.html`: self-contained presentation. Browser data uses decimal strings for integers to avoid JavaScript 64-bit rounding; the reusable JSON files retain integer types.
- `SHA256SUMS`: eight derived-file digests; exposed only after generation finishes. Not a crash-durable multi-file transaction.

From the report directory:

```sh
sha256sum -c SHA256SUMS
```

Compare original evidence and manifest separately against the recorded digests (they are not copied into the report). A matching hash only establishes consistency with a trusted reference digest. The manifest is not a signature; a malicious party could replace both artifacts and hashes. A standalone transferred HTML file cannot verify the original case by itself. Protect the full directory and evidence as sensitive; no automatic deletion or redaction.

Exit 0: generated, zero reported instrumented losses. Exit 2: generated with reported loss or unknown completeness (also argparse invalid arguments). Exit 1: failure; incomplete diagnostic files retained but no completed manifest. Exit 130: interruption. Do not distribute a directory without the completed hash manifest. Graph JSON limit: 64 MiB; larger cases require CLI exports/targeted analysis rather than this full-report preview. Replay and browser memory/disk overhead are not capped by that limit.

## Acceptance

```sh
python3 tests1.0/inference/test_report.py
python3 tests1.0/operations/test_operations.py
```

Run report on the retained native case above. Expect 661 verified/replayed records, 118 full nodes/312 edges, five findings, 12 focused nodes/38 edges, and all eight hashes OK. Open HTML with internet disconnected; select one memfd success and inspect record sequences 288/290, then the attempt without success (337) and the executed-then-unlinked finding (348/352). Check graph filters, one-hop expansion, timeline record detail, entity search, and evidence hash section. In the selected memfd finding and parent-process one-hop view, verify no crowded annotation list or overlaid edge labels, direct arrow clicks highlight the selected arrow and populate only its events, elapsed time is stable across filters, and every original edge remains available through the selected bundle timeline. Optional development-only regression: `node tests1.0/inference/test_viewer_bundles.js` (Node.js is not required to generate or view reports). Validate on the actual browser(s) used; portability across other OS/browser combinations is a design goal until tested. No new capture or benchmark required for Gate C2.
