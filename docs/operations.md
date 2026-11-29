# Manual case operations (v0.1 research preview)

Build on a trusted checkout owned by the operator. Python 3.10+, sudo and the existing compiler/libbpf/BTF requirements apply. Do not run the Python wrapper or replay as root. The wrapper invokes sudo only for the foreground collector and, after exit, ownership handoff of its two newly created evidence files. This is not a hardened privilege boundary against a malicious local operator or root.

```sh
make build/monitor.bpf.o build/loader build/replay
python3 tools/ephimtrace.py doctor
python3 tools/ephimtrace.py capture --max-mib 256
# Wait for the Monitoring message; then perform activity in another terminal.
# Ctrl+C in the capture terminal; wait for handoff and final status.
python3 tools/ephimtrace.py analyze ~/ephimtrace-cases/case-XXXXXXXX
# Replace case-XXXXXXXX with the exact printed case path.
```

- Default case parent: ~/ephimtrace-cases (created privately if absent). --cases selects another existing private parent or a new directory whose parent already exists. Symlinked paths, shared directories, unsafe evidence paths and linked input files are rejected.
- Evidence cap defaults to 256 MiB (1–1024 MiB); ring defaults to 64 MiB (power of two, 1–1024 MiB). Free disk space must cover the cap plus 16 MiB at startup; this is not a reservation or a bound on derived output size. Stop manually; at the cap, the underlying collector can reject further records and report loss. No automatic rotation or deletion.
- doctor checks prerequisites, not kernel attachment; the only natively qualified kernel is 7.0.0-44-generic x86_64. Other x86_64 kernels require explicit --allow-untested-kernel on doctor/capture. Run only on trusted builds.
- Collection is system-wide. Wait for the collector's Monitoring message, not just hook attachment status. Ctrl+C is the supported foreground stop; wait for exit. Abrupt wrapper termination is not qualified and can leave a collector running or files root-owned. Do not analyze a live case. The advisory directory lock coordinates cooperating wrapper instances only.
- capture.json records collector exit and handoff; a zero wrapper exit is not a losslessness verdict. Failure artifacts remain in place. If handoff fails, inspect terminal errors and recover ownership only for the two specific regular evidence files; do not use recursive chown.
- analyze requires private regular evidence and sidecar files owned by the operator. It runs strict replay without sudo and creates a fresh analysis-* directory containing graph.dot, graph.json, timeline.md, summary.json and analysis.json (input SHA256 and replay exit). --pid or --token selects correlated views; neither restricts kernel capture. On any failure, keep artifacts for diagnosis but do not use partial graph outputs. Exit 0 means verified replay with zero reported instrumented losses, 2 means verified replay with known loss or unknown completeness, 1 means failure, 130 means interruption; argument errors use argparse's exit 2.
- SHA256 comparison checks inputs did not change between reads; it is not evidence authentication, chain-of-custody certification or protection against a hostile host. No retention deletion is performed; the operator must manage available storage.

## Acceptance

Run `python3 tests1.0/operations/test_operations.py` as a normal user. These are deterministic wrapper tests, not live attachment tests. Then run doctor, capture, the existing benign workloads, Ctrl+C and analyze. Verify private modes, finalized sidecar, successful strict replay and unchanged input hashes. Repeat analyze to confirm fresh exports. Do not rerun research benchmarks.
