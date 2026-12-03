# MNEMOSYNE

Formerly EphimTrace. Legacy internal identifiers and historical research references are retained for compatibility and reproducibility. The supported interface is the terminal CLI and self-contained offline HTML investigation report; the experimental 3D GUI has been retired. Historical research documents are indexed in [Research archive](docs/archive/README.md).

A Linux forensic-readiness and offline provenance research tool for observed memory-backed and unlinked executable activity. Collection must be active when the relevant activity occurs. See [release scope and gates](RELEASE_ROADMAP.md).

## License

Original MNEMOSYNE work is open source under [GNU GPL version 2 only](LICENSE). Third-party materials retain their own terms; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The preview has no closed-source runtime or proprietary feature tier. The [v0.1.0 public research preview](https://github.com/YASHAS-MN/Mnemosyne/releases/tag/v0.1.0) provides matching source, Debian and Arch packages, checksums and supplemental provenance.

## Architecture: Collection-First Decoupled Design

MNEMOSYNE employs a **collection-first decoupled architecture** (Model P) separating high-frequency kernel event capture from computational provenance graph reconstruction:

1. **Capture Agent (`build/loader`)**:
   - Privileged kernel interface (`CAP_BPF` / `root`).
   - Attaches eBPF tracepoints, per-CPU perf-event carrier hooks, and `fentry`/`fexit` trampolines.
   - Streams raw kernel event payloads directly into an append-only during capture, bounded binary evidence file (`.evid`) with IEEE 802.3 CRC32 framing and strict monotonic sequencing.
   - Enforces exact sample sizes (`sizeof(struct event) = 664`) on every kernel observation.
   - Zero live graph computation or presentation overhead on the collection hot path.
   - Orderly shutdown: detaches kernel hooks, drains ring buffers, flushes write buffers, synchronizes to disk (`fdatasync`), and persists an accompanying private session manifest (`.evid.manifest`, mode `0600`).

2. **Reconstruction Engine (`build/replay`)**:
   - Completely unprivileged user-space utility (requires no root privileges or eBPF subsystem access).
   - Validates session headers, frame integrity, CRC32 checksums, and sequence continuity.
   - Prevents accidental evidence truncation by rejecting output path aliases, symlinks, hardlinks, and output collisions.
   - Reconstructs correlated forensic graphs using incoming adjacency lists.
   - Distinguishes verified records from finalized sessions via the private session manifest, while maintaining full backward compatibility with legacy v1 evidence files.
   - Suppresses graph exports upon validation errors in `--strict` mode to prevent generating misleading outputs.
   - Generates Graphviz DOT graphs, structured JSON graphs, and markdown forensic timelines, with optional PID/token subgraph filtering.

```
+-------------------------------------------------------------+
|                     COLLECTION PHASE                        |
|                                                             |
|  [Kernel Hooks] ---> [Ring Buffer] ---> [build/loader]      |
|  (eBPF/carrier)                           |                 |
|                                           +--> session.evid |
|                                           +--> session.evid.manifest
+-------------------------------------------------------------+
                               |
                               v
+-------------------------------------------------------------+
|                   RECONSTRUCTION PHASE                      |
|                                                             |
|  [session.evid] ---> [build/replay] (Unprivileged)          |
|  [session.evid.manifest]                  |                 |
|                                           |                 |
|        +--------------------+-------------+------+          |
|        v                    v                    v          |
|   [graph.dot]          [graph.json]        [timeline.md]    |
+-------------------------------------------------------------+
```

## Repository Structure

```
├── Makefile                          # Build automation for BPF, loader, replay, and tests
├── src/
│   ├── bpf/
│   │   ├── monitor.bpf.c             # eBPF tracepoints, trampolines, and maps
│   │   └── vmlinux.h                 # Kernel BTF type definitions
│   └── user/
│       ├── loader.c                  # Privileged capture agent (streams to .evid)
│       ├── replay.c                  # Unprivileged offline provenance reconstructor
│       ├── evidence_io.h             # Bounded binary evidence I/O, CRC32, and manifest
│       ├── provenance.c              # Provenance DAG engine (O(1) incoming adjacency)
│       └── provenance.h              # Provenance graph definitions and event types
└── tests1.0/
    ├── test_pipeline_integration.c   # End-to-end collection, replay, and reliability test
    ├── test_syscall_correlation.c    # Correlation test suite
    ├── test_lifecycle.c              # Process fork/exec/exit lifecycle harness
    ├── test_pid_reuse.c              # Rapid PID reuse validation
    ├── test_unlink_identity.c        # Unlink target identity resolution
    ├── test_rmdir_identity.c         # Rmdir target identity resolution
    └── test_m6_dag.c                 # DAG construction and export test
```

## Install and run (v0.1.0)

Download the appropriate x86_64 package from the [public research preview](https://github.com/YASHAS-MN/Mnemosyne/releases/tag/v0.1.0). See the release notes for package checksum verification and build provenance. No compiler is needed for normal use.

**Debian-family systems** (tested on Linux Mint):

```bash
sudo apt install ./mnemosyne-forensics_0.1.0_amd64.deb
mnemosyne-forensics doctor
mnemosyne-forensics capture
```

**Arch Linux** (on an up-to-date system):

```bash
sudo pacman -U ./mnemosyne-forensics-0.1.0-1-x86_64.pkg.tar.zst
mnemosyne-forensics doctor --allow-untested-kernel
mnemosyne-forensics capture --allow-untested-kernel
```

The released kernel allowlist predates Arch qualification. Native controlled-workload qualification succeeded on Mint 7.0.0-44-generic and Arch 7.3.6-arch1-2. Other kernels are not guaranteed compatible; explicit opt-in is required outside the original allowlist. Linux x86_64 and kernel BTF are required.

**Generate the HTML report:** wait for the collector's Monitoring message, perform the authorized activity to investigate, and stop capture with Ctrl+C. Use the exact case directory printed by the collector, replacing the example name below:

```bash
mnemosyne-forensics report "$HOME/mnemosyne-cases/case-XXXXXXXX"
```

Open the printed report.html path in a browser. Run `sha256sum -c SHA256SUMS` in the printed report directory. Run the installed CLI as a normal user; it requests privileges for capture as necessary. Report generation performs strict offline replay, so a separate analyze command is not required.

Zero findings can be normal: findings are generated for observed memfd execution (including attempts without observed success), or execution followed by a successful unlink of the same reconstructed filesystem identity. Memfd creation or writing alone does not trigger a finding. Inspect the report's evidence quality and full graph/timeline for other observed activity. Zero findings is not proof of a clean host, and zero reported losses is not universal coverage. Collection must already be active during the relevant activity.

See [manual case operations](docs/operations.md) and [offline report interpretation](docs/report.md).

## Source build requirements

Developers building locally need Linux x86_64 with BTF, Clang (16 or newer recommended), GCC, libbpf and pkg-config. See [Debian packaging](docs/install.md) and [Arch packaging](packaging/arch/README.md).

## Building

To build the eBPF object, the capture loader, the offline replay reconstructor, and all test suites:

```bash
make
```

Or build specific components:

```bash
make loader    # Builds build/loader (capture agent)
make replay    # Builds build/replay (offline reconstruction utility)
```

To clean build artifacts:

```bash
make clean
```

## Developer usage (low-level binaries)

For the initial release's private case workflow, see [Manual case operations](docs/operations.md). The wrapper provides preflight, foreground capture and strict offline replay; the underlying CLI remains available below.

### Step 1: Capture Forensic Telemetry (`build/loader`)

Start the capture agent with root privileges. By default, it captures kernel events into `ephimtrace.evid`:

```bash
# Monitor system-wide and save evidence to custom path
sudo ./build/loader -o /var/log/mnemosyne_session.evid

# Record target workload PID metadata with a 2 GiB storage bound
sudo ./build/loader -p 12345 -b 2147483648 -o session_12345.evid
```

**Capture Options**:
- `-o, --output <file.evid>`: Path to write a new binary evidence file (default: `ephimtrace.evid`). Refuses to overwrite existing files, symlinks, or hardlinks.
- `-p, --filter-pid <pid>`: Target workload PID recorded as session metadata (default: `0`). **Note**: Kernel capture is system-wide and does not drop background activity; use `build/replay -p <pid>` for subgraph filtering during reconstruction.
- `-b, --max-bytes <bytes>`: Maximum evidence file size bound in bytes (default: 1 GiB).
- `-v, --verbose`: Enable debug logging and kernel tracepoint diagnostics.
- `-q, --quiet`: Suppress runtime event messages (default in capture mode).
- `-h, --help`: Display help and options.

To stop collection, press `Ctrl+C` or send `SIGINT`/`SIGTERM`. The loader detaches all kernel hooks, drains remaining ring-buffer events, flushes and synchronizes (`fdatasync`) the evidence file, and persists an accompanying private session manifest (`<file.evid>.manifest`, mode `0600`).

### Step 2: Reconstruct Provenance Offline (`build/replay`)

Reconstruct provenance graphs offline from the saved `.evid` file without requiring root privileges or eBPF subsystem access:

```bash
# Standard reconstruction generating DOT, JSON, and timeline exports
./build/replay session_12345.evid --dot dag.dot --json dag.json --timeline timeline.md

# Filtered export targeting a specific PID or object token
./build/replay session_12345.evid -p 12345 --filtered-dot target.dot --filtered-json target.json

# Strict validation mode with machine-readable summary
./build/replay session_12345.evid --strict --summary-json summary.json
```

**Replay Options**:
- `-d, --dot <filepath>`: Path to export full DAG in Graphviz DOT format (default: `ephimtrace_dag.dot`).
- `-j, --json <filepath>`: Path to export full graph in JSON format (default: `ephimtrace_dag.json`).
- `-t, --timeline <filepath>`: Path to export forensic timeline markdown (default: `ephimtrace_timeline.md`).
- `-p, --filter-pid <pid>`: Target PID for filtered subgraph & timeline export.
- `-k, --filter-token <token>`: Target object token for filtered export.
- `--filtered-dot <filepath>`: Path to export filtered DOT graph (default: `ephimtrace_filtered.dot`).
- `--filtered-json <filepath>`: Path to export filtered JSON graph (default: `ephimtrace_filtered.json`).
- `--summary-json <filepath>`: Path to write machine-readable reconstruction summary.
- `--strict`: Fail closed on corrupt records, sequence gaps, or unfinalized sessions; aborts graph exports on validation failure.
- `--progress <n>`: Report reconstruction progress every N records (default: 50,000, `0` to disable).
- `--incoming`: Use default incoming-adjacency search mode ($O(1)$ in-degree lookup).
- `--outgoing`: Use reference outgoing search mode (for diagnostic benchmarking).
- `-v, --verbose`: Enable verbose log output.
- `-q, --quiet`: Suppress per-interval progress output.
- `-h, --help`: Display help and options.

## Portable investigation reports

Generate an offline interactive HTML report with reusable machine-readable findings and focused indicator graph. For installed packages:

```sh
mnemosyne-forensics report "$HOME/mnemosyne-cases/case-XXXXXXXX"
```

For source checkouts, after building replay:

```sh
python3 tools/mnemosyne.py report "$HOME/mnemosyne-cases/case-XXXXXXXX"
```

Replace the example case name with the actual case directory.

Open the printed report.html path in a modern browser. Verify derived artifacts with `sha256sum -c SHA256SUMS` inside the report directory. See [Offline investigation reports](docs/report.md) for scope and usage.

## Running Tests

Execute the integrated pipeline test and component test suites:

```bash
# End-to-end collection, replay, and reliability test (8 verification stages)
./build/test_pipeline_integration

# Core unit tests
./build/test_syscall_correlation
./build/test_lifecycle
./build/test_pid_reuse
./build/test_unlink_identity
./build/test_rmdir_identity
./build/test_m6_dag
./build/test_m6_filtering
```

## Interpretation and privacy

Write sizes in graph JSON `bytes` are requested sizes, not verified returned bytes. Process names are last recorded labels; lifecycle booleans describe observed events rather than current live state. Timelines list correlated graph edges, not every raw record. PID/token filters can include related objects. Exact exec syscall and exit code may be unavailable. CRC32 is not cryptographic authentication. Keep evidence and derived outputs in private directories. See RELEASE_ROADMAP.md for residual coverage and threat-model limits.

Legacy low-level binaries retain historical default export names for compatibility. Installed case operations use MNEMOSYNE and the new default case directory; existing evidence remains readable by explicit path.
