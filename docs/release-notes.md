# MNEMOSYNE 0.1.0 — Public Research Preview (candidate)

This candidate is not yet a public release. No general production or
incident-response coverage claim is made.

## Scope

Proactive Linux collection while the agent is running; bounded foreground
sessions; private binary evidence and manifest; unprivileged strict replay;
typed provenance with record sequence and physical byte offset references;
deterministic memory-backed execution and executed/unlinked object
findings; portable offline HTML, full and focused JSON, timelines and
SHA256 manifests. A matching hash is not an authenticity guarantee.
Investigative indicators are observed behavior, not malware verdicts.

## Known limitations

Only Linux x86_64 kernel 7.0.0-44-generic has native qualification.
No pre-deployment recovery, executable contents, confirmed write results,
universal descriptor lifecycle coverage, always-on service, automatic
rotation, hostile-host protection or crash-durable multi-file transaction.
Missing success is not proof of failure. Zero reported losses is not
proof of total capture. Tokens are session-local; process names are last
recorded labels; lifecycle fields are observations. A later unlink of the
same reconstructed identity does not prove the process was still executing.
The report accepts up to 64 MiB graph JSON and uses bounded directed
drawings; raw JSON remains available. Browser display times are relative to
the earliest graph edge; exact timestamps remain in source attributes.
Protect system-wide evidence and derived reports as sensitive.

## Evaluation boundaries

Earlier research benchmarks used earlier checkpoints and selected
workloads; their results do not establish final-package performance,
universal recall, losslessness or superiority. The comparison with Tracee
v0.24.1 was a selected low-volume workload comparison, not a threat-detection
or performance ranking. See repository comparative evaluation for methods.
The retained native case has 661 verified records, 118 nodes/312 edges,
five expected findings and a 12-node/38-edge focused graph; derived
artifact hashes were verified by the operator. This is one controlled
case, not an independent production validation. Final installed native
qualification is still required.

## Licensing and release approval

Original MNEMOSYNE work is licensed under GPL-2.0-only by the project owner.
The full license and third-party notices accompany the package. Matching
corresponding source is supplied in the explicit release source archive.
Third-party materials retain their licenses. Exact kernel BTF header
provenance still requires review; the legacy GUI has been removed from the current tree and is not part of the preview package or corresponding-source archive.
No public binary release is approved until final qualification and the
remaining provenance checks are complete.
