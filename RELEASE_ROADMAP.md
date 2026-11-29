# EphimTrace v0.1.0 — Public Research Preview

## Product contract
Linux forensic readiness: collect supported activity while the agent is running, preserve event records, and retrospectively inspect correlated ephemeral execution and unlink relationships offline. Not an after-the-fact acquisition tool for events before deployment. No executable content recovery, automated threat detection or tamper-proof claim. CRC and manifest checks detect tested corruption and consistency failures; they do not authenticate a hostile producer.

## Release gates
A. Backend freeze: truthful exports, regression tests, scoped native validation. No architecture or event ABI redesign. Manual CLI demonstration accepted for progression; unlinked graph inspection remains part of final qualification.
B. Operational packaging: private case directories, explicit bounded collection, safe startup/stop, no automatic evidence deletion, predictable failure status, dependency and compatibility preflight. Manual session collection only for this preview; continuous service/rotation deferred.
C. Investigator interface: unprivileged offline case opening and replay, integrity/loss summary, searchable process/object inventory, focused graph and chronological relationships. No privileged web service or GUI root execution. Existing CLI remains capture mechanism. No new graph engine.
D. Documentation and packaging: one reproducible install/build/uninstall path on the qualified x86_64 Linux environment; usage, privacy, evidence format semantics, limitations, corrected benchmark claims and license/release notices. Record tested kernel/toolchain and package hashes.
E. Final qualification: fresh build/install, benign native memfd and unlinked cases including failed execution control, strict replay and evidence hash preservation, GUI usability and failure controls. Reuse existing suites; targeted final revision tests rather than repeat research benchmarks. Owner approves exact release commit and artifacts before publishing. External practitioner feedback follows preview, required before stronger production claims.

## Scope boundaries
Supported observations only. No guarantee of complete descriptor lifecycle: #5 covers races, table lifetime/reuse, bulk closes, unshare and exit cleanup. Missing success is not proof of failure. Lifecycle flags reflect observation, not live state. Process labels are last recorded labels. Memfd write sizes are requested, not returned. Kernel-relative timestamps. Object tokens are session local. System-wide collection can include sensitive background activity; protect raw evidence and exports. Zero reported instrumented drops is not proof of complete coverage. Single host qualification is not general kernel compatibility. No claims of universal superiority over Tracee. Multi-export atomicity, hostile-host integrity, OS OOM recovery, long-running service and wider compatibility remain unqualified.

## Change control
Any demonstrated false attribution, corruption, unsafe overwrite or silent failure in supported scope blocks release. Unsupported coverage and enhancements are documented rather than expanded indefinitely. One scoped PR at a time; owner runs native tests and approves merge. No release until all five gates pass. Target one working week if gates pass; schedule never overrides acceptance.
