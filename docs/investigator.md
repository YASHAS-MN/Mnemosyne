# EphimTrace desktop investigator

Local unprivileged research-preview UI. Requires Python 3.10+ with Tk (python3-tk on the qualified Ubuntu-derived host), and built replay binary. No browser server, network service or sudo in the GUI. Capture remains a separate foreground CLI command.

```sh
python3 tests1.0/investigator/test_investigator_model.py
python3 tools/investigator.py "$HOME/ephimtrace-cases/case-tvhbfg9b"
```

Replace the sample case with any private directory containing session.evid and session.evid.manifest. Opening a case always performs fresh strict replay via the Gate B wrapper, checks the receipt and original input hashes again, then loads the new full graph. Prior outputs are not overwritten. Failure does not display a graph; verified persistence with reported loss or unknown completeness is displayed as such, not as a clean capture.

## Investigation workflow

- Read the integrity and capture-completeness summary separately.
- Search the typed entity inventory by name, PID, object token, inode, device, namespace or node ID; terms are case-insensitive substrings (not exact numeric predicates). Process generation identities remain separate.
- Select an entity. Relationships draws up to ten direct neighbors ranked by incident edge count; arrows and counts reflect original edge directions. Click a neighbor to change focus.
- Timeline lists all incident graph edges in timestamp order, with pagination. Select a row and open Inspector for original relationship attributes, with write sizes and unavailable connection outcomes labelled conservatively.
- Select a node for its attributes. Process labels are last recorded labels; lifecycle state is observed state, not current system state.
- The output directory is displayed in the footer. Full DOT, JSON and Markdown exports remain available on disk.

## Scope and limits

The canvas is a bounded one-hop view, not a new reconstruction engine, and it aggregates edge counts only for presentation. The timeline is a graph-edge view, not a full raw event log; not all raw event types become edges. No threat verdict, deleted payload recovery or pre-deployment acquisition. The desktop preview refuses graph JSON over 64 MiB rather than trying to load it; the CLI remains available for larger sessions, which may still require significant resources. Replay itself may use more memory/disk than the GUI graph limit. No hostile-local-user protection or crash-safe transaction claims. Keep cases private; the UI does not delete or transmit evidence. Do not close during replay; wait for it to finish.

## Acceptance on retained native case

Use case-tvhbfg9b from Gate B. Verify 661 records and full graph 118 nodes/312 edges, separate verified persistence and reported loss status, and a fresh export directory. Search m2_exec_script_1 and inspect creation, write attempt and successful execution by PID 21549; search m2_corrupt_exec and confirm attempt without observed success. Search inode 918438 under NODE_FS_OBJECT and inspect exec success from PID 21554 and successful unlink from PID 21553 in that order. Verify the expected device 66309 and mount namespace 4026531832. Cross-check original workload logs. Click a graph neighbor and inspect a timeline row. Finally try a missing/invalid private case and verify no stale graph is shown. No new capture or benchmark required for this gate.
