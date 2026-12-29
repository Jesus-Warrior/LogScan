# LogScan validation plan

Do not use the output as forensic evidence until the applicable checks below pass on the target operating system and the real OS keyring.

## Integrity and restricted mode

- Start with a working OS keyring and confirm a protected startup.
- Remove or damage one activity/custody row and confirm the persistent banner names the cause, affected case, and database path, and can copy the path.
- Make an audit write fail after startup and confirm the banner changes to limited mode without restarting.
- With no usable keyring, confirm database queries and standalone analysis remain available while case/evidence writes are blocked.
- Export a checkpoint outside the application data directory; modify, remove, add, and restore database rows/cases; verify each mismatch is reported. Keep the checkpoint on separate trusted storage.
- Confirm case-evidence report generation/PDF export is blocked while integrity is unavailable, and every standalone CSV/JSON export carries a visible unaudited notice.

## Unsupported input coverage

- Registry: test `REG_BIG_DATA` values split across multiple `db` segments, malformed segment lists, and values over 32 MiB; compare decoded bytes against a trusted registry tool. Test `.LOG1` and `.LOG2`; transaction replay remains unsupported and the UI must not imply it was recovered.
- PCAPNG: test captures with mixed link types (Ethernet, raw IP, Linux cooked) against a reference tool; undecoded link types must produce a warning.
- Outlook `.msg`: test compressed RTF bodies from real messages, including non-Western code pages; the UI must warn that formatting or characters may be lost.
- Interface smoke test: `npm run build && npm run test:smoke` (on Linux, under `xvfb-run -a`).
- Images: ELA/LSB are unavailable; the UI must not show a positive or negative steganography verdict.
- Archives: ZIP is supported; non-ZIP formats must be explicitly rejected as unsupported.

## Large-file and responsiveness measurements

Record OS, CPU, storage, file hash, file format, wall time, peak RSS, UI responsiveness, progress, cancellation latency, and whether output is truncated for each 100 MiB and 1 GiB fixture. Use reproducible fixtures with the relevant structure, not only sparse files, for acceptance numbers.

- PCAP: test the utility process, progress messages, cancel, malformed input, packet cap, and result transfer.
- Automated regression cases now cover direct utility-process result messages and checkpoint acceptance after normal appends / rejection after restoring an older database. They were added in this round but have not been run.
- Registry and Timeline: measure the current implementation before moving a demonstrated UI blocker to a utility process. Timeline workload must vary file count/depth as well as total bytes because it reads metadata rather than file contents.
- Recheck peak memory separately for PCAPNG normalization, Registry, Image, Email, and SQLite WAL handling.

## Platform and dependency coverage

- Run the project typecheck, regression suite, and production build on Linux, Windows, and macOS.
- On each platform, rebuild `better-sqlite3` for Electron 45 and open/query a database inside Electron.
- Use the real platform keyring; include fresh install, upgrade from legacy database, and unavailable/corrupt keyring scenarios.
- Re-run `npm audit --omit=dev` after dependency changes and review any remaining parser advisories against hostile-input workloads.

## Current measured baseline

Linux x64, Electron 45.8.2, synthetic sparse PCAP files (not representative of physical disk throughput):

| Input | Wall time | Peak process RSS | UI event-loop callback during synchronous baseline |
| --- | ---: | ---: | --- |
| 100 MiB | 119.7 ms | 239.7 MiB | Did not run |
| 1 GiB | 329 ms | 1,164.5 MiB | Did not run |

PCAP parsing now runs in a utility process with progress and a cancel action. Repeat the measurements with structurally representative captures and verify the UI manually before accepting this change.

## Automated checks beyond `npm test`

- `npm run test:keyring` (Linux): real Secret Service in a private session. Restart, keys sealed by the old synchronous API, migration from ArtifactScope and an unreachable keyring.
- `npm run test:packaged`: packages the app and runs the smoke test on the contents of `app.asar`.
- `LOGSCAN_SAMPLES=/path/to/copies npm test`: runs real `.msg`, `.eml`, capture and hive samples. Never commit them.
- Still manual: Windows and macOS keyrings, installers on a clean machine, and comparing results with a reference tool.
