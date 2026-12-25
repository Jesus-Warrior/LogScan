# Changelog

## Unreleased (pending items)

- Fixed `REG_BIG_DATA`: the segment list is a bare offset array; only values over 16,344 bytes are treated as `db` records, and each segment is capped at that size.
- Mail body text is extracted in one linear pass, entities are decoded once, and link targets are kept. Compressed RTF bodies in `.msg` files are now decoded to plain text.
- PCAPNG captures with mixed link types are decoded per interface; raw IP and Linux cooked frames are now decoded.
- CI uses Node 22 and runs an interface smoke test (`npm run test:smoke`). CI has not run on GitHub yet.
- Still open: `.LOG1/.LOG2` replay, ELA/LSB, Windows/macOS and real keyring validation, final icons, and four high `npm audit` findings under `mailparser` → `html-to-text` (the converter is not invoked).
- Older entries below describe the state at the time they were written.

## Unreleased (audit follow-up, current round)

### Fixed
- Added a persistent limited-integrity banner with the cause, affected case, database path, and a copy-path action. It explains the trust boundary and the operating-system keyring setup; case writes and evidence-bearing report exports are blocked when the chain cannot be authenticated.
- Added an external integrity checkpoint export/verification flow for activity and custody chain heads and counts. The checkpoint is intended to be stored outside the database/device; its internal digest detects accidental file damage but is not a signature.
- Updated Electron to 45.8.2 and `better-sqlite3` to 13.2.0. Rebuilt the native addon and confirmed it loads inside Electron 45.8.2 on Linux x64.
- Upgraded React Router to 7.18.8; the main and renderer TypeScript checks pass.
- Moved PCAP parsing into an Electron utility process, added packet progress events and a cancel action, and confirmed both worker and main entries are included in the production build.
- Added regression coverage for direct Electron utility-process message delivery and external checkpoint behavior after normal appends and an older database restore. These tests were added but intentionally not run in this round.
- Added a Linux, Windows, and macOS GitHub Actions workflow for dependency installation, typecheck, regression tests, and production build.
- Outlook `.eml` HTML-only body text now uses a small local text projection with `mailparser`'s HTML conversion disabled, avoiding the optional `html-to-text` conversion path for untrusted bodies.
- Measured synthetic sparse PCAPs under Electron 45.8.2 on Linux x64: 100 MiB took 119.7 ms and peaked at 239.7 MiB RSS; 1 GiB took 329 ms and peaked at 1,164.5 MiB RSS. A scheduled event-loop callback did not run during either synchronous parse, confirming UI blocking in the old path. Sparse fixtures do not represent physical disk throughput.
- Registry, `.msg`, mixed-link PCAPNG, ZIP-only archive support, and unavailable ELA/LSB functions now expose visible limitations or parser warnings instead of silently implying complete coverage.
- Image Forensics now maps the backend result fields and displays parser warnings, format, dimensions, GPS altitude, and hashes. README no longer claims embedded-file recovery or pixel-level steganography/ELA analysis.
- Archive Analyzer displays parser warnings and describes ZIP as its only supported archive format.
- Outlook `.msg` parsing now preserves BCC recipients, uses the SMTP sender when available, reads transport headers for authentication/routing metadata, and accepts the available HTML body field.
- Browser artifact database errors are reported per artifact so a locked cookies database does not discard history or downloads already collected. Removed the empty Searches view because no browser parser supplies search terms.
- PCAPNG simple-packet timestamps are treated as unknown; skipped obsolete packet blocks and parser limits are surfaced as warnings. Added big-endian nanosecond PCAP recognition and retained decoded link type and byte order.
- Registry traversal now supports a higher bounded key/value count, decodes `REG_BIG_DATA` segment lists up to 32 MiB, marks malformed/oversized values as truncated, and validates the minimum `nk` cell size before reading its name.
- Disk Image displays parser warnings and now reads GPT entry tables from their declared offsets, including tables beyond the initial header scan, with explicit limits and bounds checks.
- Case and evidence mutations are rejected while integrity protection is unavailable. Timeline CSV export now exports the scan result already displayed instead of rescanning a directory that may have changed.

### Still requires implementation or validation
- The previous production audit reported four high vulnerabilities in the `mailparser` → `htmlparser2` → `domutils` chain. The HTML conversion execution path is now disabled for untrusted mail bodies, but the dependency advisory itself has not been re-audited or cleared.
- Mixed-link PCAPNG decoding, Registry transaction-log replay, `.msg` compressed RTF bodies, and pixel-based ELA/LSB analysis remain unsupported and are disclosed in the UI. `REG_BIG_DATA` now has bounded segment decoding but still needs reference-fixture validation.
- PCAP has a first utility-process implementation. Registry and Timeline still run in the main process and need representative 100 MB/1 GB measurements before moving them; Image, Email, and PCAPNG normalization still have whole-file memory costs.
- No Windows/macOS validation or full UI/runtime test round was performed here. CI is configured but has not run; it does not yet include a real Electron UI smoke test. Representative performance measurements, real product icons, and removal/archive of old patch files from the project root remain outstanding.

## Unreleased (audit follow-up, round 6)

### Fixed
- `wrap()` in `ipc.ts` now converts synchronous exceptions into `{ data: null, error }`; before, errors such as "case cannot be deleted" or "reserved action" escaped as raw IPC rejections.
- Boundary migration accepts legacy SHA-256 custody cases that sit entirely before the first HMAC record (reported as unauthenticated legacy) and still rejects SHA-256-only cases written after HMAC protection began. Rejection dialogs now name the failing record/case and the database path.
- Migration logic moved to `db/migration.ts` (testable, used by `index.ts`).
- `evidence_update` is a reserved custody action.
- Image Forensics no longer embeds an OpenStreetMap iframe (blocked by the CSP and would send evidence coordinates to a third party).
- README corrected (ZIP only, no `.msg`, 19 analyzers, Node ≥ 20, evidence table not chained).

### Added
- Vitest suite (47 tests): integrity chains, downgrade/laundering attacks, migration, IPC guards, evidence lifecycle, reports, analyzers.
- `npm test`, `npm run test:run`, `npm run check`.
- Packaging assets: `resources/icon.{png,ico,icns}`, `build/entitlements.mac.plist`; `.gitignore` no longer hides `build/`; docs/images/tests excluded from the package.

### Not done
- Electron is still 32.x (upgrade needs testing on all three platforms).
- Analyzer limitations listed in the audit (PCAPNG/IPv6, registry transaction logs, MSG parsing, etc.).
