# ZecAudit

[![CI](https://github.com/assemdido/zecaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/assemdido/zecaudit/actions/workflows/ci.yml)

**Local-First Verifiable Donation Accounting and Selective Disclosure CLI for Zcash**

ZecAudit is an open-source Rust command-line tool designed for nonprofits, grant recipients, community treasuries, and auditors who need verifiable Zcash donation accounting without surrendering spending authority, uploading viewing keys to cloud services, or misrepresenting the cryptographic privacy properties of shielded transactions.

---

## Overview and Problem Statement

Organizations accepting Zcash donations across Transparent, Sapling, Orchard, and Ironwood (NU6.3) pools face a recurring operational dilemma:

1. **Privacy vs. Accountability:** Shielded pools protect donor privacy by default, yet treasuries and nonprofits still need verifiable accounting of confirmed receipts for donors, boards, tax accountants, and grant oversight.
2. **Custodial and Cloud Risk:** Existing analytics tools often expect cloud uploads of viewing keys or third-party API custody, creating unnecessary privacy exposure for donors and recipients alike.
3. **Dishonest Compliance Claims:** Many blockchain reporting tools overclaim attribution for shielded transactions. A viewing key can cryptographically verify *received amounts and block inclusion*, but it cannot reveal shielded sender identities or funding origins.

**ZecAudit** solves this by running 100% locally against a user-controlled Zaino lightwalletd gRPC indexer (part of the Z3 stack: Zebra + Zaino + Zallet), performing trial decryption strictly in local memory, storing deduplicated donation ledgers in local SQLite, and exporting tamper-evident, Ed25519-signed English JSON, deterministic RFC 4180 CSV, and pure-Rust PDF audit reports with explicit cryptographic limitations.

---

## Security and Privacy Guarantees

ZecAudit enforces the following security invariants by design:

- **Zero Spending Authority & UIVK-Only Least Privilege:** ZecAudit never requests, reads, or accepts seed phrases, mnemonic words, or spending keys (`USK`). Its core engine deliberately operates exclusively on read-only Unified Incoming Viewing Keys (`UIVK`, ZIP-316) under Least Privilege -- proving confirmed incoming receipts without requiring or exposing outgoing spend history (`UFVK` is intentionally excluded from the core audit engine).
- **Local-Only Key Handling & Honest Memory Zeroization Boundaries:** Raw UIVK file buffers (`Zeroizing<String>`), Ed25519 private signing key buffers (`Zeroizing<[u8; 32]>` plus `ed25519-dalek`'s `zeroize` feature), and optional XChaCha20-Poly1305 memo key buffers (`Zeroizing<[u8; 32]>` plus `chacha20poly1305`'s `zeroize` feature) are explicitly wiped on `Drop`. Note transparently that the decoded `UnifiedIncomingViewingKey` struct from `zcash_keys` remains in process memory for the duration of a `scan` invocation and does not implement `ZeroizeOnDrop` on all internal fields. Viewing keys are never transmitted over gRPC or HTTP, never written to stdout/stderr/logs, never stored in SQLite, and never embedded in exported JSON or PDF reports.
- **Sanitized Error Paths:** Key decoding errors are mapped to static, sanitized messages so malformed inputs cannot echo raw key bytes to terminal logs.
- **Strict File Permissions for Signing Keys & Exported Artifacts:** Signing key creation is explicit: `export-report` fails closed if `--key-file` is missing unless `--generate-signing-key` is passed or `zecaudit init-signing-key` is run beforehand. New signing keys are written atomically via a unique `create_new` temporary file in the same directory with fatal mode `0600` on Unix (`0700` on newly created parent directories; existing parent directory permissions are preserved; Windows inherits filesystem ACLs), `fsync`, non-overwriting `hard_link` publish (requires filesystem hard-link support), temp unlink, and parent directory `fsync`. On Unix, signing-key creation and loading refuse world-writable non-sticky directories (e.g., `0777`) fail-closed and warn on sticky world-writable directories (e.g., keys placed directly in `/tmp`; a `0700` subdirectory inside `/tmp` does not warn). On Linux and macOS, signing-key creation/loading, atomic `export-pubkey` writes, and bundle staging/rename/cleanup anchor operations to opened `dirfd` handles (`openat`/`mkdirat`/`linkat`/`renameat`/`unlinkat` with `O_NOFOLLOW` and `O_DIRECTORY`). Both symlinked key/output paths and symlinked parent directories are rejected, and stale signing-key temp files left by interrupted processes trigger explicit `stderr` warnings. Exported report bundles (`audit_report.json`, `audit_report.csv`, and `audit_report.pdf`) are staged in a sibling temp directory scoped to the output directory name with mode `0600` on Unix (Windows inherits ACLs), `fsync`ed, and replaced via directory rename + parent `fsync` after every rename -- guaranteeing **no mixed-generation bundle** (with automatic orphan-backup recovery and validated stale-staging cleanup on the next export, and explicit `stderr` warnings if post-publish `fsync` or backup cleanup fails), rather than lock-free atomic availability during the brief rename window. Existing non-bundle directories are refused. Operators should adjust permissions explicitly before serving reports publicly. `export-pubkey` writes `pub.hex` atomically with explicit mode `0644` on Unix and rejects symlinked paths and parents.
- **Honest Risk & Attribution Classifications:** Every detected payment separates verifiable facts from unverifiable shielded provenance using four explicit classifications:
  - `No automated risk flags triggered (not an AML/compliance clearance)`
  - `Potential risk indicators detected`
  - `High-risk association detected`
  - `Insufficient information / Unverifiable` (mandatory for Sapling, Orchard, Ironwood, shielded-funded transparent outputs, and mixed transparent+shielded transactions where `sender_identified` is `false`).
- **Git Hygiene & Security Policy:** `.secrets/`, `.env*`, `*.key`, `*.uivk`, `*.db`, `*.db-wal`, `*.db-shm`, `*.db-journal`, `*.sqlite`, `*.sqlite-wal`, `*.sqlite-shm`, `*.sqlite-journal`, `reports_out/`, `reports_mainnet/`, `reports_testnet/`, `audit_report.*`, and `/target` are excluded via `.gitignore`. **Warning:** Custom output directory names (e.g., `reports_custom/`) are NOT covered by `.gitignore`; write custom outputs outside the repository or add them to `.gitignore` before committing. See [SECURITY.md](SECURITY.md) for the full local-first threat model, memo-at-rest disclosure, and responsible disclosure policy.

---

## Architecture and Pool Support

ZecAudit is built on the `librustzcash` crate stack pinned in `Cargo.toml` and `Cargo.lock` (single source of truth for exact crate versions, supporting Transparent, Sapling, Orchard, and Ironwood / NU6.3, plus NU7 and NU8 wire decoding):

```mermaid
flowchart LR
    UIVK[".secrets/campaign.uivk\n(Read-Only UIVK, chmod 600)"]
    SKEY[".secrets/signing.key\n(Ed25519 Key, chmod 600)"]
    CLI["zecaudit CLI\n(100% Local Memory Decryption)"]
    ZAINO["Zaino gRPC Indexer\n(CompactTxStreamer Only)"]
    DB[("zecaudit.db\n(SQLite: donations & scan_runs;\nNO Viewing Key Stored)")]
    OUT["reports_out/\n- audit_report.json (Ed25519 Signed)\n- audit_report.csv (RFC 4180 + SHA-256)\n- audit_report.pdf (Pure-Rust PDF)"]

    UIVK -->|"Local read only\n(never transmitted)"| CLI
    CLI <-->|"GetBlockRange, GetTaddressTransactions,\noptional GetTransaction (--fetch-memos)"| ZAINO
    CLI -->|"Idempotent writes &\nreorg checkpoint rollback"| DB
    DB -->|"export-report\n(optional --issuer, --include-memos)"| CLI
    SKEY -->|"Local Ed25519 signing"| CLI
    CLI -->|"Tamper-evident artifacts"| OUT
```

### Supported Pools

| Pool | Detection Method | Sender Identification |
| :--- | :--- | :--- |
| **Transparent (`p2pkh`)** | Locally derives BIP44 external receiving addresses (`m/44'/133'/account'/0/i`) in consecutive **Dynamic Gap Limit** batches of size `gap_limit` (default `20`), automatically advancing to the next batch whenever activity is found and stopping only after a full consecutive empty batch. Queries confirmed transactions via Zaino gRPC (`GetTaddressTransactions` with fallback to `GetTaddressTxids`). | Inspects full transaction inputs (`vin`) and shielded spend bundles. Shielded-funded deshielding outputs (`vin` empty) and mixed transactions combining transparent inputs with shielded spends are honestly marked `sender_identified: false` / `Insufficient information / Unverifiable`; pure transparent-input transactions are labeled `No automated risk flags triggered (not an AML/compliance clearance)`. |
| **Sapling** | Local compact trial decryption (`SaplingDomain`, ZIP-212 aware) over Zaino `GetBlockRange`. | `sender_identified: false` (`Insufficient information / Unverifiable`). |
| **Orchard** | Local compact trial decryption (`OrchardDomain`, v2 note plaintext) over Zaino `GetBlockRange`. | `sender_identified: false` (`Insufficient information / Unverifiable`). |
| **Ironwood (NU6.3)** | Local compact trial decryption (`IronwoodDomain`, v3 note plaintext) over Zaino `GetBlockRange` (`ironwood_actions`). | `sender_identified: false` (`Insufficient information / Unverifiable`). |

### Transport Security (TLS) and Chain Validation (`GetLightdInfo`)

- **Pure-Rust WebPKI TLS (`https://`) & Bounded Streaming:** ZecAudit enables `tonic` with `tls-ring` and `tls-webpki-roots` (zero external OpenSSL system dependencies), split gRPC decoding limits (`8 MiB` for `CompactBlock` streams and `16 MiB` for raw transactions/metadata), incremental per-block `GetBlockRange` streaming with strict count, height-continuity, EOF, and cumulative chunk byte-budget (`16-512 MiB`) checks (automatically splitting oversized legitimate multi-block chunks down to single blocks, while still failing closed if a single block exceeds the budget), per-chunk transparent streaming with zero full `all_payments` retention in memory (transparent payments commit directly with each chunk so budget failures preserve prior committed progress), bounded transparent transaction streams (`100,000` txs / `512 MiB` per derived address, aggregate `500,000` txs / `500,000` payments / `2 GiB` / `1,800s` across all derived addresses, and strict `10,000` derived-address cap clamping with clean empty-tail completion inside the final batch), transient open/mid-stream retry with bounded backoff on both `GetTaddressTransactions` and `GetTaddressTxids` fallback (attempt-local staging and aggregate counter snapshot/restore prevent duplicate payments and retry double-counting), strict fail-closed rejection of invalid transparent heights (`0`, `u64::MAX`, or above the chunk/end height) counting all invalid occurrences in the bounded stream before failing with `invalid_transparent_heights=<N>` and no checkpoint advance, quarantine of provably non-paying malformed transparent transactions (counted in `quarantined_transparent_txs`, flagged `transparent_stream_incomplete: true`, excluded from gap-limit activity, while unreadable or possibly-paying malformed transactions fail closed; **note:** chunks with quarantined transactions still record full height coverage in SQLite, and quarantine counts/ranges are persisted per scan run and included in signed schema `1.2.0` `metadata.scan_integrity` reports while pre-`1.2.0` (`1.0.0`/`1.1.0`) reports do not record transparent incompleteness), explicit timeouts (`15s` connect, `60s` unary RPC and stream-open, `30s` per-message stream, and configurable `--compact-stream-timeout-secs` default `600`, `--taddr-stream-timeout-secs` default `300`, and `--taddr-total-timeout-secs` default `1800` with validated bounds; compact and per-address deadlines are **pinned across retry attempts** so retries cannot multiply total wall time, deadlines are checked **between messages** so a single huge decode is bounded by the gRPC decoding size limit rather than stream deadlines, and large `--chunk-size` values may require raising `--compact-stream-timeout-secs`), and sanitized rejection of embedded URL userinfo/credentials, query-string tokens (`?token=...`), and URL fragments (`#...`), with non-root URL paths redacted to `/[redacted]` in storage, output, and error messages while preserving reverse-proxy path prefixes for gRPC connections (existing database rows are not retroactively scrubbed; see [SECURITY.md](SECURITY.md)). Any `--endpoint` beginning with `https://` automatically configures `ClientTlsConfig::new().with_webpki_roots()`, while plaintext `http://` remains allowed silently for loopback nodes (`127.0.0.1`, `localhost`, `[::1]`) and `regtest`.
- **Default Rejection of Unencrypted Remote Endpoints (Behavior Change in v0.2.4):** On `--network mainnet` and `--network testnet`, remote, unparseable, or unrecognized plaintext `http://` endpoints (including `0.0.0.0`, `localhost.`, `::ffff:127.0.0.1`, and `100.64.0.0/10` CGNAT/Tailscale addresses) fail closed by default before connecting or opening SQLite (`ScanError::InsecureRemoteEndpoint`). Pass `--allow-insecure-remote` explicitly to override (which logs a prominent `stderr` warning). Plaintext `http://` to private/link-local LAN addresses (`10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `fc00::/7`, `fe80::/10`) is permitted with an explicit `stderr` warning recommending TLS or an encrypted tunnel.
- **Automatic `GetLightdInfo` Chain Guard:** Before opening SQLite or issuing block/transaction queries, ZecAudit calls `GetLightdInfo` and validates `chain_name` and consensus Sapling activation heights:
  - `--network mainnet`: accepts only `main` or `mainnet` with canonical Mainnet `sapling_activation_height` (`419,200`).
  - `--network testnet`: accepts only `test` or `testnet` with canonical Testnet `sapling_activation_height` (`280,000`).
  - `--network regtest`: accepts `regtest` (and Zebra/Zaino Regtest servers reporting `test` with custom `sapling_activation_height < 280,000`, while still rejecting public Zcash Testnet and Mainnet). Local Regtest activation heights default to the local Z3 stack (`sapling=1`, `canopy=1`, `nu5=2`, `nu6_3=2`, `nu7=unset`, `nu8=unset`) and can be configured via `--regtest-sapling-activation-height`, `--regtest-canopy-activation-height`, `--regtest-nu5-activation-height`, and `--regtest-nu6-3-activation-height`; `GetLightdInfo` validates the reported `sapling_activation_height` and, when non-empty, the reported tip `consensus_branch_id`.
  Any mismatch aborts immediately with a sanitized error without creating or modifying the database. On `mainnet`/`testnet`, `--allow-sapling-activation-mismatch` explicitly overrides only the Sapling activation height check (`chain_name` mismatches still fail closed), emits a loud `stderr` warning naming expected vs. reported heights, sets `summary.sapling_activation_override_used: true`, and persists override provenance (expected vs. reported heights) in SQLite and signed schema `1.2.0` `metadata.scan_integrity` reports (**pre-`1.2.0` reports do NOT record use of this override**).

### Server Compatibility Matrix (Tested Environments)

| Server Stack | Network | Status | Notes |
| :--- | :--- | :--- | :--- |
| `zebra 6.2.3` + `zainod 0.6.0-no-tls` + `zallet v0.1.0-beta.3` | `regtest` (NU6.3 / Ironwood) | Tested (local Z3 Regtest stack) | Verified local Regtest scan, memo decryption, and report export; `zainod` reports `chain_name = "test"` with custom Sapling height `< 280,000`. |
| In-process mock `CompactTxStreamer` (automated test suite) | `regtest` (scan/stream/retry/reorg/memo/quarantine) | Tested (`cargo test --locked`) | Covers `GetBlockRange` continuity/auto-split, `GetTransaction` memo integrity, `GetTaddressTransactions` + `GetTaddressTxids` fallback/retry/quarantine, invalid heights, and budgets. |
| `GetLightdInfo` & endpoint policy unit tests | `mainnet`, `testnet`, `regtest` | Tested (`cargo test --locked`) | Unit tests only (no live network connection in default CI). |
| Public/live `mainnet` or `testnet` `lightwalletd` / hosted `zainod` | `mainnet`, `testnet` | Scheduled read-only check (not in merge-blocking CI) | `.github/workflows/live-integration.yml` defines a weekly and manual (`workflow_dispatch`) read-only check against default public endpoints `https://zec.rocks:443` (mainnet) and `https://testnet.zec.rocks:443` (testnet), overrideable via `ZECAUDIT_MAINNET_ENDPOINT` and `ZECAUDIT_TESTNET_ENDPOINT`. It is NOT part of merge-blocking `ci.yml` and checks only `GetLightdInfo` validation (canonical `chain_name` and Sapling activation height with no override) plus a bounded 10-block `GetBlockRange` continuity check (ascending heights, 32-byte hashes, and `prev_hash` linkage; no full scan, transparent queries, or memo fetching). Run locally with `cargo test --locked issue18_live_network_ -- --ignored --test-threads=1 --nocapture`. Compatibility is claimed only to the extent of those checks, and no passing live run is asserted unless observed in workflow or local output. |

### Local SQLite Persistence, Idempotency, and Reorg Checkpoint Rollback

- Uses `rusqlite` with the `bundled` feature (exact version pinned in `Cargo.toml` / `Cargo.lock`, zero external SQLite system dependencies), enables `PRAGMA secure_delete = ON`, pre-creates new DB files with fatal `0600` Unix permissions (with `O_NOFOLLOW` where supported), automatically tightens permissive existing DB/`-wal`/`-shm`/`-journal` files (`mode & 0o077 != 0`) to `0600` on read-write open (failing closed with `StoreError::PermissiveDbPermissions` if tightening fails) while warning without mutating on read-only open (preserving `0444` archives and read-only mounts), rejects symlinked DB, ancestor, and `-wal`/`-shm`/`-journal` paths in both read-write and read-only modes, rejects non-regular DB files, tracks schema with `PRAGMA user_version` (`CURRENT_SCHEMA_VERSION = 8`) using numbered atomic migrations inside `BEGIN IMMEDIATE` (Migration 6 adds nullable `scanned_transparent`, `scanned_sapling`, `scanned_orchard`, `scanned_ironwood` columns to `scan_runs` so legacy rows remain honestly `not_recorded` while new scans populate `metadata.pool_coverage`; Migration 7 adds nullable `quarantined_transparent_txs`, `sapling_activation_override_used`, `sapling_expected_activation_height`, and `sapling_reported_activation_height` columns to `scan_runs` where `NULL` on pre-existing rows means "not recorded", never "did not happen"; Migration 8 adds nullable `memo_ciphertext` and `memo_nonce` `BLOB` columns to `donations` for optional XChaCha20-Poly1305 memo encryption at rest, enforcing `memo_text` XOR `(memo_ciphertext AND memo_nonce)`), strictly validates tables, columns, primary keys, foreign keys, `PRAGMA foreign_key_check`, and `UNIQUE(network, txid, pool, output_index)` on open, sets `busy_timeout` (`5000ms`) before WAL initialization or read-only probing, never falls back to `immutable=1` automatically (pass `--allow-immutable-db` to `export-report` only for static read-only filesystems), never falls back on `DatabaseBusy` / `DatabaseLocked`, and refuses `immutable=1` read-only fallback whenever an uncheckpointed `-wal` sidecar or hot rollback `-journal` exists. Note: by default, when `--fetch-memos` is enabled without `--memo-key`, decrypted memo plaintext is stored unencrypted in SQLite `donations.memo_text`. For opt-in encryption at rest, generate a 32-byte key file with `zecaudit init-memo-key --memo-key .secrets/memo.key`, pass `--memo-key` to `scan` and `export-report --include-memos`, or migrate existing plaintext rows in place with `zecaudit encrypt-memos --db zecaudit.db --memo-key .secrets/memo.key`; see [SECURITY.md](SECURITY.md) for the exact threat model and backup-erasure caveat.
- Persists `scan_runs` (including `end_height` and `end_block_hash`, with automatic backward-compatible schema migration for existing databases) and `donations` inside atomic SQLite transactions with a `UNIQUE(network, txid, pool, output_index)` constraint. Pre-write validation enforces `payment.network == network`, `1 <= start_height <= payment.block_height <= end_height`, and `memo_status` / `memo_text` / pool consistency (`Text` requires non-empty `memo_text`; non-`Text` statuses must not carry `memo_text`; transparent rows require `not_applicable` and shielded rows reject `not_applicable`, without echoing memo plaintext) (`StoreError::PaymentValidationFailed`).
- Re-scanning overlapping block ranges is strictly idempotent: matching existing payments are counted under `already_recorded` and never duplicated, while any conflicting duplicate row (`amount_zat`, `block_height`, `detected`, `sender_identified`, `classification`, `memo_status`, `memo_text`, or `limitations` mismatch) raises `StoreError::ConflictingDonation` (without echoing memo plaintext) and rolls back the entire transaction. Upgrading a shielded `not_fetched` row compares pool eligibility, memo invariants, and `limitations` compatibility before writing and fails closed on mismatch or corrupt stored text.
- **Reorg Detection, Deep Common-Ancestor Walk & Crash Recovery:** Before scanning, ZecAudit separates `requested_end_height` from `chain_tip` (`ScanError::EndHeightExceedsTip` if `requested_end_height > chain_tip`) so historical rescans do not trigger destructive rollbacks, and verifies the canonical chain hash at the highest prior scan's `end_height` via Zaino (`GetBlock`). Conflicting checkpoint hashes at existing `(network, height)` rows fail closed with `StoreError::CheckpointHashConflict` instead of silently overwriting stored hashes. If the block hash diverges or the chain tip is shorter than the stored watermark, ZecAudit walks backwards verifying stored ancestor `block_checkpoints` until a common ancestor is proven, failing closed with `ScanError::NoCommonAncestor` when none can be proven or `ScanError::AncestorWalkBudgetExceeded` when the walk exceeds `MAX_ANCESTOR_WALK_RPCS` (`128` ancestor-walk RPCs, excluding the initial watermark check) or `ANCESTOR_WALK_TIMEOUT_SECS` (`120s`); recover by raising `--reorg-window` to enlarge the walk step or rescanning into a fresh database after a full reset. During rollback, ZecAudit persists `pending_rollback_height` atomically in `network_state`, prevents inverted `scan_runs` (`start_height > end_height`) by re-linking surviving FK donations to a covering surviving run or failing with `StoreError::RollbackForeignKeyConflict`, restores `end_block_hash` at `rollback_height - 1` from `block_checkpoints` or `scan_runs` (failing closed with `StoreError::BlockHashConflict` if sources disagree), resets `max_used_transparent_index` and recomputes affected run counters with `checked_add`, and clears `pending_rollback_height` only after a scan covers the pending recovery range with a non-empty `end_block_hash` (`StoreError::IncompleteRollbackRecovery`). Compact-block streams verify `prev_hash` / `header.prev_block` continuity within and across chunks, check `header.hash()` against `block.hash`, and verify chunk end-hash parity between `GetBlockRange` and `GetBlock` (`ScanError::BlockHashMismatch`). Omitted `prev_hash` fields fail closed on every block (including the first scanned block) by default; pass `--allow-missing-prev-hash` only when a server omits `prev_hash` (counts omitted blocks including first-block omissions, emits loud `stderr` warnings, and weakens chain-continuity proof; malformed or mismatched `prev_hash` values still fail closed). Interrupted rollbacks recover automatically on the next run, and `export-report` refuses to export while `pending_rollback_height` is set (`ReportError::PendingRollbackRecovery`).
- **Snapshot Consistency, Scan Contiguity & Coverage Gaps:** `--start-height > chain_tip` is rejected before opening SQLite, and gaps (`--start-height > prior_end_height + 1`) are rejected both before normal scans and after rollback recovery unless `--allow-gap` is explicitly passed. `export-report` opens SQLite read-only (propagating `busy_timeout` errors and never falling back to `immutable=1` on `DatabaseBusy` / `DatabaseLocked`) and reads runs, counts, donations, coverage, and `network_state` inside a single `BEGIN DEFERRED` read snapshot (accepting optional `--network` and failing with `AmbiguousNetwork` when multiple networks exist and `--network` is omitted), rejects corrupt or inverted coverage (`StoreError::CorruptScanRunCoverage` / `ReportError::CorruptCoverage`), rejects disagreeing end-hash sources at `cum_end` (`StoreError::BlockHashConflict`), binds `metadata.end_block_hash` specifically to `cum_end` with strict 64-hex validation, populates `metadata.transparent_gap_limit` with the minimum effective gap limit guaranteed across all covered heights (and `latest_scan_run_id` / `latest_scan_at_utc` from the latest run covering `cum_end`) -- an explicit in-place semantics correction within `schema 1.0.0` documented in `methodology_and_limitations.data_completeness` and the PDF header with no JSON field renames or additions (keeping `verifier/verifier.html` compatible; `schema 1.1.0` now adds the frozen optional fields and `bundle_manifest`) -- aggregates totals with `checked_add` (`ReportError::AmountOverflow`), rejects any donation with `block_height > cum_end` (`ReportError::InconsistentDonationHeight`) or outside `scanned_ranges` such as before coverage start, inside an unscanned gap, or at height `0` (`ReportError::DonationOutsideCoverage`, even if `--min-confirmations` would exclude it, with actionable remedy guidance), merges contiguous or overlapping runs into sorted disjoint intervals (`scanned_ranges`), computes any missing intervals (`unscanned_gaps`), and sets `coverage_complete` (`true` only when `unscanned_gaps` is empty). When gaps exist, `scanned_height_range` displays them explicitly (e.g., `"100..=200, 500..=600 (GAPS: 201..=499)"`) alongside prominent warnings in `data_completeness` and the `audit_report.pdf` header.
- **Dynamic Gap Limit Performance & Request Budget (`grpc_requests`):** `ScanSummary` reports `grpc_requests` for full network observability. On incremental scans (`effective_start_height > 1`), already-proven active child indices (`<= max_used_transparent_index` in `network_state`) query only `effective_start_height..=end_height` instead of re-fetching full historical transactions, while indices beyond the high-water mark query `1..=end_height`. In the local gRPC benchmark simulating 200 active transparent addresses (10 active batches + 1 empty gap = 220 addresses), ZecAudit completes in strictly 1 transparent RPC per derived address (`224` total gRPC requests on pass 1; `225` on incremental pass 2 with `200` redundant historical scans eliminated).

### Cryptographic Report Integrity vs. Data Completeness, CSV Ledger, and Pure-Rust PDF

- **Cryptographic Integrity vs. Data Completeness:** Every exported JSON and PDF report explicitly distinguishes between **Cryptographic Integrity** (Ed25519 + SHA-256 prove that `audit_report.json` and `audit_report.csv` have not been modified since signing) and **Data Completeness** (completeness depends on scanning from the true wallet birthday/creation height through the target tip, recorded in `metadata.scanned_height_range`, against a trustworthy Zaino indexer).
- **JSON Report (`audit_report.json`, schema `1.2.0`):** Export now writes `report_schema_version: "1.2.0"` while `verify-report` and `verifier/verifier.html` accept `"1.0.0"`, `"1.1.0"`, and `"1.2.0"` and reject unknown versions or unknown fields (`#[serde(deny_unknown_fields)]`). Schema `1.1.0` froze two optional `metadata` fields (`pool_coverage`, populated at export from `scan_runs`, and `missing_prev_hash_override`, including optional `unrecorded_scan_runs`) and a required top-level two-stage signed `bundle_manifest` binding the Stage-1 report digest/signature, exact non-zero CSV digest+length, and exact non-zero PDF digest+length without a circular dependency (the PDF displays the Stage-1 hashes and signature, not the Stage-2 `bundle_manifest`). Schema `1.2.0` binds `bundle_manifest` identically to `1.1.0` and freezes optional `metadata.scan_integrity` (`quarantine`, `sapling_activation_override`, optional `unrecorded_scan_runs`), aggregated ONLY over recorded surviving scan runs contributing to covered height intervals. Absence of `metadata.scan_integrity` in a `1.2.0` report, `quarantine.quarantined_txs > 0`, `sapling_activation_override.used == true`, or `unrecorded_scan_runs > 0` downgrades the verification verdict from plain `VALID` to `VALID_WITH_SCAN_WARNINGS` (exit `5`) or `VALID_UNPINNED_WITH_SCAN_WARNINGS` (exit `6`) in the CLI and the equivalent `WARN` state in `verifier/verifier.html` (preserving pinned/unpinned orthogonality; silence is never treated as cleanliness). Schema `1.2.0`-only fields are forbidden in `1.0.0` and `1.1.0` reports; schema `1.1.0`-only fields remain forbidden in `1.0.0` reports; both `1.0.0` and `1.1.0` verify forever with unchanged semantics and verdicts. `missing_prev_hash_override` aggregates ONLY over surviving scan runs contributing to the report's covered height intervals (counts may still reflect overlapping rescans); `used: true` strictly means at least one block lacking `prev_hash` was actually accepted (`missing_prev_hash_blocks > 0` and `affected_scan_runs > 0`, never just passing `--allow-missing-prev-hash` with 0 omitted blocks). When some contributing runs are recorded and others lack metadata (`NULL`), `unrecorded_scan_runs` discloses the unrecorded count; **omitting `missing_prev_hash_override` in a `1.1.0`/`1.2.0` report means no contributing run recorded override metadata (never that the override was unused)**. `verify-report` also enforces strict `pool_coverage` semantic consistency (`scanned` matches overall ranges, `partial` is non-empty, strictly contained, and strictly partial, and `not_scanned`/`not_recorded` have no ranges) and strict `scan_integrity` consistency (`transparent_stream_incomplete == (quarantined_txs > 0)`, merged/contained `affected_height_ranges`, `used == true` requires differing heights with `expected_height >= 1`, and `unrecorded_scan_runs` bounded by `total_scan_runs`). Note: changing any `risk_assessment` enum string value is a **breaking content/schema change** because both CLI and browser verifiers enforce the closed enum allowlist and cross-field consistency. Verification enforces regular-file and bounded input caps (`64 MiB` JSON, `512 MiB` CSV, `128 MiB` PDF), recomputes `SHA-256` over the canonical unsigned payload (including `issuer` and `csv_sha256`), cross-checks `metadata.signing_key_fingerprint`, verifies the Ed25519 signature strictly (`ed25519-dalek` `verify_strict`), verifies the `bundle_manifest` signature and bindings on `1.1.0` (including comparing `csv_bytes` against the regenerated CSV byte length even under `--json-only`), verifies sibling `audit_report.pdf` (or `--pdf`) whenever present for `1.1.0` bundles (emitting unmistakable `stderr` warnings whenever `1.1.0` verifies without a PDF, when `--json-only` skips a present sibling PDF, or when `1.0.0` verifies beside a sibling PDF), and performs semantic validation (supported `report_schema_version`, canonical `tool_version` with exact `0.1.0`/`0.1.1`/`0.1.2` legacy bounds and explicit `stderr` exemption warnings, closed `metadata.network` set `{"mainnet", "testnet", "regtest"}`, canonical merged/sorted `scanned_ranges` and `scanned_height_range` forms where non-merged adjacent ranges from other `1.0.0` producers are rejected, `coverage_complete` and `methodology_and_limitations` consistency, non-zero `min_confirmations_applied` enforcement, strict 64-hex `txid`, `detected == true`, `1..=2_100_000_000_000_000` zat payment bounds, per-payment network/duplicate `(txid, pool, output_index)`/exact `amount_zec`/in-coverage height/recomputed `confirmations`, checked count and amount summary recomputation, JSON/CSV memo policy consistency, exact modern CSV semantic byte match against verified JSON, strict legacy CSV column/row checks, and rejecting empty `csv_sha256` unless `--json-only` is passed). Note that `verifier/verifier.html` now performs full semantic parity alongside cryptographic, schema, and bundle-manifest verification (with prototype-safe null-prototype parsing/`Set` allowlists, narrower-than-CLI browser input bounds including `128 MiB` CSV vs. `512 MiB` CLI, max JSON depth `32`, `50,000` payments, `100,000` generic JSON array elements, `1,024` keys per JSON object, and `64`-char JSON number tokens, async chunked yielding with progress and generation-token stale-verdict cancellation, non-pinned `PARTIAL VERIFICATION` verdicts under JSON-only mode with symmetric warnings for selected CSV/PDF files, `WARN` + `PDF NOT COVERED BY SCHEMA 1.0.0` when a PDF is supplied against `1.0.0`, visible `v0.1.x` legacy compatibility warnings, and `"Verified Payment Entries"` heading gating), while OS filesystem checks (symlinks, file permissions, sibling discovery) remain CLI-only, `metadata.excluded_unconfirmed_count` cannot be independently verified from the report alone, and both CLI and browser enforce closed classification/verification/risk enums plus cross-field `pool`/`sender_identified`/`classification`/`verification_status`/`risk_assessment` consistency (rejecting contradictions on `1.1.0` and modern `1.0.0`, while true legacy `v0.1.x` reports verify with the named `legacy_classification_consistency_exemption` warning).
- **CSV Accounting Ledger (`audit_report.csv`):** Generated with the `csv` crate (RFC 4180 compliant) in deterministic order (`block_height ASC, txid ASC, pool ASC, output_index ASC`) with fixed-point `amount_zec` formatting, invisible/Bidi Unicode stripping, and CSV formula injection protection (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`). Its `SHA-256` digest is embedded in `audit_report.json` prior to Ed25519 signing and verified in `O(1)` streaming memory (`512 MiB` cap) by `verify-report`.
- **PDF Report (`audit_report.pdf`):** Rendered in pure Rust via `pdf-writer` using standard built-in PDF Type1 fonts (`Helvetica`, `Helvetica-Bold`, `Courier`) with zero external `.ttf` files or native system libraries, displaying optional sanitized `Issuer:` metadata in the report header.

---

## Installation

### Install from Source (Cargo)

Requires a Rust toolchain matching `rust-version` in `Cargo.toml` (edition 2024; see `Cargo.toml` as the single source of truth for MSRV):

```bash
git clone https://github.com/assemdido/zecaudit.git
cd zecaudit
cargo install --path . --locked
```

Verify the installation:

```bash
zecaudit --version
```

### Prebuilt Binaries and Offline Verifier (GitHub Releases)

Download prebuilt release archives, the standalone offline browser verifier (`verifier.html`), and their SHA-256 checksum files directly from the [GitHub Releases](https://github.com/assemdido/zecaudit/releases) page. Verify the archive checksum and place the `zecaudit` binary on your `PATH`.

To verify the standalone offline verifier asset before opening it in a browser:

```bash
sha256sum -c verifier.html.sha256
# On macOS:
shasum -a 256 -c verifier.html.sha256
```

---

## Building and Testing

### Prerequisites

- Rust toolchain matching `rust-version` in `Cargo.toml` (edition 2024).
- For live scanning: a running Zcash Zaino gRPC endpoint (for example, a local Z3 Regtest stack exposing Zaino on `http://127.0.0.1:28137`).

### Build and Run Tests

```bash
cargo test --locked
cargo build --release --locked
node verifier/test_verifier.js
# Optional live Mainnet/Testnet TLS GetLightdInfo + 10-block GetBlockRange checks (requires internet):
# Override defaults with ZECAUDIT_MAINNET_ENDPOINT / ZECAUDIT_TESTNET_ENDPOINT.
cargo test --locked issue18_live_network_ -- --ignored --test-threads=1 --nocapture
```

Run `cargo test --locked` and `node verifier/test_verifier.js` for the authoritative live test counts (no hardcoded counts are maintained in prose). The automated suites cover:
- Zero key leakage in `inspect-key` outputs and error messages, `64 KiB` regular-file bounds on key/pubkey inputs, `zeroize` buffer handling for raw UIVK and Ed25519 keys, symlink rejection and permissive Unix key-file (`0644`) warnings, and zero-allocation case-insensitive `UFVK` (`uview1...`/`uviewtest1...`) Least Privilege rejection.
- `https://` WebPKI TLS endpoint configuration (client-only `tonic`, split `8 MiB`/`16 MiB` decoding limits, explicit `15s` connect, `60s` unary/stream-open, `30s` per-message, and `600s`/`300s` total stream deadlines, embedded URL credential rejection), incremental `GetBlockRange` count/continuity/EOF/byte-budget guardrails, fail-closed `32`-byte `CompactTx.txid` validation, mid-chunk retry isolation, fail-closed plaintext `http://` policy with `--allow-insecure-remote` opt-in, and scheduled/opt-in live Mainnet and Testnet TLS `GetLightdInfo` + 10-block `GetBlockRange` checks (`#[ignore]`, plus offline classification/retry/continuity/workflow tests).
- `GetLightdInfo` `chain_name` and canonical Sapling activation height validation across `mainnet`, `testnet`, and `regtest`, plus `GetTransaction` memo `txid`, block-height, output-index, and decryption integrity checks.
- Transparent gap-limit derivation (`0..20`, bounded `1..=10,000`), `TransparentAddressStreamValidator` (`100,000` txs / `512 MiB` per address), aggregate transparent scan budgets (`500,000` txs / `2 GiB` / `1,800s` across all derived addresses), strict `10,000` derived-address cap clamping with clean near-cap empty-tail completion, post-decode `vout` ownership verification before advancing gap batches, Dynamic Gap Limit expansion across incremental scans, and 200-address local gRPC benchmark & `grpc_requests` budget verification.
- Chunked scanning (`--chunk-size`) with per-chunk atomic SQLite checkpoints, bounded transient gRPC retries, unified 4-pool in-memory deduplication, disjoint `scanned_ranges` / `unscanned_gaps` / `coverage_complete` reporting in JSON and PDF, and `--allow-gap` gap protection.
- SQLite rescan idempotency, pre-write `payment.network`/`block_height` validation, conflicting-donation detection and transaction rollback, `PRAGMA secure_delete = ON`, `PRAGMA wal_checkpoint(TRUNCATE)` after rollback commit, numbered atomic `PRAGMA user_version` migrations (`BEGIN IMMEDIATE`) with read-only preflight before RW open (leaving foreign/future DBs untouched), strict schema validation (column types, `NOT NULL`, `BINARY` `UNIQUE`, FK, `foreign_key_check`, and no unexpected `VIEW`s/`TRIGGER`s), concurrent-open safety, symlink rejection for DB/ancestor/`-wal`/`-shm`/`-journal` files in both read-write and read-only modes, `0700` new DB parent dirs (preserving existing dirs), `0600` new-DB permissions with `O_NOFOLLOW` + `fchmod` tightening on RW open and non-mutating warnings on RO open, read-only `0444` DB exports (`SQLITE_OPEN_READ_ONLY` with `busy_timeout` before probing, explicit `--allow-immutable-db` opt-in, no fallback when locked, refusal of unmigrated DBs without disk writes, and uncheckpointed `-wal` / hot `-journal` protection), single `BEGIN DEFERRED` read-snapshot export with optional `--network` disambiguation, `try_from` integer overflow detection, `checked_add` summary aggregation (`ReportError::AmountOverflow`), and rejection of inverted height ranges (`start_height > end_height`).
- Shallow and deep (> `--reorg-window`) reorg common-ancestor resolution (failing closed with `ScanError::NoCommonAncestor` when no ancestor is proven or `ScanError::AncestorWalkBudgetExceeded` when RPC count `128` or total deadline `120s` is exceeded), post-rollback gap validation, memo/limitations conflict detection and validated `not_fetched` upgrades, cumulative coverage metadata across historical rescans, concurrent export-vs-rollback snapshot consistency, checkpoint hash conflict rejection (`StoreError::CheckpointHashConflict`), compact-block `prev_hash` / `header.prev_block` continuity and `header.hash()` / `GetBlockRange`-vs-`GetBlock` chunk end-hash parity (`ScanError::BlockHashMismatch`), protobuf wire-shape and `--allow-missing-prev-hash` override behavior, first-block and transparent-only chain-proof limits, FK-safe non-inverted rollback (`StoreError::RollbackForeignKeyConflict`), rollback hash restoration from `block_checkpoints` or `scan_runs` at `rollback_height - 1` with conflict rejection (`StoreError::BlockHashConflict`), recovery-range proof before clearing `pending_rollback_height` (`StoreError::IncompleteRollbackRecovery`), monotonically preserved `pending_rollback_height` across intermediate recovery chunks, export refusal while `pending_rollback_height` is set, corrupt/inverted coverage and `cum_end` end-hash conflict refusal on export (`StoreError::CorruptScanRunCoverage`, `ReportError::CorruptCoverage`, `StoreError::BlockHashConflict`), `requested_end_height` vs `chain_tip` separation (`ScanError::EndHeightExceedsTip`), post-rollback `max_used_transparent_index` reset and `checked_add` counter recomputation, strict 64-hex `end_block_hash` bound to `cum_end`, shorter chain tip handling, and legacy schema migration.
- Mixed transparent+shielded funding classification (`sender_identified = false`, `Insufficient information / Unverifiable`), orthogonal `verification_status` and `classification`-derived `risk_assessment` reporting with full `v0.1.x` backward compatibility, `confirmations` tracking (rejecting `block_height > cum_end` with `ReportError::InconsistentDonationHeight` and donations outside `scanned_ranges` with `ReportError::DonationOutsideCoverage`), and `--min-confirmations` filtering (`min_confirmations_applied`, `excluded_unconfirmed_count`).
- Unique `report_id`, cryptographically verified 16-char `signing_key_fingerprint`, bounded report readers (`64 MiB` JSON, `O(1)` streaming `512 MiB` CSV SHA-256), atomic temp-file+rename report exports (`0600` Unix permissions for reports, `0644` atomic symlink-safe `export-pubkey`), non-sticky world-writable directory detection, multi-page PDF pool summary tables with `Page X of Y` footers, and hard-wrapped 200-char unbroken tokens preventing horizontal clipping.
- ZIP-302 memo parsing across `Memo::Empty`, `Memo::Text` (stripping control, invisible format, BOM, zero-width, and Unicode Bidi control characters such as `U+202E` and `U+2066`-`U+2069`), `Memo::Arbitrary`, and invalid UTF-8 (`binary_or_non_utf8`). Zero-value shielded notes carrying memos (`0` zat) are ignored by donation accounting (neither recorded as payments nor fetched via `GetTransaction`).
- Offline deterministic NU6.3 (`0x37a5165b`), NU7 (`0x77190ad9`), and NU8 (`0x42e13092`) consensus branch ID, activation boundary, wire transaction (`v5`/`v6`/`v7`; `TxVersion::V6` is the suggested version for NU6.3, NU7, and NU8), negative byte-order, compact-block + full-transaction decryption (Sapling, Orchard, Ironwood, including memo and value), zero-value shielded memo-note filtering, and classification regression vectors executed automatically in CI (`src/nu7_nu8_vectors.rs`).
- Selective memo disclosure (`--include-memos` redacted by default vs. opt-in disclosure across JSON, CSV, and PDF) with invisible-prefix-aware formula-injection neutralization and WinAnsi-safe PDF rendering.
- Optional report `--issuer` metadata inclusion in signed JSON and PDF header (Type1-safe sanitization), standalone `export-pubkey`, mandatory `csv_sha256` verification (rejecting deleted CSV unless `--json-only` is set), `--expected-pubkey` pinning, and tamper detection across JSON, signatures, and CSV cells.

---

## CLI Usage Examples

The examples below reflect sanitized outputs from a verified local Z3 Regtest environment (`zebra 6.2.3` with NU6.3 / Ironwood active from height 2, `zainod 0.6.0-no-tls` on `127.0.0.1:28137`) with three confirmed donations totaling `2.50 ZEC` (`0.25 ZEC` Transparent, `0.75 ZEC` Sapling, `1.50 ZEC` Ironwood).

### 1. Inspect a UIVK Locally (`inspect-key`)

Validates the ZIP-316 encoding, network match, and pool components of a local UIVK file (accepting an optional leading UTF-8 BOM, treating Unix permission-check failures as fatal rather than fail-open, and reporting the path and cause without leaking key material) without printing any key material. Because ZIP-316 UIVKs share a single Orchard incoming viewing key across Orchard and Ironwood, `orchard` and `ironwood` are reported separately alongside an explicit `orchard_ironwood_note`:

```bash
zecaudit inspect-key \
  --uivk-file .secrets/campaign.uivk \
  --network regtest
```

Example output:

```json
{
  "network": "regtest",
  "pools": {
    "transparent": true,
    "sapling": true,
    "orchard": true,
    "ironwood": true
  },
  "orchard_ironwood_note": "ZIP-316 UIVKs carry a single Orchard incoming viewing key shared by Orchard and Ironwood; presence cannot distinguish whether a key was generated exclusively for Orchard or Ironwood."
}
```

### 2. Scan Blocks and Persist to SQLite (`scan`)

Connects exclusively to Zaino gRPC, checks the stored checkpoint for chain reorgs (`--reorg-window` defaults to `10`, bounded `1..=100,000`), performs local trial decryption and Dynamic Gap Limit transparent scanning (`--gap-limit` defaults to `20` per batch, bounded `20..=10,000`), uses `--chunk-size` (default `1000`, bounded `1..=100,000`), optionally fetches ONLY detected positive-value shielded transactions via `GetTransaction` to decrypt full 512-byte encrypted memos locally (`--fetch-memos`), and persists deduplicated results to SQLite (`--db` defaults to `zecaudit.db`). On `--network mainnet` and `--network testnet`, `--start-height` is **required** unless `--full-history` is explicitly passed; `--start-height 0` is rejected on all networks; `--network regtest` defaults to `1`. When coverage starts past block `1` (or pool activation), `warnings` includes a coverage/birthday warning, and when a UIVK omits a pool component, `warnings` emits a loud missing-pool warning on `stderr`. Zero-value transparent outputs (`0` zat) and zero-value shielded memo notes (`0` zat) are excluded from donation accounting and do not trigger gap-limit activity or memo fetches.

```bash
zecaudit scan \
  --uivk-file .secrets/campaign.uivk \
  --network regtest \
  --endpoint http://127.0.0.1:28137 \
  --start-height 1 \
  --reorg-window 10 \
  --fetch-memos \
  --db zecaudit.db
```

When `--fetch-memos` is passed, each shielded payment records `memo_status` (`empty`, `text`, or `binary_or_non_utf8`) and sanitized `memo_text` (when `text`), while transparent outputs record `memo_status = "not_applicable"`. Even when a text memo is present, `sender_identified` remains `false` and `classification` remains `"Insufficient information / Unverifiable"` because a memo is self-declared free text, not cryptographic proof of identity.

Example output (summary-only; per-payment rows are persisted atomically to SQLite and never retained in memory across chunks; first scan: `newly_inserted: 3`, `already_recorded: 0`, `transparent_addresses_scanned: 40` across batches `0..20` and empty `20..40`):

```json
{
  "network": "regtest",
  "endpoint": "http://127.0.0.1:28137",
  "db_path": "zecaudit.db",
  "start_height": 1,
  "end_height": 110,
  "end_block_hash": "<canonical-hex-block-hash-at-110>",
  "transparent_gap_limit": 20,
  "transparent_addresses_scanned": 40,
  "fetch_memos": true,
  "reorg_detected": false,
  "reorg_rollback_height": null,
  "summary": {
    "transparent": { "count": 1, "total_zat": 25000000, "total_zec": "0.25000000" },
    "sapling": { "count": 1, "total_zat": 75000000, "total_zec": "0.75000000" },
    "orchard": { "count": 0, "total_zat": 0, "total_zec": "0.00000000" },
    "ironwood": { "count": 1, "total_zat": 150000000, "total_zec": "1.50000000" },
    "total": { "count": 3, "total_zat": 250000000, "total_zec": "2.50000000" },
    "newly_inserted": 3,
    "already_recorded": 0,
    "grpc_requests": 44,
    "allow_missing_prev_hash_used": false,
    "missing_prev_hash_blocks": 0,
    "invalid_transparent_heights": 0,
    "quarantined_transparent_txs": 0,
    "transparent_stream_incomplete": false,
    "compact_chunk_splits": 0,
    "sapling_activation_override_used": false
  },
  "pools": {
    "transparent": true,
    "sapling": true,
    "orchard": true,
    "ironwood": true
  },
  "warnings": []
}
```

Re-running the exact same `scan` command produces `"newly_inserted": 0, "already_recorded": 3` with zero duplicate records in SQLite.

#### Optional Independent Chain Verification (`--verify-endpoint`)

By default, `prev_hash` continuity and `GetLightdInfo` prove that the primary `--endpoint` server is self-consistent, not that it is on the canonical chain. To cross-check against a second independent server at scan time, pass `--verify-endpoint <URL>` on `zecaudit scan`:

- **No default by design:** A shipped default endpoint would make that operator a central trust point and leak scan timing metadata. When `--verify-endpoint` is omitted, scan behavior, output, database state, and reports are completely unchanged.
- **Minimal metadata sent (heights only):** The verify server receives exactly `1` `GetLightdInfo` call plus at most `3` `GetBlock` calls at the sorted, deduplicated anchored heights: the scan start height, the end/primary tip height, and the latest stored block checkpoint at or below the end height (if any). For shielded-capable UIVKs, interior blocks remain bound to these anchors via continuous `prev_hash` verification over `GetBlockRange` (transparent-only UIVKs skip `GetBlockRange` and perform no per-block `prev_hash` proof, so anchored verification does not bind interior transparent data). No `GetBlockRange`, transparent address queries, `GetTransaction`, UIVK, addresses, or txids are ever sent to the verify endpoint.
- **Security parity and restrictions:** `--verify-endpoint` applies the same URL validation (rejecting query parameters, fragments, embedded userinfo/credentials, and non-`http`/`https` schemes) and plaintext `http://` policy as `--endpoint`; `--allow-insecure-remote` applies to both endpoints with warnings naming which endpoint is plaintext. Identical endpoints after normalization (case, trailing DNS dot, default port `80`/`443`, single trailing slash, loopback aliases `localhost`/`127.0.0.1`/`::1`, unspecified `0.0.0.0`/`::`, IPv4-mapped loopback `::ffff:127.0.0.0/8`, and `inet_aton` numeric IPv4 forms) are rejected with `ScanError::VerifyEndpointSameAsPrimary` (honest limit: two different hostnames or IPs routed to the same operator cannot be detected locally). `--allow-sapling-activation-mismatch` applies to `--endpoint` only and does NOT override `--verify-endpoint`. Combining `--verify-endpoint` with `--allow-missing-prev-hash` is rejected because missing `prev_hash` breaks the interior-binding premise.
- **Fail-closed error classes (no retries, no DB writes):** Hash disagreement fails with `IndependentChainMismatch` (scan aborted before writing); a checked height above the verify server's reported tip fails with `VerifyEndpointTipBehind` without issuing `GetBlock` (wait for the verify server to catch up and rerun); connect, TLS, timeout, or `UNAVAILABLE` failures fail with `VerifyEndpointUnreachable` (wait and rerun); and malformed responses or `NOT_FOUND` at or below the reported verify tip fail with `VerifyEndpointProtocolError`. On success, one `stderr` line reports the checked heights (without echoing full endpoint URLs).
- **Not recorded in DB or signed reports:** In this version, independent verification is scan-time only and is NOT recorded in SQLite or in signed schema `1.2.0` audit reports.

### 2b. Testnet and Mainnet Usage (TLS + Wallet Birthday Height)

When scanning live **Testnet** or **Mainnet** endpoints over `https://`, **always pass `--start-height` set to your Wallet Birthday Height** (the block height at or shortly before the wallet was created). Scanning from `--start-height 1` on Mainnet or Testnet forces unnecessary compact-block scanning across millions of historical blocks before your wallet existed.

```bash
# Testnet: inspect key, scan over HTTPS TLS from wallet birthday height, export & verify
zecaudit inspect-key \
  --uivk-file .secrets/testnet_campaign.uivk \
  --network testnet

zecaudit scan \
  --uivk-file .secrets/testnet_campaign.uivk \
  --network testnet \
  --endpoint https://testnet.zec.rocks:443 \
  --start-height 4753350 \
  --fetch-memos \
  --db testnet_audit.db

zecaudit export-report \
  --db testnet_audit.db \
  --key-file .secrets/signing.key \
  --out-dir ./reports_testnet \
  --issuer "ZecAudit Testnet Campaign"

zecaudit export-pubkey \
  --key-file .secrets/signing.key \
  --out ./testnet_issuer.pub

zecaudit verify-report \
  --report ./reports_testnet/audit_report.json \
  --expected-pubkey ./testnet_issuer.pub

# Mainnet: inspect key, scan over HTTPS TLS from wallet birthday height, export & verify
zecaudit inspect-key \
  --uivk-file .secrets/mainnet_campaign.uivk \
  --network mainnet

zecaudit scan \
  --uivk-file .secrets/mainnet_campaign.uivk \
  --network mainnet \
  --endpoint https://zec.rocks:443 \
  --start-height 2720000 \
  --fetch-memos \
  --db mainnet_audit.db

zecaudit export-report \
  --db mainnet_audit.db \
  --key-file .secrets/signing.key \
  --out-dir ./reports_mainnet \
  --issuer "Zcash Community Relief Fund"

zecaudit export-pubkey \
  --key-file .secrets/signing.key \
  --out ./mainnet_issuer.pub

zecaudit verify-report \
  --report ./reports_mainnet/audit_report.json \
  --expected-pubkey ./mainnet_issuer.pub
```

ZecAudit automatically verifies `GetLightdInfo.chain_name` before touching the SQLite database so pointing a `--network mainnet` scan at a Testnet server (or vice versa) fails immediately and safely.

### 3. Initialize Signing Key (`init-signing-key`) and Export Signed Reports (`export-report`)

Create a signing key explicitly once (or pass `--generate-signing-key` on `export-report`):

```bash
zecaudit init-signing-key --key-file .secrets/signing.key
```

`export-report` runs all SQLite, coverage, and semantic validations (plus key-path and output-directory validation) BEFORE loading or generating any signing key, fails closed if `--key-file` is missing without `--generate-signing-key`, and publishes schema `1.2.0` `audit_report.json` (with two-stage signed `bundle_manifest` and optional `metadata.scan_integrity`), deterministic `audit_report.csv`, and `audit_report.pdf` into a dedicated bundle directory with mode `0600` on Unix (Windows inherits ACLs; adjust file permissions explicitly before serving reports publicly). Note that when `--generate-signing-key` is passed, a newly created signing key may remain on disk if bundle publishing subsequently fails. Bundle replacement guarantees **no mixed-generation bundle** (with automatic orphan-backup recovery on the next export and loud `stderr` warnings if post-publish `fsync` or backup cleanup fails), not lock-free atomic availability during the brief rename window.

> **Migration Note (Dedicated Bundle Directory):** `--out-dir` must be a dedicated report bundle directory containing only `audit_report.json`, `audit_report.csv`, and `audit_report.pdf` (no subdirectories or symlinks). Extra non-bundle files inside `--out-dir` (such as `pub.hex`) now cause `export-report` to refuse publishing; store `pub.hex` outside `--out-dir`. Also note that `.gitignore` only excludes standard output directories (`reports_out/`, `reports_mainnet/`, `reports_testnet/`); if you choose a custom output directory name (e.g., `reports_custom/`) inside a git repository, add it to `.gitignore` or place it outside the repository.

- Pass `--network <mainnet|testnet|regtest>` to select a network explicitly (required when the SQLite database contains scan runs for more than one network).
- Pass `--issuer <NAME>` to embed the issuing organization or campaign name in signed `metadata.issuer` and the PDF metadata header (any post-signing edit to `issuer` is rejected by `verify-report`).
- By default, decrypted memo text is **redacted** (only `memo_status` is exported); pass `--include-memos` to explicitly opt in to disclosing memo text across JSON, CSV (formula-injection protected), and PDF (WinAnsi-safe). If the database contains encrypted memos, `--include-memos` requires `--memo-key <PATH>` (failing closed on missing or wrong keys); redacted exports without `--include-memos` continue to work without `--memo-key` because they do not load plaintext (while still enforcing structural invariants, and authenticating encrypted rows if `--memo-key` is explicitly supplied):

```bash
# Optional: create a dedicated 32-byte XChaCha20-Poly1305 memo key file (0600 on Unix)
zecaudit init-memo-key --memo-key .secrets/memo.key

# Optional: encrypt existing plaintext memos in an existing DB in place and checkpoint WAL
zecaudit encrypt-memos --db zecaudit.db --memo-key .secrets/memo.key

# Default (memos redacted for donor privacy, with signed issuer metadata):
zecaudit export-report \
  --db zecaudit.db \
  --key-file .secrets/signing.key \
  --out-dir ./reports_out \
  --issuer "Zcash Community Relief Fund"

# Opt-in selective disclosure of decrypted memos with issuer metadata and confirmation threshold:
zecaudit export-report \
  --db zecaudit.db \
  --key-file .secrets/signing.key \
  --out-dir ./reports_out \
  --issuer "Zcash Community Relief Fund" \
  --min-confirmations 10 \
  --include-memos \
  --memo-key .secrets/memo.key
```

Example output (with `--issuer`, `--min-confirmations 1`, and `--include-memos`):

```json
{
  "json_report_path": "./reports_out/audit_report.json",
  "csv_report_path": "./reports_out/audit_report.csv",
  "pdf_report_path": "./reports_out/audit_report.pdf",
  "report_id": "zecaudit-9f2c8d14-7b1a-4e82-9a3f-1c0e4b6d8a21",
  "signing_key_fingerprint": "4f8e1a2b9c7d6e5f",
  "signing_key_generated": false,
  "memos_included": true,
  "min_confirmations_applied": 1,
  "excluded_unconfirmed_count": 0,
  "issuer": "Zcash Community Relief Fund",
  "algorithm": "Ed25519",
  "public_key_hex": "b519b97dc6a3c0301f7a5162a19eb52fd06a4707aa98579610ea32c234fab0e6",
  "payload_sha256": "aa868c0dc4f69427bcfde7b55712a23ad3da4bca10e27883fa7979d7834fa2ef",
  "csv_sha256": "476a8606608589f3aed3dc7b9e34027f6b114d09125f490efbad1f344cfc54a6",
  "payments_count": 3
}
```

Each exported payment includes orthogonal `verification_status` (e.g., `"Cryptographically Verified Receipt (Shielded Unverifiable Origin)"`, `"Cryptographically Verified Receipt (Shielded-Funded Transparent Output)"`, or `"Cryptographically Verified Receipt (Transparent Inputs Inspected)"`), `risk_assessment` derived from `classification` (e.g., `"No automated risk indicators triggered"` for inspected transparent-only/coinbase receipts vs. `"Insufficient on-chain visibility for automated risk screening"` for unverifiable shielded or mixed transparent+shielded receipts; changing any `risk_assessment` value is a breaking content change), `confirmations` (a static snapshot measured at `end_height`, not the live chain tip height), and backward-compatible `classification`. Use `--chunk-size <BLOCKS>` (default `1000`, bounded `1..=100,000`) on `zecaudit scan` to control per-chunk atomic SQLite checkpoints during long Mainnet scans, and `--min-confirmations <N>` (default `1`, bounded `1..=1,000,000`) on `zecaudit export-report`.

### 4. Export Issuer Public Key (`export-pubkey`) and Verify Reports Offline (`verify-report`)

Publish your Ed25519 public key independently (e.g., on your organization's website or GitHub repository) so auditors can pin the official signing key with `--expected-pubkey`:

```bash
zecaudit export-pubkey \
  --key-file .secrets/signing.key \
  --out ./issuer_signing.pub
```

`verify-report` recomputes the canonical payload SHA-256 digest, verifies the Ed25519 signature strictly, cross-checks `metadata.signing_key_fingerprint` against the embedded public key, verifies the Stage-2 `bundle_manifest` (requiring non-zero `csv_bytes` and `pdf_bytes`, and checking regenerated CSV length even under `--json-only`) and companion `audit_report.pdf` (via sibling file or `--pdf`, whenever present for schema `1.1.0` bundles), emits explicit `stderr` warnings after passing whenever a `1.1.0` report verifies without a PDF, when `--json-only` skips a present sibling PDF, or when `1.0.0` verifies beside a sibling PDF, validates report semantics (supported `report_schema_version` in `{"1.0.0", "1.1.0", "1.2.0"}`, canonical `tool_version` with exact `0.1.0`/`0.1.1`/`0.1.2` legacy bounds, closed `metadata.network` set, canonical merged/sorted `scanned_ranges` and `scanned_height_range`, `coverage_complete` and `methodology_and_limitations` consistency, strict `pool_coverage` and `missing_prev_hash_override` consistency on `1.1.0`/`1.2.0`, strict `scan_integrity` consistency and scan-warning verdict downgrade on `1.2.0`, `min_confirmations_applied` >= 1 and required on modern reports, strict 64-hex `txid`, `detected == true`, `1..=2_100_000_000_000_000` zat payment bounds, per-payment network/duplicate `(txid, pool, output_index)`/exact `amount_zec`/in-coverage height/recomputed `confirmations`, checked count and amount summary recomputation, exact modern CSV semantic byte match and strict legacy CSV header/row validation, and JSON/CSV memo policy consistency), pins `public_key_hex` against `--expected-pubkey <HEX_OR_FILE>` (returning a distinct `VALID_UNPINNED` verdict and exit code `3` with a `stderr` warning emitted only after all cryptographic and semantic checks succeed, plus a `stderr` warning naming exact exemptions when a legacy `0.1.0`/`0.1.1`/`0.1.2` report verifies), and **requires** a non-empty valid `csv_sha256` and companion `audit_report.csv` verification unless `--json-only` is explicitly passed (`--csv` and `--pdf` conflict with `--json-only`). `verifier/verifier.html` mirrors these cryptographic, schema, bundle-manifest, and semantic checks offline (with prototype-safe parsing, narrower browser bounds including `128 MiB` CSV, depth `32`, `50,000` payments, `100,000` generic JSON array elements, `1,024` object keys, and `64`-char numbers, non-freezing chunked execution, generation-token cancellation, `WARN` + `PDF NOT COVERED` for PDFs supplied against schema `1.0.0`, and non-pinned JSON-only verdicts with symmetric warnings for ignored CSV/PDF inputs). Non-merged adjacent `scanned_ranges` from other `1.0.0` producers are rejected, `excluded_unconfirmed_count` cannot be independently verified from the report alone, OS filesystem checks remain CLI-only, and both CLI and browser enforce closed classification/verification/risk enums plus cross-field `pool`/`sender_identified`/`classification`/`verification_status`/`risk_assessment` consistency (with `legacy_classification_consistency_exemption` for true legacy `v0.1.x` reports).

```bash
# Recommended: verify JSON + sibling CSV pinned against the issuer's published public key file
zecaudit verify-report \
  --report ./reports_out/audit_report.json \
  --expected-pubkey ./issuer_signing.pub

# Or pin using a raw 64-char hex public key and explicit CSV path:
zecaudit verify-report \
  --report ./reports_out/audit_report.json \
  --csv ./reports_out/audit_report.csv \
  --expected-pubkey b519b97dc6a3c0301f7a5162a19eb52fd06a4707aa98579610ea32c234fab0e6

# Explicitly skip companion CSV verification when verifying JSON standalone:
zecaudit verify-report \
  --report ./reports_out/audit_report.json \
  --expected-pubkey ./issuer_signing.pub \
  --json-only
```

Output on an unmodified report and CSV signed by the pinned public key (exit code `0`):

```text
VALID
```

Output when `--expected-pubkey` is omitted and the report passes cryptographic and semantic verification against its embedded key (distinct exit code `3`, plus a warning on `stderr`):

```text
VALID_UNPINNED signing_key_fingerprint=<16-hex-fingerprint>
```

Output if the report, CSV, semantics, or signing key fails verification (exit code `1`):

```text
INVALID: SHA-256 payload digest mismatch (report content was modified)
# or:
INVALID: SHA-256 CSV digest mismatch (audit_report.csv was modified)
# or:
INVALID: Ed25519 public key mismatch: expected '...', but report was signed by '...'
```

#### `verify-report` Exit Codes

| Exit Code | Meaning |
| :--- | :--- |
| `0` | `VALID` -- cryptographic, semantic, and companion file checks passed and signing key matched `--expected-pubkey`. |
| `1` | `INVALID` -- signature, digest, schema, semantic, CSV/PDF mismatch, or `--expected-pubkey` mismatch. |
| `2` | CLI argument / usage error (Clap parse failure, e.g., conflicting flags). |
| `3` | `VALID_UNPINNED` -- cryptographic and semantic checks passed, but `--expected-pubkey` was omitted. |
| `4` | File / I/O error -- missing, unreadable, symlinked, non-regular, or oversized input file (report JSON, companion CSV/PDF, or `--expected-pubkey` file path). |
| `5` | `VALID_WITH_SCAN_WARNINGS` -- pinned key matched and all cryptographic/semantic checks passed, but schema `1.2.0` `metadata.scan_integrity` reports quarantine > 0, Sapling activation override used, `unrecorded_scan_runs > 0`, or is omitted (not recorded). |
| `6` | `VALID_UNPINNED_WITH_SCAN_WARNINGS` -- same scan integrity warning condition as exit code `5`, and `--expected-pubkey` was omitted. |

---

## Limitations

ZecAudit is explicit about what cryptographic viewing keys can and cannot prove:

1. **Incoming-Only Visibility (UIVK Least Privilege):** A Unified Incoming Viewing Key detects incoming shielded notes and derived external transparent receipts, but intentionally cannot view outgoing spends, internal change notes, or treasury disbursements. UFVK (`uview...`) is intentionally excluded from the core engine to uphold Least Privilege.
2. **Shielded Sender Unverifiability:** Sapling, Orchard, and Ironwood hide sender addresses and input provenance by design. ZecAudit will never fabricate sender attribution or claim risk clearance for shielded origins.
3. **Self-Declared Memo Semantics & Zero-Value Notes:** Decrypted shielded memos (fetched opt-in via `--fetch-memos`) are free-form text written by the sender and are NOT cryptographic proof of sender identity or source of funds. Memos are redacted by default during `export-report` unless `--include-memos` is explicitly passed. Zero-value shielded notes (`0` zat) carrying memos are ignored by donation accounting and do not trigger memo fetches. Unicode Bidi control characters (such as `U+202E` and `U+2066`-`U+2069`) are stripped during memo sanitization.
4. **Dynamic Gap Limit Scope:** External transparent discovery scans consecutive batches of `gap_limit` (`m/44'/133'/account'/0/i`, default `20`, bounded `1..=10,000` with a `10,000` total derived-address cap) until a full consecutive batch has zero verified output activity. If a wallet intentionally skips more than `gap_limit` consecutive unused transparent indices before receiving funds, increase `--gap-limit`.
5. **Data Completeness vs. Signature Integrity:** A `VALID` result from `verify-report` guarantees file integrity since signing, not completeness of chain history; operators must ensure `--start-height` covers the true wallet birthday height against a trusted Zaino indexer.
6. **Confirmation Snapshot Semantics:** The `confirmations` value recorded for each payment is a static snapshot computed at the scanned `end_height` (`end_height - block_height + 1`), not the live network tip height, and does not update automatically as newer blocks are mined. Clarifying this in PDF and browser verifier displays does not alter `schema 1.0.0`, `ReportMetadata`, or CSV outputs.
7. **Chain-Proof Limits (First Block, Transparent-Only UIVK & `--allow-missing-prev-hash`):** A syntactically valid 32-byte `prev_hash` (or header `prev_block`) is required on every scanned block by default, including the first scanned block (omission fails closed unless `--allow-missing-prev-hash` is enabled, which counts omitted blocks including first-block omissions and warns on `stderr`). On the very first scanned block when no prior checkpoint exists at `start_height - 1`, a present `prev_hash` cannot be anchored against a previously stored block hash; continuity is proven from that first block forward. Single-server `prev_hash` continuity proves self-consistency rather than canonical-chain membership unless paired with an independent `--verify-endpoint` (which has no default, cannot be combined with `--allow-missing-prev-hash`, and performs scan-time anchored cross-checking without recording its result in signed schema `1.2.0` reports). For transparent-only UIVKs (no Sapling or Orchard/Ironwood components), `GetBlockRange` is skipped and only `GetBlock` at chunk endpoints/tip is fetched, so no per-block compact `prev_hash` chain proof is performed. `--allow-missing-prev-hash` weakens continuity proof across omitted blocks (emits loud `stderr` warnings, while still rejecting malformed or mismatched `prev_hash` values).

---

## Roadmap

- **Unreleased (`main`, post-`v0.6.0`; `Cargo.toml` version is `0.6.0`):**
  - **Endpoint URL Path Redaction (Issue 13 follow-up):** Non-root URL paths on `--endpoint` and `--verify-endpoint` are redacted to `/[redacted]` in `scan_runs.endpoint`, `ScanOutput.endpoint`, and endpoint error/output strings while preserving reverse-proxy path prefixes for gRPC connections and leaving no-path or root-path (`/`) endpoints unchanged. Existing database rows are not retroactively scrubbed (no migration); see [SECURITY.md](SECURITY.md).
- **Latest Published Release (`v0.6.0`):**
  - **Optional Scan-Time Independent Chain Verification (`--verify-endpoint`):** Added opt-in cross-checking of block hashes at anchored heights against a second independent Zaino/Lightwalletd endpoint (no default by design; heights-only RPCs, strict same-server normalization rejection, independent Sapling activation validation, and fail-closed error classes). Not recorded in SQLite or signed schema `1.2.0` reports.
- **Previous Release (`v0.5.0`):**
  - **Optional Memo Encryption at Rest & Scheduled Live Integration Test:** Added opt-in XChaCha20-Poly1305 memo encryption at rest (`CURRENT_SCHEMA_VERSION = 8`, `init-memo-key`, `encrypt-memos`, mixed-mode/mixed-key refusal on scan) and a scheduled/manual read-only live integration workflow (`.github/workflows/live-integration.yml`) against public `mainnet`/`testnet` endpoints (not merge-blocking CI).
- **Previous Release (`v0.4.0`):**
  - **Schema `1.2.0` Signed Scan Integrity & Dependency Modernization:** Exports write `report_schema_version: "1.2.0"` with optional `metadata.scan_integrity` (transparent quarantine counts/ranges, Sapling activation override provenance, and `unrecorded_scan_runs`), `verify-report` exit codes `5`/`6`, and browser verifier `WARN` verdicts; migrated `rand` to `0.10` with fail-closed `SysRng`; and stabilized deterministic deadline/race tests. Legacy `1.0.0` and `1.1.0` reports continue to verify forever.
- **Previous Release (`v0.3.0`):**
  - **AGPL-3.0-only Relicense, Schema `1.1.0` & Two-Stage Signed Bundle Manifest:** Relicensed from `MIT OR Apache-2.0` to `AGPL-3.0-only`; introduced frozen `report_schema_version: "1.1.0"` with `metadata.pool_coverage` populated from SQLite `scan_runs`, optional `metadata.missing_prev_hash_override`, and a Stage-2 Ed25519-signed `bundle_manifest` binding JSON, CSV, and PDF. Legacy `schema 1.0.0` reports continue to verify forever.
  - **Verifier Parity, Local-Data Hardening & Safer CLI Defaults:** Achieved offline browser verifier semantic parity; added `dirfd`/`O_NOFOLLOW` TOCTOU hardening and world-writable key-directory enforcement; enforced closed classification consistency; required explicit `--start-height` (or `--full-history`) on `mainnet`/`testnet`; rejected `--start-height 0`; enforced upper bounds on `--chunk-size`, `--reorg-window`, and `--min-confirmations`; stopped counting zero-value transparent outputs as gap-limit activity; accepted UTF-8 BOM on UIVK files, made Unix permission-check failures fatal, and named path + cause in UIVK errors without leaking key bytes; separated `orchard` and `ironwood` in `inspect-key` with an explicit ZIP-316 note; added configurable/validated Regtest activation height flags; introduced distinct `verify-report` exit codes (`0`, `1`, `2`, `3`, `4`); made WAL-guard tests root-safe via injected probe errors; added `rust-version` MSRV CI check, `cargo audit` gate, and Dependabot; and added decryptable NU boundary fixtures (`Sapling`, `Orchard`, `Ironwood`) plus zero-value memo-note and Bidi sanitization tests.
- **Previous Release (`v0.2.7`):**
  - **Reorg, Checkpoint & Snapshot Integrity Release (historical `schema 1.0.0` tag):** Hardened reorg recovery, checkpoint consistency, compact-block continuity, snapshot validation, and local-artifact `.gitignore` hygiene across PR `#12` and PR `#13`. Run `cargo test --locked` for current test counts.
  - **Reorg, Checkpoint, `prev_hash` & Snapshot Integrity (PR `#12`, Issues 3, 24):**
    - Rejected conflicting checkpoint hashes at existing `(network, height)` rows (`StoreError::CheckpointHashConflict`) instead of silent overwrite.
    - Failed closed when no common ancestor can be proven (`ScanError::NoCommonAncestor`).
    - Required recovery-range coverage with a non-empty `end_block_hash` before clearing `pending_rollback_height` (`StoreError::IncompleteRollbackRecovery`).
    - Verified compact-block `prev_hash` / `header.prev_block` continuity within and across chunks, verified `header.hash()` against `block.hash`, and matched chunk end hashes between `GetBlockRange` and `GetBlock` (`ScanError::BlockHashMismatch`).
    - Prevented inverted `scan_runs` (`start_height > end_height`) on rollback by re-linking surviving FK donations to a covering surviving run or failing with `StoreError::RollbackForeignKeyConflict`.
    - Restored rollback `end_block_hash` from `block_checkpoints` or `scan_runs` at `rollback_height - 1` and failed closed on conflict (`StoreError::BlockHashConflict`).
    - Rejected corrupt/inverted coverage (`StoreError::CorruptScanRunCoverage` / `ReportError::CorruptCoverage`) and disagreeing end-hash sources at `cum_end` (`StoreError::BlockHashConflict`) during report snapshot/export.
    - Separated `requested_end_height` from `chain_tip` end-to-end (`ScanError::EndHeightExceedsTip`) so historical rescans do not trigger destructive rollbacks.
    - Reset `max_used_transparent_index` and recomputed affected run counters with `checked_add` after rollback.
  - **Local Artifact Git Hygiene (PR `#13`, partial Issue 13):** Expanded `.gitignore` exclusions to cover `*.key`, `*.uivk`, `*.db-journal`, `*.sqlite-journal`, `reports_mainnet/`, `reports_testnet/`, and `audit_report.*`.
- **Previous Release (`v0.2.6`):**
  - **Store, Report, Classification & Cap Integrity Release (historical `schema 1.0.0` tag):** Resolved five P0 integrity issues across PR `#9` and PR `#10`.
  - **Store & Report Integrity (PR `#9`, Issues 1, 4, 20):** Added optional `--network` filtering on `export-report` (failing with `AmbiguousNetwork` if omitted on multi-network databases), single `BEGIN DEFERRED` read-snapshot loading in `AuditStore::load_report_snapshot`, export refusal while `pending_rollback_height` is set (`ReportError::PendingRollbackRecovery`), `metadata.end_block_hash` bound specifically to `cum_end` with strict 64-hex validation during export and non-legacy verification, pre-write `payment.network`/`block_height` validation (`StoreError::PaymentValidationFailed`), conflicting-donation detection and full transaction rollback on `UNIQUE` collisions (`StoreError::ConflictingDonation`), `checked_add` report total aggregation (`ReportError::AmountOverflow`), rollback `end_block_hash` checkpoint restoration at `truncated_height`, and `ReportError::InconsistentDonationHeight` rejection whenever `block_height > cum_end`.
  - **Scanner Classification & Transparent Cap Integrity (PR `#10`, Issues 5, 17):** Classified mixed transactions combining transparent inputs with shielded spends as `sender_identified = false` and `Insufficient information / Unverifiable`, derived `risk_assessment` from `classification` (fail-closed to `"Insufficient on-chain visibility for automated risk screening"` for unverifiable or unknown classifications), strictly clamped derived transparent address batches to the `10,000` cap (`derive_transparent_address_batch` and `scan_zaino`) with clean near-cap empty-tail completion, and enforced aggregate transparent scan budgets (`500,000` txs / `2 GiB` / `1,800s` across all derived addresses) alongside per-address validator bounds.
- **Previous Release (`v0.2.5`):**
  - **Freeze & Security Hardening Release (historical `schema 1.0.0` tag):** Consolidated audit hardening batches `F1`-`F20e` and CI/dependency security updates across PRs `#1`-`#7`.
  - **Scanner, Transport & Reorg Hardening (`F1`-`F5`, `F8`, `F9`, `F10c`, `F19`):** Verified `GetTransaction` `txid`, non-zero block height, output bounds, and fail-closed memo decryption; bounded transparent address streams (`100,000` txs / `512 MiB` per address, `10,000` total derived addresses, `--gap-limit <= 10,000`) with post-decode `vout` ownership verification before advancing gap state; separated `60s` unary RPC timeouts from bounded stream deadlines (`60s` open, `30s` per-message, `600s`/`300s` total); enforced 32-byte `CompactTx.txid`, Mainnet/Testnet Sapling activation heights in `GetLightdInfo`, fail-closed URI parsing, embedded URL credential rejection, and monotonic `pending_rollback_height` preservation across multi-chunk reorg recovery.
  - **SQLite, Key, CLI & Report Hardening (`F6`, `F7`, `F10a`, `F10b`, `F11`-`F15`, `F20a`, `F20c`):** Added symlink rejection and permissive-mode warnings for SQLite DB/`-wal`/`-shm` and signing keys, uncheckpointed `-wal` protection before `immutable=1` read-only fallback, `PRAGMA secure_delete = ON`, atomic memo-column migration, bounded regular-file readers (`64 KiB` keys/pubkeys, `64 MiB` JSON) and `O(1)` streaming CSV SHA-256 hashing (`512 MiB` cap), atomic `0644` `export-pubkey` writes, `signing_key_fingerprint` verification in `verify-report`, invisible/Bidi Unicode stripping in memos and CSV formula-injection checks, and Windows compile validation.
  - **Offline Browser Verifier Parity & Hardening (`F11` browser, `F16`-`F18`, `F20e`):** Enforced authoritative pure-JS RFC 8032 strict (cofactorless) Ed25519 verification across all browsers to match `ed25519-dalek::verify_strict`, input size caps (`64 KiB` pubkey, `64 MiB` JSON, `128 MiB` CSV), `serde_json` parity (`-0`, `scanned_ranges: null`, unpaired UTF-16 surrogates), Bidi/control stripping at visual DOM sinks, and hardened async error recovery.
  - **CI Supply-Chain Pinning & Dependency Security (`RUSTSEC-2026-0459`, `RUSTSEC-2026-0620`):** Pinned all GitHub Actions to 40-char commit SHAs with `persist-credentials: false`, added `windows-latest` and `verifier.html` static/syntax CI gates, and upgraded `rusqlite 0.44.0` (bundled SQLite `3.53.0`) and `ed25519-dalek 3.0.0` (`0` `cargo audit` advisories).
- **Previous Release (v0.2.4):**
  - **Incremental `GetBlockRange` Streaming & Bounds:** Replaced buffered `Vec<CompactBlock>` collection with incremental per-block validation/trial decryption (`CompactChunkStreamValidator`), strict count/height-continuity/EOF checks, conservative cumulative chunk byte budget (`16-512 MiB`), `30s` per-message stream timeout, and split HTTP/2 client decoding limits (`8 MiB` `CompactBlock`, `16 MiB` `RawTransaction`/metadata).
  - **Default Rejection of Remote Plaintext `http://` (Behavior Change):** On `mainnet` and `testnet`, remote/unrecognized plaintext `http://` endpoints (including `0.0.0.0`, `localhost.`, `::ffff:127.0.0.1`, and `100.64.0.0/10` CGNAT/Tailscale addresses) are now rejected by default before network connect or DB access with sanitized `ScanError::InsecureRemoteEndpoint`. Pass `--allow-insecure-remote` explicitly to override (with a `stderr` warning). Private/link-local LAN `http://` prints a `stderr` warning; loopback and `regtest` remain allowed silently.
  - **`0600` Unix Report Permissions (Behavior Change):** `write_file_atomic()` now creates and sets mode `0600` on Unix for exported `audit_report.csv`, `audit_report.json`, and `audit_report.pdf` (overwriting prior `0644` files back to `0600`, without affecting `export-pubkey` / `pub.hex`) and warns on `stderr` if the parent directory is world-writable without the sticky bit without modifying directory permissions.
- **Previous Release (v0.2.3):**
  - **Confirmation Snapshot Clarification & Verifier Triage:** Clarified in PDF reports, `verifier/verifier.html`, and docs that `confirmations` are a static snapshot measured at `end_height` (not live chain tip height) while keeping `schema 1.0.0`, `ReportMetadata`, CSV output, and cryptographic logic unchanged, and included claimed report metadata (`tool_name`, `tool_version`, `report_id`) in verifier key-mismatch failures.
  - **Offline Deterministic NU7 & NU8 Regression Vectors:** Added offline deterministic NU7 (`0x77190ad9`) and NU8 (`0x42e13092`) regression vectors in `src/nu7_nu8_vectors.rs` executed automatically in CI.
  - **Standalone Verifier Release Asset Checksum Docs:** Documented verifying downloaded `verifier.html` release assets against `verifier.html.sha256` (`sha256sum -c` / `shasum -a 256 -c`).
- **Previous Release (v0.2.2):**
  - **NU7 & NU8 Mainnet Transaction Support (v0.2.2):** Upgraded the `librustzcash` stack (see `Cargo.toml` and `Cargo.lock` for exact versions) for `NU7` (`0x77190ad9`) and `NU8` (`0x42e13092`) Mainnet/Testnet transaction decoding (`TxVersion::V6` is the suggested transaction version for NU6.3, NU7, and NU8; `v5`/`v6`/`v7` wire decoding is supported via `Transaction::read`), and surfaced sanitized decode error details in `ScanError::MalformedRawTransaction`.
  - **v0.2.1 Maintenance Hardening:** Preserved mid-chunk `pending_rollback_height` recovery across interrupted reorg rescans, deferred `max_used_transparent_index` persistence until final chunk completion, RFC-compliant SQLite URI percent-encoding for `immutable=1` read-only fallbacks, atomic `0600` pre-creation of new SQLite DB files on Unix, explicit `--min-confirmations` empty-section PDF disclosure, and multi-line donation header wrapping for up to 21M ZEC amounts.
  - **Orthogonal Verification & Risk Axes:** Separate `verification_status` and `risk_assessment` fields across JSON, CSV, and PDF while preserving `classification` and full backward verification of `v0.1.x` signed reports.
  - **Confirmation Depth Filtering:** Per-payment `confirmations` calculation and `--min-confirmations <N>` filtering (`min_confirmations_applied`, `excluded_unconfirmed_count`).
  - **Chunked Scanning, Retry & 4-Pool Dedup:** `--chunk-size <BLOCKS>` (default `1000`) with per-chunk atomic SQLite checkpoints, bounded exponential retry (up to 3 attempts) on transient gRPC errors, immediate per-tx memo buffer eviction, and unified in-memory deduplication across all 4 pools.
  - **Report Identity, Hardened PDF & Atomic Exports:** Unique `report_id`, 16-char `signing_key_fingerprint`, multi-page PDF pool summary tables with `Page X of Y` footers and hard-wrapped unbroken tokens, plus atomic temp-file + `rename` writes.
  - **Storage, Key & Dependency Hardening:** Client-only `tonic` (`default-features = false`), `0600` new SQLite DB permissions, `SQLITE_OPEN_READ_ONLY` export support on `0444` DB files, `try_from` integer safety, permissive Unix key-file (`0644`) warnings, explicit `UFVK` Least Privilege rejection, and hardened CI (`permissions: contents: read`, `--locked`).
  - **Mainnet, Testnet, and Regtest Support:** Pure-Rust WebPKI TLS (`https://`), 64 MiB gRPC decoding limit, `GetLightdInfo` validation, deep common-ancestor reorg recovery, disjoint `scanned_ranges`/`unscanned_gaps`/`coverage_complete` tracking, `export-pubkey`, and `--expected-pubkey` pinning.
- **Next Optional Milestone (Deferred):**
  - **Independent Verification in Signed Reports (Future `schema 1.3.0`):** Optionally recording scan-time `--verify-endpoint` independent chain verification provenance in signed audit reports (deferred).

---

## License

ZecAudit is licensed under the **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)** (see [LICENSE](LICENSE) or https://www.gnu.org/licenses/agpl-3.0.en.html), effective since `v0.3.0`.

Commercial use is permitted under the terms of `AGPL-3.0-only`, subject to its copyleft obligations, including the Section 13 network source-disclosure requirement: if you modify ZecAudit and operate it as a network service, you must offer users interacting with the service over a network the corresponding source code under `AGPL-3.0-only`.

Earlier releases up to and including `v0.2.7` remain available under their original `MIT OR Apache-2.0` dual license for existing holders; `AGPL-3.0-only` applies from `v0.3.0` forward.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in ZecAudit by you shall be licensed under `AGPL-3.0-only`, without any additional terms or conditions.
