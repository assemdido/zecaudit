# ZecAudit Offline Browser Verifier

A standalone, single-file, zero-dependency HTML verifier (`verifier.html`) for independently verifying ZecAudit signed donation audit reports (`audit_report.json` and `audit_report.csv`) completely offline in any modern web browser.

---

## Quick Start (100% Offline)

1. If you downloaded `verifier.html` from [GitHub Releases](https://github.com/assemdido/zecaudit/releases), also download `verifier.html.sha256` into the same directory and verify its integrity before opening it:
   ```bash
   sha256sum -c verifier.html.sha256
   # On macOS:
   shasum -a 256 -c verifier.html.sha256
   ```
   Confirm the output prints `verifier.html: OK`.
2. Open `verifier.html` directly from your local filesystem (`file:///.../verifier/verifier.html`) in Firefox, Chrome, Brave, Edge, or Safari -- no web server, no build step, and no internet connection required.
3. Drop or select `audit_report.json` (required).
4. Drop or select `audit_report.csv` (required by default whenever `csv_sha256` is present in the JSON report).
5. Paste the issuer's out-of-band Ed25519 public key (64 hex characters) or upload their `pub.hex` file (exported via `zecaudit export-pubkey`) to pin the issuer identity.
6. Click **Verify Report**.
7. Click **Clear / Reset** when finished to clear all loaded files and rendered fields from browser memory.

---

## How Verification Works (Parity with `zecaudit verify-report`)

`verifier.html` reproduces the cryptographic and semantic verification contract implemented in `src/report.rs`:

1. **Strict JSON Parsing, Input Bounds & Prototype-Safety:** Enforces strict bounds before and during parsing (`64 KiB` pubkey, `64 MiB` JSON, `128 MiB` CSV vs. `512 MiB` CLI, `128 MiB` PDF, max JSON nesting depth `32`, max `50,000` payment entries in `payments`, max `100,000` elements in generic JSON arrays, max `1,024` keys per JSON object, and max `64`-character JSON number tokens). Because browser bounds are narrower than the CLI, a size or bound rejection in `verifier.html` does not mean the report is corrupt -- `zecaudit verify-report` may still accept it. Reads `audit_report.json` as raw UTF-8 bytes (preserving any leading UTF-8 BOM so BOM-prefixed inputs are rejected just like Rust) using a BigInt-exact JSON parser (preserving full `u64`/`i64` precision), rejects duplicate keys and unknown fields (`deny_unknown_fields`), parses objects strictly with null prototypes (`Object.create(null)` + `Object.defineProperty`) and checks allowlists exclusively with `Set` / `hasOwnProperty` so prototype keys (`__proto__`, `constructor`, `toString`, `valueOf`) are safely rejected as unknown fields or invalid enum values without polluting `Object.prototype`. Accepts both schema `1.0.0` and `1.1.0` (rejecting unknown schema versions and rejecting `1.1.0`-only fields inside `1.0.0` reports), and requires `bundle_manifest` (with non-zero `csv_bytes` and `pdf_bytes`) on `1.1.0` reports.
2. **Canonical Payload Re-Serialization & `payload_sha256`:** Reconstructs the exact compact JSON byte sequence produced by Rust `serde_json::to_vec(&CanonicalPayloadRef)` (preserving exact struct field order, `skip_serializing_if` omission rules, and `serde_json` string escaping) and checks `SHA-256(canonical_bytes) == signature.payload_sha256`.
3. **Strict Ed25519 Verification:** Verifies the 64-byte Ed25519 signature directly over `canonical_bytes` (matching `ed25519-dalek::VerifyingKey::verify_strict`: canonical curve point encodings, `S < L`, and rejection of small-order public keys and `R` points). Ed25519 verification runs authoritatively through the self-contained Pure-JS RFC 8032 strict (cofactorless) + SHA-512 implementation across all browsers to guarantee identical strict semantics with Rust `ed25519-dalek::verify_strict`. SHA-256 hashing uses native browser `crypto.subtle` (`WebCrypto`) when supported, with automatic fallback to the chunked Pure-JS SHA-256 implementation.
4. **Signing Key Fingerprint Check:** Computes `SHA-256(public_key_32_bytes)[0..16]` (hex) and confirms it matches `metadata.signing_key_fingerprint` when present (required on modern reports).
5. **Full Semantic Parity:** Validates closed `metadata.network` (`mainnet`, `testnet`, `regtest`), canonical `tool_version` with legacy exemptions strictly bounded to `{"0.1.0", "0.1.1", "0.1.2"}` on schema `1.0.0` (rejecting `0.0.1`, `0.01.0`, `0.1.3`, and field-deletion downgrades on modern reports; legacy acceptance is visibly distinguished with a warning banner and exemption list), canonical merged/sorted `scanned_ranges`, `unscanned_gaps`, `coverage_complete`, `scanned_height_range`, `methodology_and_limitations` (allowing `v0.2.x` `data_completeness` wording only on `1.0.0` with released `0.2.0..=0.2.7`), `pool_coverage` and `missing_prev_hash_override` consistency on `1.1.0` (including `total_scan_runs` bounds), `min_confirmations_applied >= 1` (required on modern reports), strict 64-hex `txid`, `detected === true`, `1..=2100000000000000` zat payment bounds, exact fixed-point `amount_zec` formatting, per-payment `network === metadata.network`, uniqueness on `(txid, pool, output_index)`, in-coverage `block_height`, checked recomputed `confirmations >= min_confirmations_applied`, closed allowlists and cross-field `pool`/`sender_identified`/`classification`/`verification_status`/`risk_assessment` consistency (rejecting unknown or contradictory values on `1.1.0` and modern `1.0.0`, while true legacy `v0.1.x` reports verify with the named `legacy_classification_consistency_exemption` warning), checked BigInt summary counts and per-pool/grand totals, and JSON/CSV memo policy consistency (never echoing memo plaintext in error details). Note that `used: true` on `missing_prev_hash_override` strictly means at least one block lacking `prev_hash` was actually accepted across recorded surviving scan runs contributing to coverage, `unrecorded_scan_runs` discloses contributing runs lacking recorded metadata, and absence of `metadata.missing_prev_hash_override` in a `1.1.0` report means "not recorded", never "not used".
6. **Expected Issuer Public Key Pinning:** When provided, validates the 32-byte Ed25519 expected public key and enforces an exact match against `signature.public_key_hex`. On mismatch, the failure row also displays `tool_name`, `tool_version`, and `report_id` (labeled as claimed by the report and safely rendered via `textContent` with `"unknown"` fallbacks) to aid incident triage.
7. **Raw-Byte `csv_sha256` & Semantic CSV Verification:** Rejects empty `csv_sha256` unless JSON-only mode is explicitly selected, and always rejects non-empty malformed `csv_sha256`. Reads `audit_report.csv` via `File.arrayBuffer()` without altering line endings (`\r\n` vs `\n`), checks `SHA-256(csv_raw_bytes) == csv_sha256`, checks exact byte length against `bundle_manifest.payload.csv_bytes` on schema `1.1.0` (including regenerating expected CSV length under JSON-only mode), regenerates exact RFC 4180 CSV bytes from verified JSON payments for modern reports (byte-for-byte parity with `render_audit_report_csv`, including formula-injection and invisible/Bidi sanitization), and runs strict legacy header/column/duplicate-column/`memo_status` validation for `v0.1.x` reports using ASCII-only trimming and lowercasing (matching Rust so Kelvin sign `\u212A`, UTF-8 BOM `\uFEFF`, and non-ASCII spaces are rejected). When a CSV file is selected while JSON-only mode is checked, an explicit `WARN` check row states that the selected CSV file was ignored and NOT verified (symmetric with the warning when a PDF file is selected under JSON-only mode).
8. **Bundle Manifest & Optional PDF Verification (Schema `1.1.0`):** Verifies the Stage-2 Ed25519-signed `bundle_manifest` binding the Stage-1 report digest/signature, CSV digest+length, and PDF digest+length. When `audit_report.pdf` is selected (and JSON-only mode is off), schema `1.1.0` reports verify raw PDF bytes and length against `bundle_manifest.payload.pdf_sha256` and `pdf_bytes` (failing closed as `INVALID` on any mismatch). For schema `1.0.0` reports (which have no `bundle_manifest`), a supplied PDF is NOT rejected as `INVALID`; instead, it emits a prominent `WARN` check row explaining that the supplied PDF was NOT cryptographically verified and produces the same distinct `..._PDF_NOT_COVERED` warning verdict/banner as when no PDF is selected.
9. **Non-Freezing Chunked Execution & Stale-Verdict Prevention:** Yields to the browser event loop across parsing, schema validation, payload canonicalization, semantic payment checks, CSV regeneration/validation, and payment-card rendering while displaying progress. Any file selection or input change increments a monotonic generation token, immediately clears any previous verdict and hides the `6. Verified Payment Entries` heading (which is only displayed after successful verification of the currently loaded file), and cancels any in-flight verification so stale verdicts can never appear.
10. **Confirmation Snapshot Display:** Displays `Confirmation Snapshot Height` (`metadata.end_height`) in the metadata panel and labels each payment's depth as `Conf (at end_height)` to make clear that `confirmations` represent a static snapshot calculated at `end_height` rather than live chain tip height.

---

## Understanding the Verdict States

| Verdict State | Meaning |
|---|---|
| **VALID (Pinned Key Match)** | All cryptographic and semantic checks passed (`payload_sha256`, `csv_sha256`, regenerated CSV bytes, `pdf_sha256`, `bundle_manifest`, strict `Ed25519` signatures, `signing_key_fingerprint`) **and** the signing key matched the expected issuer public key you supplied. (Legacy `v0.1.x` reports display a warning banner and `[Legacy v0.1.x Compatibility]` label listing all exemptions.) |
| **VALID (PINNED - PDF NOT VERIFIED)** / **VALID (PINNED - PDF NOT COVERED BY SCHEMA 1.0.0)** | JSON, semantics, CSV, Ed25519 signature, and pinned issuer key passed, displayed with a warning banner because `audit_report.pdf` was not provided (schema `1.1.0`, `VALID_PINNED_PDF_UNVERIFIED`) or is not cryptographically covered by `bundle_manifest` (schema `1.0.0`, `VALID_PINNED_PDF_NOT_COVERED`, whether or not a PDF file was selected). |
| **VALID SIGNATURE (Unpinned Key)** / **VALID_UNPINNED (PDF NOT VERIFIED)** / **VALID_UNPINNED (PDF NOT COVERED BY SCHEMA 1.0.0)** | The report and CSV are internally consistent with the public key embedded inside `audit_report.json`, **but no expected issuer public key was supplied** (and when noted, PDF was not verified on `1.1.0` as `VALID_UNPINNED_PDF_UNVERIFIED` or not covered by schema `1.0.0` as `VALID_UNPINNED_PDF_NOT_COVERED`, whether or not a PDF file was selected). Without out-of-band key pinning, an attacker could replace both the report and its embedded key together. |
| **PARTIAL VERIFICATION (JSON-Only -- CSV & PDF NOT Verified \| ...)** | You explicitly checked `Skip CSV & PDF verification (JSON-only)`. JSON cryptographic and semantic checks passed (noting `Issuer Key Matched` or `Unpinned Key`), **but companion `audit_report.csv` and `audit_report.pdf` integrity were NOT verified**. A pinned verdict is **never** displayed when CSV integrity was not checked. |
| **INVALID** | At least one check failed (schema error, input bound exceeded, prototype key, semantic mismatch, tampered JSON/CSV/PDF, empty `csv_sha256` without JSON-only, invalid/forged Ed25519 signature, fingerprint mismatch, or expected public key mismatch). The `6. Verified Payment Entries` heading remains hidden. |

---

## Security, Privacy & Verification Boundaries

- **Zero Network & Strict CSP:** Enforces `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none';">`. No CDN scripts, no remote fonts, and no outbound requests are ever made.
- **Zero Persistence:** Never uses `localStorage`, `sessionStorage`, `IndexedDB`, or cookies.
- **XSS Hardening:** Never uses `innerHTML` on report values, memos, or filenames; all DOM elements are created exclusively via `document.createElement` and `textContent`.
- **Untrusted Memo Handling:** When a report was exported with `--include-memos`, decrypted memos are collapsed by default behind an explicit disclaimer stating that memos are self-declared sender text and not cryptographic proof of sender identity.
- **What Cannot Be Checked From the Report Alone / In the Browser:**
  - `metadata.excluded_unconfirmed_count` cannot be independently verified from the report alone.
  - On-chain completeness, true wallet birthday height, indexer honesty, and AML/KYC compliance cannot be proved by a signature alone.
  - OS filesystem checks performed by the CLI (symlink rejection, file permissions, automatic sibling CSV/PDF discovery) are unavailable in a browser sandbox.
  - Browser input bounds (`64 MiB` JSON, `128 MiB` CSV vs. `512 MiB` CLI, `128 MiB` PDF, `50,000` payments, `100,000` generic JSON array elements, max JSON depth `32`, max `1,024` keys per JSON object, and max `64`-char JSON number tokens) are narrower than the CLI; a bound rejection in the browser does not imply the report is corrupt, and `zecaudit verify-report` may still accept it.

## CLI vs. Browser Verification Parity Matrix

| Check | `zecaudit verify-report` (CLI) | `verifier/verifier.html` (Browser) | Notes |
| :--- | :--- | :--- | :--- |
| Schema versions `1.0.0` and `1.1.0`, reject unknown versions & fields | Yes | Yes | `1.1.0`-only fields forbidden in `1.0.0`; duplicate keys and prototype keys rejected. |
| Canonical payload SHA-256 & strict Ed25519 signature | Yes | Yes | Pure-JS RFC 8032 strict (cofactorless) Ed25519 matches `ed25519-dalek::verify_strict`. |
| Stage-2 `bundle_manifest` & PDF binding (`1.1.0`) | Yes | Yes | Optional PDF in browser; `WARN` + `PDF NOT COVERED` for PDFs against `1.0.0`. |
| `signing_key_fingerprint` & `--expected-pubkey` pinning | Yes | Yes | Unpinned verdicts never report pinned pass. |
| Coverage, `pool_coverage`, `missing_prev_hash_override`, methodology | Yes | Yes | Canonical merged/sorted ranges enforced on modern reports. `export-report` now populates `metadata.pool_coverage` on schema `1.1.0` reports by default. |
| Payment txid, amount bounds, `amount_zec`, dedup, `confirmations`, checked summaries | Yes | Yes | Browser uses exact BigInt arithmetic. |
| JSON/CSV memo policy & byte-exact modern CSV regeneration | Yes | Yes | Strict ASCII-only legacy CSV header/row checks. |
| Closed classification/verification/risk enums (fail closed on unknown) | Yes | Yes | Byte-identical strings; zero substring matching. Changing any `risk_assessment` string value is a breaking content/schema change. |
| Cross-field `pool`/`sender_identified`/`classification`/`verification_status`/`risk_assessment` consistency | Yes | Yes | Enforced on `1.1.0` and modern `1.0.0`; true legacy `v0.1.x` reports verify with `legacy_classification_consistency_exemption` warning. |
| OS filesystem checks (symlinks, Unix modes, sibling discovery) | Yes | No (browser sandbox) | CLI-only by platform design. |
| Input size/structure caps | `64 MiB` JSON / `512 MiB` CSV / `128 MiB` PDF | `64 MiB` JSON / `128 MiB` CSV / `128 MiB` PDF + depth/count caps | Browser bounds are narrower; use CLI if rejected by browser size/depth limits. |
| `metadata.excluded_unconfirmed_count` independent proof | No | No | Cannot be independently verified from the report alone. |
