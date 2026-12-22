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

`verifier.html` reproduces the exact cryptographic verification contract implemented in `src/report.rs`:

1. **Strict JSON Parsing & Schema Validation:** Reads `audit_report.json` as raw UTF-8 bytes using a BigInt-exact JSON parser (preserving full `u64`/`i64` precision, including values up to and beyond `2100000000000000 zat`), rejects duplicate keys and unknown fields (`deny_unknown_fields`), accepts both schema `1.0.0` and `1.1.0` (rejecting unknown schema versions and rejecting `1.1.0`-only fields inside `1.0.0` reports), validates optional `1.1.0` fields `metadata.pool_coverage` and `metadata.missing_prev_hash_override` (including strict `used`/`affected_scan_runs`/`missing_prev_hash_blocks` consistency and optional `unrecorded_scan_runs`), uses `Set`/null-prototype lookups resistant to prototype-key spoofing (`__proto__`, `constructor`, `toString`), requires `bundle_manifest` (with non-zero `csv_bytes` and `pdf_bytes`) on `1.1.0` reports, and preserves backward compatibility with legacy `v0.1.x` reports that omit optional `v0.1.2`/`v0.2.x` fields. Note that `used: true` strictly means at least one block lacking `prev_hash` was actually accepted across recorded surviving scan runs contributing to coverage, `unrecorded_scan_runs` discloses contributing runs lacking recorded metadata, and absence of `metadata.missing_prev_hash_override` in a `1.1.0` report means "not recorded", never "not used".
2. **Canonical Payload Re-Serialization & `payload_sha256`:** Reconstructs the exact compact JSON byte sequence produced by Rust `serde_json::to_vec(&CanonicalPayloadRef)` (preserving exact struct field order, `skip_serializing_if` omission rules, and `serde_json` string escaping) and checks `SHA-256(canonical_bytes) == signature.payload_sha256`.
3. **Strict Ed25519 Verification:** Verifies the 64-byte Ed25519 signature directly over `canonical_bytes` (matching `ed25519-dalek::VerifyingKey::verify_strict`: canonical curve point encodings, `S < L`, and rejection of small-order public keys and `R` points). Ed25519 verification runs authoritatively through the self-contained Pure-JS RFC 8032 strict (cofactorless) + SHA-512 implementation across all browsers to guarantee identical strict semantics with Rust `ed25519-dalek::verify_strict` (avoiding cofactored WebCrypto divergence across browsers). SHA-256 hashing uses native browser `crypto.subtle` (`WebCrypto`) when supported, with automatic fallback to the self-contained Pure-JS SHA-256 implementation.
4. **Signing Key Fingerprint Check:** Computes `SHA-256(public_key_32_bytes)[0..16]` (hex) and confirms it matches `metadata.signing_key_fingerprint` when present.
5. **Expected Issuer Public Key Pinning:** When provided, validates the 32-byte Ed25519 expected public key and enforces an exact match against `signature.public_key_hex`. On mismatch, the failure row also displays `tool_name`, `tool_version`, and `report_id` (labeled as claimed by the report and safely rendered via `textContent` with `"unknown"` fallbacks) to aid incident triage.
6. **Raw-Byte `csv_sha256` Verification:** Reads `audit_report.csv` via `File.arrayBuffer()` without altering line endings (`\r\n` vs `\n`) and checks `SHA-256(csv_raw_bytes) == csv_sha256` (plus exact byte-length match against `bundle_manifest.payload.csv_bytes` on schema `1.1.0`).
7. **Bundle Manifest & Optional PDF Verification (Schema `1.1.0`):** Verifies the Stage-2 Ed25519-signed `bundle_manifest` binding the Stage-1 report digest/signature, CSV digest+length, and PDF digest+length. When `audit_report.pdf` is selected (and JSON-only mode is off), verifies raw PDF bytes and length against `bundle_manifest.payload.pdf_sha256` and `pdf_bytes` (failing closed if selected against a `1.0.0` report lacking a manifest).
8. **Confirmation Snapshot Display:** Displays `Confirmation Snapshot Height` (`metadata.end_height`) in the metadata panel and labels each payment's depth as `Conf (at end_height)` to make clear that `confirmations` represent a static snapshot calculated at `end_height` rather than live chain tip height.

---

## Understanding the Verdict States

| Verdict State | Meaning |
|---|---|
| **VALID (Pinned Key Match)** | All cryptographic checks passed (`payload_sha256`, `csv_sha256`, `pdf_sha256`, `bundle_manifest`, strict `Ed25519` signatures, `signing_key_fingerprint`) **and** the signing key matched the expected issuer public key you supplied. |
| **VALID (PINNED - PDF NOT VERIFIED)** / **VALID (PINNED - PDF NOT COVERED BY SCHEMA 1.0.0)** | JSON, CSV, Ed25519 signature, and pinned issuer key passed, displayed with a warning banner because `audit_report.pdf` was not provided (schema `1.1.0`) or is not cryptographically covered by `bundle_manifest` (schema `1.0.0`). |
| **VALID SIGNATURE (Unpinned Key)** / **VALID_UNPINNED (PDF NOT VERIFIED)** / **VALID_UNPINNED (PDF NOT COVERED BY SCHEMA 1.0.0)** | The report and CSV are internally consistent with the public key embedded inside `audit_report.json`, **but no expected issuer public key was supplied** (and when noted, PDF was not verified or not covered by schema `1.0.0`). Without out-of-band key pinning, an attacker could replace both the report and its embedded key together. |
| **VALID (JSON-Only -- CSV & PDF Skipped)** | You explicitly checked `Skip CSV & PDF verification (JSON-only)` (matching `--json-only`). The JSON checks passed (labeled with `Pinned Key Match` or `Unpinned Key`), but companion `audit_report.csv` and `audit_report.pdf` files were **not** verified. |
| **INVALID** | At least one check failed (schema error, tampered JSON payload, tampered or missing CSV/PDF, invalid/forged Ed25519 signature, fingerprint mismatch, or expected public key mismatch). Inspect the Verification Check Matrix for the exact failing check(s). |

---

## Security, Privacy & Verification Boundaries

- **Zero Network & Strict CSP:** Enforces `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none';">`. No CDN scripts, no remote fonts, and no outbound requests are ever made.
- **Zero Persistence:** Never uses `localStorage`, `sessionStorage`, `IndexedDB`, or cookies.
- **XSS Hardening:** Never uses `innerHTML` on report values, memos, or filenames; all DOM elements are created exclusively via `document.createElement` and `textContent`.
- **Untrusted Memo Handling:** When a report was exported with `--include-memos`, decrypted memos are collapsed by default behind an explicit disclaimer stating that memos are self-declared sender text and not cryptographic proof of sender identity.
- **What `VALID` Does NOT Prove:** A `VALID` verdict proves tamper-evidence of the exported files since the issuer signed them. It is **not** an independent blockchain attestation, does not guarantee that scanning started from the wallet's true birthday height (check `scanned_height_range` and `coverage_complete`), and is **not** an AML/KYC compliance clearance.
