use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use serde::Serialize;
use sha2::{Digest, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_zecaudit");

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "zecaudit_cli_verify_{label}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("set temp dir mode 0700");
        }
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Serialize)]
struct ClassificationDef {
    label: String,
    meaning: String,
}

#[derive(Serialize)]
struct Methodology {
    verification_scope: String,
    cryptographic_integrity: String,
    data_completeness: String,
    shielded_pool_limitations: String,
    classification_definitions: Vec<ClassificationDef>,
}

#[derive(Serialize)]
struct Metadata {
    tool_name: String,
    tool_version: String,
    report_schema_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    report_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_key_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,
    network: String,
    start_height: u64,
    end_height: u64,
    scanned_height_range: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scanned_ranges: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unscanned_gaps: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    coverage_complete: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    min_confirmations_applied: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    excluded_unconfirmed_count: Option<usize>,
    end_block_hash: String,
    transparent_gap_limit: u32,
    latest_scan_run_id: i64,
    latest_scan_at_utc: String,
    total_scan_runs: usize,
    memos_included: bool,
    generated_at_utc: String,
}

#[derive(Serialize)]
struct PoolSummary {
    count: usize,
    total_zat: u64,
    total_zec: String,
}

#[derive(Serialize)]
struct Summary {
    transparent: PoolSummary,
    sapling: PoolSummary,
    orchard: PoolSummary,
    ironwood: PoolSummary,
    total: PoolSummary,
}

#[derive(Serialize)]
struct Payment {
    network: String,
    txid: String,
    pool: String,
    output_index: u32,
    amount_zat: u64,
    amount_zec: String,
    block_height: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    confirmations: Option<u64>,
    detected: bool,
    sender_identified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    risk_assessment: Option<String>,
    classification: String,
    limitations: String,
    memo_status: String,
    memo: Option<String>,
}

#[derive(Serialize)]
struct CanonicalPayload<'a> {
    metadata: &'a Metadata,
    methodology_and_limitations: &'a Methodology,
    summary: &'a Summary,
    payments: &'a [Payment],
    csv_sha256: &'a str,
}

#[derive(Serialize)]
struct SignatureBlock {
    algorithm: String,
    public_key_hex: String,
    payload_sha256: String,
    signature_hex: String,
}

#[derive(Serialize)]
struct SignedReport {
    metadata: Metadata,
    methodology_and_limitations: Methodology,
    summary: Summary,
    payments: Vec<Payment>,
    csv_sha256: String,
    signature: SignatureBlock,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn fingerprint_hex(sk: &SigningKey) -> String {
    sha256_hex(&sk.verifying_key().to_bytes())[..16].to_string()
}

fn canonical_methodology() -> Methodology {
    Methodology {
        verification_scope: "All shielded notes across Sapling, Orchard, and Ironwood (NU6.3) were detected locally via trial decryption using a read-only Unified Incoming Viewing Key (UIVK). Transparent external p2pkh receiving addresses (m/44'/133'/account'/0/i) were derived locally in consecutive dynamic gap-limit batches and queried against the local Zaino gRPC indexer until a full empty batch was observed. No seed phrase or spending key was ever requested, and no viewing key material was logged, persisted in SQLite, or transmitted over any network.".to_string(),
        cryptographic_integrity: "Cryptographic Integrity: The Ed25519 signature and SHA-256 digests (payload_sha256 and csv_sha256) prove only that audit_report.json and audit_report.csv have not been altered since they were signed by the holder of the Ed25519 signing key. A VALID verification result confirms tamper-evidence of the exported artifacts, not independent blockchain attestation.".to_string(),
        data_completeness: "Data Completeness: The signature does not by itself prove that all historical donations to the wallet are included. Completeness depends on scanning from the true wallet creation (birthday) height through the target end height (see metadata.scanned_height_range) using a trustworthy, fully synced Zaino indexer, and on all transparent receipts occurring within consecutive dynamic gap-limit batches (metadata.transparent_gap_limit reflects the minimum effective gap limit across all covered heights, while latest_scan_run_id and latest_scan_at_utc refer to the latest scan run covering end_height). Export fails closed if any stored donation falls outside metadata.scanned_ranges.".to_string(),
        shielded_pool_limitations: "Zcash shielded pools (Sapling, Orchard, and Ironwood) cryptographically conceal sender addresses and funding provenance on-chain. An Incoming Viewing Key proves receipt of confirmed funds and exact amounts, but cannot cryptographically identify the sender or source pool for shielded transactions or shielded-to-transparent deshielding outputs. Such transactions are explicitly labeled as 'Insufficient information / Unverifiable' with sender_identified set to false. Any decrypted memo text is self-declared free text from the sender (not cryptographic proof of identity) and is redacted by default unless --include-memos is explicitly enabled.".to_string(),
        classification_definitions: vec![
            ClassificationDef {
                label: "No automated risk flags triggered (not an AML/compliance clearance)".to_string(),
                meaning: "Observable transparent inputs or coinbase origins were inspected with no automated risk flags triggered in local verification scope. This is NOT an AML, KYC, or legal compliance clearance, and real-world identity cannot be established from chain data alone.".to_string(),
            },
            ClassificationDef {
                label: "Potential risk indicators detected".to_string(),
                meaning: "Observable on-chain data triggered a locally configured review indicator requiring manual compliance follow-up.".to_string(),
            },
            ClassificationDef {
                label: "High-risk association detected".to_string(),
                meaning: "Observable transparent input data matched a verified high-risk indicator under local screening rules.".to_string(),
            },
            ClassificationDef {
                label: "Insufficient information / Unverifiable".to_string(),
                meaning: "Sender address or funding provenance is cryptographically hidden (e.g., Sapling, Orchard, Ironwood, or shielded-funded transparent output) and cannot be verified from viewing keys alone.".to_string(),
            },
        ],
    }
}

fn sign_report(
    sk: &SigningKey,
    metadata: Metadata,
    methodology_and_limitations: Methodology,
    summary: Summary,
    payments: Vec<Payment>,
    csv_bytes: &[u8],
) -> SignedReport {
    let csv_sha256 = sha256_hex(csv_bytes);
    let canonical = serde_json::to_vec(&CanonicalPayload {
        metadata: &metadata,
        methodology_and_limitations: &methodology_and_limitations,
        summary: &summary,
        payments: &payments,
        csv_sha256: &csv_sha256,
    })
    .expect("serialize canonical payload");
    let payload_sha256 = sha256_hex(&canonical);
    let sig_hex = hex::encode(sk.sign(&canonical).to_bytes());
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    SignedReport {
        metadata,
        methodology_and_limitations,
        summary,
        payments,
        csv_sha256,
        signature: SignatureBlock {
            algorithm: "Ed25519".to_string(),
            public_key_hex: pub_hex,
            payload_sha256,
            signature_hex: sig_hex,
        },
    }
}

fn write_signed_fixture(dir: &Path, report: &SignedReport, csv_bytes: &[u8]) -> (PathBuf, PathBuf) {
    let json_path = dir.join("audit_report.json");
    let csv_path = dir.join("audit_report.csv");
    fs::write(
        &json_path,
        serde_json::to_string_pretty(report).expect("serialize report"),
    )
    .expect("write json report");
    fs::write(&csv_path, csv_bytes).expect("write csv report");
    (json_path, csv_path)
}

fn modern_csv_bytes(payment: &Payment) -> Vec<u8> {
    let mut wtr = csv::Writer::from_writer(Vec::new());
    wtr.write_record([
        "network",
        "block_height",
        "confirmations",
        "txid",
        "pool",
        "output_index",
        "amount_zat",
        "amount_zec",
        "detected",
        "sender_identified",
        "verification_status",
        "risk_assessment",
        "classification",
        "limitations",
        "memo_status",
    ])
    .expect("write csv header");
    wtr.write_record([
        payment.network.as_str(),
        &payment.block_height.to_string(),
        &payment.confirmations.unwrap().to_string(),
        payment.txid.as_str(),
        payment.pool.as_str(),
        &payment.output_index.to_string(),
        &payment.amount_zat.to_string(),
        payment.amount_zec.as_str(),
        &payment.detected.to_string(),
        &payment.sender_identified.to_string(),
        payment.verification_status.as_deref().unwrap_or(""),
        payment.risk_assessment.as_deref().unwrap_or(""),
        payment.classification.as_str(),
        payment.limitations.as_str(),
        payment.memo_status.as_str(),
    ])
    .expect("write csv row");
    wtr.into_inner().expect("flush csv")
}

fn build_modern_fixture(sk: &SigningKey) -> (SignedReport, Vec<u8>) {
    let payment = Payment {
        network: "regtest".to_string(),
        txid: "aa".repeat(32),
        pool: "sapling".to_string(),
        output_index: 0,
        amount_zat: 75_000_000,
        amount_zec: "0.75000000".to_string(),
        block_height: 108,
        confirmations: Some(3),
        detected: true,
        sender_identified: false,
        verification_status: Some(
            "Cryptographically Verified Receipt (Shielded Unverifiable Origin)".to_string(),
        ),
        risk_assessment: Some(
            "Insufficient on-chain visibility for automated risk screening".to_string(),
        ),
        classification: "Insufficient information / Unverifiable".to_string(),
        limitations: "Sapling shielded test payment.".to_string(),
        memo_status: "empty".to_string(),
        memo: None,
    };
    let csv_bytes = modern_csv_bytes(&payment);
    let metadata = Metadata {
        tool_name: "zecaudit".to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        report_schema_version: "1.0.0".to_string(),
        report_id: Some("zecaudit-00000000-0000-4000-8000-000000000042".to_string()),
        signing_key_fingerprint: Some(fingerprint_hex(sk)),
        issuer: Some("Synthetic Test Org".to_string()),
        network: "regtest".to_string(),
        start_height: 1,
        end_height: 110,
        scanned_height_range: "1..=110".to_string(),
        scanned_ranges: vec!["1..=110".to_string()],
        unscanned_gaps: Some(Vec::new()),
        coverage_complete: Some(true),
        min_confirmations_applied: Some(1),
        excluded_unconfirmed_count: Some(0),
        end_block_hash: "bb".repeat(32),
        transparent_gap_limit: 20,
        latest_scan_run_id: 1,
        latest_scan_at_utc: "2026-01-01T00:00:00Z".to_string(),
        total_scan_runs: 1,
        memos_included: false,
        generated_at_utc: "2026-01-01T00:01:00Z".to_string(),
    };
    let summary = Summary {
        transparent: PoolSummary {
            count: 0,
            total_zat: 0,
            total_zec: "0.00000000".to_string(),
        },
        sapling: PoolSummary {
            count: 1,
            total_zat: 75_000_000,
            total_zec: "0.75000000".to_string(),
        },
        orchard: PoolSummary {
            count: 0,
            total_zat: 0,
            total_zec: "0.00000000".to_string(),
        },
        ironwood: PoolSummary {
            count: 0,
            total_zat: 0,
            total_zec: "0.00000000".to_string(),
        },
        total: PoolSummary {
            count: 1,
            total_zat: 75_000_000,
            total_zec: "0.75000000".to_string(),
        },
    };
    let report = sign_report(
        sk,
        metadata,
        canonical_methodology(),
        summary,
        vec![payment],
        &csv_bytes,
    );
    (report, csv_bytes)
}

#[test]
fn issue9_cli_binary_verify_report_exit_codes_and_output() {
    let dir = TempDirGuard::new("exit_codes");
    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let other_sk = SigningKey::from_bytes(&[43u8; 32]);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    let other_pub_hex = hex::encode(other_sk.verifying_key().to_bytes());
    let fp = fingerprint_hex(&sk);

    let (report, csv_bytes) = build_modern_fixture(&sk);
    let (json_path, csv_path) = write_signed_fixture(dir.path(), &report, &csv_bytes);

    let pub_file = dir.path().join("issuer.pub");
    fs::write(&pub_file, format!("{pub_hex}\n")).expect("write pub file");

    // 1. Pinned valid report -> exit 0, stdout VALID, empty stderr.
    let pinned = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            json_path.to_str().unwrap(),
            "--expected-pubkey",
            pub_file.to_str().unwrap(),
        ])
        .output()
        .expect("run pinned verify-report");
    assert_eq!(pinned.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&pinned.stdout).trim(), "VALID");
    assert!(
        pinned.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&pinned.stderr)
    );

    // 2. Unpinned valid report -> exit 3, stdout VALID_UNPINNED signing_key_fingerprint=<16-hex>, stderr warns.
    let unpinned = Command::new(BIN)
        .args(["verify-report", "--report", json_path.to_str().unwrap()])
        .output()
        .expect("run unpinned verify-report");
    assert_eq!(unpinned.status.code(), Some(3));
    assert_eq!(
        String::from_utf8_lossy(&unpinned.stdout).trim(),
        format!("VALID_UNPINNED signing_key_fingerprint={fp}")
    );
    let unpinned_err = String::from_utf8_lossy(&unpinned.stderr);
    assert!(
        unpinned_err.contains("--expected-pubkey not supplied"),
        "expected unpinned warning, got: {unpinned_err}"
    );

    // 3. Pinned pubkey mismatch -> exit 1, stderr starts with INVALID:, no unpinned warning.
    let mismatch = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            json_path.to_str().unwrap(),
            "--expected-pubkey",
            &other_pub_hex,
        ])
        .output()
        .expect("run mismatch verify-report");
    assert_eq!(mismatch.status.code(), Some(1));
    assert!(mismatch.stdout.is_empty());
    let mismatch_err = String::from_utf8_lossy(&mismatch.stderr);
    assert!(mismatch_err.starts_with("INVALID:"), "{mismatch_err}");
    assert!(!mismatch_err.contains("--expected-pubkey not supplied"));

    // 4. Tampered JSON without --expected-pubkey -> exit 1, INVALID:, no unpinned warning.
    let tampered_dir = dir.path().join("tampered_json");
    fs::create_dir_all(&tampered_dir).expect("create tampered_json dir");
    let orig_json = fs::read_to_string(&json_path).expect("read original json");
    let tampered_json = orig_json.replace("75000000", "75000001");
    let tampered_json_path = tampered_dir.join("audit_report.json");
    fs::write(&tampered_json_path, tampered_json).expect("write tampered json");
    fs::write(tampered_dir.join("audit_report.csv"), &csv_bytes).expect("write csv copy");
    let tampered = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            tampered_json_path.to_str().unwrap(),
        ])
        .output()
        .expect("run tampered json verify-report");
    assert_eq!(tampered.status.code(), Some(1));
    assert!(tampered.stdout.is_empty());
    let tampered_err = String::from_utf8_lossy(&tampered.stderr);
    assert!(tampered_err.starts_with("INVALID:"), "{tampered_err}");
    assert!(!tampered_err.contains("--expected-pubkey not supplied"));

    // 5. Tampered CSV without --expected-pubkey -> exit 1, INVALID:, no unpinned warning.
    let bad_csv_path = dir.path().join("tampered.csv");
    let mut bad_csv = fs::read_to_string(&csv_path).expect("read csv");
    bad_csv.push_str("extra\n");
    fs::write(&bad_csv_path, bad_csv).expect("write bad csv");
    let bad_csv_out = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            json_path.to_str().unwrap(),
            "--csv",
            bad_csv_path.to_str().unwrap(),
        ])
        .output()
        .expect("run tampered csv verify-report");
    assert_eq!(bad_csv_out.status.code(), Some(1));
    assert!(bad_csv_out.stdout.is_empty());
    let bad_csv_err = String::from_utf8_lossy(&bad_csv_out.stderr);
    assert!(bad_csv_err.starts_with("INVALID:"), "{bad_csv_err}");
    assert!(!bad_csv_err.contains("--expected-pubkey not supplied"));
}

#[test]
fn issue25_cli_binary_legacy_report_emits_exemption_warning() {
    let dir = TempDirGuard::new("legacy_warn");
    let sk = SigningKey::from_bytes(&[44u8; 32]);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    let txid = "cc".repeat(32);
    let csv_text = format!(
        "network,block_height,txid,pool,output_index,amount_zat,amount_zec,detected,sender_identified,classification,limitations,memo_status\nregtest,108,{txid},sapling,0,75000000,0.75000000,true,false,Insufficient information / Unverifiable,Legacy test payment.,empty\n"
    );
    let metadata = Metadata {
        tool_name: "zecaudit".to_string(),
        tool_version: "0.1.0".to_string(),
        report_schema_version: "1.0.0".to_string(),
        report_id: None,
        signing_key_fingerprint: None,
        issuer: None,
        network: "regtest".to_string(),
        start_height: 1,
        end_height: 110,
        scanned_height_range: "1..=110".to_string(),
        scanned_ranges: Vec::new(),
        unscanned_gaps: None,
        coverage_complete: None,
        min_confirmations_applied: None,
        excluded_unconfirmed_count: None,
        end_block_hash: String::new(),
        transparent_gap_limit: 20,
        latest_scan_run_id: 1,
        latest_scan_at_utc: "2026-01-01T00:00:00Z".to_string(),
        total_scan_runs: 1,
        memos_included: false,
        generated_at_utc: "2026-01-01T00:01:00Z".to_string(),
    };
    let payment = Payment {
        network: "regtest".to_string(),
        txid,
        pool: "sapling".to_string(),
        output_index: 0,
        amount_zat: 75_000_000,
        amount_zec: "0.75000000".to_string(),
        block_height: 108,
        confirmations: None,
        detected: true,
        sender_identified: false,
        verification_status: None,
        risk_assessment: None,
        classification: "Insufficient information / Unverifiable".to_string(),
        limitations: "Legacy test payment.".to_string(),
        memo_status: "empty".to_string(),
        memo: None,
    };
    let summary = Summary {
        transparent: PoolSummary {
            count: 0,
            total_zat: 0,
            total_zec: "0.00000000".to_string(),
        },
        sapling: PoolSummary {
            count: 1,
            total_zat: 75_000_000,
            total_zec: "0.75000000".to_string(),
        },
        orchard: PoolSummary {
            count: 0,
            total_zat: 0,
            total_zec: "0.00000000".to_string(),
        },
        ironwood: PoolSummary {
            count: 0,
            total_zat: 0,
            total_zec: "0.00000000".to_string(),
        },
        total: PoolSummary {
            count: 1,
            total_zat: 75_000_000,
            total_zec: "0.75000000".to_string(),
        },
    };
    let report = sign_report(
        &sk,
        metadata,
        canonical_methodology(),
        summary,
        vec![payment],
        csv_text.as_bytes(),
    );
    let (json_path, _) = write_signed_fixture(dir.path(), &report, csv_text.as_bytes());
    let output = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            json_path.to_str().unwrap(),
            "--expected-pubkey",
            &pub_hex,
        ])
        .output()
        .expect("run legacy verify-report");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "VALID");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("warning: verified legacy v0.1.0 report using compatibility exemptions:"),
        "expected legacy exemption warning on stderr, got: {stderr}"
    );
    assert!(stderr.contains("empty_end_block_hash"));
    assert!(stderr.contains("legacy_classification_consistency_exemption"));
    assert!(stderr.contains("legacy_csv_column_layout"));
}

#[test]
fn issue15_cli_binary_rejects_conflicting_csv_and_json_only() {
    let output = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            "audit_report.json",
            "--csv",
            "audit_report.csv",
            "--json-only",
        ])
        .output()
        .expect("run conflicting verify-report args");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--csv"));
    assert!(stderr.contains("--json-only"));
}

#[test]
fn issue11_14_cli_binary_init_key_missing_key_refusal_and_pdf_verification() {
    let dir = TempDirGuard::new("issue11_14_cli");
    let db_path = dir.path().join("audit.db");
    let key_path = dir.path().join("keys").join("signing.key");
    let out_dir = dir.path().join("bundle");

    // Seed a minimal valid SQLite DB with one scan run.
    let conn = rusqlite::Connection::open(&db_path).expect("open sqlite db");
    conn.execute_batch(
        "CREATE TABLE scan_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            network TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            start_height INTEGER NOT NULL,
            end_height INTEGER NOT NULL,
            end_block_hash TEXT NOT NULL DEFAULT '',
            transparent_gap_limit INTEGER NOT NULL,
            detected_count INTEGER NOT NULL,
            newly_inserted INTEGER NOT NULL,
            already_recorded INTEGER NOT NULL,
            scanned_at_unix INTEGER NOT NULL,
            allow_missing_prev_hash INTEGER,
            missing_prev_hash_blocks INTEGER,
            scanned_transparent INTEGER,
            scanned_sapling INTEGER,
            scanned_orchard INTEGER,
            scanned_ironwood INTEGER,
            quarantined_transparent_txs INTEGER,
            sapling_activation_override_used INTEGER,
            sapling_expected_activation_height INTEGER,
            sapling_reported_activation_height INTEGER
        );
        CREATE TABLE donations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            network TEXT NOT NULL,
            txid TEXT NOT NULL,
            pool TEXT NOT NULL,
            output_index INTEGER NOT NULL,
            amount_zat INTEGER NOT NULL,
            block_height INTEGER NOT NULL,
            detected INTEGER NOT NULL,
            sender_identified INTEGER NOT NULL,
            classification TEXT NOT NULL,
            limitations TEXT NOT NULL,
            memo_status TEXT NOT NULL DEFAULT 'not_fetched',
            memo_text TEXT,
            memo_ciphertext BLOB,
            memo_nonce BLOB,
            first_seen_run_id INTEGER NOT NULL REFERENCES scan_runs(id),
            UNIQUE(network, txid, pool, output_index)
        );
        CREATE TABLE network_state (
            network TEXT PRIMARY KEY,
            pending_rollback_height INTEGER,
            max_used_transparent_index INTEGER
        );
        CREATE TABLE block_checkpoints (
            network TEXT NOT NULL,
            height INTEGER NOT NULL,
            block_hash TEXT NOT NULL,
            PRIMARY KEY (network, height)
        );
        PRAGMA user_version = 8;",
    )
    .expect("create schema");
    conn.execute(
        "INSERT INTO scan_runs (network, endpoint, start_height, end_height, end_block_hash, transparent_gap_limit, detected_count, newly_inserted, already_recorded, scanned_at_unix, allow_missing_prev_hash, missing_prev_hash_blocks, quarantined_transparent_txs, sapling_activation_override_used)
         VALUES ('regtest', 'http://127.0.0.1:28137', 1, 10, ?1, 20, 0, 0, 0, 1700000000, 1, 2, 0, 0)",
        rusqlite::params!["aa".repeat(32)],
    )
    .expect("insert scan run");
    drop(conn);

    // 1. export-report without key and without --generate-signing-key fails closed.
    let missing_key = Command::new(BIN)
        .args([
            "export-report",
            "--db",
            db_path.to_str().unwrap(),
            "--key-file",
            key_path.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run export-report missing key");
    assert_eq!(missing_key.status.code(), Some(1));
    let mk_err = String::from_utf8_lossy(&missing_key.stderr);
    assert!(mk_err.contains("init-signing-key"), "{mk_err}");
    assert!(mk_err.contains("--generate-signing-key"), "{mk_err}");
    assert!(!key_path.exists());
    assert!(!out_dir.exists());

    // 2. init-signing-key creates key and outputs public metadata (never secret).
    let init_out = Command::new(BIN)
        .args(["init-signing-key", "--key-file", key_path.to_str().unwrap()])
        .output()
        .expect("run init-signing-key");
    assert_eq!(init_out.status.code(), Some(0));
    let init_json: serde_json::Value =
        serde_json::from_slice(&init_out.stdout).expect("parse init-signing-key json");
    let pub_hex = init_json["public_key_hex"].as_str().unwrap().to_string();
    let priv_hex = fs::read_to_string(&key_path).unwrap().trim().to_string();
    assert!(!String::from_utf8_lossy(&init_out.stdout).contains(&priv_hex));

    // 3. export-report succeeds with schema 1.2.0 and signed missing_prev_hash_override.
    let exp_out = Command::new(BIN)
        .args([
            "export-report",
            "--db",
            db_path.to_str().unwrap(),
            "--key-file",
            key_path.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run export-report with existing key");
    assert_eq!(
        exp_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    let json_path = out_dir.join("audit_report.json");
    let pdf_path = out_dir.join("audit_report.pdf");
    let report_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&json_path).unwrap()).unwrap();
    assert_eq!(report_val["metadata"]["report_schema_version"], "1.2.0");
    assert_eq!(
        report_val["metadata"]["missing_prev_hash_override"]["used"],
        true
    );
    assert_eq!(
        report_val["metadata"]["missing_prev_hash_override"]["missing_prev_hash_blocks"],
        2
    );

    // 4. verify-report passes on intact 1.1.0 bundle (exit 0).
    let ok_verify = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            json_path.to_str().unwrap(),
            "--expected-pubkey",
            &pub_hex,
        ])
        .output()
        .expect("run verify-report on valid 1.1.0 bundle");
    assert_eq!(ok_verify.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&ok_verify.stdout).trim(), "VALID");

    // 5. Tampering with sibling audit_report.pdf fails verify-report (exit 1).
    let mut pdf_bytes = fs::read(&pdf_path).unwrap();
    pdf_bytes.push(b'\n');
    fs::write(&pdf_path, &pdf_bytes).unwrap();
    let bad_pdf = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            json_path.to_str().unwrap(),
            "--expected-pubkey",
            &pub_hex,
        ])
        .output()
        .expect("run verify-report with tampered pdf");
    assert_eq!(bad_pdf.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bad_pdf.stderr).contains("PDF digest mismatch"),
        "stderr: {}",
        String::from_utf8_lossy(&bad_pdf.stderr)
    );
}

#[test]
fn issue14_cli_binary_pdf_absence_warnings_and_json_only_present_pdf() {
    let dir = TempDirGuard::new("issue14_cli_pdf_warnings");
    let db_path = dir.path().join("audit.db");
    let key_path = dir.path().join("keys").join("signing.key");
    let out_dir = dir.path().join("bundle");

    let conn = rusqlite::Connection::open(&db_path).expect("open sqlite db");
    conn.execute_batch(
        "CREATE TABLE scan_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            network TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            start_height INTEGER NOT NULL,
            end_height INTEGER NOT NULL,
            end_block_hash TEXT NOT NULL DEFAULT '',
            transparent_gap_limit INTEGER NOT NULL,
            detected_count INTEGER NOT NULL,
            newly_inserted INTEGER NOT NULL,
            already_recorded INTEGER NOT NULL,
            scanned_at_unix INTEGER NOT NULL,
            allow_missing_prev_hash INTEGER,
            missing_prev_hash_blocks INTEGER,
            scanned_transparent INTEGER,
            scanned_sapling INTEGER,
            scanned_orchard INTEGER,
            scanned_ironwood INTEGER,
            quarantined_transparent_txs INTEGER,
            sapling_activation_override_used INTEGER,
            sapling_expected_activation_height INTEGER,
            sapling_reported_activation_height INTEGER
        );
        CREATE TABLE donations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            network TEXT NOT NULL,
            txid TEXT NOT NULL,
            pool TEXT NOT NULL,
            output_index INTEGER NOT NULL,
            amount_zat INTEGER NOT NULL,
            block_height INTEGER NOT NULL,
            detected INTEGER NOT NULL,
            sender_identified INTEGER NOT NULL,
            classification TEXT NOT NULL,
            limitations TEXT NOT NULL,
            memo_status TEXT NOT NULL DEFAULT 'not_fetched',
            memo_text TEXT,
            memo_ciphertext BLOB,
            memo_nonce BLOB,
            first_seen_run_id INTEGER NOT NULL REFERENCES scan_runs(id),
            UNIQUE(network, txid, pool, output_index)
        );
        CREATE TABLE network_state (
            network TEXT PRIMARY KEY,
            pending_rollback_height INTEGER,
            max_used_transparent_index INTEGER
        );
        CREATE TABLE block_checkpoints (
            network TEXT NOT NULL,
            height INTEGER NOT NULL,
            block_hash TEXT NOT NULL,
            PRIMARY KEY (network, height)
        );
        PRAGMA user_version = 8;",
    )
    .expect("create schema");
    conn.execute(
        "INSERT INTO scan_runs (network, endpoint, start_height, end_height, end_block_hash, transparent_gap_limit, detected_count, newly_inserted, already_recorded, scanned_at_unix, allow_missing_prev_hash, missing_prev_hash_blocks, quarantined_transparent_txs, sapling_activation_override_used)
         VALUES ('regtest', 'http://127.0.0.1:28137', 1, 10, ?1, 20, 0, 0, 0, 1700000000, 0, 0, 0, 0)",
        rusqlite::params!["aa".repeat(32)],
    )
    .expect("insert scan run");
    drop(conn);

    let init_out = Command::new(BIN)
        .args(["init-signing-key", "--key-file", key_path.to_str().unwrap()])
        .output()
        .expect("run init-signing-key");
    assert_eq!(init_out.status.code(), Some(0));
    let init_json: serde_json::Value = serde_json::from_slice(&init_out.stdout).unwrap();
    let pub_hex = init_json["public_key_hex"].as_str().unwrap().to_string();

    let exp_out = Command::new(BIN)
        .args([
            "export-report",
            "--db",
            db_path.to_str().unwrap(),
            "--key-file",
            key_path.to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run export-report");
    assert_eq!(exp_out.status.code(), Some(0));
    let json_path = out_dir.join("audit_report.json");
    let pdf_path = out_dir.join("audit_report.pdf");
    let saved_pdf = fs::read(&pdf_path).unwrap();

    // Case (a): missing sibling PDF for 1.1.0 report emits loud stderr warning.
    fs::remove_file(&pdf_path).unwrap();
    let miss = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            json_path.to_str().unwrap(),
            "--expected-pubkey",
            &pub_hex,
        ])
        .output()
        .expect("verify-report missing pdf");
    assert_eq!(miss.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&miss.stdout).trim(), "VALID");
    let miss_err = String::from_utf8_lossy(&miss.stderr);
    assert!(miss_err.contains("NOT verified"), "stderr: {miss_err}");
    assert!(miss_err.contains("audit_report.pdf"), "stderr: {miss_err}");

    // Case (b): --json-only while sibling PDF IS present emits explicit stale/tampered warning.
    fs::write(&pdf_path, &saved_pdf).unwrap();
    let json_only = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            json_path.to_str().unwrap(),
            "--json-only",
            "--expected-pubkey",
            &pub_hex,
        ])
        .output()
        .expect("verify-report --json-only with present pdf");
    assert_eq!(json_only.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&json_only.stdout).trim(), "VALID");
    let jo_err = String::from_utf8_lossy(&json_only.stderr);
    assert!(jo_err.contains("present on disk"), "stderr: {jo_err}");
    assert!(jo_err.contains("stale or tampered"), "stderr: {jo_err}");

    // Case (c): schema 1.0.0 report with sibling PDF present emits explicit warning.
    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let pk100 = hex::encode(sk.verifying_key().to_bytes());
    let (r100, csv100) = build_modern_fixture(&sk);
    let d100 = dir.path().join("v100");
    fs::create_dir_all(&d100).unwrap();
    let (j100, _) = write_signed_fixture(&d100, &r100, &csv100);
    fs::write(d100.join("audit_report.pdf"), b"%PDF-1.7\nlegacy\n%%EOF\n").unwrap();
    let v100 = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            j100.to_str().unwrap(),
            "--expected-pubkey",
            &pk100,
        ])
        .output()
        .expect("verify-report 1.0.0 with sibling pdf");
    assert_eq!(v100.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&v100.stdout).trim(), "VALID");
    let v100_err = String::from_utf8_lossy(&v100.stderr);
    assert!(v100_err.contains("schema 1.0.0"), "stderr: {v100_err}");
    assert!(
        v100_err.contains("does NOT cryptographically cover"),
        "stderr: {v100_err}"
    );
}

#[test]
fn issue5_cli_verify_rejects_contradictory_classification_and_exempts_legacy() {
    let dir = TempDirGuard::new("issue5_cli_cls");
    let sk = SigningKey::from_bytes(&[55u8; 32]);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());

    // 1. Modern schema 1.0.0 report with shielded payment claiming sender_identified=true -> INVALID.
    let (mut bad_r, _) = build_modern_fixture(&sk);
    bad_r.payments[0].sender_identified = true;
    let bad_csv = modern_csv_bytes(&bad_r.payments[0]);
    let bad_signed = sign_report(
        &sk,
        bad_r.metadata,
        bad_r.methodology_and_limitations,
        bad_r.summary,
        bad_r.payments,
        &bad_csv,
    );
    let d_bad_100 = dir.path().join("bad_100");
    fs::create_dir_all(&d_bad_100).unwrap();
    let (j_bad_100, _) = write_signed_fixture(&d_bad_100, &bad_signed, &bad_csv);
    let out_100 = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            j_bad_100.to_str().unwrap(),
            "--expected-pubkey",
            &pub_hex,
        ])
        .output()
        .expect("run verify-report bad 1.0.0");
    assert_eq!(out_100.status.code(), Some(1));
    let msg_100 = format!(
        "{}{}",
        String::from_utf8_lossy(&out_100.stdout),
        String::from_utf8_lossy(&out_100.stderr)
    );
    assert!(msg_100.contains("INVALID"), "output: {msg_100}");
    assert!(
        msg_100.contains("classification consistency"),
        "output: {msg_100}"
    );

    // 2. Modern schema 1.1.0 report with shielded payment claiming no-risk -> INVALID.
    let db_path = dir.path().join("dummy.db");
    let key_path = dir.path().join("signing.key");
    let _ = (&db_path, &key_path);
    let (mut bad110_r, _) = build_modern_fixture(&sk);
    bad110_r.metadata.report_schema_version = "1.1.0".to_string();
    bad110_r.payments[0].classification =
        "No automated risk flags triggered (not an AML/compliance clearance)".to_string();
    bad110_r.payments[0].risk_assessment =
        Some("No automated risk indicators triggered".to_string());
    let mut meth110 = canonical_methodology();
    meth110.cryptographic_integrity = "Cryptographic Integrity: The Ed25519 signatures and SHA-256 digests (payload_sha256, csv_sha256, and bundle_manifest.payload.pdf_sha256) prove only that audit_report.json, audit_report.csv, and audit_report.pdf have not been altered since they were signed by the holder of the Ed25519 signing key. A VALID verification result confirms tamper-evidence of the exported artifacts, not independent blockchain attestation.".to_string();
    meth110.data_completeness.push_str(" When present, metadata.missing_prev_hash_override reports totals across recorded surviving scan runs contributing to covered height intervals (counts may still reflect overlapping rescans), while unrecorded_scan_runs discloses contributing runs lacking recorded override metadata (omitting missing_prev_hash_override means no contributing run recorded override metadata, never that the override was unused).");
    let bad110_csv = modern_csv_bytes(&bad110_r.payments[0]);
    let bad110_stage1 = sign_report(
        &sk,
        bad110_r.metadata,
        meth110,
        bad110_r.summary,
        bad110_r.payments,
        &bad110_csv,
    );
    let pdf_bytes = b"%PDF-1.7\nsynthetic\n%%EOF\n";
    #[derive(Serialize)]
    struct ManifestPayload {
        bundle_schema_version: String,
        report_id: String,
        signing_key_fingerprint: String,
        report_payload_sha256: String,
        report_signature_hex: String,
        csv_sha256: String,
        csv_bytes: u64,
        pdf_sha256: String,
        pdf_bytes: u64,
    }
    let manifest_payload = ManifestPayload {
        bundle_schema_version: "1.1.0".to_string(),
        report_id: bad110_stage1.metadata.report_id.clone().unwrap(),
        signing_key_fingerprint: bad110_stage1
            .metadata
            .signing_key_fingerprint
            .clone()
            .unwrap(),
        report_payload_sha256: bad110_stage1.signature.payload_sha256.clone(),
        report_signature_hex: bad110_stage1.signature.signature_hex.clone(),
        csv_sha256: bad110_stage1.csv_sha256.clone(),
        csv_bytes: bad110_csv.len() as u64,
        pdf_sha256: sha256_hex(pdf_bytes),
        pdf_bytes: pdf_bytes.len() as u64,
    };
    let m_bytes = serde_json::to_vec(&manifest_payload).unwrap();
    let mut bad110_json = serde_json::to_value(&bad110_stage1).unwrap();
    bad110_json["bundle_manifest"] = serde_json::json!({
        "payload": manifest_payload,
        "signature": {
            "algorithm": "Ed25519",
            "public_key_hex": pub_hex,
            "payload_sha256": sha256_hex(&m_bytes),
            "signature_hex": hex::encode(sk.sign(&m_bytes).to_bytes()),
        }
    });
    let d_bad_110 = dir.path().join("bad_110");
    fs::create_dir_all(&d_bad_110).unwrap();
    let j_bad_110 = d_bad_110.join("audit_report.json");
    fs::write(
        &j_bad_110,
        serde_json::to_string_pretty(&bad110_json).unwrap(),
    )
    .unwrap();
    fs::write(d_bad_110.join("audit_report.csv"), &bad110_csv).unwrap();
    fs::write(d_bad_110.join("audit_report.pdf"), pdf_bytes).unwrap();
    let out_110 = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            j_bad_110.to_str().unwrap(),
            "--expected-pubkey",
            &pub_hex,
        ])
        .output()
        .expect("run verify-report bad 1.1.0");
    assert_eq!(out_110.status.code(), Some(1));
    let msg_110 = format!(
        "{}{}",
        String::from_utf8_lossy(&out_110.stdout),
        String::from_utf8_lossy(&out_110.stderr)
    );
    assert!(msg_110.contains("INVALID"), "output: {msg_110}");
    assert!(
        msg_110.contains("classification consistency"),
        "output: {msg_110}"
    );

    // 3. True legacy v0.1.0 report still verifies VALID with named legacy exemption warning.
    let legacy_txid = "cc".repeat(32);
    let legacy_csv_text = format!(
        "network,block_height,txid,pool,output_index,amount_zat,amount_zec,detected,sender_identified,classification,limitations,memo_status\nregtest,108,{legacy_txid},sapling,0,75000000,0.75000000,true,true,Insufficient information / Unverifiable,Legacy test payment.,empty\n"
    );
    let legacy_meta = Metadata {
        tool_name: "zecaudit".to_string(),
        tool_version: "0.1.0".to_string(),
        report_schema_version: "1.0.0".to_string(),
        report_id: None,
        signing_key_fingerprint: None,
        issuer: None,
        network: "regtest".to_string(),
        start_height: 1,
        end_height: 110,
        scanned_height_range: "1..=110".to_string(),
        scanned_ranges: Vec::new(),
        unscanned_gaps: None,
        coverage_complete: None,
        min_confirmations_applied: None,
        excluded_unconfirmed_count: None,
        end_block_hash: String::new(),
        transparent_gap_limit: 20,
        latest_scan_run_id: 1,
        latest_scan_at_utc: "2026-01-01T00:00:00Z".to_string(),
        total_scan_runs: 1,
        memos_included: false,
        generated_at_utc: "2026-01-01T00:01:00Z".to_string(),
    };
    let legacy_payment = Payment {
        network: "regtest".to_string(),
        txid: legacy_txid,
        pool: "sapling".to_string(),
        output_index: 0,
        amount_zat: 75_000_000,
        amount_zec: "0.75000000".to_string(),
        block_height: 108,
        confirmations: None,
        detected: true,
        sender_identified: true,
        verification_status: None,
        risk_assessment: None,
        classification: "Insufficient information / Unverifiable".to_string(),
        limitations: "Legacy test payment.".to_string(),
        memo_status: "empty".to_string(),
        memo: None,
    };
    let legacy_summary = Summary {
        transparent: PoolSummary {
            count: 0,
            total_zat: 0,
            total_zec: "0.00000000".to_string(),
        },
        sapling: PoolSummary {
            count: 1,
            total_zat: 75_000_000,
            total_zec: "0.75000000".to_string(),
        },
        orchard: PoolSummary {
            count: 0,
            total_zat: 0,
            total_zec: "0.00000000".to_string(),
        },
        ironwood: PoolSummary {
            count: 0,
            total_zat: 0,
            total_zec: "0.00000000".to_string(),
        },
        total: PoolSummary {
            count: 1,
            total_zat: 75_000_000,
            total_zec: "0.75000000".to_string(),
        },
    };
    let legacy_r = sign_report(
        &sk,
        legacy_meta,
        canonical_methodology(),
        legacy_summary,
        vec![legacy_payment],
        legacy_csv_text.as_bytes(),
    );
    let legacy_csv = legacy_csv_text.into_bytes();
    let d_leg = dir.path().join("legacy_010");
    fs::create_dir_all(&d_leg).unwrap();
    let (j_leg, _) = write_signed_fixture(&d_leg, &legacy_r, &legacy_csv);
    let out_leg = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            j_leg.to_str().unwrap(),
            "--expected-pubkey",
            &pub_hex,
        ])
        .output()
        .expect("run verify-report legacy 0.1.0");
    assert_eq!(out_leg.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out_leg.stdout).trim(), "VALID");
    let leg_err = String::from_utf8_lossy(&out_leg.stderr);
    assert!(
        leg_err.contains("legacy_classification_consistency_exemption"),
        "stderr: {leg_err}"
    );
}

#[test]
fn issue15_cli_binary_verify_distinct_exit_codes() {
    let dir = TempDirGuard::new("issue15_exit_codes");
    let sk = SigningKey::from_bytes(&[88u8; 32]);
    let other_sk = SigningKey::from_bytes(&[89u8; 32]);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    let other_pub_hex = hex::encode(other_sk.verifying_key().to_bytes());

    let (report, csv_bytes) = build_modern_fixture(&sk);
    let (json_path, _) = write_signed_fixture(dir.path(), &report, &csv_bytes);

    // Exit 0: valid pinned.
    let ok = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            json_path.to_str().unwrap(),
            "--expected-pubkey",
            &pub_hex,
        ])
        .output()
        .expect("run valid pinned");
    assert_eq!(ok.status.code(), Some(0));

    // Exit 3: valid unpinned.
    let unpinned = Command::new(BIN)
        .args(["verify-report", "--report", json_path.to_str().unwrap()])
        .output()
        .expect("run valid unpinned");
    assert_eq!(unpinned.status.code(), Some(3));

    // Exit 1: invalid (pubkey mismatch).
    let invalid = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            json_path.to_str().unwrap(),
            "--expected-pubkey",
            &other_pub_hex,
        ])
        .output()
        .expect("run invalid pubkey mismatch");
    assert_eq!(invalid.status.code(), Some(1));

    // Exit 2: CLI argument error (conflicting flags).
    let cli_err = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            json_path.to_str().unwrap(),
            "--csv",
            "x.csv",
            "--json-only",
        ])
        .output()
        .expect("run conflicting flags");
    assert_eq!(cli_err.status.code(), Some(2));

    // Exit 4: missing/unreadable report file.
    let missing_report = dir.path().join("does_not_exist.json");
    let io_missing_report = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            missing_report.to_str().unwrap(),
            "--expected-pubkey",
            &pub_hex,
        ])
        .output()
        .expect("run missing report");
    assert_eq!(io_missing_report.status.code(), Some(4));

    // Exit 4: missing companion CSV file.
    let no_csv_dir = dir.path().join("no_csv");
    fs::create_dir_all(&no_csv_dir).unwrap();
    let no_csv_json = no_csv_dir.join("audit_report.json");
    fs::copy(&json_path, &no_csv_json).unwrap();
    let io_missing_csv = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            no_csv_json.to_str().unwrap(),
            "--expected-pubkey",
            &pub_hex,
        ])
        .output()
        .expect("run missing companion csv");
    assert_eq!(io_missing_csv.status.code(), Some(4));

    // Exit 4: missing expected-pubkey file path.
    let missing_pub = dir.path().join("missing.pub");
    let io_missing_pub = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            json_path.to_str().unwrap(),
            "--expected-pubkey",
            missing_pub.to_str().unwrap(),
        ])
        .output()
        .expect("run missing pubkey file");
    assert_eq!(io_missing_pub.status.code(), Some(4));
}

#[test]
fn issue15_cli_binary_scan_defaults_and_bounds() {
    let dir = TempDirGuard::new("issue15_scan_cli");
    let dummy_uivk = dir.path().join("dummy.uivk");
    fs::write(&dummy_uivk, "placeholder").unwrap();

    // 1. Mainnet without --start-height or --full-history is refused.
    let mainnet_no_start = Command::new(BIN)
        .args([
            "scan",
            "--uivk-file",
            dummy_uivk.to_str().unwrap(),
            "--network",
            "mainnet",
            "--endpoint",
            "https://example.invalid:443",
        ])
        .output()
        .expect("run mainnet without start-height");
    assert_eq!(mainnet_no_start.status.code(), Some(1));
    let mn_err = String::from_utf8_lossy(&mainnet_no_start.stderr);
    assert!(mn_err.contains("--start-height"), "{mn_err}");
    assert!(mn_err.contains("--full-history"), "{mn_err}");

    // 2. Testnet --start-height 0 is refused.
    let zero_start = Command::new(BIN)
        .args([
            "scan",
            "--uivk-file",
            dummy_uivk.to_str().unwrap(),
            "--network",
            "testnet",
            "--endpoint",
            "https://example.invalid:443",
            "--start-height",
            "0",
        ])
        .output()
        .expect("run testnet start-height 0");
    assert_eq!(zero_start.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&zero_start.stderr).contains("--start-height"));

    // 3. Absurd --chunk-size is refused naming --chunk-size.
    let bad_chunk = Command::new(BIN)
        .args([
            "scan",
            "--uivk-file",
            dummy_uivk.to_str().unwrap(),
            "--network",
            "regtest",
            "--endpoint",
            "http://127.0.0.1:28137",
            "--chunk-size",
            "999999999",
        ])
        .output()
        .expect("run bad chunk size");
    assert_eq!(bad_chunk.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_chunk.stderr).contains("--chunk-size"));

    // 4. Zero --reorg-window is refused naming --reorg-window.
    let bad_reorg = Command::new(BIN)
        .args([
            "scan",
            "--uivk-file",
            dummy_uivk.to_str().unwrap(),
            "--network",
            "regtest",
            "--endpoint",
            "http://127.0.0.1:28137",
            "--reorg-window",
            "0",
        ])
        .output()
        .expect("run bad reorg window");
    assert_eq!(bad_reorg.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_reorg.stderr).contains("--reorg-window"));

    // 5. export-report --min-confirmations 0 is refused naming --min-confirmations.
    let bad_conf = Command::new(BIN)
        .args(["export-report", "--min-confirmations", "0"])
        .output()
        .expect("run bad min-confirmations");
    assert_eq!(bad_conf.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_conf.stderr).contains("--min-confirmations"));

    // 6. Regtest activation height override rejected on mainnet.
    let rt_on_main = Command::new(BIN)
        .args([
            "scan",
            "--uivk-file",
            dummy_uivk.to_str().unwrap(),
            "--network",
            "mainnet",
            "--endpoint",
            "https://example.invalid:443",
            "--start-height",
            "2720000",
            "--regtest-sapling-activation-height",
            "1",
        ])
        .output()
        .expect("run regtest flag on mainnet");
    assert_eq!(rt_on_main.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&rt_on_main.stderr).contains("--regtest-*-activation-height"));
}

#[test]
fn issue8_issue22_cli_binary_schema120_verdict_exit_codes_and_compat() {
    let dir = TempDirGuard::new("issue8_22_cli_120");
    let key_path = dir.path().join("keys").join("signing.key");
    let init_out = Command::new(BIN)
        .args(["init-signing-key", "--key-file", key_path.to_str().unwrap()])
        .output()
        .expect("init signing key");
    assert_eq!(init_out.status.code(), Some(0));
    let init_json: serde_json::Value = serde_json::from_slice(&init_out.stdout).unwrap();
    let pub_hex = init_json["public_key_hex"].as_str().unwrap().to_string();

    let seed_db = |name: &str, sql_insert: &str| -> PathBuf {
        let db_path = dir.path().join(name);
        let conn = rusqlite::Connection::open(&db_path).expect("open db");
        conn.execute_batch(
            "CREATE TABLE scan_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                network TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                start_height INTEGER NOT NULL,
                end_height INTEGER NOT NULL,
                end_block_hash TEXT NOT NULL DEFAULT '',
                transparent_gap_limit INTEGER NOT NULL,
                detected_count INTEGER NOT NULL,
                newly_inserted INTEGER NOT NULL,
                already_recorded INTEGER NOT NULL,
                scanned_at_unix INTEGER NOT NULL,
                allow_missing_prev_hash INTEGER,
                missing_prev_hash_blocks INTEGER,
                scanned_transparent INTEGER,
                scanned_sapling INTEGER,
                scanned_orchard INTEGER,
                scanned_ironwood INTEGER,
                quarantined_transparent_txs INTEGER,
                sapling_activation_override_used INTEGER,
                sapling_expected_activation_height INTEGER,
                sapling_reported_activation_height INTEGER
            );
            CREATE TABLE donations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                network TEXT NOT NULL,
                txid TEXT NOT NULL,
                pool TEXT NOT NULL,
                output_index INTEGER NOT NULL,
                amount_zat INTEGER NOT NULL,
                block_height INTEGER NOT NULL,
                detected INTEGER NOT NULL,
                sender_identified INTEGER NOT NULL,
                classification TEXT NOT NULL,
                limitations TEXT NOT NULL,
                memo_status TEXT NOT NULL DEFAULT 'not_fetched',
                memo_text TEXT,
                memo_ciphertext BLOB,
                memo_nonce BLOB,
                first_seen_run_id INTEGER NOT NULL REFERENCES scan_runs(id),
                UNIQUE(network, txid, pool, output_index)
            );
            CREATE TABLE network_state (
                network TEXT PRIMARY KEY,
                pending_rollback_height INTEGER,
                max_used_transparent_index INTEGER
            );
            CREATE TABLE block_checkpoints (
                network TEXT NOT NULL,
                height INTEGER NOT NULL,
                block_hash TEXT NOT NULL,
                PRIMARY KEY (network, height)
            );
            PRAGMA user_version = 8;",
        )
        .expect("create v8 schema");
        conn.execute_batch(sql_insert).expect("insert rows");
        db_path
    };

    let export_bundle = |db_path: &Path, out_name: &str| -> PathBuf {
        let out_dir = dir.path().join(out_name);
        let out = Command::new(BIN)
            .args([
                "export-report",
                "--db",
                db_path.to_str().unwrap(),
                "--key-file",
                key_path.to_str().unwrap(),
                "--out-dir",
                out_dir.to_str().unwrap(),
            ])
            .output()
            .expect("run export-report");
        assert_eq!(
            out.status.code(),
            Some(0),
            "export failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out_dir.join("audit_report.json")
    };

    let h1 = "aa".repeat(32);

    // 1. Clean 1.2.0 bundle -> exit 0 (pinned VALID), exit 3 (unpinned VALID_UNPINNED).
    let clean_db = seed_db(
        "clean.db",
        &format!(
            "INSERT INTO scan_runs (network, endpoint, start_height, end_height, end_block_hash, transparent_gap_limit, detected_count, newly_inserted, already_recorded, scanned_at_unix, allow_missing_prev_hash, missing_prev_hash_blocks, scanned_transparent, scanned_sapling, scanned_orchard, scanned_ironwood, quarantined_transparent_txs, sapling_activation_override_used)
             VALUES ('regtest', 'http://127.0.0.1:28137', 1, 10, '{h1}', 20, 0, 0, 0, 1700000000, 0, 0, 1, 1, 1, 1, 0, 0);"
        ),
    );
    let clean_json = export_bundle(&clean_db, "out_clean");
    let v_clean = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            clean_json.to_str().unwrap(),
            "--expected-pubkey",
            &pub_hex,
        ])
        .output()
        .unwrap();
    assert_eq!(v_clean.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&v_clean.stdout).trim(), "VALID");

    // 2. Quarantined + Sapling override 1.2.0 bundle -> exit 5 (pinned), exit 6 (unpinned).
    let warn_db = seed_db(
        "warn.db",
        &format!(
            "INSERT INTO scan_runs (network, endpoint, start_height, end_height, end_block_hash, transparent_gap_limit, detected_count, newly_inserted, already_recorded, scanned_at_unix, allow_missing_prev_hash, missing_prev_hash_blocks, scanned_transparent, scanned_sapling, scanned_orchard, scanned_ironwood, quarantined_transparent_txs, sapling_activation_override_used, sapling_expected_activation_height, sapling_reported_activation_height)
             VALUES ('regtest', 'http://127.0.0.1:28137', 1, 20, '{h1}', 20, 0, 0, 0, 1700000000, 0, 0, 1, 1, 1, 1, 2, 1, 280000, 123);"
        ),
    );
    let warn_json = export_bundle(&warn_db, "out_warn");
    let v_warn_pinned = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            warn_json.to_str().unwrap(),
            "--expected-pubkey",
            &pub_hex,
        ])
        .output()
        .unwrap();
    assert_eq!(v_warn_pinned.status.code(), Some(5));
    assert_eq!(
        String::from_utf8_lossy(&v_warn_pinned.stdout).trim(),
        "VALID_WITH_SCAN_WARNINGS"
    );
    let warn_err = String::from_utf8_lossy(&v_warn_pinned.stderr);
    assert!(warn_err.contains("quarantined"), "stderr: {warn_err}");
    assert!(warn_err.contains("280000"), "stderr: {warn_err}");
    assert!(warn_err.contains("123"), "stderr: {warn_err}");

    let v_warn_unpinned = Command::new(BIN)
        .args(["verify-report", "--report", warn_json.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(v_warn_unpinned.status.code(), Some(6));
    assert!(
        String::from_utf8_lossy(&v_warn_unpinned.stdout)
            .trim()
            .starts_with("VALID_UNPINNED_WITH_SCAN_WARNINGS signing_key_fingerprint=")
    );
    let warn_unp_err = String::from_utf8_lossy(&v_warn_unpinned.stderr);
    assert!(
        warn_unp_err.contains("--expected-pubkey not supplied"),
        "stderr: {warn_unp_err}"
    );

    // 3. All-NULL (migrated v6) DB exports 1.2.0 with scan_integrity omitted -> exit 5 warning.
    let absent_db = seed_db(
        "absent.db",
        &format!(
            "INSERT INTO scan_runs (network, endpoint, start_height, end_height, end_block_hash, transparent_gap_limit, detected_count, newly_inserted, already_recorded, scanned_at_unix, allow_missing_prev_hash, missing_prev_hash_blocks, scanned_transparent, scanned_sapling, scanned_orchard, scanned_ironwood)
             VALUES ('regtest', 'http://127.0.0.1:28137', 1, 10, '{h1}', 20, 0, 0, 0, 1700000000, 0, 0, 1, 1, 1, 1);"
        ),
    );
    let absent_json = export_bundle(&absent_db, "out_absent");
    let absent_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&absent_json).unwrap()).unwrap();
    assert!(absent_val["metadata"].get("scan_integrity").is_none());
    let v_absent = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            absent_json.to_str().unwrap(),
            "--expected-pubkey",
            &pub_hex,
        ])
        .output()
        .unwrap();
    assert_eq!(v_absent.status.code(), Some(5));
    assert!(String::from_utf8_lossy(&v_absent.stderr).contains("omits metadata.scan_integrity"));

    // 4. Schema 1.1.0 with injected metadata.scan_integrity fails closed (exit 1).
    let sk_bytes = hex::decode(fs::read_to_string(&key_path).unwrap().trim()).unwrap();
    let sk = SigningKey::from_bytes(&sk_bytes.try_into().unwrap());
    let mut bad110_r: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&clean_json).unwrap()).unwrap();
    bad110_r["metadata"]["report_schema_version"] = serde_json::json!("1.1.0");
    let bad110_csv = fs::read(dir.path().join("out_clean").join("audit_report.csv")).unwrap();
    let bad110_pdf = fs::read(dir.path().join("out_clean").join("audit_report.pdf")).unwrap();
    let bad110_csv_sha = bad110_r["csv_sha256"].as_str().unwrap().to_string();
    let orig_meta_str = fs::read_to_string(&clean_json).unwrap();
    let orig_meta_val: serde_json::Value = serde_json::from_str(&orig_meta_str).unwrap();
    let mut meta_obj = orig_meta_val["metadata"].clone();
    meta_obj["report_schema_version"] = serde_json::json!("1.1.0");
    // Build compact canonical bytes preserving ReportMetadata field order:
    let meta_keys = [
        "tool_name",
        "tool_version",
        "report_schema_version",
        "report_id",
        "signing_key_fingerprint",
        "issuer",
        "network",
        "start_height",
        "end_height",
        "scanned_height_range",
        "scanned_ranges",
        "unscanned_gaps",
        "coverage_complete",
        "min_confirmations_applied",
        "excluded_unconfirmed_count",
        "end_block_hash",
        "transparent_gap_limit",
        "latest_scan_run_id",
        "latest_scan_at_utc",
        "total_scan_runs",
        "memos_included",
        "generated_at_utc",
        "pool_coverage",
        "missing_prev_hash_override",
        "scan_integrity",
    ];
    let mut meta_parts = Vec::new();
    for k in meta_keys {
        if let Some(v) = meta_obj.get(k) {
            if k == "pool_coverage" {
                let mut pc_parts = Vec::new();
                for pk in ["transparent", "sapling", "orchard", "ironwood"] {
                    let entry = &v[pk];
                    let mut e_parts = vec![format!(
                        "\"status\":{}",
                        serde_json::to_string(&entry["status"]).unwrap()
                    )];
                    if let Some(sr) = entry.get("scanned_ranges") {
                        e_parts.push(format!(
                            "\"scanned_ranges\":{}",
                            serde_json::to_string(sr).unwrap()
                        ));
                    }
                    pc_parts.push(format!("\"{pk}\":{{{}}}", e_parts.join(",")));
                }
                meta_parts.push(format!("\"pool_coverage\":{{{}}}", pc_parts.join(",")));
            } else if k == "missing_prev_hash_override" {
                let mut ov_parts = vec![
                    format!("\"used\":{}", v["used"]),
                    format!("\"affected_scan_runs\":{}", v["affected_scan_runs"]),
                    format!(
                        "\"missing_prev_hash_blocks\":{}",
                        v["missing_prev_hash_blocks"]
                    ),
                ];
                if let Some(u) = v.get("unrecorded_scan_runs") {
                    ov_parts.push(format!("\"unrecorded_scan_runs\":{u}"));
                }
                meta_parts.push(format!(
                    "\"missing_prev_hash_override\":{{{}}}",
                    ov_parts.join(",")
                ));
            } else if k == "scan_integrity" {
                let q = &v["quarantine"];
                let mut q_parts = vec![
                    format!(
                        "\"transparent_stream_incomplete\":{}",
                        q["transparent_stream_incomplete"]
                    ),
                    format!("\"quarantined_txs\":{}", q["quarantined_txs"]),
                    format!("\"affected_scan_runs\":{}", q["affected_scan_runs"]),
                ];
                if let Some(r) = q.get("affected_height_ranges") {
                    q_parts.push(format!(
                        "\"affected_height_ranges\":{}",
                        serde_json::to_string(r).unwrap()
                    ));
                }
                let sov = &v["sapling_activation_override"];
                let mut s_parts = vec![
                    format!("\"used\":{}", sov["used"]),
                    format!("\"affected_scan_runs\":{}", sov["affected_scan_runs"]),
                ];
                if let Some(e) = sov.get("expected_height") {
                    s_parts.push(format!("\"expected_height\":{e}"));
                }
                if let Some(r) = sov.get("reported_heights") {
                    s_parts.push(format!(
                        "\"reported_heights\":{}",
                        serde_json::to_string(r).unwrap()
                    ));
                }
                let mut si_parts = vec![
                    format!("\"quarantine\":{{{}}}", q_parts.join(",")),
                    format!("\"sapling_activation_override\":{{{}}}", s_parts.join(",")),
                ];
                if let Some(u) = v.get("unrecorded_scan_runs") {
                    si_parts.push(format!("\"unrecorded_scan_runs\":{u}"));
                }
                meta_parts.push(format!("\"scan_integrity\":{{{}}}", si_parts.join(",")));
            } else {
                meta_parts.push(format!("\"{k}\":{}", serde_json::to_string(v).unwrap()));
            }
        }
    }
    let meth_val = &orig_meta_val["methodology_and_limitations"];
    let defs: Vec<String> = meth_val["classification_definitions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            format!(
                "{{\"label\":{},\"meaning\":{}}}",
                serde_json::to_string(&d["label"]).unwrap(),
                serde_json::to_string(&d["meaning"]).unwrap()
            )
        })
        .collect();
    let meth_str = format!(
        "{{\"verification_scope\":{},\"cryptographic_integrity\":{},\"data_completeness\":{},\"shielded_pool_limitations\":{},\"classification_definitions\":[{}]}}",
        serde_json::to_string(&meth_val["verification_scope"]).unwrap(),
        serde_json::to_string(&meth_val["cryptographic_integrity"]).unwrap(),
        serde_json::to_string(&meth_val["data_completeness"]).unwrap(),
        serde_json::to_string(&meth_val["shielded_pool_limitations"]).unwrap(),
        defs.join(",")
    );
    let sum_val = &orig_meta_val["summary"];
    let fmt_ps = |p: &serde_json::Value| {
        format!(
            "{{\"count\":{},\"total_zat\":{},\"total_zec\":{}}}",
            p["count"],
            p["total_zat"],
            serde_json::to_string(&p["total_zec"]).unwrap()
        )
    };
    let sum_str = format!(
        "{{\"transparent\":{},\"sapling\":{},\"orchard\":{},\"ironwood\":{},\"total\":{}}}",
        fmt_ps(&sum_val["transparent"]),
        fmt_ps(&sum_val["sapling"]),
        fmt_ps(&sum_val["orchard"]),
        fmt_ps(&sum_val["ironwood"]),
        fmt_ps(&sum_val["total"])
    );
    let canon_str = format!(
        "{{\"metadata\":{{{}}},\"methodology_and_limitations\":{meth_str},\"summary\":{sum_str},\"payments\":[],\"csv_sha256\":{}}}",
        meta_parts.join(","),
        serde_json::to_string(&bad110_csv_sha).unwrap()
    );
    let canon_bytes = canon_str.into_bytes();
    bad110_r["signature"]["payload_sha256"] = serde_json::json!(sha256_hex(&canon_bytes));
    bad110_r["signature"]["signature_hex"] =
        serde_json::json!(hex::encode(sk.sign(&canon_bytes).to_bytes()));
    let bad110_dir = dir.path().join("bad_110_inject");
    fs::create_dir_all(&bad110_dir).unwrap();
    let bad110_path = bad110_dir.join("audit_report.json");
    fs::write(
        &bad110_path,
        serde_json::to_string_pretty(&bad110_r).unwrap(),
    )
    .unwrap();
    fs::write(bad110_dir.join("audit_report.csv"), bad110_csv).unwrap();
    fs::write(bad110_dir.join("audit_report.pdf"), bad110_pdf).unwrap();
    let v_bad110 = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            bad110_path.to_str().unwrap(),
            "--expected-pubkey",
            &pub_hex,
        ])
        .output()
        .unwrap();
    assert_eq!(v_bad110.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&v_bad110.stderr).contains("metadata.scan_integrity"),
        "stderr: {}",
        String::from_utf8_lossy(&v_bad110.stderr)
    );
}

#[test]
fn issue13_cli_binary_init_memo_key_encrypt_memos_and_export_matrix() {
    let dir = TempDirGuard::new("issue13_cli_memo_enc");
    let db_path = dir.path().join("legacy_v7.db");
    let signing_key = dir.path().join("keys").join("signing.key");
    let memo_key = dir.path().join("keys").join("memo.key");
    let wrong_memo_key = dir.path().join("keys").join("wrong_memo.key");
    let secret_memo = "CLI_SECRET_DONATION_MEMO_4291";

    // Seed a v7 database with one plaintext memo row.
    let conn = rusqlite::Connection::open(&db_path).expect("open v7 db");
    conn.execute_batch(
        "PRAGMA secure_delete = ON;
        CREATE TABLE scan_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            network TEXT NOT NULL,
            endpoint TEXT NOT NULL,
            start_height INTEGER NOT NULL,
            end_height INTEGER NOT NULL,
            end_block_hash TEXT NOT NULL DEFAULT '',
            transparent_gap_limit INTEGER NOT NULL,
            detected_count INTEGER NOT NULL,
            newly_inserted INTEGER NOT NULL,
            already_recorded INTEGER NOT NULL,
            scanned_at_unix INTEGER NOT NULL,
            allow_missing_prev_hash INTEGER,
            missing_prev_hash_blocks INTEGER,
            scanned_transparent INTEGER,
            scanned_sapling INTEGER,
            scanned_orchard INTEGER,
            scanned_ironwood INTEGER,
            quarantined_transparent_txs INTEGER,
            sapling_activation_override_used INTEGER,
            sapling_expected_activation_height INTEGER,
            sapling_reported_activation_height INTEGER
        );
        CREATE TABLE donations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            network TEXT NOT NULL,
            txid TEXT NOT NULL,
            pool TEXT NOT NULL,
            output_index INTEGER NOT NULL,
            amount_zat INTEGER NOT NULL,
            block_height INTEGER NOT NULL,
            detected INTEGER NOT NULL,
            sender_identified INTEGER NOT NULL,
            classification TEXT NOT NULL,
            limitations TEXT NOT NULL,
            memo_status TEXT NOT NULL DEFAULT 'not_fetched',
            memo_text TEXT,
            first_seen_run_id INTEGER NOT NULL REFERENCES scan_runs(id),
            UNIQUE(network, txid, pool, output_index)
        );
        CREATE TABLE network_state (
            network TEXT PRIMARY KEY,
            pending_rollback_height INTEGER,
            max_used_transparent_index INTEGER
        );
        CREATE TABLE block_checkpoints (
            network TEXT NOT NULL,
            height INTEGER NOT NULL,
            block_hash TEXT NOT NULL,
            PRIMARY KEY (network, height)
        );
        PRAGMA user_version = 7;",
    )
    .expect("create v7 schema");
    conn.execute(
        "INSERT INTO scan_runs (network, endpoint, start_height, end_height, end_block_hash, transparent_gap_limit, detected_count, newly_inserted, already_recorded, scanned_at_unix, allow_missing_prev_hash, missing_prev_hash_blocks, scanned_transparent, scanned_sapling, scanned_orchard, scanned_ironwood, quarantined_transparent_txs, sapling_activation_override_used)
         VALUES ('regtest', 'http://127.0.0.1:28137', 1, 10, ?1, 20, 1, 1, 0, 1700000000, 0, 0, 1, 1, 1, 1, 0, 0)",
        rusqlite::params!["aa".repeat(32)],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO donations (network, txid, pool, output_index, amount_zat, block_height, detected, sender_identified, classification, limitations, memo_status, memo_text, first_seen_run_id)
         VALUES ('regtest', ?1, 'sapling', 0, 50000000, 5, 1, 0, 'Insufficient information / Unverifiable', 'Sapling shielded transaction (memo decrypted locally; self-declared free text, not cryptographic proof of sender identity).', 'text', ?2, 1)",
        rusqlite::params!["bb".repeat(32), secret_memo],
    )
    .unwrap();
    drop(conn);

    // 1. init-signing-key and init-memo-key (no raw key in stdout; refuse overwrite).
    let init_sk = Command::new(BIN)
        .args([
            "init-signing-key",
            "--key-file",
            signing_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(init_sk.status.code(), Some(0));
    let sk_json: serde_json::Value = serde_json::from_slice(&init_sk.stdout).unwrap();
    let pub_hex = sk_json["public_key_hex"].as_str().unwrap().to_string();

    let init_mk = Command::new(BIN)
        .args(["init-memo-key", "--memo-key", memo_key.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(init_mk.status.code(), Some(0));
    let raw_mk = fs::read_to_string(&memo_key).unwrap();
    assert!(!String::from_utf8_lossy(&init_mk.stdout).contains(raw_mk.trim()));

    let reinit_mk = Command::new(BIN)
        .args(["init-memo-key", "--memo-key", memo_key.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(reinit_mk.status.code(), Some(1));

    let init_wrong_mk = Command::new(BIN)
        .args([
            "init-memo-key",
            "--memo-key",
            wrong_memo_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(init_wrong_mk.status.code(), Some(0));

    // 2. encrypt-memos without existing key file fails closed.
    let enc_missing = Command::new(BIN)
        .args([
            "encrypt-memos",
            "--db",
            db_path.to_str().unwrap(),
            "--memo-key",
            dir.path().join("missing.key").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(enc_missing.status.code(), Some(1));

    // 3. encrypt-memos migrates v7 -> v8, prints counts only, erases plaintext from DB bytes.
    let enc_ok = Command::new(BIN)
        .args([
            "encrypt-memos",
            "--db",
            db_path.to_str().unwrap(),
            "--memo-key",
            memo_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        enc_ok.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&enc_ok.stderr)
    );
    let enc_stdout = String::from_utf8_lossy(&enc_ok.stdout);
    let enc_stderr = String::from_utf8_lossy(&enc_ok.stderr);
    assert!(!enc_stdout.contains(secret_memo));
    assert!(!enc_stderr.contains(secret_memo));
    assert!(!enc_stdout.contains(raw_mk.trim()));
    let enc_json: serde_json::Value = serde_json::from_str(&enc_stdout).unwrap();
    assert_eq!(enc_json["schema_version"], 8);
    assert_eq!(enc_json["encrypted_memos"], 1);
    assert_eq!(enc_json["wal_checkpoint_truncated"], true);

    let db_bytes = fs::read(&db_path).unwrap();
    assert!(
        !db_bytes
            .windows(secret_memo.len())
            .any(|w| w == secret_memo.as_bytes()),
        "encrypted DB file must not contain plaintext memo bytes"
    );

    // 4. Redacted export works without --memo-key.
    let out_red = dir.path().join("out_red");
    let exp_red = Command::new(BIN)
        .args([
            "export-report",
            "--db",
            db_path.to_str().unwrap(),
            "--key-file",
            signing_key.to_str().unwrap(),
            "--out-dir",
            out_red.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(exp_red.status.code(), Some(0));
    assert!(
        !fs::read_to_string(out_red.join("audit_report.json"))
            .unwrap()
            .contains(secret_memo)
    );

    // 5. --include-memos without key fails closed with no output dir and no memo leak.
    let out_no_key = dir.path().join("out_no_key");
    let exp_no_key = Command::new(BIN)
        .args([
            "export-report",
            "--db",
            db_path.to_str().unwrap(),
            "--key-file",
            signing_key.to_str().unwrap(),
            "--out-dir",
            out_no_key.to_str().unwrap(),
            "--include-memos",
        ])
        .output()
        .unwrap();
    assert_eq!(exp_no_key.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&exp_no_key.stderr).contains(secret_memo));
    assert!(!out_no_key.exists());

    // 6. --include-memos with wrong key fails closed with no output dir and no memo leak.
    let out_wrong = dir.path().join("out_wrong");
    let exp_wrong = Command::new(BIN)
        .args([
            "export-report",
            "--db",
            db_path.to_str().unwrap(),
            "--key-file",
            signing_key.to_str().unwrap(),
            "--out-dir",
            out_wrong.to_str().unwrap(),
            "--include-memos",
            "--memo-key",
            wrong_memo_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(exp_wrong.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&exp_wrong.stderr).contains(secret_memo));
    assert!(!out_wrong.exists());

    // 7. --include-memos with right key succeeds, reproduces memo, and verifies VALID.
    let out_inc = dir.path().join("out_inc");
    let exp_inc = Command::new(BIN)
        .args([
            "export-report",
            "--db",
            db_path.to_str().unwrap(),
            "--key-file",
            signing_key.to_str().unwrap(),
            "--out-dir",
            out_inc.to_str().unwrap(),
            "--include-memos",
            "--memo-key",
            memo_key.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        exp_inc.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&exp_inc.stderr)
    );
    let rep_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(out_inc.join("audit_report.json")).unwrap())
            .unwrap();
    assert_eq!(rep_json["metadata"]["report_schema_version"], "1.2.0");
    assert_eq!(rep_json["payments"][0]["memo"], secret_memo);

    let verify = Command::new(BIN)
        .args([
            "verify-report",
            "--report",
            out_inc.join("audit_report.json").to_str().unwrap(),
            "--expected-pubkey",
            &pub_hex,
        ])
        .output()
        .unwrap();
    assert_eq!(verify.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&verify.stdout).trim(), "VALID");
}

#[test]
fn issue13_cli_scan_endpoint_path_token_never_leaks_to_stdout_or_stderr() {
    let dir = TempDirGuard::new("issue13_cli_ep_redact");
    let dummy_uivk = dir.path().join("dummy.uivk");
    fs::write(&dummy_uivk, "placeholder").unwrap();
    let mainnet_uivk = dir.path().join("mainnet.uivk");
    fs::write(
        &mainnet_uivk,
        "uivk1djetqg3fws7y7qu5tekynvcdhz69gsyq07ewvppmzxdqhpfzdgmx8urnkqzv7ylz78ez43ux266pqjhecd59fzhn7wpe6zarnzh804hjtkyad25ryqla5pnc8p5wdl3phj9fczhz64zprun3ux7y9jc08567xryumuz59rjmg4uuflpjqwnq0j0tzce0x74t4tv3gfjq7nczkawxy6y7hse733ae3vw7qfjd0ss0pytvezxp42p6rrpzeh6t2zrz7zpjk0xhngcm6gwdppxs58jkx56gsfflugehf5vjlmu7vj3393gj6u37wenavtqyhdvcdeaj86s6jczl4zq",
    )
    .unwrap();
    let db_path = dir.path().join("scan.db");
    let primary_token = "SECRET_CLI_PRIMARY_PATH_TOKEN";
    let verify_token = "SECRET_CLI_VERIFY_PATH_TOKEN";

    // 1. Remote plaintext http rejection on verify endpoint leaks no token.
    let out1 = Command::new(BIN)
        .args([
            "scan",
            "--uivk-file",
            dummy_uivk.to_str().unwrap(),
            "--network",
            "mainnet",
            "--start-height",
            "2720000",
            "--endpoint",
            &format!("https://primary.example:9067/{primary_token}"),
            "--verify-endpoint",
            &format!("http://198.51.100.2:9067/{verify_token}"),
            "--db",
            db_path.to_str().unwrap(),
        ])
        .output()
        .expect("run remote plaintext verify rejection");
    assert_eq!(out1.status.code(), Some(1));
    for stream in [&out1.stdout, &out1.stderr] {
        let s = String::from_utf8_lossy(stream);
        assert!(
            !s.contains(primary_token),
            "output leaked primary token: {s}"
        );
        assert!(!s.contains(verify_token), "output leaked verify token: {s}");
    }

    // 2. Same-as-primary verify rejection leaks no token.
    let out2 = Command::new(BIN)
        .args([
            "scan",
            "--uivk-file",
            dummy_uivk.to_str().unwrap(),
            "--network",
            "regtest",
            "--endpoint",
            &format!("http://127.0.0.1:28137/{primary_token}"),
            "--verify-endpoint",
            &format!("http://127.0.0.1:28137/{primary_token}"),
            "--db",
            db_path.to_str().unwrap(),
        ])
        .output()
        .expect("run same-as-primary rejection");
    assert_eq!(out2.status.code(), Some(1));
    for stream in [&out2.stdout, &out2.stderr] {
        let s = String::from_utf8_lossy(stream);
        assert!(
            !s.contains(primary_token),
            "output leaked primary token: {s}"
        );
    }

    // 3. Query-token validation failure leaks no token.
    let out3 = Command::new(BIN)
        .args([
            "scan",
            "--uivk-file",
            dummy_uivk.to_str().unwrap(),
            "--network",
            "mainnet",
            "--start-height",
            "2720000",
            "--endpoint",
            &format!("https://primary.example:9067/path?token={primary_token}"),
            "--verify-endpoint",
            &format!("https://verify.example:9067/path?token={verify_token}"),
            "--db",
            db_path.to_str().unwrap(),
        ])
        .output()
        .expect("run query-token rejection");
    assert_eq!(out3.status.code(), Some(1));
    for stream in [&out3.stdout, &out3.stderr] {
        let s = String::from_utf8_lossy(stream);
        assert!(
            !s.contains(primary_token),
            "output leaked primary token: {s}"
        );
        assert!(!s.contains(verify_token), "output leaked verify token: {s}");
    }

    // 4. Closed local port connect failure with valid UIVK leaks no path token.
    let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind dead port");
    let dead_addr = dead_listener.local_addr().expect("local addr");
    drop(dead_listener);
    let out4 = Command::new(BIN)
        .args([
            "scan",
            "--uivk-file",
            mainnet_uivk.to_str().unwrap(),
            "--network",
            "mainnet",
            "--start-height",
            "1",
            "--endpoint",
            &format!("http://{dead_addr}/{primary_token}"),
            "--db",
            db_path.to_str().unwrap(),
        ])
        .output()
        .expect("run closed-port connect failure");
    assert_eq!(out4.status.code(), Some(1));
    for stream in [&out4.stdout, &out4.stderr] {
        let s = String::from_utf8_lossy(stream);
        assert!(
            !s.contains(primary_token),
            "output leaked primary token: {s}"
        );
    }
    assert!(!db_path.exists());
}
