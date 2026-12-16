mod keys;
mod network;
mod report;
mod scanner;
mod store;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::keys::{decode_uivk_file, inspect_uivk_file};
use crate::network::CliNetwork;
use crate::report::{export_reports, verify_report_file};
use crate::scanner::{DEFAULT_TRANSPARENT_GAP_LIMIT, scan_output_to_json, scan_zaino};
use crate::store::AuditStore;

/// ZecAudit - Local-first verifiable donation accounting and selective disclosure CLI for Zcash.
#[derive(Debug, Parser)]
#[command(name = "zecaudit", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Inspect a Unified Incoming Viewing Key (UIVK) file locally without printing key material.
    InspectKey {
        /// Path to the file containing the Bech32m-encoded UIVK.
        #[arg(long)]
        uivk_file: PathBuf,

        /// Expected Zcash network for the UIVK.
        #[arg(long, value_enum)]
        network: CliNetwork,
    },

    /// Scan blocks via Zaino gRPC locally using a UIVK across Transparent, Sapling, Orchard, and Ironwood.
    Scan {
        /// Path to the file containing the Bech32m-encoded UIVK.
        #[arg(long)]
        uivk_file: PathBuf,

        /// Expected Zcash network for the UIVK.
        #[arg(long, value_enum)]
        network: CliNetwork,

        /// Zaino lightwalletd gRPC endpoint (e.g. http://127.0.0.1:28137).
        #[arg(long)]
        endpoint: String,

        /// First block height to scan (inclusive).
        #[arg(long, default_value_t = 1)]
        start_height: u64,

        /// Number of transparent p2pkh receiving indices to derive (minimum 20).
        #[arg(long, default_value_t = DEFAULT_TRANSPARENT_GAP_LIMIT)]
        gap_limit: u32,

        /// Path to the local SQLite database for persisting scan runs and donations.
        #[arg(long, default_value = "zecaudit.db")]
        db: PathBuf,
    },

    /// Export Ed25519-signed English JSON, CSV, and PDF audit reports from local SQLite storage.
    ExportReport {
        /// Path to the local SQLite database produced by 'zecaudit scan'.
        #[arg(long, default_value = "zecaudit.db")]
        db: PathBuf,

        /// Path to the Ed25519 signing key file (auto-generated with chmod 600 if missing).
        #[arg(long, default_value = ".secrets/signing.key")]
        key_file: PathBuf,

        /// Output directory where audit_report.json, audit_report.csv, and audit_report.pdf will be written.
        #[arg(long, default_value = "./reports_out")]
        out_dir: PathBuf,
    },

    /// Verify the SHA-256 digest, Ed25519 signature, and optional CSV digest of an audit report.
    VerifyReport {
        /// Path to the signed audit_report.json file.
        #[arg(long)]
        report: PathBuf,

        /// Optional explicit path to audit_report.csv (defaults to sibling audit_report.csv if present).
        #[arg(long)]
        csv: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::InspectKey { uivk_file, network } => match inspect_uivk_file(&uivk_file, network)
        {
            Ok(json) => {
                println!("{json}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Scan {
            uivk_file,
            network,
            endpoint,
            start_height,
            gap_limit,
            db,
        } => {
            let uivk = match decode_uivk_file(&uivk_file, network) {
                Ok(key) => key,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };

            let mut output =
                match scan_zaino(&uivk, network, &endpoint, start_height, gap_limit).await {
                    Ok(out) => out,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::FAILURE;
                    }
                };

            let mut audit_store = match AuditStore::open(&db) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };

            let persist_counts = match audit_store.record_scan_run(
                output.network,
                &output.endpoint,
                output.start_height,
                output.end_height,
                output.transparent_gap_limit,
                &output.payments,
            ) {
                Ok(counts) => counts,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };

            output.db_path = db.display().to_string();
            output.summary.newly_inserted = persist_counts.newly_inserted;
            output.summary.already_recorded = persist_counts.already_recorded;

            match scan_output_to_json(&output) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::ExportReport {
            db,
            key_file,
            out_dir,
        } => match export_reports(&db, &key_file, &out_dir) {
            Ok(result) => match serde_json::to_string_pretty(&result) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(_) => {
                    eprintln!("error: failed to serialize export result");
                    ExitCode::FAILURE
                }
            },
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::VerifyReport { report, csv } => match verify_report_file(&report, csv.as_deref())
        {
            Ok(()) => {
                println!("VALID");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("INVALID: {err}");
                ExitCode::FAILURE
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use zcash_keys::keys::UnifiedIncomingViewingKey;

    use crate::keys::{derive_transparent_addresses, inspect_uivk_to_json};
    use crate::network::CliNetwork;
    use crate::report::{
        ReportError, export_reports, format_unix_utc, sanitize_csv_cell, verify_report_file,
        verify_report_json,
    };
    use crate::scanner::{
        DetectedPayment, DetectedPool, ScanOutput, format_zat_as_zec, scan_output_to_json,
        summarize_payments,
    };
    use crate::store::{AuditStore, PersistCounts};

    /// Public ZIP-316 / zcash_address documentation example UIVK (not a real wallet secret).
    const EXAMPLE_MAINNET_UIVK: &str = "uivk1djetqg3fws7y7qu5tekynvcdhz69gsyq07ewvppmzxdqhpfzdgmx8urnkqzv7ylz78ez43ux266pqjhecd59fzhn7wpe6zarnzh804hjtkyad25ryqla5pnc8p5wdl3phj9fczhz64zprun3ux7y9jc08567xryumuz59rjmg4uuflpjqwnq0j0tzce0x74t4tv3gfjq7nczkawxy6y7hse733ae3vw7qfjd0ss0pytvezxp42p6rrpzeh6t2zrz7zpjk0xhngcm6gwdppxs58jkx56gsfflugehf5vjlmu7vj3393gj6u37wenavtqyhdvcdeaj86s6jczl4zq";

    fn sample_payments() -> Vec<DetectedPayment> {
        vec![
            DetectedPayment {
                network: "regtest",
                txid: "aa".repeat(32),
                pool: DetectedPool::Transparent,
                output_index: 0,
                amount_zat: 25_000_000,
                block_height: 110,
                detected: true,
                sender_identified: false,
                classification: "Insufficient information / Unverifiable",
                limitations: "Transparent output funded from a shielded pool.",
            },
            DetectedPayment {
                network: "regtest",
                txid: "bb".repeat(32),
                pool: DetectedPool::Sapling,
                output_index: 1,
                amount_zat: 75_000_000,
                block_height: 108,
                detected: true,
                sender_identified: false,
                classification: "Insufficient information / Unverifiable",
                limitations: "Sapling shielded transaction.",
            },
            DetectedPayment {
                network: "regtest",
                txid: "cc".repeat(32),
                pool: DetectedPool::Ironwood,
                output_index: 1,
                amount_zat: 150_000_000,
                block_height: 108,
                detected: true,
                sender_identified: false,
                classification: "Insufficient information / Unverifiable",
                limitations: "Ironwood (NU6.3) shielded transaction.",
            },
        ]
    }

    fn temp_test_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "zecaudit_test_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn inspect_key_output_never_contains_raw_key() {
        let decoded = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("public example UIVK should decode cleanly");
        let regtest_uivk = decoded.encode(&CliNetwork::Regtest);

        let json = inspect_uivk_to_json(&regtest_uivk, CliNetwork::Regtest)
            .expect("inspect_uivk_to_json should succeed for valid regtest UIVK");

        assert!(
            !json.contains(&regtest_uivk),
            "output must not contain the raw UIVK"
        );
        assert!(
            !json.contains(&regtest_uivk[..15]),
            "output must not contain even the UIVK prefix"
        );
        assert!(
            !json.contains("uivkregtest1"),
            "output must not contain any UIVK HRP"
        );

        let parsed: serde_json::Value =
            serde_json::from_str(&json).expect("output must be valid JSON");
        assert_eq!(parsed["network"], "regtest");
        assert!(parsed["pools"]["transparent"].is_boolean());
        assert!(parsed["pools"]["sapling"].is_boolean());
        assert!(parsed["pools"]["orchard_or_ironwood"].is_boolean());

        // Also ensure sanitized error messages do not leak raw key material on mismatch.
        let err = inspect_uivk_to_json(&regtest_uivk, CliNetwork::Mainnet)
            .expect_err("network mismatch should return an error");
        let err_text = err.to_string();
        assert!(!err_text.contains(&regtest_uivk));
        assert!(!err_text.contains(&regtest_uivk[..15]));
    }

    #[test]
    fn transparent_gap_limit_derives_expected_count_and_formats_zec() {
        let decoded = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("public example UIVK should decode cleanly");
        let addrs = derive_transparent_addresses(&decoded, CliNetwork::Regtest, 20)
            .expect("derivation should succeed");
        if decoded.has_transparent() {
            assert_eq!(addrs.len(), 20);
            assert!(addrs.iter().all(|a| a.encoded.starts_with("tm")));
        }
        assert_eq!(format_zat_as_zec(25_000_000), "0.25000000");
        assert_eq!(format_zat_as_zec(75_000_000), "0.75000000");
        assert_eq!(format_zat_as_zec(150_000_000), "1.50000000");
        assert_eq!(format_zat_as_zec(250_000_000), "2.50000000");
        assert_eq!(format_unix_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_utc(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn scan_summary_and_json_schema_match_contract() {
        let payments = sample_payments();
        let mut summary = summarize_payments(&payments);
        summary.newly_inserted = 3;
        summary.already_recorded = 0;

        let output = ScanOutput {
            network: "regtest",
            endpoint: "http://127.0.0.1:28137".to_string(),
            db_path: "zecaudit.db".to_string(),
            start_height: 1,
            end_height: 110,
            transparent_gap_limit: 20,
            payments,
            summary,
        };

        let json = scan_output_to_json(&output).expect("serialize scan output");
        assert!(!json.contains("uivk"));
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert_eq!(parsed["summary"]["transparent"]["total_zat"], 25_000_000);
        assert_eq!(parsed["summary"]["sapling"]["total_zat"], 75_000_000);
        assert_eq!(parsed["summary"]["orchard"]["total_zat"], 0);
        assert_eq!(parsed["summary"]["ironwood"]["total_zat"], 150_000_000);
        assert_eq!(parsed["summary"]["total"]["total_zat"], 250_000_000);
        assert_eq!(parsed["summary"]["total"]["total_zec"], "2.50000000");
        assert_eq!(parsed["summary"]["newly_inserted"], 3);
        assert_eq!(parsed["summary"]["already_recorded"], 0);
    }

    #[test]
    fn rescan_is_idempotent_and_prevents_duplicate_donations() {
        let mut store = AuditStore::open_in_memory().expect("open in-memory SQLite store");
        let payments = sample_payments();

        // First scan inserts all 3 payments.
        let run1 = store
            .record_scan_run("regtest", "http://127.0.0.1:28137", 1, 110, 20, &payments)
            .expect("first scan run should succeed");
        assert_eq!(
            run1,
            PersistCounts {
                newly_inserted: 3,
                already_recorded: 0,
            }
        );
        assert_eq!(store.donation_count().unwrap(), 3);
        assert_eq!(store.scan_run_count().unwrap(), 1);

        // Second scan over the same blocks inserts 0 duplicates and counts 3 already_recorded.
        let run2 = store
            .record_scan_run("regtest", "http://127.0.0.1:28137", 1, 110, 20, &payments)
            .expect("second scan run should succeed without duplicate errors");
        assert_eq!(
            run2,
            PersistCounts {
                newly_inserted: 0,
                already_recorded: 3,
            }
        );
        assert_eq!(store.donation_count().unwrap(), 3);
        assert_eq!(store.scan_run_count().unwrap(), 2);

        // Third scan with an additional output_index in an existing tx inserts only the 1 new row.
        let mut extended = payments;
        extended.push(DetectedPayment {
            network: "regtest",
            txid: "cc".repeat(32),
            pool: DetectedPool::Ironwood,
            output_index: 2,
            amount_zat: 50_000_000,
            block_height: 111,
            detected: true,
            sender_identified: false,
            classification: "Insufficient information / Unverifiable",
            limitations: "Ironwood (NU6.3) shielded transaction.",
        });
        let run3 = store
            .record_scan_run("regtest", "http://127.0.0.1:28137", 1, 111, 20, &extended)
            .expect("third scan run should insert only new payment");
        assert_eq!(
            run3,
            PersistCounts {
                newly_inserted: 1,
                already_recorded: 3,
            }
        );
        assert_eq!(store.donation_count().unwrap(), 4);
        assert_eq!(store.scan_run_count().unwrap(), 3);
    }

    #[test]
    fn export_and_verify_ed25519_report_and_detect_tampering() {
        let dir = temp_test_dir("report_verify");
        let db_path = dir.join("test.db");
        let key_path = dir.join(".secrets").join("signing.key");
        let out_dir = dir.join("reports_out");

        let mut store = AuditStore::open(&db_path).expect("open temp db");
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                20,
                &sample_payments(),
            )
            .expect("record sample scan run");
        drop(store);

        // Export generates Ed25519 key with 0600 permissions, signed JSON, and pure-Rust PDF.
        let export1 = export_reports(&db_path, &key_path, &out_dir).expect("export reports");
        assert!(export1.signing_key_generated);
        assert_eq!(export1.algorithm, "Ed25519");
        assert_eq!(export1.payments_count, 3);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path)
                .expect("key metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "signing key file must have 0600 permissions");
        }

        // Second export reuses the existing key and yields the exact same public key.
        let export2 = export_reports(&db_path, &key_path, &out_dir).expect("re-export reports");
        assert!(!export2.signing_key_generated);
        assert_eq!(export2.public_key_hex, export1.public_key_hex);

        let json_path = out_dir.join("audit_report.json");
        let csv_path = out_dir.join("audit_report.csv");
        let pdf_path = out_dir.join("audit_report.pdf");

        // Verify unmodified signed JSON report and sibling CSV succeed.
        verify_report_file(&json_path, None)
            .expect("unmodified report and sibling CSV must verify as VALID");
        verify_report_file(&json_path, Some(&csv_path))
            .expect("explicit --csv verification must succeed");

        // Check PDF header/trailer and verify private signing key never appears in JSON, CSV, or PDF.
        let priv_key_hex = fs::read_to_string(&key_path)
            .expect("read key")
            .trim()
            .to_string();
        let json_text = fs::read_to_string(&json_path).expect("read json");
        let csv_text = fs::read_to_string(&csv_path).expect("read csv");
        let pdf_bytes = fs::read(&pdf_path).expect("read pdf");
        assert!(pdf_bytes.starts_with(b"%PDF-1."));
        assert!(pdf_bytes.ends_with(b"%%EOF\n") || pdf_bytes.ends_with(b"%%EOF"));
        assert!(!json_text.contains(&priv_key_hex));
        assert!(!csv_text.contains(&priv_key_hex));
        assert!(!String::from_utf8_lossy(&pdf_bytes).contains(&priv_key_hex));
        assert!(
            json_text.is_ascii(),
            "generated JSON audit report must contain strictly English ASCII text"
        );
        assert!(
            csv_text.is_ascii(),
            "generated CSV audit report must contain strictly English ASCII text"
        );

        // Verify deterministic CSV columns, ordering (block_height ASC, txid ASC, pool ASC, output_index ASC), and decimal amounts.
        let mut rdr = csv::Reader::from_reader(csv_text.as_bytes());
        let headers: Vec<String> = rdr
            .headers()
            .expect("csv headers")
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            headers,
            vec![
                "network",
                "block_height",
                "txid",
                "pool",
                "output_index",
                "amount_zat",
                "amount_zec",
                "detected",
                "sender_identified",
                "classification",
                "limitations",
            ]
        );
        let rows: Vec<csv::StringRecord> = rdr
            .records()
            .map(|r| r.expect("valid csv record"))
            .collect();
        assert_eq!(rows.len(), 3);
        // Row 0: block 108, txid bb.. (sapling, 0.75000000 ZEC)
        assert_eq!(&rows[0][0], "regtest");
        assert_eq!(&rows[0][1], "108");
        assert_eq!(&rows[0][2], &"bb".repeat(32));
        assert_eq!(&rows[0][3], "sapling");
        assert_eq!(&rows[0][4], "1");
        assert_eq!(&rows[0][5], "75000000");
        assert_eq!(&rows[0][6], "0.75000000");
        assert_eq!(&rows[0][7], "true");
        assert_eq!(&rows[0][8], "false");
        // Row 1: block 108, txid cc.. (ironwood, 1.50000000 ZEC)
        assert_eq!(&rows[1][1], "108");
        assert_eq!(&rows[1][3], "ironwood");
        assert_eq!(&rows[1][5], "150000000");
        assert_eq!(&rows[1][6], "1.50000000");
        // Row 2: block 110, txid aa.. (transparent, 0.25000000 ZEC)
        assert_eq!(&rows[2][1], "110");
        assert_eq!(&rows[2][3], "transparent");
        assert_eq!(&rows[2][5], "25000000");
        assert_eq!(&rows[2][6], "0.25000000");

        // Tamper 1: alter a single digit of amount_zat -> must fail with HashMismatch.
        let tampered_amount = json_text.replacen("25000000", "25000001", 1);
        assert!(matches!(
            verify_report_json(&tampered_amount),
            Err(ReportError::HashMismatch)
        ));

        // Tamper 2: alter a single character in methodology text -> must fail with HashMismatch.
        let tampered_text =
            json_text.replacen("Insufficient information", "Sufficient information", 1);
        assert!(matches!(
            verify_report_json(&tampered_text),
            Err(ReportError::HashMismatch)
        ));

        // Tamper 3: alter signature hex -> must fail with SignatureVerificationFailed.
        let mut parsed: serde_json::Value = serde_json::from_str(&json_text).expect("parse json");
        let orig_sig = parsed["signature"]["signature_hex"]
            .as_str()
            .expect("sig")
            .to_string();
        let flipped_first = if orig_sig.starts_with('0') { '1' } else { '0' };
        let bad_sig = format!("{flipped_first}{}", &orig_sig[1..]);
        parsed["signature"]["signature_hex"] = serde_json::Value::String(bad_sig);
        let tampered_sig_json = serde_json::to_string_pretty(&parsed).expect("reserialize");
        assert!(matches!(
            verify_report_json(&tampered_sig_json),
            Err(ReportError::SignatureVerificationFailed)
        ));

        // Tamper 4: inject an unknown top-level field -> must fail strict deserialization.
        let mut injected: serde_json::Value = serde_json::from_str(&json_text).expect("parse json");
        injected["extra_untrusted_field"] = serde_json::Value::String("tampered".to_string());
        let injected_json = serde_json::to_string_pretty(&injected).expect("reserialize");
        assert!(matches!(
            verify_report_json(&injected_json),
            Err(ReportError::InvalidReportJson(_))
        ));

        // Tamper 5: modify any single cell in audit_report.csv -> must fail CsvHashMismatch.
        let tampered_csv_path = out_dir.join("tampered.csv");
        let tampered_csv = csv_text.replacen("0.25000000", "0.25000001", 1);
        fs::write(&tampered_csv_path, &tampered_csv).expect("write tampered csv");
        assert!(matches!(
            verify_report_file(&json_path, Some(&tampered_csv_path)),
            Err(ReportError::CsvHashMismatch)
        ));
        // Overwriting sibling audit_report.csv must also be caught automatically without --csv.
        fs::write(&csv_path, &tampered_csv).expect("overwrite sibling csv");
        assert!(matches!(
            verify_report_file(&json_path, None),
            Err(ReportError::CsvHashMismatch)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn csv_formula_injection_cells_are_neutralized() {
        assert_eq!(sanitize_csv_cell("=SUM(A1:A5)"), "'=SUM(A1:A5)");
        assert_eq!(
            sanitize_csv_cell("+cmd|' /C calc'!A0"),
            "'+cmd|' /C calc'!A0"
        );
        assert_eq!(sanitize_csv_cell("-2+3"), "'-2+3");
        assert_eq!(sanitize_csv_cell("@SUM(1+1)"), "'@SUM(1+1)");
        assert_eq!(sanitize_csv_cell("  =1+1"), "'  =1+1");
        assert_eq!(sanitize_csv_cell("\t=1+1"), "'\t=1+1");
        assert_eq!(
            sanitize_csv_cell("Insufficient information / Unverifiable"),
            "Insufficient information / Unverifiable"
        );
    }
}
