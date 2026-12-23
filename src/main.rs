mod keys;
mod memo_crypto;
mod network;
#[cfg(test)]
mod nu7_nu8_vectors;
mod report;
mod scanner;
mod store;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::keys::{MAX_GAP_LIMIT, decode_uivk_file, inspect_uivk_file};
use crate::network::{CliNetwork, NetworkParams, RegtestActivationHeights};
use crate::report::{
    DEFAULT_MIN_CONFIRMATIONS, EXIT_CODE_VALID, EXIT_CODE_VALID_UNPINNED,
    EXIT_CODE_VALID_UNPINNED_WITH_SCAN_WARNINGS, EXIT_CODE_VALID_WITH_SCAN_WARNINGS,
    VerificationResult, VerifyOptions, VerifyVerdict, export_public_key,
    export_reports_with_options, init_memo_key, init_signing_key, load_memo_key_with_warnings,
    validate_min_confirmations, verify_report_file,
};
use crate::scanner::{
    DEFAULT_REORG_WINDOW, DEFAULT_SCAN_CHUNK_SIZE, DEFAULT_TRANSPARENT_GAP_LIMIT,
    GRPC_BLOCK_CHUNK_STREAM_TIMEOUT_SECS, GRPC_TADDR_SCAN_TOTAL_TIMEOUT_SECS,
    GRPC_TADDR_STREAM_TIMEOUT_SECS, ScanDeadlines, ScanError, ScanRuntimeOptions,
    compute_independent_verification_heights, connect_and_validate_verify_endpoint,
    connect_and_validate_zaino_with_params, cross_check_anchored_block_hashes,
    preflight_verify_endpoint, resolve_start_height, scan_output_to_json, scan_zaino_with_options,
    validate_chunk_size, validate_gap_limit, validate_reorg_window,
};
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

        /// Zaino / Lightwalletd gRPC endpoint (use https:// with TLS for remote testnet/mainnet, or http:// for local nodes).
        #[arg(long)]
        endpoint: String,

        /// Optional independent second Zaino / Lightwalletd gRPC endpoint used only to cross-check block hashes at anchored heights; only block heights are sent to it (never the UIVK, addresses, or txids), and any disagreement or verification failure aborts the scan fail-closed.
        #[arg(long, value_name = "URL")]
        verify_endpoint: Option<String>,

        /// First block height to scan (inclusive). Required on testnet/mainnet unless --full-history is passed; defaults to 1 on regtest. Must be >= 1.
        #[arg(long, conflicts_with = "full_history")]
        start_height: Option<u64>,

        /// Explicitly opt in to scanning from block 1 on testnet/mainnet instead of supplying a wallet birthday height with --start-height.
        #[arg(long, default_value_t = false, conflicts_with = "start_height")]
        full_history: bool,

        /// Custom Sapling activation height for --network regtest (default: 1).
        #[arg(long)]
        regtest_sapling_activation_height: Option<u32>,

        /// Custom Canopy (ZIP-212) activation height for --network regtest (default: 1).
        #[arg(long)]
        regtest_canopy_activation_height: Option<u32>,

        /// Custom NU5 activation height for --network regtest (default: 2).
        #[arg(long)]
        regtest_nu5_activation_height: Option<u32>,

        /// Custom NU6.3 (Ironwood) activation height for --network regtest (default: 2).
        #[arg(long)]
        regtest_nu6_3_activation_height: Option<u32>,

        /// Number of transparent p2pkh receiving indices per dynamic gap-limit batch (20..=10000).
        #[arg(
            long,
            default_value_t = DEFAULT_TRANSPARENT_GAP_LIMIT,
            value_parser = clap::value_parser!(u32).range(i64::from(DEFAULT_TRANSPARENT_GAP_LIMIT)..=i64::from(MAX_GAP_LIMIT))
        )]
        gap_limit: u32,

        /// Number of blocks to roll back and rescan if a chain reorg is detected at the last checkpoint.
        #[arg(long, default_value_t = DEFAULT_REORG_WINDOW)]
        reorg_window: u64,

        /// Number of blocks per chunked scan batch committed atomically to SQLite.
        #[arg(long, default_value_t = DEFAULT_SCAN_CHUNK_SIZE)]
        chunk_size: u64,

        /// Fetch full detected shielded transactions via Zaino GetTransaction and decrypt memos locally.
        #[arg(long, default_value_t = false)]
        fetch_memos: bool,

        /// Optional path to a 32-byte hex memo key file (created by 'init-memo-key') for encrypting stored memos at rest with XChaCha20-Poly1305.
        #[arg(long)]
        memo_key: Option<PathBuf>,

        /// Allow scanning with a height gap after the previous scan's end_height (rejected by default).
        #[arg(long, default_value_t = false)]
        allow_gap: bool,

        /// Explicitly allow connecting over unencrypted http:// to a remote mainnet/testnet endpoint (rejected by default).
        #[arg(long, default_value_t = false)]
        allow_insecure_remote: bool,

        /// Explicitly allow CompactBlock streams that omit prev_hash fields (rejected by default; weakens chain-continuity proof).
        #[arg(long, default_value_t = false)]
        allow_missing_prev_hash: bool,

        /// Explicitly allow Mainnet/Testnet Sapling activation height mismatches reported by GetLightdInfo (rejected by default; emits a loud stderr warning and is recorded in SQLite and signed schema 1.2.0 audit reports).
        #[arg(long, default_value_t = false)]
        allow_sapling_activation_mismatch: bool,

        /// Total wall-clock deadline in seconds for each compact-block chunk stream (checked between messages; one huge decode is bounded by the decoding size limit, and large --chunk-size values may require raising this).
        #[arg(long, default_value_t = GRPC_BLOCK_CHUNK_STREAM_TIMEOUT_SECS)]
        compact_stream_timeout_secs: u64,

        /// Total wall-clock deadline in seconds for each per-address transparent transaction stream (checked between messages; one huge decode is bounded by the decoding size limit).
        #[arg(long, default_value_t = GRPC_TADDR_STREAM_TIMEOUT_SECS)]
        taddr_stream_timeout_secs: u64,

        /// Aggregate wall-clock deadline in seconds across the entire transparent scan phase (checked between messages; one huge decode is bounded by the decoding size limit).
        #[arg(long, default_value_t = GRPC_TADDR_SCAN_TOTAL_TIMEOUT_SECS)]
        taddr_total_timeout_secs: u64,

        /// Path to the local SQLite database for persisting scan runs and donations.
        #[arg(long, default_value = "zecaudit.db")]
        db: PathBuf,
    },

    /// Generate a new Ed25519 signing keypair explicitly with restrictive permissions on Unix (0600 key, 0700 new parent dirs; Windows inherits ACLs). Requires filesystem hard-link support and fails if key already exists.
    InitSigningKey {
        /// Path where the new Ed25519 signing key file will be created.
        #[arg(long, default_value = ".secrets/signing.key")]
        key_file: PathBuf,
    },

    /// Generate a new 32-byte XChaCha20-Poly1305 memo encryption key file explicitly with restrictive permissions on Unix (0600 key, 0700 new parent dirs; Windows inherits ACLs). Requires filesystem hard-link support and fails if key already exists.
    InitMemoKey {
        /// Path where the new memo encryption key file will be created.
        #[arg(long, default_value = ".secrets/memo.key")]
        memo_key: PathBuf,
    },

    /// Encrypt all existing plaintext memos in local SQLite storage in place inside one transaction and checkpoint the WAL.
    EncryptMemos {
        /// Path to the local SQLite database produced by 'zecaudit scan'.
        #[arg(long, default_value = "zecaudit.db")]
        db: PathBuf,

        /// Path to the existing 32-byte hex memo encryption key file created by 'init-memo-key'.
        #[arg(long)]
        memo_key: PathBuf,
    },

    /// Export Ed25519-signed English JSON, CSV, and PDF audit reports from local SQLite storage.
    ExportReport {
        /// Path to the local SQLite database produced by 'zecaudit scan'.
        #[arg(long, default_value = "zecaudit.db")]
        db: PathBuf,

        /// Path to the existing Ed25519 signing key file (use 'init-signing-key' or '--generate-signing-key' to create one).
        #[arg(long, default_value = ".secrets/signing.key")]
        key_file: PathBuf,

        /// Explicitly generate a new Ed25519 signing key file if --key-file does not exist (refused by default).
        #[arg(long, default_value_t = false)]
        generate_signing_key: bool,

        /// Dedicated output directory where audit_report.json, audit_report.csv, and audit_report.pdf will be published (no non-bundle files allowed).
        #[arg(long, default_value = "./reports_out")]
        out_dir: PathBuf,

        /// Explicitly disclose decrypted memo text in exported JSON, CSV, and PDF reports (redacted by default).
        #[arg(long, default_value_t = false)]
        include_memos: bool,

        /// Optional path to a 32-byte hex memo encryption key file (required when disclosing encrypted memos via --include-memos; validated if supplied on redacted exports).
        #[arg(long)]
        memo_key: Option<PathBuf>,

        /// Optional issuing organization or campaign name embedded in signed report metadata and PDF header.
        #[arg(long, value_name = "NAME")]
        issuer: Option<String>,

        /// Minimum block confirmations required to include a donation in the exported report (default: 1).
        #[arg(long, default_value_t = DEFAULT_MIN_CONFIRMATIONS)]
        min_confirmations: u64,

        /// Optional Zcash network filter (required if the database contains scan runs for multiple networks).
        #[arg(long, value_enum)]
        network: Option<CliNetwork>,

        /// Explicitly allow SQLite immutable=1 read-only fallback on static read-only filesystems (refused by default; never used on locked DBs or when uncheckpointed -wal or hot -journal sidecars exist).
        #[arg(long, default_value_t = false)]
        allow_immutable_db: bool,
    },

    /// Export the Ed25519 public key (hex) from a local signing key file for independent out-of-band distribution.
    ExportPubkey {
        /// Path to the existing Ed25519 signing key file.
        #[arg(long, default_value = ".secrets/signing.key")]
        key_file: PathBuf,

        /// Output path where the hex-encoded public key will be written.
        #[arg(long)]
        out: PathBuf,
    },

    /// Verify the SHA-256 digests, Ed25519 signature, CSV integrity, and optional PDF bundle integrity of an audit report.
    VerifyReport {
        /// Path to the signed audit_report.json file.
        #[arg(long)]
        report: PathBuf,

        /// Optional explicit path to audit_report.csv (required by default as sibling audit_report.csv unless --json-only is set).
        #[arg(long, conflicts_with = "json_only")]
        csv: Option<PathBuf>,

        /// Optional explicit path to audit_report.pdf (for schema 1.1.0/1.2.0 bundles; sibling audit_report.pdf is also verified automatically whenever present unless --json-only is set).
        #[arg(long, conflicts_with = "json_only")]
        pdf: Option<PathBuf>,

        /// Skip companion audit_report.csv and audit_report.pdf verification explicitly (otherwise missing CSV fails verification and present schema 1.1.0/1.2.0 PDF is verified).
        #[arg(long, default_value_t = false, conflicts_with = "csv")]
        json_only: bool,

        /// Expected issuer Ed25519 public key (64-char hex string or path to a file created by 'export-pubkey').
        #[arg(long, value_name = "HEX_OR_FILE")]
        expected_pubkey: Option<String>,
    },
}

fn format_verify_cli_result(result: &VerificationResult) -> (String, u8) {
    match result.verdict {
        VerifyVerdict::ValidPinned => ("VALID".to_string(), EXIT_CODE_VALID),
        VerifyVerdict::ValidUnpinned => (
            format!(
                "VALID_UNPINNED signing_key_fingerprint={}",
                result.signing_key_fingerprint
            ),
            EXIT_CODE_VALID_UNPINNED,
        ),
        VerifyVerdict::ValidPinnedWithScanWarnings => (
            "VALID_WITH_SCAN_WARNINGS".to_string(),
            EXIT_CODE_VALID_WITH_SCAN_WARNINGS,
        ),
        VerifyVerdict::ValidUnpinnedWithScanWarnings => (
            format!(
                "VALID_UNPINNED_WITH_SCAN_WARNINGS signing_key_fingerprint={}",
                result.signing_key_fingerprint
            ),
            EXIT_CODE_VALID_UNPINNED_WITH_SCAN_WARNINGS,
        ),
    }
}

fn execute_verify_report(
    report: &std::path::Path,
    options: VerifyOptions<'_>,
) -> (u8, Option<String>, Vec<String>) {
    match verify_report_file(report, options) {
        Ok(result) => {
            let (verdict_line, exit_code) = format_verify_cli_result(&result);
            let mut stderr_lines = Vec::new();
            if let Some(warning) = result.unpinned_warning() {
                stderr_lines.push(warning);
            }
            if let Some(warning) = result.legacy_warning() {
                stderr_lines.push(warning);
            }
            stderr_lines.extend(result.scan_integrity_warnings);
            stderr_lines.extend(result.pdf_warnings);
            (exit_code, Some(verdict_line), stderr_lines)
        }
        Err(err) => (
            err.verify_exit_code(),
            None,
            vec![format!("INVALID: {err}")],
        ),
    }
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
            verify_endpoint,
            start_height,
            full_history,
            regtest_sapling_activation_height,
            regtest_canopy_activation_height,
            regtest_nu5_activation_height,
            regtest_nu6_3_activation_height,
            gap_limit,
            reorg_window,
            chunk_size,
            fetch_memos,
            memo_key,
            allow_gap,
            allow_insecure_remote,
            allow_missing_prev_hash,
            allow_sapling_activation_mismatch,
            compact_stream_timeout_secs,
            taddr_stream_timeout_secs,
            taddr_total_timeout_secs,
            db,
        } => {
            let resolved_start_height =
                match resolve_start_height(network, start_height, full_history) {
                    Ok(h) => h,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::FAILURE;
                    }
                };
            let any_regtest_override = regtest_sapling_activation_height.is_some()
                || regtest_canopy_activation_height.is_some()
                || regtest_nu5_activation_height.is_some()
                || regtest_nu6_3_activation_height.is_some();
            if any_regtest_override && network != CliNetwork::Regtest {
                eprintln!(
                    "error: --regtest-*-activation-height flags are only valid with --network regtest"
                );
                return ExitCode::FAILURE;
            }
            let default_regtest = RegtestActivationHeights::default();
            let regtest_activations = RegtestActivationHeights {
                sapling: regtest_sapling_activation_height.unwrap_or(default_regtest.sapling),
                canopy: regtest_canopy_activation_height.unwrap_or(default_regtest.canopy),
                nu5: regtest_nu5_activation_height.unwrap_or(default_regtest.nu5),
                nu6_3: regtest_nu6_3_activation_height.unwrap_or(default_regtest.nu6_3),
                nu7: default_regtest.nu7,
                nu8: default_regtest.nu8,
            };
            if let Err(err) = regtest_activations.validate() {
                eprintln!("error: invalid regtest activation height configuration: {err}");
                return ExitCode::FAILURE;
            }
            let deadlines = ScanDeadlines {
                compact_stream_timeout_secs,
                taddr_stream_timeout_secs,
                taddr_total_timeout_secs,
            };
            if let Err(err) = deadlines.validate() {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
            if let Err(err) = validate_gap_limit(gap_limit) {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
            if let Err(err) = validate_chunk_size(chunk_size) {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
            if let Err(err) = validate_reorg_window(reorg_window) {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
            if let Some(verify_url) = verify_endpoint.as_deref()
                && let Err(err) = preflight_verify_endpoint(
                    &endpoint,
                    verify_url,
                    network,
                    allow_insecure_remote,
                    allow_missing_prev_hash,
                )
            {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }

            let loaded_memo_key = match memo_key.as_deref() {
                Some(mk_path) => match load_memo_key_with_warnings(mk_path) {
                    Ok((mk, warnings)) => {
                        for warning in warnings {
                            eprintln!("{warning}");
                        }
                        Some(mk)
                    }
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };

            let uivk = match decode_uivk_file(&uivk_file, network) {
                Ok(key) => key,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };

            let params = NetworkParams::new(network, regtest_activations);
            let (mut client, tip_height, mut initial_grpc_requests, sapling_override) =
                match connect_and_validate_zaino_with_params(
                    &endpoint,
                    params,
                    resolved_start_height,
                    allow_insecure_remote,
                    allow_sapling_activation_mismatch,
                )
                .await
                {
                    Ok(res) => res,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::FAILURE;
                    }
                };

            let mut verify_peer = match verify_endpoint.as_deref() {
                Some(verify_url) => {
                    let peer = match connect_and_validate_verify_endpoint(
                        verify_url,
                        params,
                        allow_insecure_remote,
                    )
                    .await
                    {
                        Ok(p) => p,
                        Err(err) => {
                            eprintln!("error: {err}");
                            return ExitCode::FAILURE;
                        }
                    };
                    if tip_height > peer.verify_tip_height() {
                        let err = ScanError::VerifyEndpointTipBehind {
                            height: tip_height,
                            verify_tip: peer.verify_tip_height(),
                        };
                        eprintln!("error: {err}");
                        return ExitCode::FAILURE;
                    }
                    Some(peer)
                }
                None => None,
            };

            let mut audit_store = match AuditStore::open(&db) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if let Some(mk) = loaded_memo_key {
                audit_store.set_memo_key(mk);
            }

            if let Some(ref mut peer) = verify_peer {
                let latest_cp_height = match audit_store
                    .latest_block_checkpoint_at_or_below(network.as_str(), tip_height)
                {
                    Ok(cp) => cp.map(|(h, _)| h),
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::FAILURE;
                    }
                };
                let checked_heights = match compute_independent_verification_heights(
                    resolved_start_height,
                    tip_height,
                    latest_cp_height,
                ) {
                    Ok(h) => h,
                    Err(err) => {
                        eprintln!("error: {err}");
                        return ExitCode::FAILURE;
                    }
                };
                let summary =
                    match cross_check_anchored_block_hashes(&mut client, peer, &checked_heights)
                        .await
                    {
                        Ok(s) => s,
                        Err(err) => {
                            eprintln!("error: {err}");
                            return ExitCode::FAILURE;
                        }
                    };
                initial_grpc_requests =
                    match initial_grpc_requests.checked_add(summary.primary_rpcs) {
                        Some(v) => v,
                        None => {
                            eprintln!("error: {}", ScanError::AmountOverflow);
                            return ExitCode::FAILURE;
                        }
                    };
                eprintln!("{}", summary.format_stderr_line());
            }

            let mut output = match scan_zaino_with_options(
                &mut audit_store,
                &mut client,
                &uivk,
                network,
                &endpoint,
                resolved_start_height,
                tip_height,
                tip_height,
                gap_limit,
                reorg_window,
                chunk_size,
                fetch_memos,
                allow_gap,
                initial_grpc_requests,
                #[allow(clippy::needless_update)]
                ScanRuntimeOptions {
                    deadlines,
                    allow_missing_prev_hash,
                    sapling_activation_override: sapling_override,
                    regtest_activations,
                    ..Default::default()
                },
            )
            .await
            {
                Ok(out) => out,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };

            output.db_path = db.display().to_string();

            match scan_output_to_json(&output) {
                Ok(json) => {
                    println!("{json}");
                    for warning in &output.warnings {
                        eprintln!("{warning}");
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::InitSigningKey { key_file } => match init_signing_key(&key_file) {
            Ok(result) => match serde_json::to_string_pretty(&result) {
                Ok(json) => {
                    println!("{json}");
                    for warning in &result.warnings {
                        eprintln!("{warning}");
                    }
                    ExitCode::SUCCESS
                }
                Err(_) => {
                    eprintln!("error: failed to serialize signing key initialization result");
                    ExitCode::FAILURE
                }
            },
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::InitMemoKey { memo_key } => match init_memo_key(&memo_key) {
            Ok(result) => match serde_json::to_string_pretty(&result) {
                Ok(json) => {
                    println!("{json}");
                    for warning in &result.warnings {
                        eprintln!("{warning}");
                    }
                    ExitCode::SUCCESS
                }
                Err(_) => {
                    eprintln!("error: failed to serialize memo key initialization result");
                    ExitCode::FAILURE
                }
            },
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::EncryptMemos { db, memo_key } => {
            let (loaded_key, mut warnings) = match load_memo_key_with_warnings(&memo_key) {
                Ok(res) => res,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::FAILURE;
                }
            };
            match AuditStore::encrypt_memos_file(&db, &loaded_key) {
                Ok(mut result) => {
                    warnings.append(&mut result.warnings);
                    result.warnings = warnings;
                    match serde_json::to_string_pretty(&result) {
                        Ok(json) => {
                            println!("{json}");
                            for warning in &result.warnings {
                                eprintln!("{warning}");
                            }
                            ExitCode::SUCCESS
                        }
                        Err(_) => {
                            eprintln!("error: failed to serialize memo encryption result");
                            ExitCode::FAILURE
                        }
                    }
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
            generate_signing_key,
            out_dir,
            include_memos,
            memo_key,
            issuer,
            min_confirmations,
            network,
            allow_immutable_db,
        } => {
            if let Err(err) = validate_min_confirmations(min_confirmations) {
                eprintln!("error: {err}");
                return ExitCode::FAILURE;
            }
            match export_reports_with_options(
                &db,
                &key_file,
                &out_dir,
                include_memos,
                issuer.as_deref(),
                min_confirmations,
                network.map(CliNetwork::as_str),
                generate_signing_key,
                allow_immutable_db,
                memo_key.as_deref(),
            ) {
                Ok(result) => match serde_json::to_string_pretty(&result) {
                    Ok(json) => {
                        println!("{json}");
                        for warning in &result.warnings {
                            eprintln!("{warning}");
                        }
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
            }
        }
        Commands::ExportPubkey { key_file, out } => match export_public_key(&key_file, &out) {
            Ok(result) => match serde_json::to_string_pretty(&result) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(_) => {
                    eprintln!("error: failed to serialize public key export result");
                    ExitCode::FAILURE
                }
            },
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::VerifyReport {
            report,
            csv,
            pdf,
            json_only,
            expected_pubkey,
        } => {
            let options = VerifyOptions {
                csv_override: csv.as_deref(),
                pdf_override: pdf.as_deref(),
                json_only,
                expected_pubkey: expected_pubkey.as_deref(),
            };
            let (exit_code, stdout_line, stderr_lines) = execute_verify_report(&report, options);
            if let Some(line) = stdout_line {
                println!("{line}");
            }
            for line in stderr_lines {
                eprintln!("{line}");
            }
            ExitCode::from(exit_code)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use clap::Parser;
    use zcash_keys::keys::UnifiedIncomingViewingKey;
    use zcash_protocol::memo::{Memo, MemoBytes};

    use super::Cli;
    use crate::keys::{
        KeyError, MAX_GAP_LIMIT, check_permissive_unix_permissions, decode_uivk_str,
        derive_transparent_address_batch, derive_transparent_addresses, inspect_uivk_to_json,
        warn_if_permissive_key_file,
    };
    use crate::network::CliNetwork;
    use crate::report::{
        DEFAULT_MIN_CONFIRMATIONS, DONATION_HEADER_MAX_CHARS, EXIT_CODE_VALID,
        EXIT_CODE_VALID_UNPINNED, ReportError, SignedAuditReport, VerifyOptions, VerifyVerdict,
        build_signed_report, export_public_key, export_reports, format_donation_header_lines,
        format_unix_utc, load_or_generate_signing_key, sanitize_csv_cell, verify_report_file,
        verify_report_json, wrap_words,
    };
    use crate::scanner::{
        CLASSIFICATION_NO_RISK_INDICATORS, DetectedPayment, DetectedPool, MemoStatus,
        PaymentClassification, RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY, RISK_ASSESSMENT_NO_FLAGS,
        ScanError, ScanOutput, TESTNET_SAPLING_ACTIVATION_HEIGHT,
        VERIFICATION_SHIELDED_FUNDED_TRANSPARENT, VERIFICATION_SHIELDED_UNVERIFIABLE,
        VERIFICATION_TRANSPARENT_INSPECTED, build_grpc_endpoint, format_zat_as_zec,
        is_insecure_remote_endpoint, is_local_host, parse_decrypted_memo,
        resolve_reorg_and_recovery, run_dynamic_gap_batches, run_dynamic_gap_batches_with_floor,
        scan_output_to_json, summarize_payments, validate_lightd_chain_name, validate_lightd_info,
        validate_no_scan_gap,
    };
    use crate::store::{AuditStore, PersistCounts, StoreError, encode_sqlite_uri_path};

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
                classification: PaymentClassification::Unverifiable,
                limitations: "Transparent output funded from a shielded pool.",
                memo_status: MemoStatus::NotApplicable,
                memo_text: None,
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
                classification: PaymentClassification::Unverifiable,
                limitations: "Sapling shielded transaction.",
                memo_status: MemoStatus::NotFetched,
                memo_text: None,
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
                classification: PaymentClassification::Unverifiable,
                limitations: "Ironwood (NU6.3) shielded transaction.",
                memo_status: MemoStatus::NotFetched,
                memo_text: None,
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .expect("set temp test dir mode 0700");
        }
        dir
    }

    #[test]
    fn inspect_key_output_never_contains_raw_key() {
        let decoded = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("public example UIVK should decode cleanly");
        let regtest_uivk = decoded
            .encode(&CliNetwork::Regtest)
            .expect("encode regtest UIVK");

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
        assert!(parsed["pools"]["orchard"].is_boolean());
        assert!(parsed["pools"]["ironwood"].is_boolean());
        assert!(parsed["pools"].get("orchard_or_ironwood").is_none());
        assert!(parsed["orchard_ironwood_note"].is_string());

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
        let mut summary = summarize_payments(&payments).expect("summarize payments");
        summary.newly_inserted = 3;
        summary.already_recorded = 0;

        let output = ScanOutput {
            network: "regtest",
            endpoint: "http://127.0.0.1:28137".to_string(),
            db_path: "zecaudit.db".to_string(),
            start_height: 1,
            end_height: 110,
            end_block_hash: "11".repeat(32),
            transparent_gap_limit: 20,
            transparent_addresses_scanned: 40,
            fetch_memos: false,
            reorg_detected: false,
            reorg_rollback_height: None,
            pools: crate::scanner::ScanPoolPresence {
                transparent: true,
                sapling: true,
                orchard: true,
                ironwood: true,
            },
            warnings: Vec::new(),
            summary,
            block_checkpoints: Vec::new(),
            max_used_transparent_index: None,
        };

        let json = scan_output_to_json(&output).expect("serialize scan output");
        assert!(!json.contains("uivk"));
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid json");
        assert!(parsed.get("payments").is_none());
        assert_eq!(parsed["transparent_addresses_scanned"], 40);
        assert_eq!(parsed["reorg_detected"], false);
        assert_eq!(parsed["summary"]["transparent"]["total_zat"], 25_000_000);
        assert_eq!(parsed["summary"]["sapling"]["total_zat"], 75_000_000);
        assert_eq!(parsed["summary"]["orchard"]["total_zat"], 0);
        assert_eq!(parsed["summary"]["ironwood"]["total_zat"], 150_000_000);
        assert_eq!(parsed["summary"]["total"]["total_zat"], 250_000_000);
        assert_eq!(parsed["summary"]["total"]["total_zec"], "2.50000000");
        assert_eq!(parsed["summary"]["newly_inserted"], 3);
        assert_eq!(parsed["summary"]["already_recorded"], 0);
        assert_eq!(parsed["summary"]["invalid_transparent_heights"], 0);
        assert_eq!(parsed["summary"]["quarantined_transparent_txs"], 0);
        assert_eq!(parsed["summary"]["transparent_stream_incomplete"], false);
        assert_eq!(parsed["summary"]["compact_chunk_splits"], 0);
        assert_eq!(parsed["summary"]["sapling_activation_override_used"], false);
    }

    #[test]
    fn rescan_is_idempotent_and_prevents_duplicate_donations() {
        let mut store = AuditStore::open_in_memory().expect("open in-memory SQLite store");
        let payments = sample_payments();

        // First scan inserts all 3 payments.
        let block_hash_110 = "ab".repeat(32);
        let run1 = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &block_hash_110,
                20,
                &payments,
            )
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
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &block_hash_110,
                20,
                &payments,
            )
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
            classification: PaymentClassification::Unverifiable,
            limitations: "Ironwood (NU6.3) shielded transaction.",
            memo_status: MemoStatus::Empty,
            memo_text: None,
        });
        let block_hash_111 = "cd".repeat(32);
        let run3 = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                111,
                &block_hash_111,
                20,
                &extended,
            )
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
        let end_hash = "ef".repeat(32);
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &end_hash,
                20,
                &sample_payments(),
            )
            .expect("record sample scan run");
        drop(store);

        // Export generates Ed25519 key with 0600 permissions, signed JSON, and pure-Rust PDF.
        let export1 = export_reports(
            &db_path,
            &key_path,
            &out_dir,
            false,
            None,
            DEFAULT_MIN_CONFIRMATIONS,
            None,
            true,
        )
        .expect("export reports");
        assert!(export1.signing_key_generated);
        assert!(!export1.memos_included);
        assert!(export1.issuer.is_none());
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
        let export2 = export_reports(
            &db_path,
            &key_path,
            &out_dir,
            false,
            None,
            DEFAULT_MIN_CONFIRMATIONS,
            None,
            false,
        )
        .expect("re-export reports");
        assert!(!export2.signing_key_generated);
        assert_eq!(export2.public_key_hex, export1.public_key_hex);

        let json_path = out_dir.join("audit_report.json");
        let csv_path = out_dir.join("audit_report.csv");
        let pdf_path = out_dir.join("audit_report.pdf");

        // Verify unmodified signed JSON report and sibling CSV succeed.
        verify_report_file(
            &json_path,
            VerifyOptions {
                expected_pubkey: Some(&export1.public_key_hex),
                ..Default::default()
            },
        )
        .expect("unmodified report and sibling CSV must verify as VALID");
        verify_report_file(
            &json_path,
            VerifyOptions {
                csv_override: Some(&csv_path),
                expected_pubkey: Some(&export1.public_key_hex),
                ..Default::default()
            },
        )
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

        // Verify Cryptographic Integrity vs. Data Completeness disclosures, scanned_height_range,
        // and updated risk classification wording in both JSON and PDF.
        let report_val: serde_json::Value = serde_json::from_str(&json_text).expect("parse report");
        assert_eq!(report_val["metadata"]["scanned_height_range"], "1..=110");
        assert_eq!(report_val["metadata"]["end_block_hash"], end_hash);
        let integrity_text = report_val["methodology_and_limitations"]["cryptographic_integrity"]
            .as_str()
            .expect("cryptographic_integrity field");
        let completeness_text = report_val["methodology_and_limitations"]["data_completeness"]
            .as_str()
            .expect("data_completeness field");
        assert!(integrity_text.contains("Cryptographic Integrity"));
        assert!(completeness_text.contains("Data Completeness"));
        assert!(json_text.contains(CLASSIFICATION_NO_RISK_INDICATORS));
        assert!(!json_text.contains("No known risk indicators detected"));

        let pdf_lossy = String::from_utf8_lossy(&pdf_bytes);
        assert!(pdf_lossy.contains("Cryptographic Integrity"));
        assert!(pdf_lossy.contains("Data Completeness"));
        assert!(pdf_lossy.contains("1..=110"));
        assert!(pdf_lossy.contains("No automated risk flags triggered"));
        assert!(!pdf_lossy.contains("No known risk indicators detected"));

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
            ]
        );
        let rows: Vec<csv::StringRecord> = rdr
            .records()
            .map(|r| r.expect("valid csv record"))
            .collect();
        assert_eq!(rows.len(), 3);
        // Row 0: block 108, confirmations 3, txid bb.. (sapling, 0.75000000 ZEC)
        assert_eq!(&rows[0][0], "regtest");
        assert_eq!(&rows[0][1], "108");
        assert_eq!(&rows[0][2], "3");
        assert_eq!(&rows[0][3], &"bb".repeat(32));
        assert_eq!(&rows[0][4], "sapling");
        assert_eq!(&rows[0][5], "1");
        assert_eq!(&rows[0][6], "75000000");
        assert_eq!(&rows[0][7], "0.75000000");
        assert_eq!(&rows[0][8], "true");
        assert_eq!(&rows[0][9], "false");
        assert_eq!(&rows[0][10], VERIFICATION_SHIELDED_UNVERIFIABLE);
        assert_eq!(&rows[0][11], RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY);
        // Row 1: block 108, confirmations 3, txid cc.. (ironwood, 1.50000000 ZEC)
        assert_eq!(&rows[1][1], "108");
        assert_eq!(&rows[1][2], "3");
        assert_eq!(&rows[1][4], "ironwood");
        assert_eq!(&rows[1][6], "150000000");
        assert_eq!(&rows[1][7], "1.50000000");
        // Row 2: block 110, confirmations 1, txid aa.. (transparent, 0.25000000 ZEC)
        assert_eq!(&rows[2][1], "110");
        assert_eq!(&rows[2][2], "1");
        assert_eq!(&rows[2][4], "transparent");
        assert_eq!(&rows[2][6], "25000000");
        assert_eq!(&rows[2][7], "0.25000000");
        assert_eq!(&rows[2][10], VERIFICATION_SHIELDED_FUNDED_TRANSPARENT);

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
            verify_report_file(
                &json_path,
                VerifyOptions {
                    csv_override: Some(&tampered_csv_path),
                    expected_pubkey: Some(&export1.public_key_hex),
                    ..Default::default()
                },
            ),
            Err(ReportError::CsvHashMismatch)
        ));
        // Overwriting sibling audit_report.csv must also be caught automatically without --csv.
        fs::write(&csv_path, &tampered_csv).expect("overwrite sibling csv");
        assert!(matches!(
            verify_report_file(
                &json_path,
                VerifyOptions {
                    expected_pubkey: Some(&export1.public_key_hex),
                    ..Default::default()
                },
            ),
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

    #[test]
    fn dynamic_gap_limit_expands_across_multiple_batches() {
        let decoded = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("public example UIVK should decode cleanly");
        assert!(decoded.has_transparent());

        // Simulate on-chain transparent activity at child index 2 (batch 0: 0..20)
        // and child index 25 (batch 1: 20..40), with batch 2 (40..60) completely empty.
        let active_indices = [2u32, 25u32];
        let mut derived_all = Vec::new();
        let mut batch_starts = Vec::new();

        let total_scanned = run_dynamic_gap_batches(20, |start_idx, batch_size| {
            batch_starts.push(start_idx);
            let batch = derive_transparent_address_batch(
                &decoded,
                CliNetwork::Regtest,
                start_idx,
                batch_size,
            )
            .expect("batch derivation should succeed");
            let end_idx = start_idx + batch_size;
            let had_activity = active_indices
                .iter()
                .any(|&idx| idx >= start_idx && idx < end_idx);
            derived_all.extend(batch.iter().map(|d| d.encoded.clone()));
            Ok::<(u32, bool), ()>((batch.len() as u32, had_activity))
        })
        .expect("dynamic gap scan should succeed");

        assert_eq!(batch_starts, vec![0, 20, 40]);
        assert_eq!(total_scanned, 60);
        assert_eq!(derived_all.len(), 60);
        let unique: std::collections::HashSet<&String> = derived_all.iter().collect();
        assert_eq!(
            unique.len(),
            60,
            "all derived addresses across batches must be unique"
        );
    }

    #[tokio::test]
    async fn reorg_detection_rolls_back_window_and_rescans_without_duplicates() {
        // Verify backward-compatible migration of a legacy DB missing `end_block_hash`.
        let dir = temp_test_dir("reorg_rollback");
        let db_path = dir.join("legacy.db");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("open legacy db");
            conn.execute_batch(
                "
                CREATE TABLE scan_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    network TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    start_height INTEGER NOT NULL,
                    end_height INTEGER NOT NULL,
                    transparent_gap_limit INTEGER NOT NULL,
                    detected_count INTEGER NOT NULL,
                    newly_inserted INTEGER NOT NULL,
                    already_recorded INTEGER NOT NULL,
                    scanned_at_unix INTEGER NOT NULL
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
                    first_seen_run_id INTEGER NOT NULL REFERENCES scan_runs(id),
                    UNIQUE(network, txid, pool, output_index)
                );
                ",
            )
            .expect("create legacy schema");
        }

        let mut store = AuditStore::open(&db_path).expect("open and migrate legacy db");

        let finalized_payment = DetectedPayment {
            network: "regtest",
            txid: "11".repeat(32),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 50_000_000,
            block_height: 50,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: "Sapling shielded transaction.",
            memo_status: MemoStatus::NotFetched,
            memo_text: None,
        };
        let mut initial_payments = vec![finalized_payment.clone()];
        initial_payments.extend(sample_payments()); // heights 108, 108, 110

        let old_hash_110 = "aa".repeat(32);
        let run1 = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &old_hash_110,
                20,
                &initial_payments,
            )
            .expect("record initial scan");
        assert_eq!(run1.newly_inserted, 4);
        assert_eq!(store.donation_count().unwrap(), 4);

        // Matching hash at height 110 -> no reorg detected.
        let no_reorg = resolve_reorg_and_recovery(&mut store, "regtest", 110, 110, 10, {
            let expected = old_hash_110.clone();
            move |_| {
                let h = expected.clone();
                async move { Ok(Some(h)) }
            }
        })
        .await
        .expect("check matching hash");
        assert!(no_reorg.is_none());
        assert_eq!(store.donation_count().unwrap(), 4);

        // Record a proven common ancestor checkpoint at height 99 before triggering rollback.
        let ancestor_hash_99 = "98".repeat(32);
        store
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                99,
                &ancestor_hash_99,
                20,
                &[],
                &[(99, ancestor_hash_99.clone())],
                None,
            )
            .expect("record ancestor checkpoint at 99");

        // Diverging hash at height 110 -> reorg detected! Rollback window 10 => cutoff height 100.
        let reorged_hash_110 = "bb".repeat(32);
        let (rollback_height, rollback_counts) =
            resolve_reorg_and_recovery(&mut store, "regtest", 110, 110, 10, {
                let h = reorged_hash_110.clone();
                let a = ancestor_hash_99.clone();
                move |height| {
                    let v = if height <= 99 { a.clone() } else { h.clone() };
                    async move { Ok(Some(v)) }
                }
            })
            .await
            .expect("rollback should succeed")
            .expect("reorg must be detected");
        assert_eq!(rollback_height, 100);
        // Heights 108, 108, 110 removed; finalized height 50 preserved.
        assert_eq!(rollback_counts.deleted_donations, 3);
        assert_eq!(rollback_counts.truncated_scan_runs, 1);
        assert_eq!(store.donation_count().unwrap(), 1);
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            Some(100)
        );

        // Rescan after reorg (covering finalized block 50 + new canonical post-reorg block 109)
        // inserts only the new post-reorg donation with zero duplicates on block 50 and clears pending_rollback_height.
        let replacement_payment = DetectedPayment {
            network: "regtest",
            txid: "99".repeat(32),
            pool: DetectedPool::Transparent,
            output_index: 0,
            amount_zat: 30_000_000,
            block_height: 109,
            detected: true,
            sender_identified: true,
            classification: PaymentClassification::NoRiskIndicators,
            limitations: "Transparent inputs are observable on-chain.",
            memo_status: MemoStatus::NotApplicable,
            memo_text: None,
        };
        let post_reorg_hash_111 = "cc".repeat(32);
        let rescan_counts = store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                111,
                &post_reorg_hash_111,
                20,
                &[finalized_payment, replacement_payment],
            )
            .expect("post-reorg rescan should succeed");
        assert_eq!(
            rescan_counts,
            PersistCounts {
                newly_inserted: 1,
                already_recorded: 1,
            }
        );
        assert_eq!(store.donation_count().unwrap(), 2);
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            None
        );

        let latest = store
            .latest_scan_run_for_network("regtest")
            .unwrap()
            .expect("latest run");
        assert_eq!(latest.end_height, 111);
        assert_eq!(latest.end_block_hash, post_reorg_hash_111);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn memo_parsing_handles_empty_text_binary_and_control_chars() {
        // 1. Empty memo (0xF6)
        let empty_raw = MemoBytes::empty().into_bytes();
        assert_eq!(parse_decrypted_memo(&empty_raw), (MemoStatus::Empty, None));

        // 2. Valid UTF-8 text memo with control characters (tabs, newlines, bell)
        let text_memo: Memo = "Donation\tfor\nCampaign\x07 #42"
            .parse()
            .expect("valid text memo");
        let text_raw = text_memo.encode().into_bytes();
        assert_eq!(
            parse_decrypted_memo(&text_raw),
            (
                MemoStatus::Text,
                Some("Donation for Campaign #42".to_string())
            )
        );

        // 3. Binary / arbitrary memo (0xFF prefix)
        let arb = Memo::Arbitrary(Box::new([0xABu8; 511]));
        let arb_raw = arb.encode().into_bytes();
        assert_eq!(
            parse_decrypted_memo(&arb_raw),
            (MemoStatus::BinaryOrNonUtf8, None)
        );

        // 4. Invalid UTF-8 bytes in text range -> treated as binary_or_non_utf8 without storing raw bytes
        let mut invalid_utf8 = [0u8; 512];
        invalid_utf8[0] = 0x80;
        invalid_utf8[1] = 0xFF;
        assert_eq!(
            parse_decrypted_memo(&invalid_utf8),
            (MemoStatus::BinaryOrNonUtf8, None)
        );
    }

    #[test]
    fn selective_memo_disclosure_redacts_by_default_and_protects_csv_pdf() {
        let dir = temp_test_dir("selective_memos");
        let db_path = dir.join("memo_test.db");
        let key_path = dir.join(".secrets").join("signing.key");
        let out_redacted = dir.join("out_redacted");
        let out_disclosed = dir.join("out_disclosed");

        // Includes formula-injection prefix `=` and non-WinAnsi Unicode symbols (\u{2605}, \u{1F680}).
        let tricky_memo = "=SUM(A1:A5) | Grant \u{2605} Receipt \u{1F680}".to_string();

        let payments = vec![
            DetectedPayment {
                network: "regtest",
                txid: "aa".repeat(32),
                pool: DetectedPool::Transparent,
                output_index: 0,
                amount_zat: 25_000_000,
                block_height: 110,
                detected: true,
                sender_identified: false,
                classification: PaymentClassification::Unverifiable,
                limitations: "Transparent output funded from a shielded pool.",
                memo_status: MemoStatus::NotApplicable,
                memo_text: None,
            },
            DetectedPayment {
                network: "regtest",
                txid: "dd".repeat(32),
                pool: DetectedPool::Ironwood,
                output_index: 0,
                amount_zat: 150_000_000,
                block_height: 108,
                detected: true,
                sender_identified: false,
                classification: PaymentClassification::Unverifiable,
                limitations: "Ironwood (NU6.3) shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key. Decrypted memo is self-declared free text from the sender and is not cryptographic proof of sender identity.",
                memo_status: MemoStatus::Text,
                memo_text: Some(tricky_memo.clone()),
            },
        ];

        let mut store = AuditStore::open(&db_path).expect("open memo db");
        let end_hash = "ee".repeat(32);
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &end_hash,
                20,
                &payments,
            )
            .expect("record payments with memo");
        drop(store);

        // Mode A: default (--include-memos = false) -> memo text strictly redacted everywhere.
        let exp_redacted = export_reports(
            &db_path,
            &key_path,
            &out_redacted,
            false,
            None,
            DEFAULT_MIN_CONFIRMATIONS,
            None,
            true,
        )
        .expect("export redacted");
        assert!(!exp_redacted.memos_included);

        let redacted_json_path = out_redacted.join("audit_report.json");
        let redacted_csv_path = out_redacted.join("audit_report.csv");
        let redacted_pdf_path = out_redacted.join("audit_report.pdf");
        verify_report_file(
            &redacted_json_path,
            VerifyOptions {
                expected_pubkey: Some(&exp_redacted.public_key_hex),
                ..Default::default()
            },
        )
        .expect("redacted report must verify VALID");

        let redacted_json = fs::read_to_string(&redacted_json_path).expect("read redacted json");
        let redacted_csv = fs::read_to_string(&redacted_csv_path).expect("read redacted csv");
        let redacted_pdf = fs::read(&redacted_pdf_path).expect("read redacted pdf");
        assert!(!redacted_json.contains("=SUM(A1:A5)"));
        assert!(!redacted_csv.contains("=SUM(A1:A5)"));
        assert!(!String::from_utf8_lossy(&redacted_pdf).contains("=SUM(A1:A5)"));
        assert!(
            String::from_utf8_lossy(&redacted_pdf)
                .contains("[REDACTED - pass --include-memos to disclose]")
        );
        let parsed_redacted: serde_json::Value =
            serde_json::from_str(&redacted_json).expect("parse redacted json");
        assert_eq!(parsed_redacted["metadata"]["memos_included"], false);
        assert_eq!(parsed_redacted["payments"][0]["memo_status"], "text");
        assert!(parsed_redacted["payments"][0]["memo"].is_null());
        assert_eq!(
            parsed_redacted["payments"][1]["memo_status"],
            "not_applicable"
        );
        assert!(parsed_redacted["payments"][1]["memo"].is_null());

        // Mode B: opt-in (--include-memos = true) -> memo disclosed, CSV neutralized, PDF WinAnsi-safe.
        let exp_disclosed = export_reports(
            &db_path,
            &key_path,
            &out_disclosed,
            true,
            None,
            DEFAULT_MIN_CONFIRMATIONS,
            None,
            false,
        )
        .expect("export disclosed");
        assert!(exp_disclosed.memos_included);
        assert_ne!(exp_disclosed.csv_sha256, exp_redacted.csv_sha256);

        let disclosed_json_path = out_disclosed.join("audit_report.json");
        let disclosed_csv_path = out_disclosed.join("audit_report.csv");
        let disclosed_pdf_path = out_disclosed.join("audit_report.pdf");
        verify_report_file(
            &disclosed_json_path,
            VerifyOptions {
                expected_pubkey: Some(&exp_disclosed.public_key_hex),
                ..Default::default()
            },
        )
        .expect("disclosed report must verify VALID");

        let disclosed_json = fs::read_to_string(&disclosed_json_path).expect("read disclosed json");
        let disclosed_csv = fs::read_to_string(&disclosed_csv_path).expect("read disclosed csv");
        let disclosed_pdf = fs::read(&disclosed_pdf_path).expect("read disclosed pdf");
        assert!(disclosed_pdf.starts_with(b"%PDF-1."));
        assert!(disclosed_pdf.ends_with(b"%%EOF\n") || disclosed_pdf.ends_with(b"%%EOF"));
        assert!(
            String::from_utf8_lossy(&disclosed_pdf).contains("Grant ? Receipt ?"),
            "non-WinAnsi characters must be safely converted in PDF output"
        );

        let parsed_disclosed: serde_json::Value =
            serde_json::from_str(&disclosed_json).expect("parse disclosed json");
        assert_eq!(parsed_disclosed["metadata"]["memos_included"], true);
        assert_eq!(parsed_disclosed["payments"][0]["memo"], tricky_memo);
        assert_eq!(parsed_disclosed["payments"][0]["sender_identified"], false);
        assert_eq!(
            parsed_disclosed["payments"][0]["classification"],
            "Insufficient information / Unverifiable"
        );

        let mut rdr = csv::Reader::from_reader(disclosed_csv.as_bytes());
        let headers: Vec<String> = rdr
            .headers()
            .expect("disclosed csv headers")
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(headers.len(), 16);
        assert_eq!(headers[14], "memo_status");
        assert_eq!(headers[15], "memo");
        let rows: Vec<csv::StringRecord> = rdr
            .records()
            .map(|r| r.expect("disclosed csv record"))
            .collect();
        assert_eq!(&rows[0][14], "text");
        assert!(
            rows[0][15].starts_with("'=SUM(A1:A5)"),
            "formula-like memo cell must be neutralized with leading apostrophe in CSV"
        );
        assert_eq!(&rows[1][14], "not_applicable");
        assert_eq!(&rows[1][15], "");

        // Tampering with the disclosed memo cell in CSV must fail verification.
        let tampered_csv = disclosed_csv.replacen("Receipt", "Tampered", 1);
        fs::write(&disclosed_csv_path, &tampered_csv).expect("overwrite csv");
        assert!(matches!(
            verify_report_file(
                &disclosed_json_path,
                VerifyOptions {
                    expected_pubkey: Some(&exp_disclosed.public_key_hex),
                    ..Default::default()
                },
            ),
            Err(ReportError::CsvHashMismatch)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn report_issuer_metadata_is_signed_rendered_and_tamper_evident() {
        let dir = temp_test_dir("report_issuer");
        let db_path = dir.join("issuer_test.db");
        let key_path = dir.join(".secrets").join("signing.key");
        let out_with_issuer = dir.join("out_with_issuer");
        let out_without_issuer = dir.join("out_without_issuer");

        let mut store = AuditStore::open(&db_path).expect("open issuer db");
        let end_hash = "ff".repeat(32);
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &end_hash,
                20,
                &sample_payments(),
            )
            .expect("record sample scan");
        drop(store);

        // Includes a Unicode em-dash (\u{2014}) to verify safe PDF Type1 sanitization.
        let issuer_name = "Zcash Community Relief Fund \u{2014} 2026";
        let export_with = export_reports(
            &db_path,
            &key_path,
            &out_with_issuer,
            false,
            Some(issuer_name),
            DEFAULT_MIN_CONFIRMATIONS,
            None,
            true,
        )
        .expect("export with issuer");
        assert_eq!(export_with.issuer.as_deref(), Some(issuer_name));

        let json_path = out_with_issuer.join("audit_report.json");
        let pdf_path = out_with_issuer.join("audit_report.pdf");
        verify_report_file(
            &json_path,
            VerifyOptions {
                expected_pubkey: Some(&export_with.public_key_hex),
                ..Default::default()
            },
        )
        .expect("report with issuer must verify VALID");

        let json_text = fs::read_to_string(&json_path).expect("read json");
        let pdf_bytes = fs::read(&pdf_path).expect("read pdf");
        let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("parse json");
        assert_eq!(parsed["metadata"]["issuer"], issuer_name);

        let pdf_lossy = String::from_utf8_lossy(&pdf_bytes);
        assert!(pdf_bytes.starts_with(b"%PDF-1."));
        assert!(pdf_lossy.contains("Issuer:"));
        assert!(
            pdf_lossy.contains("Zcash Community Relief Fund - 2026"),
            "PDF header must render sanitized Type1-safe issuer name"
        );

        // Tamper 1: modifying the issuer name must break SHA-256 / Ed25519 verification.
        let tampered_issuer =
            json_text.replacen("Zcash Community Relief Fund", "Imposter Relief Fund", 1);
        assert!(matches!(
            verify_report_json(&tampered_issuer),
            Err(ReportError::HashMismatch)
        ));

        // Tamper 2: stripping the issuer field from signed JSON must also fail verification.
        let mut stripped = parsed.clone();
        stripped["metadata"]
            .as_object_mut()
            .expect("metadata object")
            .remove("issuer");
        let stripped_json = serde_json::to_string_pretty(&stripped).expect("reserialize");
        assert!(matches!(
            verify_report_json(&stripped_json),
            Err(ReportError::HashMismatch)
        ));

        // Backward compatibility: omitting --issuer omits the JSON key and still verifies VALID.
        let export_without = export_reports(
            &db_path,
            &key_path,
            &out_without_issuer,
            false,
            None,
            DEFAULT_MIN_CONFIRMATIONS,
            None,
            false,
        )
        .expect("export without issuer");
        assert!(export_without.issuer.is_none());
        let no_issuer_json_path = out_without_issuer.join("audit_report.json");
        let no_issuer_json = fs::read_to_string(&no_issuer_json_path).expect("read json");
        let parsed_no_issuer: serde_json::Value =
            serde_json::from_str(&no_issuer_json).expect("parse json");
        assert!(parsed_no_issuer["metadata"].get("issuer").is_none());
        verify_report_file(
            &no_issuer_json_path,
            VerifyOptions {
                expected_pubkey: Some(&export_without.public_key_hex),
                ..Default::default()
            },
        )
        .expect("report without issuer must verify VALID");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn grpc_endpoint_configures_tls_for_https_and_allows_local_http() {
        let (_, uses_tls_https) =
            build_grpc_endpoint("https://mainnet.lightwalletd.com:9067").expect("https endpoint");
        assert!(uses_tls_https, "https:// endpoints must enable WebPKI TLS");

        let (_, uses_tls_upper) =
            build_grpc_endpoint("HTTPS://testnet.zec.rocks:443").expect("uppercase https endpoint");
        assert!(uses_tls_upper);

        let (_, uses_tls_http) =
            build_grpc_endpoint("http://127.0.0.1:28137").expect("local http endpoint");
        assert!(!uses_tls_http, "http:// endpoints must not enable TLS");

        assert!(matches!(
            build_grpc_endpoint("ftp://example.com:9067"),
            Err(ScanError::InvalidEndpoint(_))
        ));
        assert!(matches!(
            build_grpc_endpoint("127.0.0.1:28137"),
            Err(ScanError::InvalidEndpoint(_))
        ));
        assert!(matches!(
            build_grpc_endpoint("https://"),
            Err(ScanError::InvalidEndpoint(_))
        ));
    }

    #[test]
    fn lightd_chain_name_validation_enforces_exact_network_match() {
        // Accepted values per network (including case/whitespace normalization)
        assert!(validate_lightd_chain_name(CliNetwork::Mainnet, "main").is_ok());
        assert!(validate_lightd_chain_name(CliNetwork::Mainnet, "mainnet").is_ok());
        assert!(validate_lightd_chain_name(CliNetwork::Mainnet, " MAIN ").is_ok());
        assert!(validate_lightd_chain_name(CliNetwork::Testnet, "test").is_ok());
        assert!(validate_lightd_chain_name(CliNetwork::Testnet, "testnet").is_ok());
        assert!(validate_lightd_chain_name(CliNetwork::Regtest, "regtest").is_ok());

        // Rejected cross-network mismatches
        assert!(matches!(
            validate_lightd_chain_name(CliNetwork::Mainnet, "test"),
            Err(ScanError::ChainMismatch {
                expected: "mainnet",
                ..
            })
        ));
        assert!(matches!(
            validate_lightd_chain_name(CliNetwork::Mainnet, "regtest"),
            Err(ScanError::ChainMismatch {
                expected: "mainnet",
                ..
            })
        ));
        assert!(matches!(
            validate_lightd_chain_name(CliNetwork::Testnet, "main"),
            Err(ScanError::ChainMismatch {
                expected: "testnet",
                ..
            })
        ));
        assert!(matches!(
            validate_lightd_chain_name(CliNetwork::Testnet, "regtest"),
            Err(ScanError::ChainMismatch {
                expected: "testnet",
                ..
            })
        ));
        assert!(matches!(
            validate_lightd_chain_name(CliNetwork::Regtest, "test"),
            Err(ScanError::ChainMismatch {
                expected: "regtest",
                ..
            })
        ));
        assert!(matches!(
            validate_lightd_chain_name(CliNetwork::Regtest, "main"),
            Err(ScanError::ChainMismatch {
                expected: "regtest",
                ..
            })
        ));
        assert!(matches!(
            validate_lightd_chain_name(CliNetwork::Mainnet, ""),
            Err(ScanError::ChainMismatch {
                expected: "mainnet",
                ref actual,
            }) if actual == "<empty>"
        ));

        // Zebra + Zaino Regtest compatibility: accepts chain_name "test" ONLY when
        // sapling_activation_height < 280_000 (public Testnet activation height).
        assert!(validate_lightd_info(CliNetwork::Regtest, "regtest", 1).is_ok());
        assert!(validate_lightd_info(CliNetwork::Regtest, "test", 1).is_ok());
        assert!(matches!(
            validate_lightd_info(
                CliNetwork::Regtest,
                "test",
                TESTNET_SAPLING_ACTIVATION_HEIGHT
            ),
            Err(ScanError::ChainMismatch {
                expected: "regtest",
                ..
            })
        ));
        assert!(matches!(
            validate_lightd_info(CliNetwork::Regtest, "main", 419_200),
            Err(ScanError::ChainMismatch {
                expected: "regtest",
                ..
            })
        ));
    }

    #[test]
    fn insecure_remote_http_endpoint_detection_works_accurately() {
        assert!(is_local_host("localhost"));
        assert!(is_local_host("127.0.0.1"));
        assert!(is_local_host("[::1]"));
        assert!(is_local_host("10.0.0.5"));
        assert!(is_local_host("192.168.1.42"));
        assert!(is_local_host("172.16.0.10"));
        assert!(!is_local_host("mainnet.lightwalletd.com"));
        assert!(!is_local_host("8.8.8.8"));

        // Non-local http:// on mainnet or testnet is classified as insecure remote (rejected by default)
        assert!(is_insecure_remote_endpoint(
            "http://mainnet.lightwalletd.com:9067",
            CliNetwork::Mainnet
        ));
        assert!(is_insecure_remote_endpoint(
            "http://testnet.zec.rocks:9067",
            CliNetwork::Testnet
        ));
        assert!(is_insecure_remote_endpoint(
            "http://203.0.113.10:9067",
            CliNetwork::Mainnet
        ));

        // TLS https:// never triggers plaintext warning
        assert!(!is_insecure_remote_endpoint(
            "https://mainnet.lightwalletd.com:9067",
            CliNetwork::Mainnet
        ));
        assert!(!is_insecure_remote_endpoint(
            "https://testnet.zec.rocks:443",
            CliNetwork::Testnet
        ));

        // Local/private http:// and regtest do not trigger remote plaintext warning
        assert!(!is_insecure_remote_endpoint(
            "http://127.0.0.1:9067",
            CliNetwork::Mainnet
        ));
        assert!(!is_insecure_remote_endpoint(
            "http://localhost:28137",
            CliNetwork::Testnet
        ));
        assert!(!is_insecure_remote_endpoint(
            "http://[::1]:9067",
            CliNetwork::Mainnet
        ));
        assert!(!is_insecure_remote_endpoint(
            "http://192.168.1.50:9067",
            CliNetwork::Mainnet
        ));
        assert!(!is_insecure_remote_endpoint(
            "http://remote-regtest.example:28137",
            CliNetwork::Regtest
        ));
    }

    #[test]
    fn cli_scan_allow_insecure_remote_flag_defaults_false_and_accepts_opt_in() {
        use super::{Cli, Commands};
        use clap::Parser;

        let default_cli = Cli::try_parse_from([
            "zecaudit",
            "scan",
            "--uivk-file",
            "dummy.uivk",
            "--network",
            "mainnet",
            "--endpoint",
            "https://example.com:443",
        ])
        .expect("parse default scan CLI");
        match default_cli.command {
            Commands::Scan {
                allow_insecure_remote,
                ..
            } => assert!(
                !allow_insecure_remote,
                "--allow-insecure-remote must default to false"
            ),
            _ => panic!("expected Scan subcommand"),
        }

        let opt_in_cli = Cli::try_parse_from([
            "zecaudit",
            "scan",
            "--uivk-file",
            "dummy.uivk",
            "--network",
            "testnet",
            "--endpoint",
            "http://198.51.100.1:9067",
            "--allow-insecure-remote",
        ])
        .expect("parse opt-in scan CLI");
        match opt_in_cli.command {
            Commands::Scan {
                allow_insecure_remote,
                ..
            } => assert!(
                allow_insecure_remote,
                "--allow-insecure-remote must parse as true when passed"
            ),
            _ => panic!("expected Scan subcommand"),
        }
    }

    #[test]
    fn verify_report_requires_csv_unless_json_only_and_enforces_expected_pubkey() {
        let dir = temp_test_dir("p0_verify_hardening");
        let db_path = dir.join("verify.db");
        let issuer_key_path = dir.join(".secrets").join("issuer.key");
        let attacker_key_path = dir.join(".secrets").join("attacker.key");
        let pubkey_file = dir.join("issuer.pub");
        let out_dir = dir.join("reports_out");
        let forged_dir = dir.join("forged_out");

        let mut store = AuditStore::open(&db_path).expect("open db");
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &"aa".repeat(32),
                20,
                &sample_payments(),
            )
            .expect("record scan");
        drop(store);

        let exported = export_reports(
            &db_path,
            &issuer_key_path,
            &out_dir,
            false,
            Some("Official Issuer"),
            DEFAULT_MIN_CONFIRMATIONS,
            None,
            true,
        )
        .expect("export official report");

        // Export public key cleanly to file and confirm private key bytes are never written.
        let pk_res = export_public_key(&issuer_key_path, &pubkey_file).expect("export pubkey");
        assert_eq!(pk_res.public_key_hex, exported.public_key_hex);
        let pubkey_file_text = fs::read_to_string(&pubkey_file).expect("read pubkey file");
        assert_eq!(pubkey_file_text.trim(), exported.public_key_hex);
        let priv_hex = fs::read_to_string(&issuer_key_path).expect("read priv");
        assert!(!pubkey_file_text.contains(priv_hex.trim()));

        let json_path = out_dir.join("audit_report.json");
        let csv_path = out_dir.join("audit_report.csv");

        // Verify pinning with both raw hex and exported pubkey file succeeds.
        verify_report_file(
            &json_path,
            VerifyOptions {
                expected_pubkey: Some(&exported.public_key_hex),
                ..Default::default()
            },
        )
        .expect("raw hex expected-pubkey must verify VALID");
        let pubkey_path_str = pubkey_file.display().to_string();
        verify_report_file(
            &json_path,
            VerifyOptions {
                expected_pubkey: Some(&pubkey_path_str),
                ..Default::default()
            },
        )
        .expect("file expected-pubkey must verify VALID");

        // Deleting audit_report.csv MUST fail with CsvFileMissing unless --json-only is set.
        fs::remove_file(&csv_path).expect("delete csv");
        assert!(matches!(
            verify_report_file(
                &json_path,
                VerifyOptions {
                    expected_pubkey: Some(&exported.public_key_hex),
                    ..Default::default()
                },
            ),
            Err(ReportError::CsvFileMissing(_))
        ));
        verify_report_file(
            &json_path,
            VerifyOptions {
                json_only: true,
                expected_pubkey: Some(&exported.public_key_hex),
                ..Default::default()
            },
        )
        .expect("--json-only must allow verifying JSON without companion CSV");

        // Attacker re-signs a forged report with their own Ed25519 key -> must fail PublicKeyMismatch!
        let forged = export_reports(
            &db_path,
            &attacker_key_path,
            &forged_dir,
            false,
            Some("Forged Issuer"),
            DEFAULT_MIN_CONFIRMATIONS,
            None,
            true,
        )
        .expect("export forged report");
        assert_ne!(forged.public_key_hex, exported.public_key_hex);
        let forged_json = forged_dir.join("audit_report.json");
        assert!(matches!(
            verify_report_file(
                &forged_json,
                VerifyOptions {
                    expected_pubkey: Some(&pubkey_path_str),
                    ..Default::default()
                },
            ),
            Err(ReportError::PublicKeyMismatch { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn deep_reorg_walks_back_past_window_to_common_ancestor() {
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");

        // Build checkpoints for blocks 1..=110 on original chain A.
        let checkpoints: Vec<(u64, String)> = (1u64..=110)
            .map(|h| (h, format!("chainA_{h:058}")))
            .collect();
        let hash_110 = checkpoints.last().unwrap().1.clone();

        let make_pay = |tx_byte: &str, height: u64| DetectedPayment {
            network: "regtest",
            txid: tx_byte.repeat(32),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 10_000_000,
            block_height: height,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: "Sapling shielded transaction.",
            memo_status: MemoStatus::Empty,
            memo_text: None,
        };

        let payments = vec![
            make_pay("11", 85),  // finalized ancestor (below fork)
            make_pay("22", 94),  // orphaned in deep reorg (beyond 10-block window!)
            make_pay("33", 108), // orphaned in shallow window
        ];

        store
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &hash_110,
                20,
                &payments,
                &checkpoints,
                None,
            )
            .expect("record initial chain A scan");
        assert_eq!(store.donation_count().unwrap(), 3);

        // Simulate a 19-block deep reorg: blocks 1..=91 match chain A, blocks 92..=110 diverged to chain B.
        // With reorg_window = 10, initial anchor 99 diverges, forcing backward walk until common ancestor <= 91!
        let (rollback_height, counts) =
            resolve_reorg_and_recovery(&mut store, "regtest", 110, 110, 10, |h| async move {
                if h <= 91 {
                    Ok(Some(format!("chainA_{h:058}")))
                } else {
                    Ok(Some(format!("chainB_{h:058}")))
                }
            })
            .await
            .expect("deep reorg rollback must succeed")
            .expect("deep reorg must be detected");

        assert!(
            rollback_height <= 92,
            "deep reorg must walk back past 10-block window (got {rollback_height})"
        );
        // Both height 94 (deep orphan) and height 108 (shallow orphan) must be removed; height 85 kept!
        assert_eq!(counts.deleted_donations, 2);
        assert_eq!(store.donation_count().unwrap(), 1);
        let remaining = store.list_donations("regtest").unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].block_height, 85);
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            Some(rollback_height)
        );
    }

    #[tokio::test]
    async fn interrupted_rollback_recovers_automatically_and_shorter_tip_never_corrupts_db() {
        let mut store = AuditStore::open_in_memory().expect("open in-memory db");

        let checkpoints: Vec<(u64, String)> = (1u64..=110)
            .map(|h| (h, format!("canon_{h:059}")))
            .collect();
        let hash_110 = checkpoints.last().unwrap().1.clone();

        let finalized = DetectedPayment {
            network: "regtest",
            txid: "11".repeat(32),
            pool: DetectedPool::Sapling,
            output_index: 0,
            amount_zat: 50_000_000,
            block_height: 50,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: "Sapling shielded transaction.",
            memo_status: MemoStatus::Empty,
            memo_text: None,
        };
        let mut initial = vec![finalized.clone()];
        initial.extend(sample_payments()); // 108, 108, 110

        store
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &hash_110,
                20,
                &initial,
                &checkpoints,
                None,
            )
            .expect("record scan 1");

        // 1. Trigger rollback and simulate crash BEFORE record_scan_run_with_state completes.
        let (rb1, _) =
            resolve_reorg_and_recovery(&mut store, "regtest", 110, 110, 10, |h| async move {
                if h < 105 {
                    Ok(Some(format!("canon_{h:059}")))
                } else {
                    Ok(Some(format!("fork_{h:060}")))
                }
            })
            .await
            .expect("rollback 1")
            .expect("reorg detected");
        assert_eq!(rb1, 100);
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            Some(100)
        );

        // Next run after crash MUST still detect pending_rollback_height == 100 and recover automatically!
        let (rb_recover, _) =
            resolve_reorg_and_recovery(&mut store, "regtest", 112, 112, 10, |h| async move {
                if h < 105 {
                    Ok(Some(format!("canon_{h:059}")))
                } else {
                    Ok(Some(format!("fork_{h:060}")))
                }
            })
            .await
            .expect("recovery check")
            .expect("interrupted rollback must trigger recovery");
        assert_eq!(rb_recover, 100);

        // Completing the rescan clears pending_rollback_height atomically.
        let post_checkpoints: Vec<(u64, String)> = (100u64..=112)
            .map(|h| (h, format!("fork_{h:060}")))
            .collect();
        store
            .record_scan_run_with_state(
                "regtest",
                "http://127.0.0.1:28137",
                100,
                112,
                &post_checkpoints.last().unwrap().1,
                20,
                &[],
                &post_checkpoints,
                None,
            )
            .expect("commit recovery scan");
        assert_eq!(
            store
                .get_network_state("regtest")
                .unwrap()
                .pending_rollback_height,
            None
        );

        // 2. Chain tip shorter than stored end_height (tip=92 < stored=112) rolls back cleanly to <= 92.
        let (rb_short, _) =
            resolve_reorg_and_recovery(&mut store, "regtest", 92, 92, 10, |h| async move {
                Ok(Some(format!("canon_{h:059}")))
            })
            .await
            .expect("shorter tip rollback")
            .expect("shorter tip must trigger rollback");
        assert!(rb_short <= 92);

        // 3. Store strictly refuses writing any scan_runs row with start_height > end_height.
        let invalid = store.record_scan_run_with_state(
            "regtest",
            "http://127.0.0.1:28137",
            200,
            92,
            &format!("canon_{:059}", 92),
            20,
            &[],
            &[],
            None,
        );
        assert!(matches!(
            invalid,
            Err(StoreError::InvalidHeightRange {
                start_height: 200,
                end_height: 92,
            })
        ));
    }

    #[test]
    fn cumulative_scanned_height_range_and_scan_gap_rejection() {
        let dir = temp_test_dir("p0_cumulative_gap");
        let db_path = dir.join("cum.db");
        let key_path = dir.join(".secrets").join("signing.key");

        let mut store = AuditStore::open(&db_path).expect("open db");
        // Run 1: blocks 1..=110
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &"aa".repeat(32),
                20,
                &sample_payments(),
            )
            .expect("run 1");

        // Gap validation: contiguous 111 allowed; gap 150 rejected unless allow_gap=true.
        assert!(validate_no_scan_gap(Some(110), 111, false).is_ok());
        assert!(validate_no_scan_gap(Some(110), 100, false).is_ok());
        assert!(matches!(
            validate_no_scan_gap(Some(110), 150, false),
            Err(ScanError::ScanRangeGap {
                prior_end_height: 110,
                requested_start_height: 150,
            })
        ));
        assert!(validate_no_scan_gap(Some(110), 150, true).is_ok());

        // Run 2: incremental scan 111..=120
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                111,
                120,
                &"bb".repeat(32),
                20,
                &[],
            )
            .expect("run 2");

        let (signing_key, _) = load_or_generate_signing_key(&key_path).expect("signing key");
        let (report, _) = build_signed_report(
            &store,
            &signing_key,
            false,
            None,
            DEFAULT_MIN_CONFIRMATIONS,
            None,
        )
        .expect("build report");
        assert_eq!(report.metadata.start_height, 1);
        assert_eq!(report.metadata.end_height, 120);
        assert_eq!(report.metadata.scanned_height_range, "1..=120");
        assert_eq!(report.metadata.total_scan_runs, 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn incremental_dynamic_gap_limit_advances_past_earlier_batches() {
        // Simulate an incremental scan (--start-height 111) where batch 0 (0..20) has NO new
        // activity in 111..=115, but prior SQLite state recorded max_used_transparent_index = 2
        // (from an earlier scan) AND a new donation arrives at child index 22 (batch 1).
        let new_activity_indices = [22u32];
        let mut batches_visited = Vec::new();

        let total_scanned =
            run_dynamic_gap_batches_with_floor(20, Some(2), |batch_start, gap_limit| {
                batches_visited.push(batch_start);
                let batch_end = batch_start + gap_limit;
                let had_activity = new_activity_indices
                    .iter()
                    .any(|&idx| idx >= batch_start && idx < batch_end);
                Ok::<(u32, bool), ()>((gap_limit, had_activity))
            })
            .expect("incremental dynamic gap scan");

        // Must NOT stop at batch 0; must scan batch 0 (0..20), batch 1 (20..40, finds index 22),
        // and batch 2 (40..60, empty trailing gap).
        assert_eq!(batches_visited, vec![0, 20, 40]);
        assert_eq!(total_scanned, 60);
    }

    #[test]
    fn disjoint_scan_ranges_detect_coverage_gaps_in_json_and_pdf() {
        let dir = temp_test_dir("disjoint_coverage_gaps");
        let db_path = dir.join("gaps.db");
        let key_path = dir.join(".secrets").join("signing.key");
        let out_dir = dir.join("reports_out");

        let mut store = AuditStore::open(&db_path).expect("open gaps db");
        // Scan run 1: blocks 100..=200
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                100,
                200,
                &"aa".repeat(32),
                20,
                &[],
            )
            .expect("record run 1");
        // Scan run 2: disjoint range 500..=600 (leaving 201..=499 unscanned!)
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                500,
                600,
                &"bb".repeat(32),
                20,
                &[],
            )
            .expect("record run 2");
        drop(store);

        let exported = export_reports(
            &db_path,
            &key_path,
            &out_dir,
            false,
            Some("Gap Test Org"),
            DEFAULT_MIN_CONFIRMATIONS,
            None,
            true,
        )
        .expect("export gap report");

        let json_path = out_dir.join("audit_report.json");
        let pdf_path = out_dir.join("audit_report.pdf");
        verify_report_file(
            &json_path,
            VerifyOptions {
                expected_pubkey: Some(&exported.public_key_hex),
                ..Default::default()
            },
        )
        .expect("gap report must verify VALID");

        let json_text = fs::read_to_string(&json_path).expect("read json");
        let pdf_bytes = fs::read(&pdf_path).expect("read pdf");
        let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("parse json");

        assert_eq!(parsed["metadata"]["coverage_complete"], false);
        assert_eq!(
            parsed["metadata"]["scanned_ranges"],
            serde_json::json!(["100..=200", "500..=600"])
        );
        assert_eq!(
            parsed["metadata"]["unscanned_gaps"],
            serde_json::json!(["201..=499"])
        );
        assert_eq!(
            parsed["metadata"]["scanned_height_range"],
            "100..=200, 500..=600 (GAPS: 201..=499)"
        );
        let completeness = parsed["methodology_and_limitations"]["data_completeness"]
            .as_str()
            .expect("data_completeness");
        assert!(completeness.contains("INCOMPLETE COVERAGE"));
        assert!(completeness.contains("201..=499"));

        let pdf_lossy = String::from_utf8_lossy(&pdf_bytes);
        assert!(pdf_lossy.contains("100..=200, 500..=600 (GAPS: 201..=499)"));
        assert!(pdf_lossy.contains("INCOMPLETE COVERAGE"));
        assert!(pdf_lossy.contains("201..=499"));

        // Verify contiguous merging produces coverage_complete: true and empty unscanned_gaps.
        let mut store2 = AuditStore::open_in_memory().expect("in-memory db");
        store2
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                100,
                &"aa".repeat(32),
                20,
                &[],
            )
            .unwrap();
        store2
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                101,
                200,
                &"bb".repeat(32),
                20,
                &[],
            )
            .unwrap();
        let (sk, _) = load_or_generate_signing_key(&key_path).unwrap();
        let (contiguous_report, _) =
            build_signed_report(&store2, &sk, false, None, DEFAULT_MIN_CONFIRMATIONS, None)
                .unwrap();
        assert_eq!(contiguous_report.metadata.coverage_complete, Some(true));
        assert_eq!(contiguous_report.metadata.scanned_ranges, vec!["1..=200"]);
        assert_eq!(contiguous_report.metadata.unscanned_gaps, Some(Vec::new()));
        assert_eq!(contiguous_report.metadata.scanned_height_range, "1..=200");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verification_and_risk_axes_and_v01x_report_backward_compatibility() {
        let dir = temp_test_dir("v020_axes_compat");
        let db_path = dir.join("axes.db");
        let key_path = dir.join(".secrets").join("signing.key");
        let out_dir = dir.join("reports_out");

        let mut payments = sample_payments();
        // Add a transparent-input donation to cover all 3 verification_status categories.
        payments.push(DetectedPayment {
            network: "regtest",
            txid: "dd".repeat(32),
            pool: DetectedPool::Transparent,
            output_index: 0,
            amount_zat: 10_000_000,
            block_height: 109,
            detected: true,
            sender_identified: true,
            classification: PaymentClassification::NoRiskIndicators,
            limitations: "Transparent inputs are observable on-chain as UTXO outpoints; real-world sender identity cannot be established from on-chain data alone.",
            memo_status: MemoStatus::NotApplicable,
            memo_text: None,
        });

        let mut store = AuditStore::open(&db_path).expect("open db");
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &"ab".repeat(32),
                20,
                &payments,
            )
            .expect("record scan");
        drop(store);

        let exported = export_reports(
            &db_path,
            &key_path,
            &out_dir,
            false,
            Some("Axes Verification Org"),
            DEFAULT_MIN_CONFIRMATIONS,
            None,
            true,
        )
        .expect("export v0.2.0 report");

        assert!(exported.report_id.starts_with("zecaudit-"));
        assert_eq!(exported.signing_key_fingerprint.len(), 16);

        let json_path = out_dir.join("audit_report.json");
        let pdf_path = out_dir.join("audit_report.pdf");
        verify_report_file(
            &json_path,
            VerifyOptions {
                expected_pubkey: Some(&exported.public_key_hex),
                ..Default::default()
            },
        )
        .expect("v0.2.0 report must verify VALID");

        let json_text = fs::read_to_string(&json_path).expect("read json");
        let pdf_bytes = fs::read(&pdf_path).expect("read pdf");
        let parsed: serde_json::Value = serde_json::from_str(&json_text).expect("parse json");

        assert_eq!(parsed["metadata"]["report_id"], exported.report_id);
        assert_eq!(
            parsed["metadata"]["signing_key_fingerprint"],
            exported.signing_key_fingerprint
        );
        let pdf_lossy = String::from_utf8_lossy(&pdf_bytes);
        assert!(pdf_lossy.contains(&exported.report_id));
        assert!(pdf_lossy.contains(&exported.signing_key_fingerprint));

        let p_list = parsed["payments"].as_array().expect("payments array");
        assert_eq!(p_list.len(), 4);
        // Block 108 sapling & ironwood -> shielded unverifiable
        assert_eq!(
            p_list[0]["verification_status"],
            VERIFICATION_SHIELDED_UNVERIFIABLE
        );
        assert_eq!(
            p_list[0]["risk_assessment"],
            RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY
        );
        assert_eq!(
            p_list[0]["classification"],
            "Insufficient information / Unverifiable"
        );
        // Block 109 transparent with transparent inputs -> transparent inputs inspected
        assert_eq!(
            p_list[2]["verification_status"],
            VERIFICATION_TRANSPARENT_INSPECTED
        );
        assert_eq!(p_list[2]["risk_assessment"], RISK_ASSESSMENT_NO_FLAGS);
        // Block 110 transparent funded from shielded pool -> shielded-funded transparent output
        assert_eq!(
            p_list[3]["verification_status"],
            VERIFICATION_SHIELDED_FUNDED_TRANSPARENT
        );
        assert_eq!(
            p_list[3]["risk_assessment"],
            RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY
        );

        // Backward compatibility: verify a legacy v0.1.0-shaped signed report (missing all v0.1.2 & v0.2.0 optional fields).
        let (sk, _) = load_or_generate_signing_key(&key_path).expect("load signing key");
        let mut legacy_report: SignedAuditReport =
            serde_json::from_str(&json_text).expect("parse struct");
        legacy_report.metadata.report_schema_version =
            crate::report::REPORT_SCHEMA_VERSION_1_0_0.to_string();
        legacy_report.metadata.tool_version = "0.1.0".to_string();
        legacy_report.metadata.report_id = None;
        legacy_report.metadata.signing_key_fingerprint = None;
        legacy_report.metadata.scanned_ranges.clear();
        legacy_report.metadata.unscanned_gaps = None;
        legacy_report.metadata.coverage_complete = None;
        legacy_report.metadata.min_confirmations_applied = None;
        legacy_report.metadata.excluded_unconfirmed_count = None;
        legacy_report.metadata.pool_coverage = None;
        legacy_report.metadata.missing_prev_hash_override = None;
        legacy_report.metadata.scan_integrity = None;
        legacy_report.bundle_manifest = None;
        for p in &mut legacy_report.payments {
            p.confirmations = None;
            p.verification_status = None;
            p.risk_assessment = None;
        }
        // Re-sign using canonical struct serialization (identical to v0.1.0's CanonicalPayloadRef).
        use ed25519_dalek::Signer;
        use sha2::{Digest, Sha256};
        #[derive(serde::Serialize)]
        struct LegacyPayload<'a, M, L, S, P> {
            metadata: &'a M,
            methodology_and_limitations: &'a L,
            summary: &'a S,
            payments: &'a [P],
            csv_sha256: &'a str,
        }
        let legacy_canon = serde_json::to_vec(&LegacyPayload {
            metadata: &legacy_report.metadata,
            methodology_and_limitations: &legacy_report.methodology_and_limitations,
            summary: &legacy_report.summary,
            payments: &legacy_report.payments,
            csv_sha256: &legacy_report.csv_sha256,
        })
        .unwrap();
        legacy_report.signature.payload_sha256 = hex::encode(Sha256::digest(&legacy_canon));
        legacy_report.signature.signature_hex = hex::encode(sk.sign(&legacy_canon).to_bytes());
        let legacy_json = serde_json::to_string_pretty(&legacy_report).unwrap();
        // Confirm the legacy JSON truly omits all v0.2.0 fields.
        assert!(!legacy_json.contains("\"report_id\""));
        assert!(!legacy_json.contains("\"verification_status\""));
        assert!(!legacy_json.contains("\"confirmations\""));
        verify_report_json(&legacy_json)
            .expect("legacy v0.1.0/v0.1.1/v0.1.2 report must still verify VALID");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn min_confirmations_filters_unconfirmed_donations_and_records_metadata() {
        let dir = temp_test_dir("v020_min_conf");
        let db_path = dir.join("conf.db");
        let key_path = dir.join(".secrets").join("signing.key");
        let out_dir = dir.join("reports_out");

        let payments = vec![
            DetectedPayment {
                network: "regtest",
                txid: "11".repeat(32),
                pool: DetectedPool::Ironwood,
                output_index: 0,
                amount_zat: 100_000_000,
                block_height: 100, // 11 confirmations at tip 110
                detected: true,
                sender_identified: false,
                classification: PaymentClassification::Unverifiable,
                limitations: "Ironwood shielded.",
                memo_status: MemoStatus::Empty,
                memo_text: None,
            },
            DetectedPayment {
                network: "regtest",
                txid: "22".repeat(32),
                pool: DetectedPool::Sapling,
                output_index: 0,
                amount_zat: 50_000_000,
                block_height: 108, // 3 confirmations at tip 110
                detected: true,
                sender_identified: false,
                classification: PaymentClassification::Unverifiable,
                limitations: "Sapling shielded.",
                memo_status: MemoStatus::Empty,
                memo_text: None,
            },
            DetectedPayment {
                network: "regtest",
                txid: "33".repeat(32),
                pool: DetectedPool::Transparent,
                output_index: 0,
                amount_zat: 25_000_000,
                block_height: 110, // 1 confirmation at tip 110
                detected: true,
                sender_identified: false,
                classification: PaymentClassification::Unverifiable,
                limitations: "Shielded-funded transparent.",
                memo_status: MemoStatus::NotApplicable,
                memo_text: None,
            },
        ];

        let mut store = AuditStore::open(&db_path).expect("open db");
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &"cc".repeat(32),
                20,
                &payments,
            )
            .expect("record scan");
        drop(store);

        let exported = export_reports(&db_path, &key_path, &out_dir, false, None, 5, None, true)
            .expect("export min_conf");
        assert_eq!(exported.min_confirmations_applied, 5);
        assert_eq!(exported.excluded_unconfirmed_count, 2);
        assert_eq!(exported.payments_count, 1);

        let json_path = out_dir.join("audit_report.json");
        verify_report_file(
            &json_path,
            VerifyOptions {
                expected_pubkey: Some(&exported.public_key_hex),
                ..Default::default()
            },
        )
        .expect("filtered report must verify VALID");

        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&json_path).unwrap()).unwrap();
        assert_eq!(parsed["metadata"]["min_confirmations_applied"], 5);
        assert_eq!(parsed["metadata"]["excluded_unconfirmed_count"], 2);
        assert_eq!(parsed["payments"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["payments"][0]["block_height"], 100);
        assert_eq!(parsed["payments"][0]["confirmations"], 11);
        assert_eq!(parsed["summary"]["total"]["total_zat"], 100_000_000);

        let pdf_lossy =
            String::from_utf8_lossy(&fs::read(out_dir.join("audit_report.pdf")).unwrap())
                .into_owned();
        assert!(pdf_lossy.contains("5 block(s) (2 payment(s) excluded below threshold)"));
        assert!(pdf_lossy.contains("Conf: 11"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multipage_pdf_summary_table_and_unbroken_200char_memo_wrapping() {
        let dir = temp_test_dir("v020_multipage_pdf");
        let db_path = dir.join("multi.db");
        let key_path = dir.join(".secrets").join("signing.key");
        let out_dir = dir.join("reports_out");

        let unbroken_memo = format!("https://example.org/{}", "x".repeat(180));
        assert_eq!(unbroken_memo.len(), 200);
        let wrapped = wrap_words(&unbroken_memo, 96);
        assert!(wrapped.len() >= 3);
        assert!(
            wrapped.iter().all(|l| l.len() <= 96),
            "every wrapped line must respect max_chars"
        );

        let mut payments = Vec::new();
        for i in 0u32..35 {
            let pool = match i % 4 {
                0 => DetectedPool::Transparent,
                1 => DetectedPool::Sapling,
                2 => DetectedPool::Orchard,
                _ => DetectedPool::Ironwood,
            };
            let is_t_inspected = pool == DetectedPool::Transparent;
            payments.push(DetectedPayment {
                network: "regtest",
                txid: format!("{i:064x}"),
                pool,
                output_index: i,
                amount_zat: 10_000_000,
                block_height: 100 + u64::from(i),
                detected: true,
                sender_identified: is_t_inspected,
                classification: if is_t_inspected {
                    PaymentClassification::NoRiskIndicators
                } else {
                    PaymentClassification::Unverifiable
                },
                limitations: if is_t_inspected {
                    "Transparent inputs are observable on-chain as UTXO outpoints; real-world sender identity cannot be established from on-chain data alone."
                } else {
                    "Shielded transaction: origin is cryptographically hidden."
                },
                memo_status: if is_t_inspected {
                    MemoStatus::NotApplicable
                } else {
                    MemoStatus::Text
                },
                memo_text: if is_t_inspected {
                    None
                } else {
                    Some(unbroken_memo.clone())
                },
            });
        }

        let mut store = AuditStore::open(&db_path).expect("open db");
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                140,
                &"dd".repeat(32),
                20,
                &payments,
            )
            .expect("record 35 donations");
        drop(store);

        let exported = export_reports(
            &db_path,
            &key_path,
            &out_dir,
            true,
            Some("MultiPage Audit Org"),
            DEFAULT_MIN_CONFIRMATIONS,
            None,
            true,
        )
        .expect("export 35-donation report");
        assert_eq!(exported.payments_count, 35);

        verify_report_file(
            &out_dir.join("audit_report.json"),
            VerifyOptions {
                expected_pubkey: Some(&exported.public_key_hex),
                ..Default::default()
            },
        )
        .expect("multi-page report must verify VALID");

        let pdf_bytes = fs::read(out_dir.join("audit_report.pdf")).expect("read pdf");
        assert!(pdf_bytes.starts_with(b"%PDF-1."));
        assert!(pdf_bytes.ends_with(b"%%EOF\n") || pdf_bytes.ends_with(b"%%EOF"));
        let pdf_lossy = String::from_utf8_lossy(&pdf_bytes);
        assert!(pdf_lossy.contains("2. Donation Summary by Pool"));
        assert!(pdf_lossy.contains("Transparent (p2pkh)"));
        assert!(pdf_lossy.contains("Ironwood (NU6.3)"));
        assert!(pdf_lossy.contains("TOTAL"));
        assert!(pdf_lossy.contains("Page 1 of "));
        assert!(pdf_lossy.contains("Page 2 of "));
        assert!(pdf_lossy.contains("Page 3 of "));
        // Verify the unbroken 200-char memo was wrapped (not emitted as a single 200-char PDF string).
        assert!(!pdf_lossy.contains(&unbroken_memo));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn readonly_sqlite_0444_permissive_key_warning_and_ufvk_rejection() {
        let dir = temp_test_dir("v020_hardening");
        let db_path = dir.join("readonly.db");
        let key_path = dir.join(".secrets").join("signing.key");
        let out_dir = dir.join("reports_out");

        // 1. UFVK rejection with clear Least Privilege error.
        assert_eq!(
            decode_uivk_str("uview1exampleufvkpayload", CliNetwork::Mainnet).unwrap_err(),
            KeyError::UfvkNotSupported
        );
        assert_eq!(
            decode_uivk_str("uviewtest1exampleufvkpayload", CliNetwork::Testnet).unwrap_err(),
            KeyError::UfvkNotSupported
        );
        assert!(
            KeyError::UfvkNotSupported
                .to_string()
                .contains("Least Privilege")
        );

        // 2. Permissive key file permission warning detection (0644 vs 0600 on Unix).
        let perm_key = dir.join("perm.uivk");
        fs::write(&perm_key, "placeholder\n").expect("write perm key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&perm_key, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(check_permissive_unix_permissions(&perm_key).unwrap());
            assert!(warn_if_permissive_key_file(&perm_key, "UIVK").unwrap());
            fs::set_permissions(&perm_key, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(!check_permissive_unix_permissions(&perm_key).unwrap());
            assert!(!warn_if_permissive_key_file(&perm_key, "UIVK").unwrap());
        }

        // 3. Read-only 0444 SQLite database export succeeds via SQLITE_OPEN_READ_ONLY.
        let mut store = AuditStore::open(&db_path).expect("create db");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let db_mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                db_mode, 0o600,
                "newly created SQLite DB must have 0600 mode"
            );
        }
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &"ee".repeat(32),
                20,
                &sample_payments(),
            )
            .expect("record scan");
        drop(store);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o444)).unwrap();
        }
        let exported = export_reports(
            &db_path,
            &key_path,
            &out_dir,
            false,
            None,
            DEFAULT_MIN_CONFIRMATIONS,
            None,
            true,
        )
        .expect("export-report must succeed on a 0444 read-only SQLite database");
        assert_eq!(exported.payments_count, 3);
        verify_report_file(
            &out_dir.join("audit_report.json"),
            VerifyOptions {
                expected_pubkey: Some(&exported.public_key_hex),
                ..Default::default()
            },
        )
        .expect("report exported from read-only DB must verify VALID");

        // 4. Negative integer corruption in SQLite triggers explicit IntegerOverflow (not u64::MAX wrap).
        let corrupt_db = dir.join("corrupt.db");
        let mut cstore = AuditStore::open(&corrupt_db).expect("create corrupt db");
        cstore
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &"ee".repeat(32),
                20,
                &sample_payments(),
            )
            .expect("record scan");
        drop(cstore);
        {
            let raw_conn = rusqlite::Connection::open(&corrupt_db).unwrap();
            raw_conn
                .execute(
                    "UPDATE donations SET amount_zat = -5 WHERE block_height = 110",
                    [],
                )
                .unwrap();
        }
        let ro_store = AuditStore::open_read_only(&corrupt_db).unwrap();
        assert!(matches!(
            ro_store.list_donations("regtest"),
            Err(StoreError::IntegerOverflow(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sqlite_uri_encoding_immutable_fallback_and_precreated_0600_db() {
        // 1. Verify percent-encoding of %, ?, #, spaces while preserving `/`.
        let encoded = encode_sqlite_uri_path(std::path::Path::new(
            "/tmp/dir?with#chars/100% safe name.db",
        ));
        assert_eq!(encoded, "/tmp/dir%3fwith%23chars/100%25%20safe%20name.db");

        let dir = temp_test_dir("v021_uri_0600");
        let tricky_dir = dir.join("dir?with#chars");
        let db_path = tricky_dir.join("audit%1.db");

        // 2. Creating a brand-new DB pre-creates the file with 0600 mode on Unix.
        let mut store = AuditStore::open(&db_path).expect("create db in special-char dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "newly created SQLite DB must be pre-created with 0600 permissions"
            );
        }
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &"11".repeat(32),
                20,
                &sample_payments(),
            )
            .expect("record scan run");
        drop(store);

        // 3. Re-opening an existing DB preserves existing data without resetting.
        let reopened = AuditStore::open(&db_path).expect("reopen existing db");
        assert_eq!(reopened.donation_count().unwrap(), 3);
        drop(reopened);

        // 4. Simulate a read-only probe failure so the percent-encoded `immutable=1` URI
        // fallback is exercised deterministically as both root and non-root.
        let ro_err = || {
            rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_READONLY),
                Some("simulated read-only probe failure".to_string()),
            )
        };

        let default_err =
            AuditStore::open_read_only_with_injected_probe_error(&db_path, false, Some(ro_err()))
                .err()
                .expect("open_read_only without opt-in must refuse automatic immutable=1 fallback");
        assert!(matches!(
            default_err,
            StoreError::ImmutableFallbackDisabled { .. }
        ));

        let ro_result =
            AuditStore::open_read_only_with_injected_probe_error(&db_path, true, Some(ro_err()));
        let ro_store = ro_result.expect(
            "open_read_only_with_options(..., true) must succeed on dir?with#chars via encoded URI",
        );
        let latest = ro_store
            .latest_scan_run_for_network("regtest")
            .unwrap()
            .expect("latest scan run must be readable");
        assert_eq!(latest.end_height, 110);
        assert_eq!(ro_store.donation_count().unwrap(), 3);
        drop(ro_store);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tricky_dir, fs::Permissions::from_mode(0o755));
            let _ = fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pdf_min_confirmations_all_excluded_message_and_max_supply_header_layout() {
        let dir = temp_test_dir("v021_pdf_edge_cases");
        let key_path = dir.join(".secrets").join("signing.key");

        // 1. P2-1 (excluded > 0): All recorded donations filtered out by --min-confirmations 5.
        let db_filtered = dir.join("all_excluded.db");
        let out_filtered = dir.join("out_filtered");
        let mut store = AuditStore::open(&db_filtered).expect("open filtered db");
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &"aa".repeat(32),
                20,
                &sample_payments(),
            )
            .expect("record 3 donations at 108/110 (max 3 confs)");
        drop(store);

        let exported_filtered = export_reports(
            &db_filtered,
            &key_path,
            &out_filtered,
            false,
            Some("Threshold Audit Org"),
            5,
            None,
            true,
        )
        .expect("export report with all payments excluded");
        assert_eq!(exported_filtered.payments_count, 0);
        assert_eq!(exported_filtered.excluded_unconfirmed_count, 3);
        verify_report_file(
            &out_filtered.join("audit_report.json"),
            VerifyOptions {
                expected_pubkey: Some(&exported_filtered.public_key_hex),
                ..Default::default()
            },
        )
        .expect("all-excluded report must verify VALID");

        let filtered_pdf =
            String::from_utf8_lossy(&fs::read(out_filtered.join("audit_report.pdf")).unwrap())
                .into_owned();
        assert!(
            filtered_pdf.contains("--min-confirmations 5 threshold"),
            "PDF Section 3 must mention --min-confirmations threshold when all donations are excluded"
        );
        assert!(
            filtered_pdf.contains("3 recorded payment\\(s\\) excluded")
                || filtered_pdf.contains("3 recorded payment(s) excluded"),
            "PDF Section 3 must state the exact count of excluded payments"
        );
        assert!(
            !filtered_pdf
                .contains("No confirmed donations were recorded for the scanned block range."),
            "PDF Section 3 must not claim zero donations were recorded when donations were excluded by threshold"
        );

        // 2. P2-1 (excluded == 0): Truly empty scan still prints the standard empty message.
        let db_empty = dir.join("truly_empty.db");
        let out_empty = dir.join("out_empty");
        let mut empty_store = AuditStore::open(&db_empty).expect("open empty db");
        empty_store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                50,
                &"bb".repeat(32),
                20,
                &[],
            )
            .expect("record empty scan");
        drop(empty_store);
        let _ = export_reports(
            &db_empty, &key_path, &out_empty, false, None, 1, None, false,
        )
        .expect("export truly empty report");
        let empty_pdf =
            String::from_utf8_lossy(&fs::read(out_empty.join("audit_report.pdf")).unwrap())
                .into_owned();
        assert!(
            empty_pdf.contains("No confirmed donations were recorded for the scanned block range.")
        );

        // 3. P2-2: Theoretical maximum Zcash supply (21,000,000 ZEC = 2,100,000,000,000,000 zat)
        // on Mainnet height 3684749 must wrap cleanly inside DONATION_HEADER_MAX_CHARS without overflow.
        let db_huge = dir.join("huge_amount.db");
        let out_huge = dir.join("out_huge");
        let max_supply_zat: u64 = 2_100_000_000_000_000;
        let huge_payment = DetectedPayment {
            network: "mainnet",
            txid: "ff".repeat(32),
            pool: DetectedPool::Ironwood,
            output_index: 0,
            amount_zat: max_supply_zat,
            block_height: 3_684_749,
            detected: true,
            sender_identified: false,
            classification: PaymentClassification::Unverifiable,
            limitations: "Ironwood (NU6.3) shielded transaction: origin hidden.",
            memo_status: MemoStatus::Empty,
            memo_text: None,
        };
        let mut huge_store = AuditStore::open(&db_huge).expect("open huge db");
        huge_store
            .record_scan_run(
                "mainnet",
                "https://zec.rocks:443",
                3_684_700,
                3_784_748,
                &"cc".repeat(32),
                20,
                &[huge_payment],
            )
            .expect("record max-supply donation");
        drop(huge_store);

        let exported_huge = export_reports(
            &db_huge,
            &key_path,
            &out_huge,
            false,
            Some("Max Supply Treasury"),
            1,
            None,
            false,
        )
        .expect("export max-supply report");
        let report_huge: SignedAuditReport =
            serde_json::from_slice(&fs::read(out_huge.join("audit_report.json")).unwrap())
                .expect("parse huge report");
        assert_eq!(report_huge.payments.len(), 1);
        let header_lines = format_donation_header_lines(0, &report_huge.payments[0]);
        assert!(
            header_lines.len() >= 2,
            "extreme Mainnet height + 21M ZEC header must wrap onto multiple lines instead of overflowing"
        );
        assert!(
            header_lines
                .iter()
                .all(|line| line.len() <= DONATION_HEADER_MAX_CHARS),
            "every header line must stay within {DONATION_HEADER_MAX_CHARS} chars: {header_lines:?}"
        );
        assert_eq!(
            header_lines.last().unwrap(),
            "21000000.00000000 ZEC (2100000000000000 zat)"
        );

        verify_report_file(
            &out_huge.join("audit_report.json"),
            VerifyOptions {
                expected_pubkey: Some(&exported_huge.public_key_hex),
                ..Default::default()
            },
        )
        .expect("max-supply report must verify VALID");
        let huge_pdf =
            String::from_utf8_lossy(&fs::read(out_huge.join("audit_report.pdf")).unwrap())
                .into_owned();
        assert!(huge_pdf.contains("21000000.00000000"));
        assert!(huge_pdf.contains("2100000000000000"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nu7_and_nu8_branch_ids_and_mainnet_activation_heights() {
        use zcash_protocol::consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters};

        // Branch ID recognition for NU7 (0x77190ad9) and NU8 (0x42e13092).
        assert_eq!(BranchId::try_from(0x7719_0ad9), Ok(BranchId::Nu7));
        assert_eq!(BranchId::try_from(0x42e1_3092), Ok(BranchId::Nu8));
        assert_eq!(u32::from(BranchId::Nu7), 0x7719_0ad9);
        assert_eq!(u32::from(BranchId::Nu8), 0x42e1_3092);

        // Mainnet activation heights.
        assert_eq!(
            CliNetwork::Mainnet.activation_height(NetworkUpgrade::Nu7),
            Some(BlockHeight::from_u32(3_543_405))
        );
        assert_eq!(
            CliNetwork::Mainnet.activation_height(NetworkUpgrade::Nu8),
            Some(BlockHeight::from_u32(3_685_000))
        );

        // BranchId::for_height across NU6.3 -> NU7 -> NU8 boundaries on Mainnet.
        assert_eq!(
            BranchId::for_height(&CliNetwork::Mainnet, BlockHeight::from_u32(3_543_404)),
            BranchId::Nu6_3
        );
        assert_eq!(
            BranchId::for_height(&CliNetwork::Mainnet, BlockHeight::from_u32(3_543_405)),
            BranchId::Nu7
        );
        assert_eq!(
            BranchId::for_height(&CliNetwork::Mainnet, BlockHeight::from_u32(3_646_622)),
            BranchId::Nu7
        );
        assert_eq!(
            BranchId::for_height(&CliNetwork::Mainnet, BlockHeight::from_u32(3_685_000)),
            BranchId::Nu8
        );

        // Local Z3 Regtest stays on NU6.3 from height 2 without forcing NU7/NU8.
        assert_eq!(
            BranchId::for_height(&CliNetwork::Regtest, BlockHeight::from_u32(108)),
            BranchId::Nu6_3
        );
    }

    #[test]
    fn nu7_v5_v6_and_nu8_v7_transaction_decoding() {
        use zcash_primitives::transaction::{Transaction, TransactionData, TxVersion};
        use zcash_protocol::consensus::{BlockHeight, BranchId};
        use zcash_protocol::value::{ZatBalance, Zatoshis};

        // Note: TxVersion::suggested_for_branch returns V6 for NU6.3, NU7, and NU8.
        // Transaction::read accepts v5/v6/v7 wire formats carrying those branch IDs.
        assert_eq!(
            TxVersion::suggested_for_branch(BranchId::Nu6_3),
            TxVersion::V6
        );
        assert_eq!(
            TxVersion::suggested_for_branch(BranchId::Nu7),
            TxVersion::V6
        );
        assert_eq!(
            TxVersion::suggested_for_branch(BranchId::Nu8),
            TxVersion::V6
        );

        // 1. NU7 (0x77190ad9) v5 transaction round-trip decode.
        let nu7_v5 = TransactionData::from_parts(
            TxVersion::V5,
            BranchId::Nu7,
            0,
            BlockHeight::from_u32(3_646_650),
            None,
            None,
            None,
            None,
        )
        .expect("build NU7 v5 tx")
        .freeze()
        .expect("freeze NU7 v5 tx");
        let mut v5_bytes = Vec::new();
        nu7_v5.write(&mut v5_bytes).expect("serialize NU7 v5 tx");
        let decoded_v5 = Transaction::read(&v5_bytes[..], BranchId::Nu7).expect("decode NU7 v5 tx");
        assert_eq!(decoded_v5.version(), TxVersion::V5);
        assert_eq!(decoded_v5.consensus_branch_id(), BranchId::Nu7);

        // 2. NU7 (0x77190ad9) v6 transaction round-trip decode.
        let nu7_v6 = TransactionData::from_parts_v6(
            BranchId::Nu7,
            0,
            BlockHeight::from_u32(3_646_650),
            None,
            None,
            None,
            None,
        )
        .freeze()
        .expect("freeze NU7 v6 tx");
        let mut v6_bytes = Vec::new();
        nu7_v6.write(&mut v6_bytes).expect("serialize NU7 v6 tx");
        let decoded_v6 = Transaction::read(&v6_bytes[..], BranchId::Nu7).expect("decode NU7 v6 tx");
        assert_eq!(decoded_v6.version(), TxVersion::V6);
        assert_eq!(decoded_v6.consensus_branch_id(), BranchId::Nu7);

        // 3. NU8 (0x42e13092) v7 transaction round-trip decode.
        let nu8_v7 = TransactionData::from_parts_v7(
            BranchId::Nu8,
            0,
            BlockHeight::from_u32(3_685_100),
            ZatBalance::zero(),
            |_| None,
            Zatoshis::ZERO,
            Zatoshis::ZERO,
            None,
            None,
            None,
            None,
        )
        .expect("build NU8 v7 tx")
        .freeze()
        .expect("freeze NU8 v7 tx");
        let mut v7_bytes = Vec::new();
        nu8_v7.write(&mut v7_bytes).expect("serialize NU8 v7 tx");
        let decoded_v7 = Transaction::read(&v7_bytes[..], BranchId::Nu8).expect("decode NU8 v7 tx");
        assert_eq!(decoded_v7.version(), TxVersion::V7);
        assert_eq!(decoded_v7.consensus_branch_id(), BranchId::Nu8);
    }

    #[test]
    fn malformed_raw_transaction_surfaces_sanitized_decode_detail() {
        use zcash_primitives::transaction::{Transaction, TransactionData, TxVersion};
        use zcash_protocol::consensus::{BlockHeight, BranchId};

        // Construct a full v5 transaction and patch bytes [8..12] to an unknown consensus branch ID (0xdeadbeef).
        let nu7_v5 = TransactionData::from_parts(
            TxVersion::V5,
            BranchId::Nu7,
            0,
            BlockHeight::from_u32(3_646_650),
            None,
            None,
            None,
            None,
        )
        .expect("build v5 tx")
        .freeze()
        .expect("freeze v5 tx");
        let mut patched = Vec::new();
        nu7_v5.write(&mut patched).expect("serialize v5 tx");
        patched[8..12].copy_from_slice(&0xdead_beef_u32.to_le_bytes());

        let read_err = Transaction::read(&patched[..], BranchId::Nu7)
            .expect_err("unknown branch id must fail Transaction::read");
        let detail = crate::scanner::sanitize_decode_error_detail(&read_err);
        let scan_err = ScanError::MalformedRawTransaction {
            block_height: 3_646_622,
            detail: detail.clone(),
        };
        let rendered = scan_err.to_string();
        assert!(rendered.contains("block height 3646622"));
        assert!(
            rendered.contains(&detail),
            "ScanError Display must include sanitized detail: {rendered}"
        );
        assert!(
            rendered.to_ascii_lowercase().contains("branch")
                && rendered.to_ascii_lowercase().contains("deadbeef"),
            "decoded detail must surface the unrecognized branch ID: {rendered}"
        );

        // Sanitizer strips newlines/control chars and bounds excessive length.
        let noisy = format!("line1\n\t\x07line2 {}", "x".repeat(300));
        let sanitized = crate::scanner::sanitize_decode_error_detail(&noisy);
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\x07'));
        assert!(sanitized.ends_with("..."));
        assert!(sanitized.len() <= 163);
    }

    #[test]
    fn f19_derive_transparent_address_batch_and_cli_reject_excessive_gap_limit() {
        let decoded = UnifiedIncomingViewingKey::decode(&CliNetwork::Mainnet, EXAMPLE_MAINNET_UIVK)
            .expect("public example UIVK should decode cleanly");
        let over = MAX_GAP_LIMIT + 1;
        let err = derive_transparent_address_batch(&decoded, CliNetwork::Regtest, 0, over)
            .expect_err("batch_size above MAX_GAP_LIMIT must fail without allocation");
        assert_eq!(
            err,
            KeyError::InvalidGapLimit {
                value: over,
                max: MAX_GAP_LIMIT,
            }
        );

        let cli_err = Cli::try_parse_from([
            "zecaudit",
            "scan",
            "--uivk-file",
            "synthetic.uivk",
            "--network",
            "regtest",
            "--endpoint",
            "http://127.0.0.1:28137",
            "--gap-limit",
            "10001",
        ])
        .expect_err("CLI must reject --gap-limit above 10000");
        assert_eq!(cli_err.kind(), clap::error::ErrorKind::ValueValidation);
    }

    #[test]
    fn v026_export_report_cli_network_filter_and_integrity_checks() {
        use super::Commands;

        // 1. CLI parses export-report with and without --network.
        let cli_no_net = Cli::try_parse_from(["zecaudit", "export-report"])
            .expect("parse export-report without --network");
        match cli_no_net.command {
            Commands::ExportReport { network, .. } => assert!(network.is_none()),
            _ => panic!("expected ExportReport subcommand"),
        }
        let cli_with_net =
            Cli::try_parse_from(["zecaudit", "export-report", "--network", "mainnet"])
                .expect("parse export-report with --network");
        match cli_with_net.command {
            Commands::ExportReport { network, .. } => {
                assert_eq!(network, Some(CliNetwork::Mainnet));
            }
            _ => panic!("expected ExportReport subcommand"),
        }

        let dir = temp_test_dir("v026_report_integrity");
        let db_path = dir.join("multi.db");
        let key_path = dir.join(".secrets").join("signing.key");
        let (sk, _) = load_or_generate_signing_key(&key_path).expect("signing key");

        // 2. Multi-network DB without --network fails with AmbiguousNetwork; explicit network succeeds.
        let mut store = AuditStore::open(&db_path).expect("open multi db");
        let hash_200 = "aa".repeat(32);
        let hash_100 = "bb".repeat(32);
        let hash_main = "cc".repeat(32);
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                200,
                &hash_200,
                20,
                &sample_payments(),
            )
            .expect("seed regtest 1..=200");
        // Rescan an older range 1..=100 on regtest so latest_run.end_height (100) != cum_end (200).
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                100,
                &hash_100,
                20,
                &[],
            )
            .expect("seed regtest rescan 1..=100");
        store
            .record_scan_run(
                "mainnet",
                "https://zec.rocks:443",
                3_000_000,
                3_000_010,
                &hash_main,
                20,
                &[],
            )
            .expect("seed mainnet run");

        let amb_err = build_signed_report(&store, &sk, false, None, 1, None)
            .expect_err("multi-network DB without --network must fail");
        assert!(matches!(
            amb_err,
            ReportError::Store(StoreError::AmbiguousNetwork { .. })
        ));

        // 3. end_block_hash is bound to cum_end (200), NOT latest_run (100).
        let (reg_report, _) = build_signed_report(&store, &sk, false, None, 1, Some("regtest"))
            .expect("export regtest explicitly");
        assert_eq!(reg_report.metadata.network, "regtest");
        assert_eq!(reg_report.metadata.end_height, 200);
        assert_eq!(reg_report.metadata.end_block_hash, hash_200);
        let reg_json = serde_json::to_string(&reg_report).expect("serialize regtest report");
        verify_report_json(&reg_json).expect("regtest report must verify VALID");

        let (main_report, _) = build_signed_report(&store, &sk, false, None, 1, Some("mainnet"))
            .expect("export mainnet explicitly");
        assert_eq!(main_report.metadata.network, "mainnet");
        assert_eq!(main_report.metadata.end_height, 3_000_010);
        assert_eq!(main_report.metadata.end_block_hash, hash_main);

        // 4. Missing network returns NoScanRunsForNetwork.
        let miss_err = build_signed_report(&store, &sk, false, None, 1, Some("testnet"))
            .expect_err("missing network must fail");
        assert!(matches!(
            miss_err,
            ReportError::NoScanRunsForNetwork(ref net) if net == "testnet"
        ));

        // 5. Pending rollback blocks export even if end_block_hash is valid.
        store
            .rollback_from_height("regtest", 150)
            .expect("trigger rollback on regtest");
        let rb_err = build_signed_report(&store, &sk, false, None, 1, Some("regtest"))
            .expect_err("pending rollback must block report export");
        assert!(matches!(
            rb_err,
            ReportError::PendingRollbackRecovery {
                rollback_height: 150,
                ..
            }
        ));
        drop(store);

        // 6. Corrupted DB with empty end_block_hash fails with InvalidEndBlockHash.
        let empty_hash_db = dir.join("empty_hash.db");
        let mut s_empty = AuditStore::open(&empty_hash_db).expect("open empty_hash db");
        s_empty
            .record_scan_run("regtest", "http://127.0.0.1:28137", 1, 100, "", 20, &[])
            .expect("record run with empty hash");
        let eh_err = build_signed_report(&s_empty, &sk, false, None, 1, Some("regtest"))
            .expect_err("empty end_block_hash must fail export");
        assert!(matches!(
            eh_err,
            ReportError::InvalidEndBlockHash { end_height: 100 }
        ));
        drop(s_empty);

        // 7. Corrupted donation row with block_height > cum_end fails with InconsistentDonationHeight.
        let bad_height_db = dir.join("bad_height.db");
        let mut s_bad = AuditStore::open(&bad_height_db).expect("open bad_height db");
        s_bad
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                120,
                &"dd".repeat(32),
                20,
                &sample_payments(),
            )
            .expect("seed bad_height db");
        drop(s_bad);
        {
            let raw_conn = rusqlite::Connection::open(&bad_height_db).expect("open raw sqlite");
            raw_conn
                .execute(
                    "UPDATE donations SET block_height = 150 WHERE block_height = 110",
                    [],
                )
                .expect("corrupt donation height above cum_end");
        }
        let ro_bad = AuditStore::open_read_only(&bad_height_db).expect("open read-only");
        let bh_err = build_signed_report(&ro_bad, &sk, false, None, 1, Some("regtest"))
            .expect_err("donation height above cum_end must fail");
        assert!(matches!(
            bh_err,
            ReportError::InconsistentDonationHeight {
                block_height: 150,
                end_height: 120,
                ..
            }
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue27_cli_scan_allow_missing_prev_hash_flag_defaults_false_and_accepts_opt_in() {
        use super::Commands;

        let default_cli = Cli::try_parse_from([
            "zecaudit",
            "scan",
            "--uivk-file",
            "dummy.uivk",
            "--network",
            "mainnet",
            "--endpoint",
            "https://example.com:443",
        ])
        .expect("parse default scan CLI");
        match default_cli.command {
            Commands::Scan {
                allow_missing_prev_hash,
                ..
            } => assert!(
                !allow_missing_prev_hash,
                "--allow-missing-prev-hash must default to false"
            ),
            _ => panic!("expected Scan subcommand"),
        }

        let opt_in_cli = Cli::try_parse_from([
            "zecaudit",
            "scan",
            "--uivk-file",
            "dummy.uivk",
            "--network",
            "mainnet",
            "--endpoint",
            "https://example.com:443",
            "--allow-missing-prev-hash",
        ])
        .expect("parse opt-in scan CLI");
        match opt_in_cli.command {
            Commands::Scan {
                allow_missing_prev_hash,
                ..
            } => assert!(
                allow_missing_prev_hash,
                "--allow-missing-prev-hash flag must enable override"
            ),
            _ => panic!("expected Scan subcommand"),
        }
    }

    #[test]
    fn issue15_cli_verify_report_rejects_conflicting_csv_and_json_only() {
        use super::Commands;

        let err = Cli::try_parse_from([
            "zecaudit",
            "verify-report",
            "--report",
            "audit_report.json",
            "--csv",
            "audit_report.csv",
            "--json-only",
        ])
        .expect_err("--csv and --json-only must conflict");
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);

        let with_csv = Cli::try_parse_from([
            "zecaudit",
            "verify-report",
            "--report",
            "audit_report.json",
            "--csv",
            "audit_report.csv",
        ])
        .expect("--csv alone must parse");
        match with_csv.command {
            Commands::VerifyReport { csv, json_only, .. } => {
                assert!(csv.is_some());
                assert!(!json_only);
            }
            _ => panic!("expected VerifyReport subcommand"),
        }

        let with_json_only = Cli::try_parse_from([
            "zecaudit",
            "verify-report",
            "--report",
            "audit_report.json",
            "--json-only",
        ])
        .expect("--json-only alone must parse");
        match with_json_only.command {
            Commands::VerifyReport { csv, json_only, .. } => {
                assert!(csv.is_none());
                assert!(json_only);
            }
            _ => panic!("expected VerifyReport subcommand"),
        }
    }

    #[test]
    fn issue9_cli_verify_report_verdict_and_exit_codes_for_pinned_unpinned_and_mismatch() {
        use ed25519_dalek::Signer;
        use sha2::{Digest, Sha256};

        use super::execute_verify_report;

        let dir = temp_test_dir("issue9_cli_verdicts");
        let db_path = dir.join("cli.db");
        let issuer_key = dir.join(".secrets").join("issuer.key");
        let other_key = dir.join(".secrets").join("other.key");
        let pub_file = dir.join("issuer.pub");
        let other_pub_file = dir.join("other.pub");
        let out_dir = dir.join("reports_out");

        let mut store = AuditStore::open(&db_path).expect("open db");
        store
            .record_scan_run(
                "regtest",
                "http://127.0.0.1:28137",
                1,
                110,
                &"aa".repeat(32),
                20,
                &sample_payments(),
            )
            .expect("seed scan");
        drop(store);

        let exported = export_reports(
            &db_path,
            &issuer_key,
            &out_dir,
            false,
            Some("CLI Verdict Org"),
            DEFAULT_MIN_CONFIRMATIONS,
            None,
            true,
        )
        .expect("export report");
        export_public_key(&issuer_key, &pub_file).expect("export issuer pubkey");
        let _ = load_or_generate_signing_key(&other_key).expect("gen other key");
        export_public_key(&other_key, &other_pub_file).expect("export other pubkey");

        let report_path = out_dir.join("audit_report.json");
        let pub_str = pub_file.to_str().unwrap();
        let other_pub_str = other_pub_file.to_str().unwrap();

        // 1. Pinned valid -> stdout "VALID", exit code 0, no stderr warnings.
        let (code, out, err_lines) = execute_verify_report(
            &report_path,
            VerifyOptions {
                expected_pubkey: Some(pub_str),
                ..Default::default()
            },
        );
        assert_eq!(code, EXIT_CODE_VALID);
        assert_eq!(out.as_deref(), Some("VALID"));
        assert!(err_lines.is_empty(), "expected no stderr: {err_lines:?}");

        // 2. Unpinned valid -> distinct stdout "VALID_UNPINNED signing_key_fingerprint=<fp>", exit code 3, unpinned warning on stderr.
        let (code, out, err_lines) = execute_verify_report(&report_path, VerifyOptions::default());
        assert_eq!(code, EXIT_CODE_VALID_UNPINNED);
        assert_ne!(code, EXIT_CODE_VALID);
        let expected_line = format!(
            "VALID_UNPINNED signing_key_fingerprint={}",
            exported.signing_key_fingerprint
        );
        assert_eq!(out.as_deref(), Some(expected_line.as_str()));
        assert_ne!(out.as_deref(), Some("VALID"));
        assert!(
            err_lines
                .iter()
                .any(|l| l.contains("--expected-pubkey not supplied")),
            "expected unpinned warning on stderr: {err_lines:?}"
        );

        // Confirm library verdict enum directly too.
        let unpinned_res =
            verify_report_file(&report_path, VerifyOptions::default()).expect("unpinned ok");
        assert_eq!(unpinned_res.verdict, VerifyVerdict::ValidUnpinned);

        // 3. Pinned mismatch -> stderr "INVALID: ...", exit code 1, no unpinned warning.
        let (code, out, err_lines) = execute_verify_report(
            &report_path,
            VerifyOptions {
                expected_pubkey: Some(other_pub_str),
                ..Default::default()
            },
        );
        assert_eq!(code, 1);
        assert!(out.is_none());
        assert_eq!(err_lines.len(), 1);
        assert!(
            err_lines[0].starts_with("INVALID:"),
            "expected INVALID stderr message, got {err_lines:?}"
        );

        // 4. Empty csv_sha256 without --json-only -> INVALID, exit code 1, NO unpinned warning even when unpinned.
        let (sk, _) = load_or_generate_signing_key(&issuer_key).expect("load issuer key");
        let mut empty_csv_report: SignedAuditReport =
            serde_json::from_str(&fs::read_to_string(&report_path).unwrap()).unwrap();
        empty_csv_report.metadata.report_schema_version =
            crate::report::REPORT_SCHEMA_VERSION_1_0_0.to_string();
        empty_csv_report.methodology_and_limitations.cryptographic_integrity =
            "Cryptographic Integrity: The Ed25519 signature and SHA-256 digests (payload_sha256 and csv_sha256) prove only that audit_report.json and audit_report.csv have not been altered since they were signed by the holder of the Ed25519 signing key. A VALID verification result confirms tamper-evidence of the exported artifacts, not independent blockchain attestation.".to_string();
        empty_csv_report.methodology_and_limitations.data_completeness =
            "Data Completeness: The signature does not by itself prove that all historical donations to the wallet are included. Completeness depends on scanning from the true wallet creation (birthday) height through the target end height (see metadata.scanned_height_range) using a trustworthy, fully synced Zaino indexer, and on all transparent receipts occurring within consecutive dynamic gap-limit batches (metadata.transparent_gap_limit reflects the minimum effective gap limit across all covered heights, while latest_scan_run_id and latest_scan_at_utc refer to the latest scan run covering end_height). Export fails closed if any stored donation falls outside metadata.scanned_ranges.".to_string();
        empty_csv_report.metadata.pool_coverage = None;
        empty_csv_report.metadata.missing_prev_hash_override = None;
        empty_csv_report.metadata.scan_integrity = None;
        empty_csv_report.bundle_manifest = None;
        empty_csv_report.csv_sha256 = String::new();
        #[derive(serde::Serialize)]
        struct Payload<'a, M, L, S, P> {
            metadata: &'a M,
            methodology_and_limitations: &'a L,
            summary: &'a S,
            payments: &'a [P],
            csv_sha256: &'a str,
        }
        let canon = serde_json::to_vec(&Payload {
            metadata: &empty_csv_report.metadata,
            methodology_and_limitations: &empty_csv_report.methodology_and_limitations,
            summary: &empty_csv_report.summary,
            payments: &empty_csv_report.payments,
            csv_sha256: &empty_csv_report.csv_sha256,
        })
        .unwrap();
        empty_csv_report.signature.payload_sha256 = hex::encode(Sha256::digest(&canon));
        empty_csv_report.signature.signature_hex = hex::encode(sk.sign(&canon).to_bytes());
        let empty_csv_path = dir.join("empty_csv_report.json");
        fs::write(
            &empty_csv_path,
            serde_json::to_string_pretty(&empty_csv_report).unwrap(),
        )
        .unwrap();

        let (code, out, err_lines) =
            execute_verify_report(&empty_csv_path, VerifyOptions::default());
        assert_eq!(code, 1);
        assert!(out.is_none());
        assert_eq!(err_lines.len(), 1);
        assert!(
            err_lines[0].contains("empty csv_sha256"),
            "stderr must explain empty csv_sha256: {err_lines:?}"
        );
        assert!(
            !err_lines[0].contains("--expected-pubkey not supplied"),
            "unpinned warning must not be emitted on invalid report: {err_lines:?}"
        );

        let (code, out, err_lines) = execute_verify_report(
            &empty_csv_path,
            VerifyOptions {
                expected_pubkey: Some(pub_str),
                ..Default::default()
            },
        );
        assert_eq!(code, 1);
        assert!(out.is_none());
        assert!(
            err_lines.iter().any(|msg| msg.contains("empty csv_sha256")),
            "stderr must explain empty csv_sha256: {err_lines:?}"
        );

        let (code, out, err_lines) = execute_verify_report(
            &empty_csv_path,
            VerifyOptions {
                json_only: true,
                expected_pubkey: Some(pub_str),
                ..Default::default()
            },
        );
        assert_eq!(code, EXIT_CODE_VALID);
        assert_eq!(out.as_deref(), Some("VALID"));
        assert!(err_lines.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue13_gitignore_covers_standard_artifacts_and_readme_warns_custom_out_dir() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let gitignore = fs::read_to_string(root.join(".gitignore")).expect("read .gitignore");
        for pattern in [
            ".secrets/",
            "*.key",
            "*.uivk",
            "*.db",
            "*.db-wal",
            "*.db-shm",
            "*.db-journal",
            "*.sqlite",
            "*.sqlite-journal",
            "reports_out/",
            "reports_mainnet/",
            "reports_testnet/",
            "audit_report.*",
        ] {
            assert!(
                gitignore.lines().any(|l| l.trim() == pattern),
                ".gitignore missing expected rule '{pattern}'"
            );
        }
        let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");
        assert!(
            readme.contains("reports_custom/") && readme.contains("NOT covered by `.gitignore`"),
            "README.md must warn that custom output directories like reports_custom/ are not covered by .gitignore"
        );
    }

    #[test]
    fn issue2_cli_export_report_allow_immutable_db_flag() {
        let default_cli = Cli::try_parse_from(["zecaudit", "export-report"])
            .expect("parse default export-report args");
        match default_cli.command {
            crate::Commands::ExportReport {
                allow_immutable_db, ..
            } => assert!(
                !allow_immutable_db,
                "--allow-immutable-db must default false"
            ),
            other => panic!("unexpected command: {other:?}"),
        }

        let opted_in_cli =
            Cli::try_parse_from(["zecaudit", "export-report", "--allow-immutable-db"])
                .expect("parse export-report with --allow-immutable-db");
        match opted_in_cli.command {
            crate::Commands::ExportReport {
                allow_immutable_db, ..
            } => assert!(allow_immutable_db, "--allow-immutable-db must parse true"),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn issue22_cli_deadline_flags_defaults_and_bounds() {
        let cli = Cli::try_parse_from([
            "zecaudit",
            "scan",
            "--uivk-file",
            "dummy.uivk",
            "--network",
            "regtest",
            "--endpoint",
            "http://127.0.0.1:28137",
        ])
        .expect("default scan CLI args should parse");
        let crate::Commands::Scan {
            compact_stream_timeout_secs,
            taddr_stream_timeout_secs,
            taddr_total_timeout_secs,
            allow_sapling_activation_mismatch,
            ..
        } = cli.command
        else {
            panic!("expected Scan subcommand");
        };
        assert_eq!(compact_stream_timeout_secs, 600);
        assert_eq!(taddr_stream_timeout_secs, 300);
        assert_eq!(taddr_total_timeout_secs, 1_800);
        assert!(!allow_sapling_activation_mismatch);

        let override_cli = Cli::try_parse_from([
            "zecaudit",
            "scan",
            "--uivk-file",
            "dummy.uivk",
            "--network",
            "mainnet",
            "--endpoint",
            "https://example.invalid:443",
            "--compact-stream-timeout-secs",
            "1200",
            "--taddr-stream-timeout-secs",
            "600",
            "--taddr-total-timeout-secs",
            "3600",
            "--allow-sapling-activation-mismatch",
        ])
        .expect("custom deadline and Sapling override CLI args should parse");
        let crate::Commands::Scan {
            compact_stream_timeout_secs: c2,
            taddr_stream_timeout_secs: t2,
            taddr_total_timeout_secs: a2,
            allow_sapling_activation_mismatch: ov2,
            ..
        } = override_cli.command
        else {
            panic!("expected Scan subcommand");
        };
        assert_eq!(c2, 1200);
        assert_eq!(t2, 600);
        assert_eq!(a2, 3600);
        assert!(ov2);
    }

    #[test]
    fn issue3_cli_verify_endpoint_opt_in_no_default_and_help_text() {
        use clap::CommandFactory;

        let default_cli = Cli::try_parse_from([
            "zecaudit",
            "scan",
            "--uivk-file",
            "dummy.uivk",
            "--network",
            "regtest",
            "--endpoint",
            "http://127.0.0.1:28137",
        ])
        .expect("parse default scan args");
        let crate::Commands::Scan {
            verify_endpoint, ..
        } = default_cli.command
        else {
            panic!("expected Scan subcommand");
        };
        assert!(
            verify_endpoint.is_none(),
            "--verify-endpoint must have no default"
        );

        let opt_in_cli = Cli::try_parse_from([
            "zecaudit",
            "scan",
            "--uivk-file",
            "dummy.uivk",
            "--network",
            "mainnet",
            "--endpoint",
            "https://primary.example:443",
            "--verify-endpoint",
            "https://verify.example:443",
        ])
        .expect("parse scan args with --verify-endpoint");
        let crate::Commands::Scan {
            verify_endpoint, ..
        } = opt_in_cli.command
        else {
            panic!("expected Scan subcommand");
        };
        assert_eq!(
            verify_endpoint.as_deref(),
            Some("https://verify.example:443")
        );

        // --verify-endpoint must exist on `scan` only, not on other subcommands.
        for subcmd in ["inspect-key", "export-report", "verify-report"] {
            let err = Cli::try_parse_from([
                "zecaudit",
                subcmd,
                "--verify-endpoint",
                "https://verify.example:443",
            ]);
            assert!(err.is_err(), "--verify-endpoint must not exist on {subcmd}");
        }

        // Verify help text discloses independent endpoint, heights only, no UIVK/addresses/txids, and fail-closed.
        let mut cmd = Cli::command();
        let scan_cmd = cmd
            .find_subcommand_mut("scan")
            .expect("scan subcommand must exist");
        let mut help_buf = Vec::new();
        scan_cmd
            .write_long_help(&mut help_buf)
            .expect("write scan long help");
        let help = String::from_utf8(help_buf).expect("help is UTF-8");
        assert!(help.contains("--verify-endpoint"), "help missing flag name");
        assert!(
            help.contains("independent"),
            "help missing independent wording"
        );
        assert!(
            help.contains("block heights"),
            "help missing block heights wording"
        );
        assert!(help.contains("UIVK"), "help missing UIVK wording");
        assert!(help.contains("addresses"), "help missing addresses wording");
        assert!(help.contains("txids"), "help missing txids wording");
        assert!(
            help.contains("fail-closed"),
            "help missing fail-closed wording"
        );
    }
}
