//! Offline deterministic regression test vectors for Zcash NU7 (`0x77190ad9`) and
//! NU8 (`0x42e13092`) consensus branch IDs, activation boundaries, wire transaction
//! decoding (`v5`, `v6`, `v7`), negative byte-order/branch-ID cases, and scanner
//! classification behavior.
//!
//! Provenance note:
//! - Consensus branch IDs (`0x77190ad9`, `0x42e13092`), Mainnet/Testnet activation heights,
//!   and version group IDs are verified directly against the pinned local `zcash_protocol 0.12.1`
//!   and `zcash_primitives 0.32.1` crates in `Cargo.lock`.
//! - Wire transaction hex payloads and scanner payment fixtures below are deterministic offline
//!   regression vectors derived from repository logic (strictly synthetic, zero randomness,
//!   zero wall-clock timestamps, zero real mainnet data, zero network calls) -- not upstream
//!   ZIP test vectors.

use zcash_primitives::transaction::{Transaction, TransactionData, TxVersion, coinbase};
use zcash_protocol::consensus::{
    BlockHeight, BranchId, NetworkUpgrade, OrchardProtocolRevision, Parameters,
};
use zcash_protocol::constants::{
    V5_TX_VERSION, V5_VERSION_GROUP_ID, V6_TX_VERSION, V6_VERSION_GROUP_ID, V7_TX_VERSION,
    V7_VERSION_GROUP_ID,
};
use zcash_protocol::value::{ZatBalance, Zatoshis};

use crate::network::CliNetwork;
use crate::scanner::{
    CLASSIFICATION_NO_RISK_INDICATORS, CLASSIFICATION_UNVERIFIABLE, DetectedPayment, DetectedPool,
    MemoStatus, RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY, RISK_ASSESSMENT_NO_FLAGS, ScanError,
    ScanOutput, VERIFICATION_SHIELDED_FUNDED_TRANSPARENT, VERIFICATION_SHIELDED_UNVERIFIABLE,
    VERIFICATION_TRANSPARENT_INSPECTED, derive_verification_and_risk, sanitize_decode_error_detail,
    scan_output_to_json, summarize_payments,
};

const NU6_3_BRANCH_ID: u32 = 0x37a5_165b;
const NU7_BRANCH_ID: u32 = 0x7719_0ad9;
const NU8_BRANCH_ID: u32 = 0x42e1_3092;

const MAINNET_NU6_3_HEIGHT: u32 = 3_428_143;
const MAINNET_NU7_HEIGHT: u32 = 3_543_405;
const MAINNET_NU8_HEIGHT: u32 = 3_685_000;

const TESTNET_NU6_3_HEIGHT: u32 = 4_134_000;
const TESTNET_NU7_HEIGHT: u32 = 4_465_026;
const TESTNET_NU8_HEIGHT: u32 = 4_726_000;

// Deterministic minimal synthetic wire transactions (empty bundles, lock_time = 0,
// fixed synthetic expiry heights) matching zcash_primitives 0.32.1 wire encoding.
struct WireTxVector {
    name: &'static str,
    expected_version: TxVersion,
    expected_header_u32: u32,
    expected_version_group_id: u32,
    expected_branch: BranchId,
    expected_branch_le: [u8; 4],
    raw_hex: &'static str,
    expected_txid: &'static str,
}

fn build_synthetic_v5_bytes(branch: BranchId, expiry_height: u32) -> (Vec<u8>, String) {
    let tx = TransactionData::from_parts(
        TxVersion::V5,
        branch,
        0,
        BlockHeight::from_u32(expiry_height),
        None,
        None,
        None,
        None,
    )
    .expect("build synthetic v5 tx")
    .freeze()
    .expect("freeze synthetic v5 tx");
    let txid = tx.txid().to_string();
    let mut bytes = Vec::new();
    tx.write(&mut bytes).expect("serialize synthetic v5 tx");
    (bytes, txid)
}

fn build_synthetic_v6_bytes(branch: BranchId, expiry_height: u32) -> (Vec<u8>, String) {
    let tx = TransactionData::from_parts_v6(
        branch,
        0,
        BlockHeight::from_u32(expiry_height),
        None,
        None,
        None,
        None,
    )
    .freeze()
    .expect("freeze synthetic v6 tx");
    let txid = tx.txid().to_string();
    let mut bytes = Vec::new();
    tx.write(&mut bytes).expect("serialize synthetic v6 tx");
    (bytes, txid)
}

fn build_synthetic_v7_bytes(branch: BranchId, expiry_height: u32) -> (Vec<u8>, String) {
    let tx = TransactionData::from_parts_v7(
        branch,
        0,
        BlockHeight::from_u32(expiry_height),
        ZatBalance::zero(),
        |_| None,
        Zatoshis::ZERO,
        Zatoshis::ZERO,
        None,
        None,
        None,
        None,
    )
    .expect("build synthetic v7 tx")
    .freeze()
    .expect("freeze synthetic v7 tx");
    let txid = tx.txid().to_string();
    let mut bytes = Vec::new();
    tx.write(&mut bytes).expect("serialize synthetic v7 tx");
    (bytes, txid)
}

#[test]
fn vector_branch_id_constants_wire_byte_order_and_capabilities() {
    // 1. Exact numeric values, TryFrom<u32>, u32::from, and little-endian 4-byte wire encodings.
    let cases = [
        (
            NU6_3_BRANCH_ID,
            BranchId::Nu6_3,
            NetworkUpgrade::Nu6_3,
            [0x5b, 0x16, 0xa5, 0x37],
            true,
        ),
        (
            NU7_BRANCH_ID,
            BranchId::Nu7,
            NetworkUpgrade::Nu7,
            [0xd9, 0x0a, 0x19, 0x77],
            false,
        ),
        (
            NU8_BRANCH_ID,
            BranchId::Nu8,
            NetworkUpgrade::Nu8,
            [0x92, 0x30, 0xe1, 0x42],
            false,
        ),
    ];

    for (raw_u32, expected_branch, expected_nu, expected_le, expected_has_sprout) in cases {
        assert_eq!(BranchId::try_from(raw_u32), Ok(expected_branch));
        assert_eq!(u32::from(expected_branch), raw_u32);
        assert_eq!(u32::from(expected_branch).to_le_bytes(), expected_le);
        assert_eq!(expected_branch.network_upgrade(), Some(expected_nu));
        assert_eq!(expected_nu.branch_id(), expected_branch);
        assert_eq!(expected_branch.has_sprout(), expected_has_sprout);
        assert!(expected_branch.has_sapling());
        assert!(expected_branch.has_orchard());
        assert_eq!(
            expected_branch.orchard_protocol_revision(),
            Some(OrchardProtocolRevision::V3)
        );
    }

    // 2. Negative / boundary invalid branch IDs must be rejected.
    let invalid_ids: &[u32] = &[
        0x0000_0001,
        0xdead_beef,
        0xffff_ffff, // former unstable NU7 placeholder in older zcash_protocol
        0x7719_0ad8, // NU7 - 1
        0x7719_0ada, // NU7 + 1
        0x42e1_3091, // NU8 - 1
        0x42e1_3093, // NU8 + 1
        0xd90a_1977, // NU7 byte-swapped (wrong endianness)
        0x9230_e142, // NU8 byte-swapped (wrong endianness)
    ];
    for &bad_id in invalid_ids {
        assert!(
            BranchId::try_from(bad_id).is_err(),
            "invalid consensus branch ID 0x{bad_id:08x} must be rejected"
        );
    }
}

#[test]
fn vector_network_activation_transitions_mainnet_testnet_and_regtest() {
    // 1. Mainnet activation heights and height-1 / exact / height+1 boundaries.
    assert_eq!(
        CliNetwork::Mainnet.activation_height(NetworkUpgrade::Nu6_3),
        Some(BlockHeight::from_u32(MAINNET_NU6_3_HEIGHT))
    );
    assert_eq!(
        CliNetwork::Mainnet.activation_height(NetworkUpgrade::Nu7),
        Some(BlockHeight::from_u32(MAINNET_NU7_HEIGHT))
    );
    assert_eq!(
        CliNetwork::Mainnet.activation_height(NetworkUpgrade::Nu8),
        Some(BlockHeight::from_u32(MAINNET_NU8_HEIGHT))
    );

    let mainnet_transitions = [
        (MAINNET_NU6_3_HEIGHT - 1, BranchId::Nu6_2),
        (MAINNET_NU6_3_HEIGHT, BranchId::Nu6_3),
        (MAINNET_NU7_HEIGHT - 1, BranchId::Nu6_3),
        (MAINNET_NU7_HEIGHT, BranchId::Nu7),
        (MAINNET_NU7_HEIGHT + 1, BranchId::Nu7),
        (MAINNET_NU8_HEIGHT - 1, BranchId::Nu7),
        (MAINNET_NU8_HEIGHT, BranchId::Nu8),
        (MAINNET_NU8_HEIGHT + 1, BranchId::Nu8),
    ];
    for (height, expected_branch) in mainnet_transitions {
        assert_eq!(
            BranchId::for_height(&CliNetwork::Mainnet, BlockHeight::from_u32(height)),
            expected_branch,
            "Mainnet height {height} must map to {expected_branch:?}"
        );
    }
    assert!(!CliNetwork::Mainnet.is_nu_active(
        NetworkUpgrade::Nu7,
        BlockHeight::from_u32(MAINNET_NU7_HEIGHT - 1)
    ));
    assert!(CliNetwork::Mainnet.is_nu_active(
        NetworkUpgrade::Nu7,
        BlockHeight::from_u32(MAINNET_NU7_HEIGHT)
    ));
    assert!(!CliNetwork::Mainnet.is_nu_active(
        NetworkUpgrade::Nu8,
        BlockHeight::from_u32(MAINNET_NU8_HEIGHT - 1)
    ));
    assert!(CliNetwork::Mainnet.is_nu_active(
        NetworkUpgrade::Nu8,
        BlockHeight::from_u32(MAINNET_NU8_HEIGHT)
    ));

    // 2. Testnet activation heights and height-1 / exact / height+1 boundaries.
    assert_eq!(
        CliNetwork::Testnet.activation_height(NetworkUpgrade::Nu6_3),
        Some(BlockHeight::from_u32(TESTNET_NU6_3_HEIGHT))
    );
    assert_eq!(
        CliNetwork::Testnet.activation_height(NetworkUpgrade::Nu7),
        Some(BlockHeight::from_u32(TESTNET_NU7_HEIGHT))
    );
    assert_eq!(
        CliNetwork::Testnet.activation_height(NetworkUpgrade::Nu8),
        Some(BlockHeight::from_u32(TESTNET_NU8_HEIGHT))
    );

    let testnet_transitions = [
        (TESTNET_NU6_3_HEIGHT - 1, BranchId::Nu6_2),
        (TESTNET_NU6_3_HEIGHT, BranchId::Nu6_3),
        (TESTNET_NU7_HEIGHT - 1, BranchId::Nu6_3),
        (TESTNET_NU7_HEIGHT, BranchId::Nu7),
        (TESTNET_NU7_HEIGHT + 1, BranchId::Nu7),
        (TESTNET_NU8_HEIGHT - 1, BranchId::Nu7),
        (TESTNET_NU8_HEIGHT, BranchId::Nu8),
        (TESTNET_NU8_HEIGHT + 1, BranchId::Nu8),
    ];
    for (height, expected_branch) in testnet_transitions {
        assert_eq!(
            BranchId::for_height(&CliNetwork::Testnet, BlockHeight::from_u32(height)),
            expected_branch,
            "Testnet height {height} must map to {expected_branch:?}"
        );
    }

    // 3. Regtest (local Z3 stack) keeps NU6.3 from height 2 and does not activate NU7/NU8.
    assert_eq!(
        CliNetwork::Regtest.activation_height(NetworkUpgrade::Nu6_3),
        Some(BlockHeight::from_u32(2))
    );
    assert_eq!(
        CliNetwork::Regtest.activation_height(NetworkUpgrade::Nu7),
        None
    );
    assert_eq!(
        CliNetwork::Regtest.activation_height(NetworkUpgrade::Nu8),
        None
    );
    for regtest_h in [2u32, 108, MAINNET_NU7_HEIGHT, MAINNET_NU8_HEIGHT, 5_000_000] {
        assert_eq!(
            BranchId::for_height(&CliNetwork::Regtest, BlockHeight::from_u32(regtest_h)),
            BranchId::Nu6_3,
            "Regtest height {regtest_h} must remain on Nu6_3"
        );
    }
}

#[test]
fn vector_fixed_hex_wire_transactions_nu7_and_nu8_roundtrip() {
    // Verify pinned deterministic raw wire hex vectors against both Transaction::read
    // and deterministic constructor output (ensuring zero silent wire-format drift).
    let (nu7_v5_gen, nu7_v5_txid) = build_synthetic_v5_bytes(BranchId::Nu7, MAINNET_NU7_HEIGHT);
    let (nu7_v6_gen, nu7_v6_txid) = build_synthetic_v6_bytes(BranchId::Nu7, MAINNET_NU7_HEIGHT);
    let (nu8_v5_gen, nu8_v5_txid) = build_synthetic_v5_bytes(BranchId::Nu8, MAINNET_NU8_HEIGHT);
    let (nu8_v6_gen, nu8_v6_txid) = build_synthetic_v6_bytes(BranchId::Nu8, MAINNET_NU8_HEIGHT);
    let (nu8_v7_gen, nu8_v7_txid) = build_synthetic_v7_bytes(BranchId::Nu8, MAINNET_NU8_HEIGHT);

    let vectors = [
        WireTxVector {
            name: "NU7_v5_minimal_synthetic",
            expected_version: TxVersion::V5,
            expected_header_u32: V5_TX_VERSION | 0x8000_0000,
            expected_version_group_id: V5_VERSION_GROUP_ID,
            expected_branch: BranchId::Nu7,
            expected_branch_le: [0xd9, 0x0a, 0x19, 0x77],
            raw_hex: "050000800a27a726d90a1977000000006d1136000000000000",
            expected_txid: "8afc9c236d25157ec2f00c0b84e5e91c160852b66a864e2bcb919429cb27df6c",
        },
        WireTxVector {
            name: "NU7_v6_minimal_synthetic",
            expected_version: TxVersion::V6,
            expected_header_u32: V6_TX_VERSION | 0x8000_0000,
            expected_version_group_id: V6_VERSION_GROUP_ID,
            expected_branch: BranchId::Nu7,
            expected_branch_le: [0xd9, 0x0a, 0x19, 0x77],
            raw_hex: "0600008098b684d8d90a1977000000006d113600000000000000",
            expected_txid: "47ec4a4113708914517592a9417c2329a36cd551509a7a8df85580e132625939",
        },
        WireTxVector {
            name: "NU8_v5_minimal_synthetic",
            expected_version: TxVersion::V5,
            expected_header_u32: V5_TX_VERSION | 0x8000_0000,
            expected_version_group_id: V5_VERSION_GROUP_ID,
            expected_branch: BranchId::Nu8,
            expected_branch_le: [0x92, 0x30, 0xe1, 0x42],
            raw_hex: "050000800a27a7269230e14200000000883a38000000000000",
            expected_txid: "3589e80e87831036f3d3cc932c18afe8867e4847d375791165f08c493063a646",
        },
        WireTxVector {
            name: "NU8_v6_minimal_synthetic",
            expected_version: TxVersion::V6,
            expected_header_u32: V6_TX_VERSION | 0x8000_0000,
            expected_version_group_id: V6_VERSION_GROUP_ID,
            expected_branch: BranchId::Nu8,
            expected_branch_le: [0x92, 0x30, 0xe1, 0x42],
            raw_hex: "0600008098b684d89230e14200000000883a3800000000000000",
            expected_txid: "f7c4cdb42e88a57437938288a7afdcbaaac57e6a6603ad4fa6bb13047419abd7",
        },
        WireTxVector {
            name: "NU8_v7_minimal_synthetic",
            expected_version: TxVersion::V7,
            expected_header_u32: V7_TX_VERSION | 0x8000_0000,
            expected_version_group_id: V7_VERSION_GROUP_ID,
            expected_branch: BranchId::Nu8,
            expected_branch_le: [0x92, 0x30, 0xe1, 0x42],
            raw_hex: "0700008020a387879230e142883a3800000000",
            expected_txid: "5b3e844c8990ad58c3ceeffdf5b594e79b68582a406a0da35951014a9994ab64",
        },
    ];

    let generated = [
        (nu7_v5_gen, nu7_v5_txid),
        (nu7_v6_gen, nu7_v6_txid),
        (nu8_v5_gen, nu8_v5_txid),
        (nu8_v6_gen, nu8_v6_txid),
        (nu8_v7_gen, nu8_v7_txid),
    ];

    for (vec_spec, (gen_bytes, gen_txid)) in vectors.iter().zip(generated.iter()) {
        // 1. Pinned wire hex and txid must match fresh deterministic construction.
        let raw_bytes = hex::decode(vec_spec.raw_hex).expect("decode pinned wire hex");
        assert_eq!(
            gen_bytes, &raw_bytes,
            "{}: serialized wire bytes drifted",
            vec_spec.name
        );
        assert_eq!(
            gen_txid, vec_spec.expected_txid,
            "{}: deterministic txid drifted",
            vec_spec.name
        );

        // 2. Verify exact little-endian header, version_group_id, and branch ID offsets.
        let header_u32 = u32::from_le_bytes(raw_bytes[0..4].try_into().unwrap());
        let vgid_u32 = u32::from_le_bytes(raw_bytes[4..8].try_into().unwrap());
        assert_eq!(
            header_u32, vec_spec.expected_header_u32,
            "{}: header mismatch",
            vec_spec.name
        );
        assert_eq!(
            vgid_u32, vec_spec.expected_version_group_id,
            "{}: version_group_id mismatch",
            vec_spec.name
        );
        assert_eq!(
            &raw_bytes[8..12],
            &vec_spec.expected_branch_le,
            "{}: branch ID LE wire bytes mismatch",
            vec_spec.name
        );

        // 3. Decode from raw bytes via Transaction::read and verify exact metadata + round-trip.
        let decoded = Transaction::read(&raw_bytes[..], vec_spec.expected_branch)
            .expect("decode pinned wire transaction");
        assert_eq!(decoded.version(), vec_spec.expected_version);
        assert_eq!(decoded.consensus_branch_id(), vec_spec.expected_branch);
        assert_eq!(decoded.txid().to_string(), vec_spec.expected_txid);
        assert!(!coinbase::is_coinbase(&decoded));

        // 4. For v5/v6/v7, wire-embedded branch ID takes precedence even if caller passes Nu6_3.
        let decoded_with_hint = Transaction::read(&raw_bytes[..], BranchId::Nu6_3)
            .expect("v5/v6/v7 must trust wire-encoded branch ID");
        assert_eq!(
            decoded_with_hint.consensus_branch_id(),
            vec_spec.expected_branch
        );
        assert_eq!(decoded_with_hint.txid().to_string(), vec_spec.expected_txid);

        // 5. Re-serializing decoded transaction produces byte-identical wire payload.
        let mut reencoded = Vec::new();
        decoded
            .write(&mut reencoded)
            .expect("re-serialize decoded transaction");
        assert_eq!(
            reencoded, raw_bytes,
            "{}: round-trip re-serialization mismatch",
            vec_spec.name
        );
    }
}

#[test]
fn vector_negative_wire_branch_ids_endianness_and_truncation() {
    let (nu7_v5, _) = build_synthetic_v5_bytes(BranchId::Nu7, MAINNET_NU7_HEIGHT);
    let (nu7_v6, _) = build_synthetic_v6_bytes(BranchId::Nu7, MAINNET_NU7_HEIGHT);
    let (nu8_v7, _) = build_synthetic_v7_bytes(BranchId::Nu8, MAINNET_NU8_HEIGHT);

    // 1. Patch bytes [8..12] with invalid / byte-swapped / former placeholder branch IDs.
    let bad_branch_cases: &[(&str, &[u8], [u8; 4], &str)] = &[
        (
            "NU7_v5_legacy_placeholder_0xffffffff",
            &nu7_v5,
            0xffff_ffff_u32.to_le_bytes(),
            "ffffffff",
        ),
        (
            "NU7_v6_swapped_big_endian_bytes",
            &nu7_v6,
            NU7_BRANCH_ID.to_be_bytes(),
            "d90a1977",
        ),
        (
            "NU8_v7_swapped_big_endian_bytes",
            &nu8_v7,
            NU8_BRANCH_ID.to_be_bytes(),
            "9230e142",
        ),
        (
            "NU8_v7_unknown_0xdeadbeef",
            &nu8_v7,
            0xdead_beef_u32.to_le_bytes(),
            "deadbeef",
        ),
    ];

    for &(label, base_bytes, bad_le, expected_hex_fragment) in bad_branch_cases {
        let mut mutated = base_bytes.to_vec();
        mutated[8..12].copy_from_slice(&bad_le);
        let err = Transaction::read(&mutated[..], BranchId::Nu8)
            .expect_err(&format!("{label}: must fail Transaction::read"));
        let detail = sanitize_decode_error_detail(&err);
        let scan_err = ScanError::MalformedRawTransaction {
            block_height: u64::from(MAINNET_NU8_HEIGHT),
            detail: detail.clone(),
        };
        let rendered = scan_err.to_string();
        assert!(
            rendered.to_ascii_lowercase().contains("branch"),
            "{label}: error must mention branch ID: {rendered}"
        );
        assert!(
            rendered
                .to_ascii_lowercase()
                .contains(expected_hex_fragment),
            "{label}: error must surface offending branch ID '{expected_hex_fragment}': {rendered}"
        );
    }

    // 2. Truncated header (only 10 bytes) must fail cleanly with a bounded sanitized detail.
    let truncated = &nu8_v7[..10];
    let trunc_err = Transaction::read(truncated, BranchId::Nu8)
        .expect_err("truncated v7 header must fail Transaction::read");
    let trunc_detail = sanitize_decode_error_detail(&trunc_err);
    assert!(!trunc_detail.is_empty());
    assert!(trunc_detail.len() <= 163);
}

#[test]
fn vector_deterministic_nu7_nu8_classification_and_scan_json_formatting() {
    // Purely synthetic payments placed at exact NU7 (3,543,405) and NU8 (3,685,000) heights.
    let payments = vec![
        DetectedPayment {
            network: "mainnet",
            txid: "10".repeat(32),
            pool: DetectedPool::Transparent,
            output_index: 0,
            amount_zat: 50_000_000,
            block_height: u64::from(MAINNET_NU7_HEIGHT),
            detected: true,
            sender_identified: true,
            classification: CLASSIFICATION_NO_RISK_INDICATORS,
            limitations: "Transparent inputs are observable on-chain as UTXO outpoints; real-world sender identity cannot be established from on-chain data alone.",
            memo_status: MemoStatus::NotApplicable,
            memo_text: None,
        },
        DetectedPayment {
            network: "mainnet",
            txid: "20".repeat(32),
            pool: DetectedPool::Transparent,
            output_index: 1,
            amount_zat: 25_000_000,
            block_height: u64::from(MAINNET_NU7_HEIGHT),
            detected: true,
            sender_identified: false,
            classification: CLASSIFICATION_UNVERIFIABLE,
            limitations: "Transparent output funded from a shielded pool (no transparent inputs): sender address and origin are cryptographically hidden on-chain and cannot be verified.",
            memo_status: MemoStatus::NotApplicable,
            memo_text: None,
        },
        DetectedPayment {
            network: "mainnet",
            txid: "30".repeat(32),
            pool: DetectedPool::Orchard,
            output_index: 0,
            amount_zat: 100_000_000,
            block_height: u64::from(MAINNET_NU8_HEIGHT),
            detected: true,
            sender_identified: false,
            classification: CLASSIFICATION_UNVERIFIABLE,
            limitations: "Orchard shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key.",
            memo_status: MemoStatus::Empty,
            memo_text: None,
        },
        DetectedPayment {
            network: "mainnet",
            txid: "40".repeat(32),
            pool: DetectedPool::Ironwood,
            output_index: 0,
            amount_zat: 200_000_000,
            block_height: u64::from(MAINNET_NU8_HEIGHT),
            detected: true,
            sender_identified: false,
            classification: CLASSIFICATION_UNVERIFIABLE,
            limitations: "Ironwood (NU6.3) shielded transaction: sender address and funding origin are cryptographically hidden on-chain and cannot be verified from a viewing key.",
            memo_status: MemoStatus::Empty,
            memo_text: None,
        },
    ];

    // Verify orthogonal verification_status and risk_assessment mapping across all 4 payments.
    let expected_axes = [
        (VERIFICATION_TRANSPARENT_INSPECTED, RISK_ASSESSMENT_NO_FLAGS),
        (
            VERIFICATION_SHIELDED_FUNDED_TRANSPARENT,
            RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY,
        ),
        (
            VERIFICATION_SHIELDED_UNVERIFIABLE,
            RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY,
        ),
        (
            VERIFICATION_SHIELDED_UNVERIFIABLE,
            RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY,
        ),
    ];
    for (payment, expected) in payments.iter().zip(expected_axes.iter()) {
        assert_eq!(
            derive_verification_and_risk(
                payment.pool,
                payment.sender_identified,
                payment.classification,
                payment.limitations,
            ),
            *expected
        );
    }

    // Verify deterministic summary totals and scan JSON serialization (zero timestamps/randomness).
    let summary = summarize_payments(&payments);
    assert_eq!(summary.transparent.count, 2);
    assert_eq!(summary.transparent.total_zec, "0.75000000");
    assert_eq!(summary.sapling.count, 0);
    assert_eq!(summary.sapling.total_zec, "0.00000000");
    assert_eq!(summary.orchard.count, 1);
    assert_eq!(summary.orchard.total_zec, "1.00000000");
    assert_eq!(summary.ironwood.count, 1);
    assert_eq!(summary.ironwood.total_zec, "2.00000000");
    assert_eq!(summary.total.count, 4);
    assert_eq!(summary.total.total_zat, 375_000_000);
    assert_eq!(summary.total.total_zec, "3.75000000");

    let output = ScanOutput {
        network: "mainnet",
        endpoint: "https://example.invalid:443".to_string(),
        db_path: "synthetic.db".to_string(),
        start_height: u64::from(MAINNET_NU7_HEIGHT),
        end_height: u64::from(MAINNET_NU8_HEIGHT),
        end_block_hash: "aa".repeat(32),
        transparent_gap_limit: 20,
        transparent_addresses_scanned: 20,
        fetch_memos: false,
        reorg_detected: false,
        reorg_rollback_height: None,
        payments,
        summary,
        block_checkpoints: Vec::new(),
        max_used_transparent_index: None,
    };
    let json = scan_output_to_json(&output).expect("serialize deterministic ScanOutput");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse ScanOutput JSON");
    assert_eq!(parsed["start_height"], MAINNET_NU7_HEIGHT);
    assert_eq!(parsed["end_height"], MAINNET_NU8_HEIGHT);
    assert_eq!(parsed["summary"]["total"]["total_zec"], "3.75000000");
    assert_eq!(parsed["payments"][0]["block_height"], MAINNET_NU7_HEIGHT);
    assert_eq!(parsed["payments"][3]["block_height"], MAINNET_NU8_HEIGHT);
    assert_eq!(parsed["payments"][3]["pool"], "ironwood");
}
