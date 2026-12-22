//! Offline deterministic regression test vectors for Zcash NU6.3 (`0x37a5165b`),
//! NU7 (`0x77190ad9`), and NU8 (`0x42e13092`) consensus branch IDs, activation
//! boundaries, wire transaction decoding (`v5`, `v6`, `v7`), negative byte-order
//! and branch-ID cases, compact-block + full-transaction decryption (Sapling,
//! Orchard, Ironwood) including memo and value, and scanner classification behavior.
//!
//! Upgrade / transaction-version note (verified against `zcash_primitives 0.32.1`):
//! - NU6.3 (`0x37a5165b`) introduces Ironwood (`v3` note plaintext) and `TxVersion::V6`
//!   (`ZIP 229`).
//! - NU7 (`0x77190ad9`) removes Sprout (`has_sprout() == false`) while keeping Sapling,
//!   Orchard, and Ironwood. `TxVersion::suggested_for_branch(BranchId::Nu7)` is `V6`;
//!   `v5` and `v6` wire formats are decodable via `Transaction::read`.
//! - NU8 (`0x42e13092`) keeps Sapling, Orchard, and Ironwood.
//!   `TxVersion::suggested_for_branch(BranchId::Nu8)` is `V6`; `v5`, `v6`, and `v7` wire
//!   formats are decodable via `Transaction::read`.
//!
//! Provenance note:
//! - Consensus branch IDs (`0x37a5165b`, `0x77190ad9`, `0x42e13092`), Mainnet/Testnet
//!   activation heights, and version group IDs are verified directly against the pinned
//!   local `zcash_protocol 0.12.1` and `zcash_primitives 0.32.1` crates in `Cargo.lock`.
//! - Wire transaction hex payloads, compact-block fixtures, and scanner payment fixtures
//!   below are deterministic offline regression vectors derived from repository logic
//!   (strictly synthetic, zero randomness, zero wall-clock timestamps, zero real mainnet
//!   data, zero network calls) -- not upstream ZIP test vectors.

use zcash_primitives::transaction::{Transaction, TransactionData, TxVersion, coinbase};
use zcash_protocol::consensus::{
    BlockHeight, BranchId, NetworkUpgrade, OrchardProtocolRevision, Parameters,
};
use zcash_protocol::constants::{
    V5_TX_VERSION, V5_VERSION_GROUP_ID, V6_TX_VERSION, V6_VERSION_GROUP_ID, V7_TX_VERSION,
    V7_VERSION_GROUP_ID,
};
use zcash_protocol::value::{ZatBalance, Zatoshis};

use crate::network::{CliNetwork, NetworkParams};
use crate::scanner::{
    CompactChunkOutcome, DetectedPayment, DetectedPool, MemoStatus, PaymentClassification,
    RISK_ASSESSMENT_NO_FLAGS, ScanError, ScanOutput, ScanPoolPresence,
    VERIFICATION_SHIELDED_FUNDED_TRANSPARENT, VERIFICATION_SHIELDED_UNVERIFIABLE,
    VERIFICATION_TRANSPARENT_INSPECTED, apply_full_transaction_memos_for_params,
    derive_verification_and_risk, process_compact_block_for_params, sanitize_decode_error_detail,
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
        assert_eq!(
            TxVersion::suggested_for_branch(expected_branch),
            TxVersion::V6,
            "{expected_branch:?} suggested transaction version must be V6"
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
            classification: PaymentClassification::NoRiskIndicators,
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
            classification: PaymentClassification::Unverifiable,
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
            classification: PaymentClassification::Unverifiable,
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
            classification: PaymentClassification::Unverifiable,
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
            crate::scanner::RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY,
        ),
        (
            VERIFICATION_SHIELDED_UNVERIFIABLE,
            crate::scanner::RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY,
        ),
        (
            VERIFICATION_SHIELDED_UNVERIFIABLE,
            crate::scanner::RISK_ASSESSMENT_INSUFFICIENT_VISIBILITY,
        ),
    ];
    for (payment, expected) in payments.iter().zip(expected_axes.iter()) {
        let (vs, ra) = derive_verification_and_risk(
            payment.pool,
            payment.sender_identified,
            payment.classification,
        );
        assert_eq!((vs.as_str(), ra.as_str()), *expected);
    }

    // Verify deterministic summary totals and scan JSON serialization (zero timestamps/randomness).
    let summary = summarize_payments(&payments).expect("summarize payments");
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
        summary,
        pools: ScanPoolPresence {
            transparent: true,
            sapling: true,
            orchard: true,
            ironwood: true,
        },
        warnings: Vec::new(),
        block_checkpoints: Vec::new(),
        max_used_transparent_index: None,
    };
    let json = scan_output_to_json(&output).expect("serialize deterministic ScanOutput");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("parse ScanOutput JSON");
    assert_eq!(parsed["start_height"], MAINNET_NU7_HEIGHT);
    assert_eq!(parsed["end_height"], MAINNET_NU8_HEIGHT);
    assert_eq!(parsed["summary"]["total"]["total_zec"], "3.75000000");
    assert_eq!(parsed["summary"]["ironwood"]["count"], 1);
    assert_eq!(parsed["summary"]["ironwood"]["total_zec"], "2.00000000");
    assert!(parsed.get("payments").is_none());
}

// Deterministic SplitMix64 PRNG implementing ed25519_dalek::rand_core::{TryRng, TryCryptoRng}
// (rand_core 0.10, which also satisfies Rng + CryptoRng via blanket impls)
// strictly for offline synthetic test fixture construction (zero randomness).
struct DetRng(u64);

impl DetRng {
    fn next_u64_inner(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_bytes_inner(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next_u64_inner().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

impl ed25519_dalek::rand_core::TryRng for DetRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.next_u64_inner() as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.next_u64_inner())
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.fill_bytes_inner(dest);
        Ok(())
    }
}

impl ed25519_dalek::rand_core::TryCryptoRng for DetRng {}

fn memo_bytes_from_str(text: &str) -> [u8; 512] {
    let mut memo = [0u8; 512];
    let bytes = text.as_bytes();
    assert!(bytes.len() <= 512, "test memo exceeds 512 bytes");
    memo[..bytes.len()].copy_from_slice(bytes);
    memo
}

struct SaplingFixture {
    compact_output: zcash_client_backend::proto::compact_formats::CompactSaplingOutput,
    tx_output: zcash_primitives::transaction::bytes::SaplingOutputBytes,
}

fn build_sapling_fixture(
    recipient: sapling_crypto::PaymentAddress,
    amount_zat: u64,
    memo_text: &str,
    zip212_active: bool,
    seed: u64,
) -> SaplingFixture {
    use sapling_crypto::note_encryption::{
        SaplingDomain, Zip212Enforcement, sapling_note_encryption,
    };
    use sapling_crypto::util::generate_random_rseed;
    use sapling_crypto::value::{NoteValue, ValueCommitTrapdoor, ValueCommitment};
    use zcash_note_encryption::Domain;

    let mut rng = DetRng(seed);
    let zip212_mode = if zip212_active {
        Zip212Enforcement::On
    } else {
        Zip212Enforcement::Off
    };
    let rseed = generate_random_rseed(zip212_mode, &mut rng);
    let note_val = NoteValue::from_raw(amount_zat);
    let note = sapling_crypto::Note::from_parts(recipient, note_val, rseed);
    let memo = memo_bytes_from_str(memo_text);
    let enc = sapling_note_encryption(None, note.clone(), memo, &mut rng);
    let enc_ciphertext = enc.encrypt_note_plaintext().0;
    let rcv = ValueCommitTrapdoor::random(&mut rng);
    let cv = ValueCommitment::derive(note_val, rcv);
    let cmu = note.cmu();
    let out_ciphertext = enc.encrypt_outgoing_plaintext(&cv, &cmu, &mut rng);
    let epk_bytes = SaplingDomain::epk_bytes(enc.epk()).0;
    let cmu_bytes = cmu.to_bytes();

    let compact_output = zcash_client_backend::proto::compact_formats::CompactSaplingOutput {
        cmu: cmu_bytes.to_vec(),
        ephemeral_key: epk_bytes.to_vec(),
        ciphertext: enc_ciphertext[..52].to_vec(),
    };
    let tx_output = zcash_primitives::transaction::bytes::SaplingOutputBytes::from_parts(
        cv.to_bytes(),
        cmu_bytes,
        epk_bytes,
        enc_ciphertext,
        out_ciphertext,
    );
    SaplingFixture {
        compact_output,
        tx_output,
    }
}

struct OrchardProtocolFixture {
    compact_action: zcash_client_backend::proto::compact_formats::CompactOrchardAction,
    tx_action: zcash_primitives::transaction::bytes::OrchardActionBytes,
}

fn build_orchard_protocol_fixture(
    sk: &orchard::keys::SpendingKey,
    recipient: orchard::Address,
    amount_zat: u64,
    memo_text: &str,
    ironwood: bool,
    seed: u64,
) -> OrchardProtocolFixture {
    use orchard::keys::FullViewingKey;
    use orchard::note::{ExtractedNoteCommitment, Nullifier, RandomSeed, Rho};
    use orchard::note_encryption::{
        IronwoodDomain, IronwoodNoteEncryption, OrchardDomain, OrchardNoteEncryption,
    };
    use orchard::value::{NoteValue, ValueCommitTrapdoor, ValueCommitment};
    use orchard::{Note, NoteVersion};
    use zcash_note_encryption::Domain;

    let mut rng = DetRng(seed);
    let fvk = FullViewingKey::from(sk);
    let fvk_bytes = fvk.to_bytes();
    let mut rk_bytes = [0u8; 32];
    rk_bytes.copy_from_slice(&fvk_bytes[0..32]);

    // Derive a canonical Rho and Nullifier from deterministic field element bytes.
    let mut nf_bytes = [0u8; 32];
    rng.fill_bytes_inner(&mut nf_bytes);
    nf_bytes[31] &= 0x3f;
    let nf = Nullifier::from_bytes(&nf_bytes).expect("canonical dummy nullifier");
    let rho = Rho::from_bytes(&nf_bytes).expect("canonical dummy rho");

    let mut rseed_bytes = [0u8; 32];
    rng.fill_bytes_inner(&mut rseed_bytes);
    let note_version = if ironwood {
        NoteVersion::V3
    } else {
        NoteVersion::V2
    };
    let rseed = RandomSeed::from_bytes(rseed_bytes, &rho).expect("valid orchard rseed");
    let note_val = NoteValue::from_raw(amount_zat);
    let note = Note::from_parts(recipient, note_val, rho, rseed, note_version)
        .expect("valid orchard note");
    let memo = memo_bytes_from_str(memo_text);

    let mut rcv_bytes = [0u8; 32];
    rng.fill_bytes_inner(&mut rcv_bytes);
    rcv_bytes[31] &= 0x3f;
    let rcv = ValueCommitTrapdoor::from_bytes(rcv_bytes).expect("valid value commit trapdoor");
    let value_sum = note_val - NoteValue::from_raw(0);
    let cv = ValueCommitment::derive(value_sum, rcv);
    let cmx = ExtractedNoteCommitment::from(note.commitment());

    let (epk_bytes, enc_ciphertext, out_ciphertext) = if ironwood {
        let enc = IronwoodNoteEncryption::new(None, note, memo);
        (
            IronwoodDomain::epk_bytes(enc.epk()).0,
            enc.encrypt_note_plaintext().0,
            enc.encrypt_outgoing_plaintext(&cv, &cmx, &mut rng),
        )
    } else {
        let enc = OrchardNoteEncryption::new(None, note, memo);
        (
            OrchardDomain::epk_bytes(enc.epk()).0,
            enc.encrypt_note_plaintext().0,
            enc.encrypt_outgoing_plaintext(&cv, &cmx, &mut rng),
        )
    };

    let compact_action = zcash_client_backend::proto::compact_formats::CompactOrchardAction {
        nullifier: nf.to_bytes().to_vec(),
        cmx: cmx.to_bytes().to_vec(),
        ephemeral_key: epk_bytes.to_vec(),
        ciphertext: enc_ciphertext[..52].to_vec(),
    };
    let tx_action = zcash_primitives::transaction::bytes::OrchardActionBytes::from_parts(
        cv.to_bytes(),
        nf.to_bytes(),
        rk_bytes,
        cmx.to_bytes(),
        epk_bytes,
        enc_ciphertext,
        out_ciphertext,
    );
    OrchardProtocolFixture {
        compact_action,
        tx_action,
    }
}

fn serialize_tx_bytes_and_id(
    tx_bytes: &zcash_primitives::transaction::bytes::TransactionBytes,
    branch_hint: BranchId,
) -> (Vec<u8>, [u8; 32]) {
    let mut raw = Vec::new();
    tx_bytes
        .write(&mut raw)
        .expect("write wire TransactionBytes");
    let decoded = Transaction::read(&raw[..], branch_hint).expect("read wire Transaction");
    let txid_bytes: [u8; 32] = *decoded.txid().as_ref();
    (raw, txid_bytes)
}

fn wrap_sapling_tx(
    version: TxVersion,
    branch: BranchId,
    expiry_height: u32,
    output: zcash_primitives::transaction::bytes::SaplingOutputBytes,
    amount_zat: u64,
) -> (Vec<u8>, [u8; 32]) {
    use zcash_primitives::transaction::bytes::{
        BundleType, BundleVariant, LegacyTransparentBundleBytes, SaplingBundleBytes,
        SaplingSignatureBytes, SighashInfo, TransactionBodyBytes, TransactionBytes,
        V5TransactionBodyBytes, V6TransactionBodyBytes, V7AuthBundleBytes, V7EffectBundleBytes,
        V7SaplingAuthBytes, V7SaplingBundleBytes, V7TransactionBodyBytes, ValuePoolDeltaBytes,
    };

    let value_balance = -i64::try_from(amount_zat).expect("amount fits i64");
    let tx_bytes = match version {
        TxVersion::V5 => {
            let sapling = SaplingBundleBytes::from_parts(
                Vec::new(),
                vec![output],
                value_balance,
                None,
                Vec::new(),
                Vec::new(),
                vec![[0u8; 192]],
                Some([0u8; 64]),
            )
            .expect("build v5 sapling bundle");
            TransactionBytes::from_parts(
                TxVersion::V5,
                Some(u32::from(branch)),
                0,
                BlockHeight::from_u32(expiry_height),
                TransactionBodyBytes::V5(V5TransactionBodyBytes::from_parts(
                    LegacyTransparentBundleBytes::from_parts(Vec::new(), Vec::new()),
                    Some(sapling),
                    None,
                )),
            )
            .expect("build v5 TransactionBytes")
        }
        TxVersion::V6 => {
            let sapling = SaplingBundleBytes::from_parts(
                Vec::new(),
                vec![output],
                value_balance,
                None,
                Vec::new(),
                Vec::new(),
                vec![[0u8; 192]],
                Some([0u8; 64]),
            )
            .expect("build v6 sapling bundle");
            TransactionBytes::from_parts(
                TxVersion::V6,
                Some(u32::from(branch)),
                0,
                BlockHeight::from_u32(expiry_height),
                TransactionBodyBytes::V6(V6TransactionBodyBytes::from_parts(
                    LegacyTransparentBundleBytes::from_parts(Vec::new(), Vec::new()),
                    Some(sapling),
                    None,
                    None,
                )),
            )
            .expect("build v6 TransactionBytes")
        }
        TxVersion::V7 => {
            let deltas = if value_balance != 0 {
                vec![
                    ValuePoolDeltaBytes::from_parts(
                        BundleType::SAPLING,
                        BundleVariant::DEFAULT,
                        value_balance,
                    )
                    .expect("sapling delta"),
                ]
            } else {
                Vec::new()
            };
            let body = V7TransactionBodyBytes::from_parts(
                deltas,
                vec![V7EffectBundleBytes::Sapling(
                    V7SaplingBundleBytes::from_parts(Vec::new(), vec![output]),
                )],
                vec![V7AuthBundleBytes::Sapling(V7SaplingAuthBytes::from_parts(
                    None,
                    Vec::new(),
                    Vec::new(),
                    vec![[0u8; 192]],
                    Some(SaplingSignatureBytes::from_parts(
                        SighashInfo::V0,
                        [0u8; 64],
                    )),
                ))],
            )
            .expect("build v7 sapling body");
            TransactionBytes::from_v7_parts(
                u32::from(branch),
                BlockHeight::from_u32(expiry_height),
                body,
            )
            .expect("build v7 TransactionBytes")
        }
        other => panic!("unexpected TxVersion {other:?}"),
    };
    serialize_tx_bytes_and_id(&tx_bytes, branch)
}

fn wrap_orchard_protocol_tx(
    version: TxVersion,
    branch: BranchId,
    expiry_height: u32,
    action: zcash_primitives::transaction::bytes::OrchardActionBytes,
    amount_zat: u64,
    ironwood: bool,
) -> (Vec<u8>, [u8; 32]) {
    use zcash_primitives::transaction::bytes::{
        BundleType, BundleVariant, LegacyTransparentBundleBytes, OrchardBundleBytes,
        OrchardSignatureBytes, SighashInfo, TransactionBodyBytes, TransactionBytes,
        V5TransactionBodyBytes, V6TransactionBodyBytes, V7AuthBundleBytes, V7EffectBundleBytes,
        V7OrchardAuthBytes, V7OrchardBundleBytes, V7TransactionBodyBytes, ValuePoolDeltaBytes,
    };

    const ORCHARD_ONE_ACTION_PROOF_LEN: usize = 2720 + 2272;
    let value_balance = -i64::try_from(amount_zat).expect("amount fits i64");
    let proof = vec![0u8; ORCHARD_ONE_ACTION_PROOF_LEN];
    let flags = 0x02u8; // outputs_enabled

    let tx_bytes = match version {
        TxVersion::V5 => {
            assert!(!ironwood, "v5 transactions cannot carry an Ironwood bundle");
            let bundle = OrchardBundleBytes::from_parts(
                vec![action],
                flags,
                value_balance,
                [0u8; 32],
                proof,
                vec![[0u8; 64]],
                [0u8; 64],
            )
            .expect("build v5 orchard bundle");
            TransactionBytes::from_parts(
                TxVersion::V5,
                Some(u32::from(branch)),
                0,
                BlockHeight::from_u32(expiry_height),
                TransactionBodyBytes::V5(V5TransactionBodyBytes::from_parts(
                    LegacyTransparentBundleBytes::from_parts(Vec::new(), Vec::new()),
                    None,
                    Some(bundle),
                )),
            )
            .expect("build v5 TransactionBytes")
        }
        TxVersion::V6 => {
            let bundle = OrchardBundleBytes::from_parts(
                vec![action],
                flags,
                value_balance,
                [0u8; 32],
                proof,
                vec![[0u8; 64]],
                [0u8; 64],
            )
            .expect("build v6 orchard/ironwood bundle");
            let (orchard_opt, ironwood_opt) = if ironwood {
                (None, Some(bundle))
            } else {
                (Some(bundle), None)
            };
            TransactionBytes::from_parts(
                TxVersion::V6,
                Some(u32::from(branch)),
                0,
                BlockHeight::from_u32(expiry_height),
                TransactionBodyBytes::V6(V6TransactionBodyBytes::from_parts(
                    LegacyTransparentBundleBytes::from_parts(Vec::new(), Vec::new()),
                    None,
                    orchard_opt,
                    ironwood_opt,
                )),
            )
            .expect("build v6 TransactionBytes")
        }
        TxVersion::V7 => {
            let bundle_type = if ironwood {
                BundleType::IRONWOOD
            } else {
                BundleType::ORCHARD
            };
            let deltas = if value_balance != 0 {
                vec![
                    ValuePoolDeltaBytes::from_parts(
                        bundle_type,
                        BundleVariant::DEFAULT,
                        value_balance,
                    )
                    .expect("orchard/ironwood delta"),
                ]
            } else {
                Vec::new()
            };
            let effect = if ironwood {
                V7EffectBundleBytes::Ironwood(V7OrchardBundleBytes::from_parts(vec![action], flags))
            } else {
                V7EffectBundleBytes::Orchard(V7OrchardBundleBytes::from_parts(vec![action], flags))
            };
            let auth = if ironwood {
                V7AuthBundleBytes::Ironwood(V7OrchardAuthBytes::from_parts(
                    Some([0u8; 32]),
                    proof,
                    vec![OrchardSignatureBytes::from_parts(
                        SighashInfo::V0,
                        [0u8; 64],
                    )],
                    Some(OrchardSignatureBytes::from_parts(
                        SighashInfo::V0,
                        [0u8; 64],
                    )),
                ))
            } else {
                V7AuthBundleBytes::Orchard(V7OrchardAuthBytes::from_parts(
                    Some([0u8; 32]),
                    proof,
                    vec![OrchardSignatureBytes::from_parts(
                        SighashInfo::V0,
                        [0u8; 64],
                    )],
                    Some(OrchardSignatureBytes::from_parts(
                        SighashInfo::V0,
                        [0u8; 64],
                    )),
                ))
            };
            let body = V7TransactionBodyBytes::from_parts(deltas, vec![effect], vec![auth])
                .expect("build v7 orchard/ironwood body");
            TransactionBytes::from_v7_parts(
                u32::from(branch),
                BlockHeight::from_u32(expiry_height),
                body,
            )
            .expect("build v7 TransactionBytes")
        }
        other => panic!("unexpected TxVersion {other:?}"),
    };
    serialize_tx_bytes_and_id(&tx_bytes, branch)
}

#[test]
fn issue7_nu_boundary_compact_block_and_memo_decryption_sapling_orchard_ironwood() {
    use std::collections::HashSet;
    use zcash_client_backend::proto::compact_formats::{CompactBlock, CompactTx};
    use zcash_client_backend::proto::service::RawTransaction;

    let params = NetworkParams::default_for(CliNetwork::Mainnet);

    // Deterministic synthetic viewing keys (zero real wallet material).
    let sapling_xsk =
        sapling_crypto::zip32::ExtendedSpendingKey::master(b"zecaudit-issue7-sapling-seed-000")
            .expect("valid synthetic sapling master key");
    let sapling_dfvk = sapling_xsk.to_diversifiable_full_viewing_key();
    let sapling_ivk = sapling_dfvk.fvk().vk.ivk();
    let sapling_pivk =
        sapling_crypto::note_encryption::PreparedIncomingViewingKey::new(&sapling_ivk);
    let (_, sapling_addr) = sapling_dfvk.default_address();

    let orchard_sk =
        orchard::keys::SpendingKey::from_bytes([0x42u8; 32]).expect("valid synthetic orchard sk");
    let orchard_fvk = orchard::keys::FullViewingKey::from(&orchard_sk);
    let orchard_ivk = orchard_fvk.to_ivk(orchard::keys::Scope::External);
    let orchard_pivk = orchard::keys::PreparedIncomingViewingKey::new(&orchard_ivk);
    let orchard_addr = orchard_fvk.address_at(0u32, orchard::keys::Scope::External);

    let canopy_h = u32::from(
        CliNetwork::Mainnet
            .activation_height(NetworkUpgrade::Canopy)
            .expect("mainnet canopy height"),
    );

    // Helper closure exercising compact-block detection + full-tx memo decryption.
    let verify_case = |label: &str,
                       height: u32,
                       expected_pool: DetectedPool,
                       amount_zat: u64,
                       expected_memo: &str,
                       raw_tx_bytes: Vec<u8>,
                       txid_bytes: [u8; 32],
                       compact_tx: CompactTx| {
        let block = CompactBlock {
            height: u64::from(height),
            vtx: vec![compact_tx],
            ..Default::default()
        };
        let mut outcome = CompactChunkOutcome::default();
        let prior = HashSet::new();
        process_compact_block_for_params(
            &block,
            params,
            u64::from(height),
            u64::from(height),
            u64::from(height),
            Some(&sapling_pivk),
            Some(&orchard_pivk),
            true,
            &prior,
            &mut outcome,
        )
        .unwrap_or_else(|e| panic!("{label}: process_compact_block failed: {e}"));

        assert_eq!(outcome.payments.len(), 1, "{label}: expected 1 payment");
        let p = &outcome.payments[0];
        assert_eq!(p.pool, expected_pool, "{label}: pool mismatch");
        assert_eq!(p.amount_zat, amount_zat, "{label}: amount mismatch");
        assert_eq!(
            p.block_height,
            u64::from(height),
            "{label}: height mismatch"
        );
        assert_eq!(p.output_index, 0, "{label}: output_index mismatch");
        assert_eq!(
            p.txid,
            zcash_primitives::transaction::TxId::from_bytes(txid_bytes).to_string(),
            "{label}: txid mismatch"
        );
        let targets = outcome
            .memo_targets
            .get(&txid_bytes)
            .unwrap_or_else(|| panic!("{label}: missing memo target"));
        assert_eq!(targets.len(), 1, "{label}: expected 1 memo target");

        let raw_tx = RawTransaction {
            data: raw_tx_bytes,
            height: u64::from(height),
        };
        apply_full_transaction_memos_for_params(
            txid_bytes,
            &raw_tx,
            params,
            Some(&sapling_pivk),
            Some(&orchard_pivk),
            targets,
            &mut outcome.payments,
        )
        .unwrap_or_else(|e| panic!("{label}: apply_full_transaction_memos failed: {e}"));

        let updated = &outcome.payments[0];
        assert_eq!(
            updated.memo_status,
            MemoStatus::Text,
            "{label}: memo_status mismatch"
        );
        assert_eq!(
            updated.memo_text.as_deref(),
            Some(expected_memo),
            "{label}: memo_text mismatch"
        );
    };

    // 1. Sapling across Canopy (ZIP-212), NU6.3, NU7, and NU8 boundaries.
    type SaplingBoundaryCase = (
        &'static str,
        u32,
        TxVersion,
        BranchId,
        bool,
        u64,
        &'static str,
        u64,
    );
    let sapling_cases: &[SaplingBoundaryCase] = &[
        (
            "sapling_canopy_minus_1_v5",
            canopy_h - 1,
            TxVersion::V5,
            BranchId::Heartwood,
            false,
            11_000,
            "sapling-pre-zip212",
            101,
        ),
        (
            "sapling_canopy_exact_v5",
            canopy_h,
            TxVersion::V5,
            BranchId::Canopy,
            true,
            12_000,
            "sapling-post-zip212",
            102,
        ),
        (
            "sapling_nu6_3_minus_1_v5",
            MAINNET_NU6_3_HEIGHT - 1,
            TxVersion::V5,
            BranchId::Nu6_2,
            true,
            13_000,
            "sapling-nu62",
            103,
        ),
        (
            "sapling_nu6_3_exact_v6",
            MAINNET_NU6_3_HEIGHT,
            TxVersion::V6,
            BranchId::Nu6_3,
            true,
            14_000,
            "sapling-nu63",
            104,
        ),
        (
            "sapling_nu7_minus_1_v5",
            MAINNET_NU7_HEIGHT - 1,
            TxVersion::V5,
            BranchId::Nu6_3,
            true,
            15_000,
            "sapling-pre-nu7",
            105,
        ),
        (
            "sapling_nu7_exact_v6",
            MAINNET_NU7_HEIGHT,
            TxVersion::V6,
            BranchId::Nu7,
            true,
            16_000,
            "sapling-nu7-v6",
            106,
        ),
        (
            "sapling_nu8_minus_1_v6",
            MAINNET_NU8_HEIGHT - 1,
            TxVersion::V6,
            BranchId::Nu7,
            true,
            17_000,
            "sapling-pre-nu8",
            107,
        ),
        (
            "sapling_nu8_exact_v7",
            MAINNET_NU8_HEIGHT,
            TxVersion::V7,
            BranchId::Nu8,
            true,
            18_000,
            "sapling-nu8-v7",
            108,
        ),
    ];
    for &(label, height, ver, branch, zip212_active, amount, memo, seed) in sapling_cases {
        let fix = build_sapling_fixture(sapling_addr, amount, memo, zip212_active, seed);
        let (raw, txid) = wrap_sapling_tx(ver, branch, height + 20, fix.tx_output, amount);
        let compact_tx = CompactTx {
            txid: txid.to_vec(),
            outputs: vec![fix.compact_output],
            ..Default::default()
        };
        verify_case(
            label,
            height,
            DetectedPool::Sapling,
            amount,
            memo,
            raw,
            txid,
            compact_tx,
        );
    }

    // 2. Orchard (NoteVersion::V2) across NU6.3, NU7, and NU8 boundaries (v5, v6, v7).
    let orchard_cases: &[(&str, u32, TxVersion, BranchId, u64, &str, u64)] = &[
        (
            "orchard_nu6_3_minus_1_v5",
            MAINNET_NU6_3_HEIGHT - 1,
            TxVersion::V5,
            BranchId::Nu6_2,
            21_000,
            "orchard-nu62-v5",
            201,
        ),
        (
            "orchard_nu6_3_exact_v6",
            MAINNET_NU6_3_HEIGHT,
            TxVersion::V6,
            BranchId::Nu6_3,
            22_000,
            "orchard-nu63-v6",
            202,
        ),
        (
            "orchard_nu7_minus_1_v5",
            MAINNET_NU7_HEIGHT - 1,
            TxVersion::V5,
            BranchId::Nu6_3,
            23_000,
            "orchard-pre-nu7-v5",
            203,
        ),
        (
            "orchard_nu7_exact_v6",
            MAINNET_NU7_HEIGHT,
            TxVersion::V6,
            BranchId::Nu7,
            24_000,
            "orchard-nu7-v6",
            204,
        ),
        (
            "orchard_nu8_minus_1_v6",
            MAINNET_NU8_HEIGHT - 1,
            TxVersion::V6,
            BranchId::Nu7,
            25_000,
            "orchard-pre-nu8-v6",
            205,
        ),
        (
            "orchard_nu8_exact_v7",
            MAINNET_NU8_HEIGHT,
            TxVersion::V7,
            BranchId::Nu8,
            26_000,
            "orchard-nu8-v7",
            206,
        ),
    ];
    for &(label, height, ver, branch, amount, memo, seed) in orchard_cases {
        let fix =
            build_orchard_protocol_fixture(&orchard_sk, orchard_addr, amount, memo, false, seed);
        let (raw, txid) =
            wrap_orchard_protocol_tx(ver, branch, height + 20, fix.tx_action, amount, false);
        let compact_tx = CompactTx {
            txid: txid.to_vec(),
            actions: vec![fix.compact_action],
            ..Default::default()
        };
        verify_case(
            label,
            height,
            DetectedPool::Orchard,
            amount,
            memo,
            raw,
            txid,
            compact_tx,
        );
    }

    // 3. Ironwood (NoteVersion::V3) across NU6.3, NU7, and NU8 boundaries (v6, v7).
    let ironwood_cases: &[(&str, u32, TxVersion, BranchId, u64, &str, u64)] = &[
        (
            "ironwood_nu6_3_exact_v6",
            MAINNET_NU6_3_HEIGHT,
            TxVersion::V6,
            BranchId::Nu6_3,
            31_000,
            "ironwood-nu63-v6",
            301,
        ),
        (
            "ironwood_nu7_minus_1_v6",
            MAINNET_NU7_HEIGHT - 1,
            TxVersion::V6,
            BranchId::Nu6_3,
            32_000,
            "ironwood-pre-nu7-v6",
            302,
        ),
        (
            "ironwood_nu7_exact_v6",
            MAINNET_NU7_HEIGHT,
            TxVersion::V6,
            BranchId::Nu7,
            33_000,
            "ironwood-nu7-v6",
            303,
        ),
        (
            "ironwood_nu8_minus_1_v6",
            MAINNET_NU8_HEIGHT - 1,
            TxVersion::V6,
            BranchId::Nu7,
            34_000,
            "ironwood-pre-nu8-v6",
            304,
        ),
        (
            "ironwood_nu8_exact_v7",
            MAINNET_NU8_HEIGHT,
            TxVersion::V7,
            BranchId::Nu8,
            35_000,
            "ironwood-nu8-v7",
            305,
        ),
    ];
    for &(label, height, ver, branch, amount, memo, seed) in ironwood_cases {
        let fix =
            build_orchard_protocol_fixture(&orchard_sk, orchard_addr, amount, memo, true, seed);
        let (raw, txid) =
            wrap_orchard_protocol_tx(ver, branch, height + 20, fix.tx_action, amount, true);
        let compact_tx = CompactTx {
            txid: txid.to_vec(),
            ironwood_actions: vec![fix.compact_action],
            ..Default::default()
        };
        verify_case(
            label,
            height,
            DetectedPool::Ironwood,
            amount,
            memo,
            raw,
            txid,
            compact_tx,
        );
    }

    // 4. Cross-pool domain isolation: V3 ciphertext in Orchard slot and V2 ciphertext in Ironwood slot must NOT decrypt.
    let v3_fix =
        build_orchard_protocol_fixture(&orchard_sk, orchard_addr, 40_000, "cross-v3", true, 401);
    let v2_fix =
        build_orchard_protocol_fixture(&orchard_sk, orchard_addr, 41_000, "cross-v2", false, 402);
    let cross_block = CompactBlock {
        height: u64::from(MAINNET_NU8_HEIGHT),
        vtx: vec![CompactTx {
            txid: [0x55; 32].to_vec(),
            actions: vec![v3_fix.compact_action],
            ironwood_actions: vec![v2_fix.compact_action],
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut cross_outcome = CompactChunkOutcome::default();
    let prior = HashSet::new();
    process_compact_block_for_params(
        &cross_block,
        params,
        u64::from(MAINNET_NU8_HEIGHT),
        u64::from(MAINNET_NU8_HEIGHT),
        u64::from(MAINNET_NU8_HEIGHT),
        Some(&sapling_pivk),
        Some(&orchard_pivk),
        true,
        &prior,
        &mut cross_outcome,
    )
    .expect("cross-pool isolation block must process cleanly");
    assert!(
        cross_outcome.payments.is_empty(),
        "V3 action in Orchard slot and V2 action in Ironwood slot must not decrypt"
    );
    assert!(cross_outcome.memo_targets.is_empty());
}

#[test]
fn issue16_zero_value_shielded_memo_notes_ignored_in_compact_blocks() {
    use std::collections::HashSet;
    use zcash_client_backend::proto::compact_formats::{CompactBlock, CompactTx};

    let params = NetworkParams::default_for(CliNetwork::Mainnet);
    let sapling_xsk =
        sapling_crypto::zip32::ExtendedSpendingKey::master(b"zecaudit-issue16-sapling-seed-00")
            .expect("valid synthetic sapling master key");
    let sapling_dfvk = sapling_xsk.to_diversifiable_full_viewing_key();
    let sapling_ivk = sapling_dfvk.fvk().vk.ivk();
    let sapling_pivk =
        sapling_crypto::note_encryption::PreparedIncomingViewingKey::new(&sapling_ivk);
    let (_, sapling_addr) = sapling_dfvk.default_address();

    let orchard_sk =
        orchard::keys::SpendingKey::from_bytes([0x66u8; 32]).expect("valid synthetic orchard sk");
    let orchard_fvk = orchard::keys::FullViewingKey::from(&orchard_sk);
    let orchard_ivk = orchard_fvk.to_ivk(orchard::keys::Scope::External);
    let orchard_pivk = orchard::keys::PreparedIncomingViewingKey::new(&orchard_ivk);
    let orchard_addr = orchard_fvk.address_at(0u32, orchard::keys::Scope::External);

    let zero_sapling = build_sapling_fixture(sapling_addr, 0, "zero-sapling-memo", true, 501);
    let zero_orchard = build_orchard_protocol_fixture(
        &orchard_sk,
        orchard_addr,
        0,
        "zero-orchard-memo",
        false,
        502,
    );
    let zero_ironwood = build_orchard_protocol_fixture(
        &orchard_sk,
        orchard_addr,
        0,
        "zero-ironwood-memo",
        true,
        503,
    );
    let positive_ironwood = build_orchard_protocol_fixture(
        &orchard_sk,
        orchard_addr,
        10_000,
        "positive-ironwood",
        true,
        504,
    );

    let block = CompactBlock {
        height: u64::from(MAINNET_NU8_HEIGHT),
        vtx: vec![CompactTx {
            txid: [0x77; 32].to_vec(),
            outputs: vec![zero_sapling.compact_output],
            actions: vec![zero_orchard.compact_action],
            ironwood_actions: vec![
                zero_ironwood.compact_action,
                positive_ironwood.compact_action,
            ],
            ..Default::default()
        }],
        ..Default::default()
    };

    let mut outcome = CompactChunkOutcome::default();
    let prior = HashSet::new();
    process_compact_block_for_params(
        &block,
        params,
        u64::from(MAINNET_NU8_HEIGHT),
        u64::from(MAINNET_NU8_HEIGHT),
        u64::from(MAINNET_NU8_HEIGHT),
        Some(&sapling_pivk),
        Some(&orchard_pivk),
        true,
        &prior,
        &mut outcome,
    )
    .expect("zero-value memo block must process cleanly");

    assert_eq!(
        outcome.payments.len(),
        1,
        "only the positive-value note must be counted"
    );
    assert_eq!(outcome.payments[0].pool, DetectedPool::Ironwood);
    assert_eq!(outcome.payments[0].output_index, 1);
    assert_eq!(outcome.payments[0].amount_zat, 10_000);
    assert_eq!(outcome.memo_targets.len(), 1);
    let targets = outcome.memo_targets.get(&[0x77; 32]).unwrap();
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].payment_idx, 0);
}
