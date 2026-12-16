use std::fmt;
use std::fs;
use std::path::Path;

use serde::Serialize;
use zcash_address::unified::{Encoding, Uivk};
use zcash_keys::encoding::AddressCodec;
use zcash_keys::keys::UnifiedIncomingViewingKey;
use zcash_protocol::consensus::Parameters;
use zcash_transparent::address::TransparentAddress;
use zcash_transparent::keys::{IncomingViewingKey, NonHardenedChildIndex};
use zeroize::Zeroizing;

use crate::network::{CliNetwork, network_type_label};

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PoolPresence {
    pub transparent: bool,
    pub sapling: bool,
    pub orchard_or_ironwood: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct KeyInspectionOutput {
    pub network: &'static str,
    pub pools: PoolPresence,
}

#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    ReadFileFailed,
    EmptyKeyFile,
    UfvkNotSupported,
    InvalidEncoding,
    NetworkMismatch {
        expected: &'static str,
        actual: &'static str,
    },
    InvalidKeyMaterial,
    TransparentDerivationFailed,
    SerializeFailed,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::ReadFileFailed => write!(f, "failed to read UIVK file"),
            KeyError::EmptyKeyFile => write!(f, "UIVK file is empty"),
            KeyError::UfvkNotSupported => write!(
                f,
                "Unified Full Viewing Keys (UFVK: uview.../uviewtest...) are not supported; ZecAudit enforces Least Privilege and accepts only read-only Unified Incoming Viewing Keys (UIVK: uivk.../uivktest...)"
            ),
            KeyError::InvalidEncoding => {
                write!(
                    f,
                    "failed to decode UIVK encoding (invalid Bech32m/ZIP-316 format)"
                )
            }
            KeyError::NetworkMismatch { expected, actual } => write!(
                f,
                "UIVK network mismatch: expected '{expected}', found '{actual}'"
            ),
            KeyError::InvalidKeyMaterial => {
                write!(f, "UIVK contains invalid pool key material")
            }
            KeyError::TransparentDerivationFailed => {
                write!(
                    f,
                    "failed to derive transparent receiving address from UIVK"
                )
            }
            KeyError::SerializeFailed => write!(f, "failed to serialize inspection output"),
        }
    }
}

/// Returns `true` on Unix if `path` has group or world permission bits set (`mode & 0o077 != 0`).
pub fn has_permissive_unix_permissions(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .map(|m| (m.permissions().mode() & 0o077) != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Checks Unix permissions on a sensitive key file and emits a warning to `stderr` if
/// group or world access bits are enabled. Returns `true` if a warning was emitted.
pub fn warn_if_permissive_key_file(path: &Path, label: &str) -> bool {
    if has_permissive_unix_permissions(path) {
        eprintln!(
            "warning: {label} file '{}' has overly permissive permissions (group/other accessible); run 'chmod 600' to protect key material",
            path.display()
        );
        true
    } else {
        false
    }
}

/// Decodes and validates a UIVK string locally without ever including key bytes in errors.
pub fn decode_uivk_str(
    raw_key: &str,
    expected_network: CliNetwork,
) -> Result<UnifiedIncomingViewingKey, KeyError> {
    let trimmed = raw_key.trim();
    if trimmed.is_empty() {
        return Err(KeyError::EmptyKeyFile);
    }

    let lower_prefix: String = trimmed
        .chars()
        .take(13)
        .collect::<String>()
        .to_ascii_lowercase();
    if lower_prefix.starts_with("uview1")
        || lower_prefix.starts_with("uviewtest1")
        || lower_prefix.starts_with("uviewregtest1")
    {
        return Err(KeyError::UfvkNotSupported);
    }

    let (actual_net, _) = Uivk::decode(trimmed).map_err(|_| KeyError::InvalidEncoding)?;
    if actual_net != expected_network.network_type() {
        return Err(KeyError::NetworkMismatch {
            expected: expected_network.as_str(),
            actual: network_type_label(actual_net),
        });
    }

    UnifiedIncomingViewingKey::decode(&expected_network, trimmed)
        .map_err(|_| KeyError::InvalidKeyMaterial)
}

/// Reads and decodes a UIVK file locally without leaking key material.
/// Raw file contents are wrapped in `Zeroizing<String>` and cleared on drop.
pub fn decode_uivk_file(
    path: &Path,
    expected_network: CliNetwork,
) -> Result<UnifiedIncomingViewingKey, KeyError> {
    warn_if_permissive_key_file(path, "UIVK");
    let raw_key = Zeroizing::new(fs::read_to_string(path).map_err(|_| KeyError::ReadFileFailed)?);
    decode_uivk_str(&raw_key, expected_network)
}

pub fn inspect_uivk_str(
    raw_key: &str,
    expected_network: CliNetwork,
) -> Result<KeyInspectionOutput, KeyError> {
    let uivk = decode_uivk_str(raw_key, expected_network)?;
    Ok(KeyInspectionOutput {
        network: expected_network.as_str(),
        pools: PoolPresence {
            transparent: uivk.has_transparent(),
            sapling: uivk.has_sapling(),
            orchard_or_ironwood: uivk.has_orchard(),
        },
    })
}

pub fn inspect_uivk_to_json(
    raw_key: &str,
    expected_network: CliNetwork,
) -> Result<String, KeyError> {
    let output = inspect_uivk_str(raw_key, expected_network)?;
    serde_json::to_string_pretty(&output).map_err(|_| KeyError::SerializeFailed)
}

pub fn inspect_uivk_file(path: &Path, expected_network: CliNetwork) -> Result<String, KeyError> {
    warn_if_permissive_key_file(path, "UIVK");
    let raw_key = Zeroizing::new(fs::read_to_string(path).map_err(|_| KeyError::ReadFileFailed)?);
    inspect_uivk_to_json(&raw_key, expected_network)
}

#[derive(Debug, Clone)]
pub struct DerivedTransparentAddress {
    pub address: TransparentAddress,
    pub encoded: String,
}

/// Derives `p2pkh` external receiving addresses (`m/44'/133'/account'/0/i`) for the
/// non-hardened child index range `start_index..(start_index + batch_size)`.
pub fn derive_transparent_address_batch(
    uivk: &UnifiedIncomingViewingKey,
    network: CliNetwork,
    start_index: u32,
    batch_size: u32,
) -> Result<Vec<DerivedTransparentAddress>, KeyError> {
    let Some(ext_ivk) = uivk.transparent().as_ref() else {
        return Ok(Vec::new());
    };

    let end_index = start_index
        .checked_add(batch_size)
        .ok_or(KeyError::TransparentDerivationFailed)?;

    let mut derived = Vec::with_capacity(batch_size as usize);
    for index in start_index..end_index {
        let child_index = NonHardenedChildIndex::from_index(index)
            .ok_or(KeyError::TransparentDerivationFailed)?;
        let address = ext_ivk
            .derive_address(child_index)
            .map_err(|_| KeyError::TransparentDerivationFailed)?;
        let encoded = address.encode(&network);
        derived.push(DerivedTransparentAddress { address, encoded });
    }
    Ok(derived)
}

/// Derives `p2pkh` receiving addresses for non-hardened child indices `0..gap_limit`.
#[cfg(test)]
pub fn derive_transparent_addresses(
    uivk: &UnifiedIncomingViewingKey,
    network: CliNetwork,
    gap_limit: u32,
) -> Result<Vec<DerivedTransparentAddress>, KeyError> {
    derive_transparent_address_batch(uivk, network, 0, gap_limit)
}
