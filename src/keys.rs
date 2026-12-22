use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use serde::Serialize;
use zcash_address::unified::{Encoding, Uivk};
use zcash_keys::encoding::AddressCodec;
use zcash_keys::keys::UnifiedIncomingViewingKey;
use zcash_keys::keys::transparent::{IncomingViewingKey, NonHardenedChildIndex};
use zcash_protocol::consensus::Parameters;
use zcash_transparent::address::TransparentAddress;
use zeroize::Zeroizing;

use crate::network::{CliNetwork, network_type_label};

pub const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;
pub const MAX_GAP_LIMIT: u32 = 10_000;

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
    NotRegularFile,
    FileTooLarge {
        max_bytes: u64,
    },
    EmptyKeyFile,
    UfvkNotSupported,
    InvalidEncoding,
    NetworkMismatch {
        expected: &'static str,
        actual: &'static str,
    },
    InvalidKeyMaterial,
    InvalidGapLimit {
        value: u32,
        max: u32,
    },
    TransparentDerivationFailed,
    SerializeFailed,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::ReadFileFailed => write!(f, "failed to read UIVK file"),
            KeyError::NotRegularFile => write!(f, "UIVK path is not a regular file"),
            KeyError::FileTooLarge { max_bytes } => {
                write!(
                    f,
                    "UIVK file exceeds maximum allowed size of {max_bytes} bytes"
                )
            }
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
            KeyError::InvalidGapLimit { value, max } => write!(
                f,
                "transparent gap limit batch size {value} exceeds maximum allowed limit of {max}"
            ),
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
        std::fs::metadata(path)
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

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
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

    if starts_with_ignore_ascii_case(trimmed, "uview1")
        || starts_with_ignore_ascii_case(trimmed, "uviewtest1")
        || starts_with_ignore_ascii_case(trimmed, "uviewregtest1")
    {
        return Err(KeyError::UfvkNotSupported);
    }

    let (actual_net, _, _) = Uivk::decode(trimmed).map_err(|_| KeyError::InvalidEncoding)?;
    if actual_net != expected_network.network_type() {
        return Err(KeyError::NetworkMismatch {
            expected: expected_network.as_str(),
            actual: network_type_label(actual_net),
        });
    }

    UnifiedIncomingViewingKey::decode(&expected_network, trimmed)
        .map_err(|_| KeyError::InvalidKeyMaterial)
}

/// Opens `path` for reading without blocking on FIFOs/devices (`O_NONBLOCK | O_CLOEXEC` is set on
/// Linux and macOS; other Unix targets rely on the pre-open `is_file()` check and post-open
/// `fstat`, so the swap-to-FIFO-after-check no-hang guarantee is Linux/macOS only).
pub(crate) fn open_regular_file_read_nonblocking_with_hook<F>(
    path: &Path,
    before_open: F,
) -> Result<File, KeyError>
where
    F: FnOnce(),
{
    if let Ok(meta) = std::fs::metadata(path)
        && !meta.is_file()
    {
        return Err(KeyError::NotRegularFile);
    }
    before_open();
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o4000 | 0o2000000); // O_NONBLOCK | O_CLOEXEC
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0004 | 0x1000000); // O_NONBLOCK | O_CLOEXEC
    }
    let file = opts.open(path).map_err(|_| KeyError::ReadFileFailed)?;
    let meta = file.metadata().map_err(|_| KeyError::ReadFileFailed)?;
    if !meta.is_file() {
        return Err(KeyError::NotRegularFile);
    }
    Ok(file)
}

/// Reads a UIVK file with strict non-blocking regular-file and byte-size bounds into a
/// `Zeroizing<String>`.
pub(crate) fn read_uivk_file_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<Zeroizing<String>, KeyError> {
    let file = open_regular_file_read_nonblocking_with_hook(path, || {})?;
    let mut buf = Zeroizing::new(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| KeyError::ReadFileFailed)?;
    if (buf.len() as u64) > max_bytes {
        return Err(KeyError::FileTooLarge { max_bytes });
    }
    let raw_bytes = std::mem::take(&mut *buf);
    match String::from_utf8(raw_bytes) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(err) => {
            let _zeroed = Zeroizing::new(err.into_bytes());
            Err(KeyError::InvalidEncoding)
        }
    }
}

/// Reads and decodes a UIVK file locally without leaking key material.
/// Raw file contents are wrapped in `Zeroizing<String>` and cleared on drop.
pub fn decode_uivk_file(
    path: &Path,
    expected_network: CliNetwork,
) -> Result<UnifiedIncomingViewingKey, KeyError> {
    warn_if_permissive_key_file(path, "UIVK");
    let raw_key = read_uivk_file_bounded(path, MAX_KEY_FILE_BYTES)?;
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
    let raw_key = read_uivk_file_bounded(path, MAX_KEY_FILE_BYTES)?;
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
    if batch_size > MAX_GAP_LIMIT {
        return Err(KeyError::InvalidGapLimit {
            value: batch_size,
            max: MAX_GAP_LIMIT,
        });
    }

    let end_index = start_index
        .checked_add(batch_size)
        .ok_or(KeyError::InvalidGapLimit {
            value: u32::MAX,
            max: MAX_GAP_LIMIT,
        })?;
    if end_index > MAX_GAP_LIMIT {
        return Err(KeyError::InvalidGapLimit {
            value: end_index,
            max: MAX_GAP_LIMIT,
        });
    }

    let Some(ext_ivk) = uivk.p2pkh() else {
        return Ok(Vec::new());
    };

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "zecaudit_keys_test_{label}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn f11_read_uivk_file_bounded_rejects_oversized_and_directory() {
        let dir = make_temp_dir("bounded");
        let path = dir.join("oversized.uivk");
        fs::write(&path, vec![b'a'; 128]).expect("write oversized uivk fixture");

        let err = read_uivk_file_bounded(&path, 64).expect_err("oversized file must be rejected");
        assert_eq!(err, KeyError::FileTooLarge { max_bytes: 64 });

        let dir_err = read_uivk_file_bounded(&dir, 64).expect_err("directory must be rejected");
        assert_eq!(dir_err, KeyError::NotRegularFile);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn f20c_decode_uivk_str_rejects_mixed_case_ufvk_prefixes() {
        for sample in [
            "UVIEW1SYNTHETICTESTKEY",
            "UviewTest1SYNTHETICTESTKEY",
            "uviewregtest1SYNTHETICTESTKEY",
        ] {
            let err =
                decode_uivk_str(sample, CliNetwork::Mainnet).expect_err("UFVK must be rejected");
            assert_eq!(err, KeyError::UfvkNotSupported);
        }
        assert!(starts_with_ignore_ascii_case("uview1abc", "uview1"));
        assert!(!starts_with_ignore_ascii_case("uv", "uview1"));
    }

    #[cfg(unix)]
    #[test]
    fn issue19_uivk_fifo_device_and_swap_after_check_fail_promptly() {
        use std::process::Command;
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = make_temp_dir("issue19_fifo");
        let fifo_path = dir.join("uivk.fifo");
        let status = Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("create fifo with mkfifo");
        assert!(status.success(), "mkfifo must succeed");

        let run_with_timeout = |label: &'static str, f: Box<dyn FnOnce() -> KeyError + Send>| {
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let err = f();
                let _ = tx.send(err);
            });
            let err = rx
                .recv_timeout(Duration::from_secs(2))
                .unwrap_or_else(|_| panic!("{label} hung instead of failing fast"));
            assert_eq!(err, KeyError::NotRegularFile, "{label}");
        };

        // 1. Direct FIFO path.
        let p = fifo_path.clone();
        run_with_timeout(
            "uivk fifo",
            Box::new(move || read_uivk_file_bounded(&p, MAX_KEY_FILE_BYTES).unwrap_err()),
        );

        // 2. Character device (/dev/null).
        run_with_timeout(
            "uivk /dev/null",
            Box::new(|| {
                read_uivk_file_bounded(Path::new("/dev/null"), MAX_KEY_FILE_BYTES).unwrap_err()
            }),
        );

        // 3. Regular file swapped to FIFO after the pre-open metadata check.
        let swap_path = dir.join("swap.uivk");
        fs::write(&swap_path, b"placeholder").expect("write regular file");
        let swap_in_hook = swap_path.clone();
        let fifo_for_hook = fifo_path.clone();
        run_with_timeout(
            "uivk swap-to-fifo-after-check",
            Box::new(move || {
                open_regular_file_read_nonblocking_with_hook(&swap_in_hook, || {
                    let _ = fs::remove_file(&swap_in_hook);
                    fs::rename(&fifo_for_hook, &swap_in_hook).expect("swap regular file to fifo");
                })
                .unwrap_err()
            }),
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
