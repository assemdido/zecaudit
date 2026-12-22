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

const ORCHARD_IRONWOOD_SHARED_NOTE_PRESENT: &str = "ZIP-316 UIVKs encode a single Orchard incoming viewing key component shared by both Orchard and Ironwood (NU6.3); inspect-key cannot distinguish Orchard-only from Ironwood-only capability from the UIVK alone.";
const ORCHARD_IRONWOOD_SHARED_NOTE_ABSENT: &str = "ZIP-316 UIVK does not include an Orchard/Ironwood incoming viewing key component; neither Orchard nor Ironwood (NU6.3) can be scanned with this key.";

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PoolPresence {
    pub transparent: bool,
    pub sapling: bool,
    pub orchard: bool,
    pub ironwood: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct KeyInspectionOutput {
    pub network: &'static str,
    pub pools: PoolPresence,
    pub orchard_ironwood_note: &'static str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    FileNotFound {
        path: String,
    },
    PermissionDenied {
        path: String,
    },
    InvalidUtf8 {
        path: String,
    },
    PermissionCheckFailed {
        path: String,
        cause: &'static str,
    },
    ReadFileFailed {
        path: String,
        cause: &'static str,
    },
    NotRegularFile {
        path: String,
    },
    FileTooLarge {
        path: String,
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

fn static_io_error_cause(err: &std::io::Error) -> &'static str {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::NotFound => "file not found",
        ErrorKind::PermissionDenied => "permission denied",
        ErrorKind::IsADirectory => "is a directory",
        ErrorKind::BrokenPipe => "broken pipe",
        ErrorKind::Interrupted => "interrupted",
        ErrorKind::InvalidInput => "invalid input",
        ErrorKind::InvalidData => "invalid data",
        _ => "I/O error",
    }
}

fn classify_uivk_io_error(path: &Path, err: &std::io::Error) -> KeyError {
    use std::io::ErrorKind;
    let path_str = path.display().to_string();
    match err.kind() {
        ErrorKind::NotFound => KeyError::FileNotFound { path: path_str },
        ErrorKind::PermissionDenied => KeyError::PermissionDenied { path: path_str },
        _ => KeyError::ReadFileFailed {
            path: path_str,
            cause: static_io_error_cause(err),
        },
    }
}

fn classify_perm_error(path: &Path, err: &std::io::Error) -> KeyError {
    KeyError::PermissionCheckFailed {
        path: path.display().to_string(),
        cause: static_io_error_cause(err),
    }
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::FileNotFound { path } => {
                write!(f, "failed to read UIVK file '{path}': file not found")
            }
            KeyError::PermissionDenied { path } => {
                write!(f, "failed to read UIVK file '{path}': permission denied")
            }
            KeyError::InvalidUtf8 { path } => {
                write!(
                    f,
                    "failed to read UIVK file '{path}': invalid UTF-8 encoding"
                )
            }
            KeyError::PermissionCheckFailed { path, cause } => {
                write!(
                    f,
                    "failed to inspect permissions on UIVK file '{path}': {cause}"
                )
            }
            KeyError::ReadFileFailed { path, cause } => {
                write!(f, "failed to read UIVK file '{path}': {cause}")
            }
            KeyError::NotRegularFile { path } => {
                write!(f, "UIVK path '{path}' is not a regular file")
            }
            KeyError::FileTooLarge { path, max_bytes } => {
                write!(
                    f,
                    "UIVK file '{path}' exceeds maximum allowed size of {max_bytes} bytes"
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

/// Returns `Ok(true)` on Unix if `path` has group or world permission bits set (`mode & 0o077 != 0`).
/// Fails closed if metadata cannot be inspected.
#[cfg(test)]
pub fn check_permissive_unix_permissions(path: &Path) -> Result<bool, KeyError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).map_err(|err| classify_perm_error(path, &err))?;
        Ok((meta.permissions().mode() & 0o077) != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(false)
    }
}

#[cfg(unix)]
fn check_and_warn_file_permissions(path: &Path, meta: &std::fs::Metadata, label: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    if (meta.permissions().mode() & 0o077) != 0 {
        eprintln!(
            "warning: {label} file '{}' has overly permissive permissions (group/other accessible); run 'chmod 600' to protect key material",
            path.display()
        );
        true
    } else {
        false
    }
}

#[cfg(not(unix))]
fn check_and_warn_file_permissions(_path: &Path, _meta: &std::fs::Metadata, _label: &str) -> bool {
    false
}

/// Checks Unix permissions on a sensitive key file and emits a warning to `stderr` if
/// group or world access bits are enabled. Fails closed if permission inspection fails.
/// Returns `Ok(true)` if a warning was emitted.
#[cfg(test)]
pub fn warn_if_permissive_key_file(path: &Path, label: &str) -> Result<bool, KeyError> {
    if check_permissive_unix_permissions(path)? {
        eprintln!(
            "warning: {label} file '{}' has overly permissive permissions (group/other accessible); run 'chmod 600' to protect key material",
            path.display()
        );
        Ok(true)
    } else {
        Ok(false)
    }
}

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Decodes and validates a UIVK string locally without ever including key bytes in errors.
/// Accepts an optional leading UTF-8 BOM (`\u{FEFF}`).
pub fn decode_uivk_str(
    raw_key: &str,
    expected_network: CliNetwork,
) -> Result<UnifiedIncomingViewingKey, KeyError> {
    let trimmed = raw_key.strip_prefix('\u{FEFF}').unwrap_or(raw_key).trim();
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
        return Err(KeyError::NotRegularFile {
            path: path.display().to_string(),
        });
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
    let file = opts
        .open(path)
        .map_err(|err| classify_uivk_io_error(path, &err))?;
    let meta = file
        .metadata()
        .map_err(|err| classify_perm_error(path, &err))?;
    if !meta.is_file() {
        return Err(KeyError::NotRegularFile {
            path: path.display().to_string(),
        });
    }
    Ok(file)
}

/// Reads a UIVK file with strict non-blocking regular-file, fatal permission inspection, and
/// byte-size bounds into a `Zeroizing<String>`.
pub(crate) fn read_uivk_file_bounded_with_perm_check<F>(
    path: &Path,
    max_bytes: u64,
    perm_check: F,
) -> Result<Zeroizing<String>, KeyError>
where
    F: FnOnce(&Path, &std::fs::Metadata) -> Result<bool, KeyError>,
{
    let file = open_regular_file_read_nonblocking_with_hook(path, || {})?;
    let meta = file
        .metadata()
        .map_err(|err| classify_perm_error(path, &err))?;
    let _ = perm_check(path, &meta)?;
    let mut buf = Zeroizing::new(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| classify_uivk_io_error(path, &err))?;
    if (buf.len() as u64) > max_bytes {
        return Err(KeyError::FileTooLarge {
            path: path.display().to_string(),
            max_bytes,
        });
    }
    let raw_bytes = std::mem::take(&mut *buf);
    match String::from_utf8(raw_bytes) {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(err) => {
            let _zeroed = Zeroizing::new(err.into_bytes());
            Err(KeyError::InvalidUtf8 {
                path: path.display().to_string(),
            })
        }
    }
}

pub(crate) fn read_uivk_file_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<Zeroizing<String>, KeyError> {
    read_uivk_file_bounded_with_perm_check(path, max_bytes, |p, meta| {
        Ok(check_and_warn_file_permissions(p, meta, "UIVK"))
    })
}

/// Reads and decodes a UIVK file locally without leaking key material.
/// Raw file contents are wrapped in `Zeroizing<String>` and cleared on drop.
pub fn decode_uivk_file(
    path: &Path,
    expected_network: CliNetwork,
) -> Result<UnifiedIncomingViewingKey, KeyError> {
    let raw_key = read_uivk_file_bounded(path, MAX_KEY_FILE_BYTES)?;
    decode_uivk_str(&raw_key, expected_network)
}

pub fn inspect_uivk_str(
    raw_key: &str,
    expected_network: CliNetwork,
) -> Result<KeyInspectionOutput, KeyError> {
    let uivk = decode_uivk_str(raw_key, expected_network)?;
    let has_orchard_component = uivk.has_orchard();
    Ok(KeyInspectionOutput {
        network: expected_network.as_str(),
        pools: PoolPresence {
            transparent: uivk.has_transparent(),
            sapling: uivk.has_sapling(),
            orchard: has_orchard_component,
            ironwood: has_orchard_component,
        },
        orchard_ironwood_note: if has_orchard_component {
            ORCHARD_IRONWOOD_SHARED_NOTE_PRESENT
        } else {
            ORCHARD_IRONWOOD_SHARED_NOTE_ABSENT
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
        assert_eq!(
            err,
            KeyError::FileTooLarge {
                path: path.display().to_string(),
                max_bytes: 64,
            }
        );

        let dir_err = read_uivk_file_bounded(&dir, 64).expect_err("directory must be rejected");
        assert_eq!(
            dir_err,
            KeyError::NotRegularFile {
                path: dir.display().to_string(),
            }
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue15_uivk_bom_permission_failure_fatal_and_path_cause_errors_without_leak() {
        const EXAMPLE_MAINNET_UIVK: &str = "uivk1djetqg3fws7y7qu5tekynvcdhz69gsyq07ewvppmzxdqhpfzdgmx8urnkqzv7ylz78ez43ux266pqjhecd59fzhn7wpe6zarnzh804hjtkyad25ryqla5pnc8p5wdl3phj9fczhz64zprun3ux7y9jc08567xryumuz59rjmg4uuflpjqwnq0j0tzce0x74t4tv3gfjq7nczkawxy6y7hse733ae3vw7qfjd0ss0pytvezxp42p6rrpzeh6t2zrz7zpjk0xhngcm6gwdppxs58jkx56gsfflugehf5vjlmu7vj3393gj6u37wenavtqyhdvcdeaj86s6jczl4zq";

        // 1. UTF-8 BOM prefix is accepted.
        let with_bom = format!("\u{FEFF}{EXAMPLE_MAINNET_UIVK}\n");
        let decoded = decode_uivk_str(&with_bom, CliNetwork::Mainnet)
            .expect("UIVK with leading UTF-8 BOM must decode cleanly");
        assert!(decoded.has_sapling() || decoded.has_orchard() || decoded.has_transparent());

        let dir = make_temp_dir("issue15_uivk_errors");

        // 2. Missing file names path and cause.
        let missing = dir.join("missing.uivk");
        let err_missing = read_uivk_file_bounded(&missing, MAX_KEY_FILE_BYTES)
            .expect_err("missing UIVK must fail");
        assert_eq!(
            err_missing,
            KeyError::FileNotFound {
                path: missing.display().to_string(),
            }
        );
        let msg_missing = err_missing.to_string();
        assert!(msg_missing.contains("missing.uivk"), "{msg_missing}");
        assert!(msg_missing.contains("file not found"), "{msg_missing}");

        // 3. Invalid UTF-8 names path and cause without leaking bytes.
        let bad_utf8 = dir.join("bad_utf8.uivk");
        fs::write(
            &bad_utf8,
            [0xff, 0xfe, 0x80, b'S', b'E', b'C', b'R', b'E', b'T'],
        )
        .expect("write invalid utf8");
        let err_utf8 = read_uivk_file_bounded(&bad_utf8, MAX_KEY_FILE_BYTES)
            .expect_err("invalid UTF-8 UIVK must fail");
        assert_eq!(
            err_utf8,
            KeyError::InvalidUtf8 {
                path: bad_utf8.display().to_string(),
            }
        );
        let msg_utf8 = err_utf8.to_string();
        assert!(msg_utf8.contains("bad_utf8.uivk"), "{msg_utf8}");
        assert!(msg_utf8.contains("invalid UTF-8"), "{msg_utf8}");
        assert!(!msg_utf8.contains("SECRET"), "{msg_utf8}");

        // 4. Permission inspection failure is fatal (not fail-open).
        let valid_file = dir.join("perm_fail.uivk");
        fs::write(&valid_file, EXAMPLE_MAINNET_UIVK).expect("write valid uivk");
        let err_perm =
            read_uivk_file_bounded_with_perm_check(&valid_file, MAX_KEY_FILE_BYTES, |p, _| {
                Err(classify_perm_error(
                    p,
                    &std::io::Error::from(std::io::ErrorKind::PermissionDenied),
                ))
            })
            .expect_err("permission check failure must be fatal");
        assert_eq!(
            err_perm,
            KeyError::PermissionCheckFailed {
                path: valid_file.display().to_string(),
                cause: "permission denied",
            }
        );
        let msg_perm = err_perm.to_string();
        assert!(msg_perm.contains("perm_fail.uivk"), "{msg_perm}");
        assert!(msg_perm.contains("permission denied"), "{msg_perm}");
        assert!(!msg_perm.contains("uivk1"), "{msg_perm}");

        // 5. inspect-key error classification on missing path does not fail open.
        assert!(matches!(
            check_permissive_unix_permissions(&missing),
            Err(KeyError::PermissionCheckFailed { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue15_inspect_key_reports_orchard_and_ironwood_separately_with_note() {
        const EXAMPLE_MAINNET_UIVK: &str = "uivk1djetqg3fws7y7qu5tekynvcdhz69gsyq07ewvppmzxdqhpfzdgmx8urnkqzv7ylz78ez43ux266pqjhecd59fzhn7wpe6zarnzh804hjtkyad25ryqla5pnc8p5wdl3phj9fczhz64zprun3ux7y9jc08567xryumuz59rjmg4uuflpjqwnq0j0tzce0x74t4tv3gfjq7nczkawxy6y7hse733ae3vw7qfjd0ss0pytvezxp42p6rrpzeh6t2zrz7zpjk0xhngcm6gwdppxs58jkx56gsfflugehf5vjlmu7vj3393gj6u37wenavtqyhdvcdeaj86s6jczl4zq";
        let json = inspect_uivk_to_json(EXAMPLE_MAINNET_UIVK, CliNetwork::Mainnet)
            .expect("inspect example UIVK");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert!(parsed["pools"].get("orchard_or_ironwood").is_none());
        assert!(parsed["pools"]["orchard"].is_boolean());
        assert!(parsed["pools"]["ironwood"].is_boolean());
        assert_eq!(parsed["pools"]["orchard"], parsed["pools"]["ironwood"]);
        let note = parsed["orchard_ironwood_note"]
            .as_str()
            .expect("orchard_ironwood_note must be present");
        assert!(note.contains("Ironwood"), "{note}");
        assert!(!json.contains("uivk1"), "{json}");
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
            assert!(
                matches!(err, KeyError::NotRegularFile { .. }),
                "{label}: expected NotRegularFile, got {err:?}"
            );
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
