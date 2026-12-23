use std::fmt;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use rand::TryRng;
use rand::rngs::SysRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const MEMO_AEAD_ALGORITHM: &str = "XChaCha20-Poly1305";
pub const MEMO_KEY_LEN: usize = 32;
pub const MEMO_NONCE_LEN: usize = 24;
pub const MEMO_TAG_LEN: usize = 16;

const MEMO_AAD_DOMAIN: &[u8] = b"zecaudit:memo-at-rest:v1";
const MEMO_KEY_FINGERPRINT_DOMAIN: &[u8] = b"zecaudit:memo-key-fingerprint:v1:";

/// 32-byte symmetric key for optional XChaCha20-Poly1305 memo encryption at rest.
/// Wrapped in `Zeroizing` and redacted in `Debug` so key bytes are never printed or leaked.
pub struct MemoKey(Zeroizing<[u8; MEMO_KEY_LEN]>);

impl fmt::Debug for MemoKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MemoKey([REDACTED])")
    }
}

impl MemoKey {
    pub fn from_bytes(bytes: [u8; MEMO_KEY_LEN]) -> Self {
        let mut owned = Zeroizing::new(bytes);
        let wrapped = Zeroizing::new(*owned);
        owned.fill(0);
        Self(wrapped)
    }

    pub fn as_bytes(&self) -> &[u8; MEMO_KEY_LEN] {
        &self.0
    }

    /// Returns a domain-separated 16-char lowercase hex fingerprint of the memo key.
    pub fn fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(MEMO_KEY_FINGERPRINT_DOMAIN);
        hasher.update(self.0.as_slice());
        let digest = hasher.finalize();
        hex::encode(&digest[..8])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoCryptoError {
    RandomSourceFailed,
    EncryptionFailed,
    DecryptionFailed,
    InvalidNonceLength { found: usize },
    InvalidCiphertextLength { found: usize },
    InvalidUtf8Plaintext,
    EmptyPlaintext,
}

impl fmt::Display for MemoCryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MemoCryptoError::RandomSourceFailed => write!(
                f,
                "system random source unavailable; retry on a healthy OS entropy source"
            ),
            MemoCryptoError::EncryptionFailed => {
                write!(f, "failed to encrypt memo payload with XChaCha20-Poly1305")
            }
            MemoCryptoError::DecryptionFailed => write!(
                f,
                "failed to authenticate or decrypt memo ciphertext (wrong memo key, tampered bytes, or mismatched row identity)"
            ),
            MemoCryptoError::InvalidNonceLength { found } => write!(
                f,
                "invalid memo nonce length {found} (expected {MEMO_NONCE_LEN} bytes)"
            ),
            MemoCryptoError::InvalidCiphertextLength { found } => write!(
                f,
                "invalid memo ciphertext length {found} (minimum {MEMO_TAG_LEN} bytes)"
            ),
            MemoCryptoError::InvalidUtf8Plaintext => {
                write!(f, "decrypted memo payload is not valid UTF-8")
            }
            MemoCryptoError::EmptyPlaintext => {
                write!(f, "memo plaintext must not be empty")
            }
        }
    }
}

/// Fills `buf` from the OS cryptographic entropy source, failing closed without fallback.
pub fn fill_os_random_bytes(buf: &mut [u8]) -> Result<(), MemoCryptoError> {
    SysRng
        .try_fill_bytes(buf)
        .map_err(|_| MemoCryptoError::RandomSourceFailed)
}

/// Builds canonical, length-prefixed associated data binding a memo ciphertext to its row identity.
pub fn build_memo_aad(network: &str, txid: &str, pool: &str, output_index: u32) -> Vec<u8> {
    let cap = MEMO_AAD_DOMAIN.len() + 8 + network.len() + 8 + txid.len() + 8 + pool.len() + 8 + 4;
    let mut aad = Vec::with_capacity(cap);
    aad.extend_from_slice(MEMO_AAD_DOMAIN);
    aad.extend_from_slice(&(network.len() as u64).to_be_bytes());
    aad.extend_from_slice(network.as_bytes());
    aad.extend_from_slice(&(txid.len() as u64).to_be_bytes());
    aad.extend_from_slice(txid.as_bytes());
    aad.extend_from_slice(&(pool.len() as u64).to_be_bytes());
    aad.extend_from_slice(pool.as_bytes());
    aad.extend_from_slice(&output_index.to_be_bytes());
    aad
}

pub fn encrypt_memo_with_rng<FR>(
    key: &MemoKey,
    network: &str,
    txid: &str,
    pool: &str,
    output_index: u32,
    plaintext: &str,
    mut fill_random: FR,
) -> Result<(Vec<u8>, [u8; MEMO_NONCE_LEN]), MemoCryptoError>
where
    FR: FnMut(&mut [u8]) -> Result<(), MemoCryptoError>,
{
    if plaintext.is_empty() {
        return Err(MemoCryptoError::EmptyPlaintext);
    }
    let mut nonce_bytes = [0u8; MEMO_NONCE_LEN];
    fill_random(&mut nonce_bytes)?;
    let aad = build_memo_aad(network, txid, pool, output_index);
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
        .map_err(|_| MemoCryptoError::EncryptionFailed)?;
    let nonce = XNonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| MemoCryptoError::EncryptionFailed)?;
    Ok((ciphertext, nonce_bytes))
}

pub fn encrypt_memo(
    key: &MemoKey,
    network: &str,
    txid: &str,
    pool: &str,
    output_index: u32,
    plaintext: &str,
) -> Result<(Vec<u8>, [u8; MEMO_NONCE_LEN]), MemoCryptoError> {
    encrypt_memo_with_rng(
        key,
        network,
        txid,
        pool,
        output_index,
        plaintext,
        fill_os_random_bytes,
    )
}

pub fn decrypt_memo(
    key: &MemoKey,
    network: &str,
    txid: &str,
    pool: &str,
    output_index: u32,
    nonce_bytes: &[u8],
    ciphertext: &[u8],
) -> Result<String, MemoCryptoError> {
    if nonce_bytes.len() != MEMO_NONCE_LEN {
        return Err(MemoCryptoError::InvalidNonceLength {
            found: nonce_bytes.len(),
        });
    }
    if ciphertext.len() < MEMO_TAG_LEN {
        return Err(MemoCryptoError::InvalidCiphertextLength {
            found: ciphertext.len(),
        });
    }
    let mut nonce_arr = [0u8; MEMO_NONCE_LEN];
    nonce_arr.copy_from_slice(nonce_bytes);
    let aad = build_memo_aad(network, txid, pool, output_index);
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
        .map_err(|_| MemoCryptoError::DecryptionFailed)?;
    let nonce = XNonce::from(nonce_arr);
    let mut plaintext_bytes = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| MemoCryptoError::DecryptionFailed)?,
    );
    let owned = std::mem::take(&mut *plaintext_bytes);
    match String::from_utf8(owned) {
        Ok(s) => {
            if s.is_empty() {
                Err(MemoCryptoError::EmptyPlaintext)
            } else {
                Ok(s)
            }
        }
        Err(err) => {
            let _zeroed = Zeroizing::new(err.into_bytes());
            Err(MemoCryptoError::InvalidUtf8Plaintext)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn issue13_xchacha20_roundtrip_aad_binding_and_nonce_uniqueness() {
        let key = MemoKey::from_bytes([0x11u8; MEMO_KEY_LEN]);
        let wrong_key = MemoKey::from_bytes([0x22u8; MEMO_KEY_LEN]);
        let txid = "ab".repeat(32);
        let secret_memo = "Donor note \u{0645}\u{0631}\u{062D}\u{0628}\u{0627} #42";

        // Debug must redact raw key bytes.
        let dbg = format!("{key:?}");
        assert_eq!(dbg, "MemoKey([REDACTED])");
        assert!(!dbg.contains("1111"));
        assert_eq!(key.fingerprint().len(), 16);
        assert_ne!(key.fingerprint(), wrong_key.fingerprint());

        // Round-trip including non-ASCII runtime string.
        let (ct, nonce) =
            encrypt_memo(&key, "regtest", &txid, "sapling", 1, secret_memo).expect("encrypt memo");
        assert_eq!(nonce.len(), MEMO_NONCE_LEN);
        assert!(ct.len() >= secret_memo.len() + MEMO_TAG_LEN);
        assert!(
            !ct.windows(5).any(|w| w == b"Donor"),
            "ciphertext must not contain plaintext"
        );
        let pt =
            decrypt_memo(&key, "regtest", &txid, "sapling", 1, &nonce, &ct).expect("decrypt memo");
        assert_eq!(pt, secret_memo);

        // Fresh 24-byte nonce uniqueness across 64 encryptions.
        let mut nonces = BTreeSet::new();
        for _ in 0..64 {
            let (_c, n) = encrypt_memo(&key, "regtest", &txid, "sapling", 1, secret_memo)
                .expect("encrypt repeated memo");
            assert!(nonces.insert(n), "nonce must be unique across encryptions");
        }
        assert_eq!(nonces.len(), 64);

        // Wrong key fails closed without leaking plaintext.
        let wrong_err = decrypt_memo(&wrong_key, "regtest", &txid, "sapling", 1, &nonce, &ct)
            .expect_err("wrong key must fail");
        assert_eq!(wrong_err, MemoCryptoError::DecryptionFailed);
        assert!(!wrong_err.to_string().contains("Donor"));

        // AAD mismatch on each row identity component fails closed.
        let other_txid = "cd".repeat(32);
        for (net, t, p, idx) in [
            ("mainnet", txid.as_str(), "sapling", 1u32),
            ("regtest", other_txid.as_str(), "sapling", 1u32),
            ("regtest", txid.as_str(), "ironwood", 1u32),
            ("regtest", txid.as_str(), "sapling", 2u32),
        ] {
            let err = decrypt_memo(&key, net, t, p, idx, &nonce, &ct)
                .expect_err("transplanted AAD must fail");
            assert_eq!(err, MemoCryptoError::DecryptionFailed);
            assert!(!err.to_string().contains("Donor"));
        }

        // Bit-flip tamper fails closed.
        let mut tampered = ct.clone();
        tampered[0] ^= 0x01;
        assert_eq!(
            decrypt_memo(&key, "regtest", &txid, "sapling", 1, &nonce, &tampered),
            Err(MemoCryptoError::DecryptionFailed)
        );

        // Truncated ciphertext and wrong nonce length fail closed.
        assert_eq!(
            decrypt_memo(&key, "regtest", &txid, "sapling", 1, &nonce, &ct[..8]),
            Err(MemoCryptoError::InvalidCiphertextLength { found: 8 })
        );
        assert_eq!(
            decrypt_memo(&key, "regtest", &txid, "sapling", 1, &nonce[..12], &ct),
            Err(MemoCryptoError::InvalidNonceLength { found: 12 })
        );

        // Empty plaintext rejected.
        assert_eq!(
            encrypt_memo(&key, "regtest", &txid, "sapling", 1, ""),
            Err(MemoCryptoError::EmptyPlaintext)
        );

        // Failing RNG propagates RandomSourceFailed.
        assert_eq!(
            encrypt_memo_with_rng(&key, "regtest", &txid, "sapling", 1, secret_memo, |_| {
                Err(MemoCryptoError::RandomSourceFailed)
            }),
            Err(MemoCryptoError::RandomSourceFailed)
        );

        // Non-UTF-8 decrypted bytes fail closed.
        let bad_utf8: [u8; 2] = [0xff, 0xfe];
        let mut nonce_raw = [0x33u8; MEMO_NONCE_LEN];
        let aad = build_memo_aad("regtest", &txid, "sapling", 1);
        let cipher =
            XChaCha20Poly1305::new_from_slice(key.as_bytes()).expect("construct test cipher");
        let bad_ct = cipher
            .encrypt(
                &XNonce::from(nonce_raw),
                Payload {
                    msg: &bad_utf8,
                    aad: &aad,
                },
            )
            .expect("encrypt invalid utf8 fixture");
        assert_eq!(
            decrypt_memo(&key, "regtest", &txid, "sapling", 1, &nonce_raw, &bad_ct),
            Err(MemoCryptoError::InvalidUtf8Plaintext)
        );
        nonce_raw.fill(0);
    }
}
