//! AES-256-GCM encryption of small secrets at rest (TOTP secrets).
//!
//! The 256-bit key comes from `SECRETS_ENCRYPTION_KEY` in `.env` (local development).
//! Each ciphertext uses a fresh 96-bit random nonce and is bound to its owner through the
//! associated data (e.g. the user id), so ciphertexts cannot be swapped between rows.
//! `key_version` is stored with every ciphertext to allow future key rotation / KMS.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use data_encoding::BASE64;
use secrecy::{ExposeSecret, SecretSlice, SecretString};

use super::RandomError;
use super::token::random_bytes;

pub const KEY_VERSION: i16 = 1;

#[derive(Debug, thiserror::Error)]
pub enum SecretBoxError {
    #[error("SECRETS_ENCRYPTION_KEY must be base64 encoding of exactly 32 bytes")]
    InvalidKey,
    #[error(transparent)]
    Random(#[from] RandomError),
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed (wrong key, tampered data or mismatched owner)")]
    Decrypt,
    #[error("unsupported key version {0}")]
    KeyVersion(i16),
}

pub struct SecretBox {
    cipher: Aes256Gcm,
}

impl std::fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBox([REDACTED])")
    }
}

#[derive(Debug)]
pub struct Sealed {
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; 12],
    pub key_version: i16,
}

impl SecretBox {
    pub fn from_base64(key: &SecretString) -> Result<Self, SecretBoxError> {
        let bytes: Vec<u8> = BASE64
            .decode(key.expose_secret().trim().as_bytes())
            .map_err(|_| SecretBoxError::InvalidKey)?;
        let secret: SecretSlice<u8> = SecretSlice::from(bytes);
        let cipher: Aes256Gcm = Aes256Gcm::new_from_slice(secret.expose_secret())
            .map_err(|_| SecretBoxError::InvalidKey)?;
        Ok(Self { cipher })
    }

    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Sealed, SecretBoxError> {
        let nonce: [u8; 12] = random_bytes()?;
        let ciphertext: Vec<u8> = self
            .cipher
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| SecretBoxError::Encrypt)?;
        Ok(Sealed {
            ciphertext,
            nonce,
            key_version: KEY_VERSION,
        })
    }

    pub fn open(
        &self,
        ciphertext: &[u8],
        nonce: &[u8],
        key_version: i16,
        aad: &[u8],
    ) -> Result<SecretSlice<u8>, SecretBoxError> {
        if key_version != KEY_VERSION {
            return Err(SecretBoxError::KeyVersion(key_version));
        }
        self.decrypt(ciphertext, nonce, aad)
    }

    /// Decrypt without a key-version check (the caller selected this key by version).
    pub fn decrypt(
        &self,
        ciphertext: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<SecretSlice<u8>, SecretBoxError> {
        let nonce: [u8; 12] = nonce.try_into().map_err(|_| SecretBoxError::Decrypt)?;
        let plaintext: Vec<u8> = self
            .cipher
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| SecretBoxError::Decrypt)?;
        Ok(SecretSlice::from(plaintext))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SecretString {
        SecretString::from(BASE64.encode(&[7u8; 32]))
    }

    #[test]
    fn round_trip_and_binding() {
        let boxed = SecretBox::from_base64(&key()).unwrap();
        let sealed = boxed.seal(b"totp-secret", b"user-a").unwrap();
        assert_ne!(sealed.ciphertext.as_slice(), b"totp-secret".as_slice());
        let opened = boxed
            .open(
                &sealed.ciphertext,
                &sealed.nonce,
                sealed.key_version,
                b"user-a",
            )
            .unwrap();
        assert_eq!(opened.expose_secret(), b"totp-secret");
        // Wrong owner (AAD), tampered ciphertext and unknown key version all fail.
        assert!(
            boxed
                .open(&sealed.ciphertext, &sealed.nonce, 1, b"user-b")
                .is_err()
        );
        let mut tampered = sealed.ciphertext.clone();
        tampered[0] ^= 1;
        assert!(boxed.open(&tampered, &sealed.nonce, 1, b"user-a").is_err());
        assert!(
            boxed
                .open(&sealed.ciphertext, &sealed.nonce, 2, b"user-a")
                .is_err()
        );
    }

    #[test]
    fn rejects_bad_keys() {
        assert!(SecretBox::from_base64(&SecretString::from("not base64!")).is_err());
        assert!(SecretBox::from_base64(&SecretString::from(BASE64.encode(&[1u8; 16]))).is_err());
        assert!(!format!("{:?}", SecretBox::from_base64(&key()).unwrap()).contains('7'));
    }
}
