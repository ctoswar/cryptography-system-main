//! Passphrase-derived AES-256-GCM text envelopes.
//!
//! The `AC3P` format uses Argon2id v1.3 with the RFC 9106 second recommended
//! profile (64 MiB, 3 passes, 4 lanes) and a fresh 16-byte salt per message.

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::envelope::{decode_passphrase, encode_text, PASSPHRASE_PREFIX};
use crate::error::{decryption_failed, Ac3Error, Result};
use crate::fips::{gcm_decrypt, gcm_encrypt};
use crate::util::{ct_eq, derive_stream, hmac_sha256, random_array};

/// Argon2id memory parameter in kibibytes (RFC 9106 second recommended profile).
pub const ARGON2_MEMORY_KIB: u32 = 65_536;
/// Argon2id pass count (RFC 9106 second recommended profile).
pub const ARGON2_ITERATIONS: u32 = 3;
/// Argon2id lane count (RFC 9106 second recommended profile).
pub const ARGON2_LANES: u32 = 4;
/// Argon2id output length in bytes.
pub const DERIVED_KEY_BYTES: usize = 32;
/// Passphrase envelope salt length in bytes.
pub const SALT_SIZE: usize = 16;
/// AES-256-GCM nonce length in bytes.
pub const NONCE_SIZE: usize = 12;

const COMMITMENT_SIZE: usize = 16;
const INFO_ENCRYPTION: &[u8] = b"ac3x/passphrase/v1/key";
const INFO_COMMITMENT: &[u8] = b"ac3x/passphrase/v1/commit";
const AAD_PREFIX: &[u8] = b"AC3P";

/// Stateless passphrase-mode encrypt/decrypt operations.
///
/// Passphrases are accepted as bytes and are never retained by this type.
#[derive(Debug, Clone, Copy, Default)]
pub struct PassphraseCipher;

impl PassphraseCipher {
    /// Encrypt UTF-8 text with a fresh Argon2id salt and AES-GCM nonce.
    pub fn encrypt(passphrase: &[u8], plaintext: &str) -> Result<String> {
        Self::encrypt_with_material(passphrase, plaintext, &random_array(), &random_array())
    }

    /// Deterministic encryption for conformance vectors only.
    pub(crate) fn encrypt_with_material(
        passphrase: &[u8],
        plaintext: &str,
        salt: &[u8; SALT_SIZE],
        nonce: &[u8; NONCE_SIZE],
    ) -> Result<String> {
        let master = derive_master(passphrase, salt)?;
        let encryption_key = derive_stream(&master[..], salt, INFO_ENCRYPTION, DERIVED_KEY_BYTES)?;
        let commitment_key = derive_stream(&master[..], salt, INFO_COMMITMENT, DERIVED_KEY_BYTES)?;
        let aad = associated_data(salt);
        let sealed = gcm_encrypt(&encryption_key, nonce, plaintext.as_bytes(), &aad)?;
        let commitment = commitment(&commitment_key, salt, nonce, &sealed);

        let mut output = sealed;
        output.extend_from_slice(&commitment[..COMMITMENT_SIZE]);
        Ok(encode_text(&[salt, nonce, &output], PASSPHRASE_PREFIX))
    }

    /// Decrypt an `AC3P` envelope. All malformed, wrong-passphrase, and
    /// authentication failures return the same public error.
    pub fn decrypt(passphrase: &[u8], token: &str) -> Result<String> {
        (|| {
            let (salt, nonce, output) = decode_passphrase(token)?;
            let split = output.len() - COMMITMENT_SIZE;
            let sealed = &output[..split];
            let supplied_commitment = &output[split..];
            let master = derive_master(passphrase, &salt)?;
            let commitment_key =
                derive_stream(&master[..], &salt, INFO_COMMITMENT, DERIVED_KEY_BYTES)?;
            let expected_commitment = commitment(&commitment_key, &salt, &nonce, sealed);
            if !ct_eq(supplied_commitment, &expected_commitment[..COMMITMENT_SIZE]) {
                return Err(Ac3Error::Integrity(
                    "Passphrase envelope commitment failed.".into(),
                ));
            }

            let encryption_key =
                derive_stream(&master[..], &salt, INFO_ENCRYPTION, DERIVED_KEY_BYTES)?;
            let plaintext = gcm_decrypt(&encryption_key, &nonce, sealed, &associated_data(&salt))?;
            String::from_utf8(plaintext)
                .map_err(|_| Ac3Error::Envelope("Plaintext is not valid UTF-8.".into()))
        })()
        .map_err(decryption_failed)
    }
}

fn derive_master(passphrase: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; DERIVED_KEY_BYTES]>> {
    if passphrase.is_empty() {
        return Err(Ac3Error::InvalidArgument(
            "Passphrase must not be empty.".into(),
        ));
    }
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_LANES,
        Some(DERIVED_KEY_BYTES),
    )
    .map_err(|error| Ac3Error::InvalidArgument(format!("Invalid Argon2id parameters: {error}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut master = Zeroizing::new([0u8; DERIVED_KEY_BYTES]);
    argon2
        .hash_password_into(passphrase, salt, &mut *master)
        .map_err(|error| {
            Ac3Error::InvalidArgument(format!("Argon2id derivation failed: {error}"))
        })?;
    Ok(master)
}

fn associated_data(salt: &[u8]) -> Vec<u8> {
    let mut aad = AAD_PREFIX.to_vec();
    aad.extend_from_slice(salt);
    aad
}

fn commitment(key: &[u8], salt: &[u8], nonce: &[u8], sealed: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(salt.len() + nonce.len() + sealed.len());
    input.extend_from_slice(salt);
    input.extend_from_slice(nonce);
    input.extend_from_slice(sealed);
    hmac_sha256(key, &input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex::decode;

    #[test]
    fn argon2id_matches_rfc9106_test_vector() {
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(argon2::AssociatedData::new(&[4u8; 12]).unwrap())
            .build()
            .unwrap();
        let argon2 =
            Argon2::new_with_secret(&[3u8; 8], Algorithm::Argon2id, Version::V0x13, params)
                .unwrap();
        let mut output = [0u8; 32];
        argon2
            .hash_password_into(&[1u8; 32], &[2u8; 16], &mut output)
            .unwrap();
        assert_eq!(
            output.as_slice(),
            decode("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659").unwrap()
        );
    }

    #[test]
    fn passphrase_envelopes_roundtrip_and_reject_wrong_passphrases_and_tampering() {
        let token = PassphraseCipher::encrypt(b"test phrase", "arbitrary ✓ UTF-8").unwrap();
        assert!(token.starts_with(PASSPHRASE_PREFIX));
        assert_eq!(
            PassphraseCipher::decrypt(b"test phrase", &token).unwrap(),
            "arbitrary ✓ UTF-8"
        );
        assert_eq!(
            PassphraseCipher::decrypt(b"wrong phrase", &token)
                .unwrap_err()
                .to_string(),
            "Decryption failed."
        );

        for field in [1usize, 2, 3] {
            let mut fields: Vec<String> = token.split('.').map(str::to_string).collect();
            let mut bytes = fields[field].as_bytes().to_vec();
            let index = bytes.len() / 2;
            bytes[index] = if bytes[index] == b'A' { b'B' } else { b'A' };
            fields[field] = String::from_utf8(bytes).unwrap();
            assert_eq!(
                PassphraseCipher::decrypt(b"test phrase", &fields.join("."))
                    .unwrap_err()
                    .to_string(),
                "Decryption failed."
            );
        }

        assert_eq!(
            PassphraseCipher::decrypt(b"test phrase", "AC3P.invalid")
                .unwrap_err()
                .to_string(),
            "Decryption failed."
        );
        assert!(PassphraseCipher::encrypt(b"", "text").is_err());
    }
}
