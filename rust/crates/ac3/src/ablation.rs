//! Feature-gated experimental comparison variant. Not used by the CLI/server.

use std::fmt;

use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::core::{Ac3Cipher, FRAME_VERSION, LENGTH_SIZE};
use crate::error::{decryption_failed, Ac3Error, Result};
use crate::util::{derive_stream, random_bytes};

const NONCE_SIZE: usize = 16;
const TAG_SIZE: usize = 32;
const FRAME_HEADER_SIZE: usize = 1 + LENGTH_SIZE;
const INFO_ENCRYPTION: &[u8] = b"ac3x/experimental-ablation/ctr";
const INFO_MAC: &[u8] = b"ac3x/experimental-ablation/mac";

type Aes256Ctr = ctr::Ctr128BE<Aes256>;

/// Ciphertext returned by the experimental classic ablation.
///
/// This is an in-memory benchmark value, not a serialized AC3-X envelope.
#[derive(Clone, Debug)]
pub struct AblationCiphertext {
    /// The AES-CTR initial counter block.
    pub nonce: [u8; NONCE_SIZE],
    /// Encrypted L1 frame.
    pub body: Vec<u8>,
    /// HMAC-SHA256 over the version, nonce, and body.
    pub tag: [u8; TAG_SIZE],
}

/// AES-CTR and HMAC-SHA256 baseline without the Caesar/transposition layers.
///
/// Available only with the non-default `experimental-classic-ablation`
/// feature. This implementation is for comparative measurement, not use as a
/// cryptographic protocol.
pub struct ClassicAblation {
    master: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for ClassicAblation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClassicAblation")
            .field("master", &"[REDACTED]")
            .finish()
    }
}

impl ClassicAblation {
    /// Create the experimental baseline from a 32-byte master key.
    pub fn from_master(master: [u8; 32]) -> Self {
        Self {
            master: Zeroizing::new(master),
        }
    }

    /// Encrypt data with a fresh random nonce.
    pub fn encrypt(&self, data: &[u8]) -> Result<AblationCiphertext> {
        let nonce: [u8; NONCE_SIZE] = random_bytes(NONCE_SIZE)
            .try_into()
            .expect("random_bytes returned the requested nonce length");
        self.encrypt_with_nonce(data, &nonce)
    }

    /// Deterministic encryption for reproducible ablation measurements only.
    ///
    /// Never reuse a nonce with the same key outside the benchmark harness.
    pub fn encrypt_with_nonce(
        &self,
        data: &[u8],
        nonce: &[u8; NONCE_SIZE],
    ) -> Result<AblationCiphertext> {
        if data.len() > u32::MAX as usize {
            return Err(Ac3Error::InvalidArgument(
                "Ablation input exceeds the 32-bit frame length.".into(),
            ));
        }

        let encryption_key = derive_stream(&self.master[..], nonce, INFO_ENCRYPTION, 32)?;
        let mac_key = derive_stream(&self.master[..], nonce, INFO_MAC, 32)?;
        let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + data.len());
        frame.push(FRAME_VERSION);
        frame.extend_from_slice(&(data.len() as u32).to_be_bytes());
        frame.extend_from_slice(data);

        let mut body = frame;
        let mut cipher = Aes256Ctr::new_from_slices(&encryption_key, nonce)
            .expect("derived key and nonce have valid lengths");
        cipher.apply_keystream(&mut body);

        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&mac_key).expect("HMAC accepts any key length");
        mac.update(&[FRAME_VERSION]);
        mac.update(nonce);
        mac.update(&body);
        let tag = mac.finalize().into_bytes().into();

        Ok(AblationCiphertext {
            nonce: *nonce,
            body,
            tag,
        })
    }

    /// Authenticate and decrypt an experimental ciphertext.
    pub fn decrypt(&self, ciphertext: &AblationCiphertext) -> Result<Vec<u8>> {
        self.decrypt_inner(ciphertext).map_err(decryption_failed)
    }

    fn decrypt_inner(&self, ciphertext: &AblationCiphertext) -> Result<Vec<u8>> {
        let mac_key = derive_stream(&self.master[..], &ciphertext.nonce, INFO_MAC, 32)?;
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&mac_key).expect("HMAC accepts any key length");
        mac.update(&[FRAME_VERSION]);
        mac.update(&ciphertext.nonce);
        mac.update(&ciphertext.body);
        mac.verify_slice(&ciphertext.tag).map_err(|_| {
            Ac3Error::Integrity("Ablation ciphertext authentication failed.".into())
        })?;

        let encryption_key =
            derive_stream(&self.master[..], &ciphertext.nonce, INFO_ENCRYPTION, 32)?;
        let mut frame = ciphertext.body.clone();
        let mut cipher = Aes256Ctr::new_from_slices(&encryption_key, &ciphertext.nonce)
            .expect("derived key and nonce have valid lengths");
        cipher.apply_keystream(&mut frame);

        if frame.len() < FRAME_HEADER_SIZE || frame[0] != FRAME_VERSION {
            return Err(Ac3Error::Envelope(
                "Ablation frame has an invalid header.".into(),
            ));
        }
        let declared = u32::from_be_bytes(
            frame[1..FRAME_HEADER_SIZE]
                .try_into()
                .expect("frame header length was checked"),
        ) as usize;
        if frame.len() - FRAME_HEADER_SIZE != declared {
            return Err(Ac3Error::Envelope(
                "Ablation frame length does not match its header.".into(),
            ));
        }
        Ok(frame[FRAME_HEADER_SIZE..].to_vec())
    }
}

/// Run the full classic core on fixed input for direct benchmark comparison.
///
/// This helper is available only in the experimental feature and does not
/// create or modify a wire-format envelope.
pub fn classic_seal_for_benchmark(
    master: &[u8; 32],
    data: &[u8],
    nonce: &[u8; NONCE_SIZE],
) -> Result<(Vec<u8>, Vec<u8>)> {
    Ac3Cipher::from_master(*master).seal(data, nonce)
}

/// Decrypt a full-classic core result produced by
/// [`classic_seal_for_benchmark`].
pub fn classic_open_for_benchmark(
    master: &[u8; 32],
    nonce: &[u8; NONCE_SIZE],
    body: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>> {
    Ac3Cipher::from_master(*master).open_with_master(nonce, body, tag, master)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ablation_roundtrip_and_rejects_tampering_and_wrong_key() {
        let cipher = ClassicAblation::from_master([0x42; 32]);
        let plaintext = b"experimental ablation baseline";
        let mut encrypted = cipher
            .encrypt_with_nonce(plaintext, &[0x24; NONCE_SIZE])
            .unwrap();
        assert_eq!(cipher.decrypt(&encrypted).unwrap(), plaintext);

        encrypted.body[0] ^= 1;
        assert_eq!(
            cipher.decrypt(&encrypted).unwrap_err().to_string(),
            "Decryption failed."
        );
        assert_eq!(
            ClassicAblation::from_master([0x43; 32])
                .decrypt(
                    &cipher
                        .encrypt_with_nonce(plaintext, &[0x24; NONCE_SIZE])
                        .unwrap()
                )
                .unwrap_err()
                .to_string(),
            "Decryption failed."
        );
    }
}
