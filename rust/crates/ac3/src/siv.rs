//! SIV mode — nonce-misuse-resistant authenticated encryption (RFC 5297).
//!
//! Envelope:
//!
//! ```text
//! AC3S.<nonce12>.<siv_output>[.<keyid>]
//!
//! key    = HKDF-SHA256(master, salt = nonce, info = "ac3x/v4/siv/key", 64)
//! ads    = [b"ac3x/v4/siv", nonce]
//! output = AES-SIV-CMAC-512(plaintext, ads) -> SIV(16) || ciphertext
//! ```
//!
//! Implemented directly from RFC 5297 §2.3–2.6 (S2V + CTR) rather than
//! through an AEAD wrapper, so the multiple-AD input matches the Python
//! reference byte-for-byte.  The primitives accept AES-SIV-CMAC-256/384/512
//! keys so the published RFC test vectors can be exercised directly; the
//! AC3 envelope always derives a 64-byte (CMAC-512) key.

use std::sync::Arc;

use aes::{Aes128, Aes192, Aes256};
use cmac::{Cmac, Mac};

use crate::envelope::{decode_siv, encode_text, SIV_PREFIX};
use crate::error::{decryption_failed, Ac3Error, Result};
use crate::keys::{key_id, KeyManager};
use crate::util::{ct_eq, derive_stream, random_bytes};
use zeroize::Zeroizing;

const NONCE_SIZE: usize = 12;
const SIV_KEY_BYTES: usize = 64;
const SIV_TAG_SIZE: usize = 16;
const INFO: &[u8] = b"ac3x/v4/siv/key";

/// CMAC function for one concrete AES variant.
type CmacFn = fn(&[u8], &[u8]) -> [u8; 16];
/// CTR function for one concrete AES variant.
type CtrFn = fn(&[u8], &[u8; 16], &[u8]) -> Vec<u8>;

macro_rules! aes_variant {
    ($module:ident, $aes:ty) => {
        mod $module {
            use super::*;
            use ctr::cipher::{KeyIvInit, StreamCipher};

            pub fn cmac(key: &[u8], data: &[u8]) -> [u8; 16] {
                let mut mac = <Cmac<$aes> as Mac>::new_from_slice(key)
                    .expect("CMAC key length matches the AES variant");
                mac.update(data);
                let out = mac.finalize().into_bytes();
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&out);
                arr
            }

            pub fn ctr(key: &[u8], siv: &[u8; 16], data: &[u8]) -> Vec<u8> {
                type Ctr = ctr::Ctr128BE<$aes>;
                let mut counter = *siv;
                counter[8] &= 0x7f;
                counter[12] &= 0x7f;
                let mut out = data.to_vec();
                if !out.is_empty() {
                    let mut cipher =
                        Ctr::new_from_slices(key, &counter).expect("valid AES-CTR key/IV");
                    cipher.apply_keystream(&mut out);
                }
                out
            }
        }
    };
}

aes_variant!(aes128, Aes128);
aes_variant!(aes192, Aes192);
aes_variant!(aes256, Aes256);

fn split_fns(key: &[u8]) -> Result<(CmacFn, CtrFn)> {
    if !key.len().is_multiple_of(2) {
        return Err(Ac3Error::InvalidKey(
            "AES-SIV requires an even-length key split into equal halves.".into(),
        ));
    }
    match key.len() / 2 {
        16 => Ok((aes128::cmac as CmacFn, aes128::ctr as CtrFn)),
        24 => Ok((aes192::cmac as CmacFn, aes192::ctr as CtrFn)),
        32 => Ok((aes256::cmac as CmacFn, aes256::ctr as CtrFn)),
        _ => Err(Ac3Error::InvalidKey(
            "AES-SIV requires a 32-, 48-, or 64-byte key.".into(),
        )),
    }
}

/// RFC 5297 §2.3 doubling in GF(2^128).
fn dbl(input: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let carry = input[0] & 0x80;
    for i in 0..15 {
        out[i] = (input[i] << 1) | (input[i + 1] >> 7);
    }
    out[15] = input[15] << 1;
    if carry != 0 {
        out[15] ^= 0x87;
    }
    out
}

fn xor16(a: &[u8; 16], b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = a[i] ^ b[i];
    }
    out
}

/// RFC 5297 §2.1 `pad(X)`: append a 1 bit then zeros to 128 bits.
fn pad(data: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..data.len()].copy_from_slice(data);
    out[data.len()] = 0x80;
    out
}

/// RFC 5297 §2.4 S2V over a vector of associated-data strings plus plaintext.
fn s2v(cmac: CmacFn, key: &[u8], ads: &[&[u8]], plaintext: &[u8]) -> [u8; 16] {
    let zero = [0u8; 16];
    let mut d = cmac(key, &zero);
    for ad in ads {
        d = xor16(&dbl(&d), &cmac(key, ad));
    }
    let t: Vec<u8> = if plaintext.len() >= 16 {
        let mut t = plaintext.to_vec();
        let start = t.len() - 16;
        for i in 0..16 {
            t[start + i] ^= d[i];
        }
        t
    } else {
        xor16(&dbl(&d), &pad(plaintext)).to_vec()
    };
    cmac(key, &t)
}

/// Raw AES-SIV encryption (returns `SIV || ciphertext`).
pub fn siv_encrypt(key: &[u8], ads: &[&[u8]], plaintext: &[u8]) -> Result<Vec<u8>> {
    let (cmac, ctr) = split_fns(key)?;
    let half = key.len() / 2;
    let (mac_key, ctr_key) = key.split_at(half);
    let siv = s2v(cmac, mac_key, ads, plaintext);
    let mut out = siv.to_vec();
    out.extend_from_slice(&ctr(ctr_key, &siv, plaintext));
    Ok(out)
}

/// Raw AES-SIV decryption (input `SIV || ciphertext`).
pub fn siv_decrypt(key: &[u8], ads: &[&[u8]], output: &[u8]) -> Result<Vec<u8>> {
    let (cmac, ctr) = split_fns(key)?;
    if output.len() < SIV_TAG_SIZE {
        return Err(Ac3Error::Integrity("Decryption failed.".into()));
    }
    let half = key.len() / 2;
    let (mac_key, ctr_key) = key.split_at(half);
    let mut siv = [0u8; 16];
    siv.copy_from_slice(&output[..SIV_TAG_SIZE]);
    let plaintext = ctr(ctr_key, &siv, &output[SIV_TAG_SIZE..]);
    let expected = s2v(cmac, mac_key, ads, &plaintext);
    if !ct_eq(&siv, &expected) {
        return Err(Ac3Error::Integrity(
            "Integrity check failed: ciphertext was modified or the key is wrong.".into(),
        ));
    }
    Ok(plaintext)
}

/// Nonce-misuse-resistant text cipher.
#[derive(Clone)]
pub struct SivCipher {
    master: Zeroizing<[u8; 32]>,
    keys: Option<Arc<KeyManager>>,
}

impl std::fmt::Debug for SivCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SivCipher")
            .field("master", &"[REDACTED]")
            .field("keys", &self.keys.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl SivCipher {
    /// Build from a raw 32-byte master key.
    pub fn from_master(master: [u8; 32]) -> Self {
        Self {
            master: Zeroizing::new(master),
            keys: None,
        }
    }

    /// Build from an env-backed key manager.
    pub fn from_key_manager(keys: Arc<KeyManager>) -> Self {
        let master = keys.master_key();
        Self {
            master: master.clone(),
            keys: Some(keys),
        }
    }

    /// Build from the default `.env` (creating the key on first use).
    pub fn new_default() -> Result<Self> {
        Ok(Self::from_key_manager(Arc::new(KeyManager::new_default()?)))
    }

    /// Build from a master key and optional shared key manager.
    pub fn with_keys(master: [u8; 32], keys: Option<Arc<KeyManager>>) -> Self {
        Self {
            master: Zeroizing::new(master),
            keys,
        }
    }

    /// The active master key used by this cipher.
    pub fn master_key(&self) -> Zeroizing<[u8; 32]> {
        self.master.clone()
    }

    fn siv_key(&self, nonce: &[u8], master: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        derive_stream(master, nonce, INFO, SIV_KEY_BYTES)
    }

    fn resolve(&self, key_id_value: Option<&[u8]>) -> Result<Vec<Zeroizing<[u8; 32]>>> {
        match key_id_value {
            None => {
                let mut candidates = vec![self.master.clone()];
                if let Some(keys) = &self.keys {
                    if keys.manages_archive() {
                        for key in keys.all_keys().into_values() {
                            if !ct_eq(&key[..], &self.master[..]) {
                                candidates.push(key);
                            }
                        }
                    }
                }
                Ok(candidates)
            }
            Some(id) => {
                if ct_eq(&key_id(&self.master[..]), id) {
                    return Ok(vec![self.master.clone()]);
                }
                if let Some(keys) = &self.keys {
                    if let Some(found) = keys.lookup_by_key_id(id) {
                        return Ok(vec![found]);
                    }
                }
                Err(Ac3Error::Envelope(
                    "Encrypted with an unknown key version: the key that produced this ciphertext is neither the active key nor in the archive."
                        .into(),
                ))
            }
        }
    }

    /// Encrypt UTF-8 text into an `AC3S.` envelope.
    pub fn encrypt(&self, text: &str) -> Result<String> {
        self.encrypt_with_nonce(text, &random_bytes(NONCE_SIZE))
    }

    /// Deterministic text encryption for conformance vectors.
    pub(crate) fn encrypt_with_nonce(&self, text: &str, nonce: &[u8]) -> Result<String> {
        if nonce.len() != NONCE_SIZE {
            return Err(Ac3Error::InvalidArgument(
                "SIV nonce must be 12 bytes.".into(),
            ));
        }
        let nonce = nonce.to_vec();
        let key = self.siv_key(&nonce, &self.master)?;
        let output = siv_encrypt(&key, &[INFO, &nonce], text.as_bytes())?;
        Ok(encode_text(
            &[&nonce, &output, &key_id(&self.master[..])],
            SIV_PREFIX,
        ))
    }

    /// Decrypt an `AC3S.` envelope and decode UTF-8.
    pub fn decrypt(&self, token: &str) -> Result<String> {
        (|| {
            let (nonce, output, key_id_value) = decode_siv(token)?;
            let ads: [&[u8]; 2] = [INFO, &nonce];
            let mut last_error = None;
            for master in self.resolve(key_id_value.as_deref())? {
                let key = self.siv_key(&nonce, &master)?;
                match siv_decrypt(&key, &ads, &output) {
                    Ok(plain) => {
                        return String::from_utf8(plain).map_err(|_| {
                            Ac3Error::Envelope("Decrypted plaintext is not valid UTF-8.".into())
                        })
                    }
                    Err(err) if err.is_integrity() => last_error = Some(err),
                    Err(err) => return Err(err),
                }
            }
            Err(last_error.unwrap_or_else(|| {
                Ac3Error::Integrity(
                    "Integrity check failed: ciphertext was modified or the key is wrong.".into(),
                )
            }))
        })()
        .map_err(decryption_failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5297_a1_deterministic_vector() {
        let key = hex::decode("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
            .unwrap();
        let ad = hex::decode("101112131415161718191a1b1c1d1e1f2021222324252627").unwrap();
        let pt = hex::decode("112233445566778899aabbccddee").unwrap();
        let out = siv_encrypt(&key, &[&ad], &pt).unwrap();
        assert_eq!(
            hex::encode(&out),
            "85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c"
        );
        assert_eq!(siv_decrypt(&key, &[&ad], &out).unwrap(), pt);
    }

    #[test]
    fn rfc5297_a2_nonce_vector() {
        let key = hex::decode("7f7e7d7c7b7a79787776757473727170404142434445464748494a4b4c4d4e4f")
            .unwrap();
        let ad1 = hex::decode(
            "00112233445566778899aabbccddeeffdeaddadadeaddadaffeeddccbbaa99887766554433221100",
        )
        .unwrap();
        let ad2 = hex::decode("102030405060708090a0").unwrap();
        let nonce = hex::decode("09f911029d74e35bd84156c5635688c0").unwrap();
        let pt = b"this is some plaintext to encrypt using SIV-AES";
        let out = siv_encrypt(&key, &[&ad1, &ad2, &nonce], pt).unwrap();
        assert_eq!(
            hex::encode(&out),
            "7bdb6e3b432667eb06f4d14bff2fbd0fcb900f2fddbe404326601965c889bf17dba77ceb094fa663b7a3f748ba8af829ea64ad544a272e9c485b62a3fd5c0d"
        );
        assert_eq!(siv_decrypt(&key, &[&ad1, &ad2, &nonce], &out).unwrap(), pt);
    }

    #[test]
    fn envelope_roundtrip() {
        let cipher = SivCipher::from_master([3u8; 32]);
        let token = cipher.encrypt("siv text").unwrap();
        assert!(token.starts_with("AC3S."));
        assert_eq!(cipher.decrypt(&token).unwrap(), "siv text");
    }
}
