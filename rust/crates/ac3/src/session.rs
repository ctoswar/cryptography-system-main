//! Session mode — RFC 9180 HPKE key agreement with the AC3-X pipeline.
//!
//! ```text
//! AC3E.<enc>.<nonce>.<body>.<mac>[.<keyid>]
//!
//! mac  = inner HMAC tag (32) || bind tag (16)
//! bind = HMAC-SHA256(HMAC-SHA256(master, "ac3x/v5/session-bind"),
//!                    enc || recipient_pk)[:16]
//! ```
//!
//! The v4 session shape (with a salt field) is retained for decrypt only.

use std::sync::Arc;

use x25519_dalek::{PublicKey, StaticSecret};

use crate::core::Ac3Cipher;
use crate::envelope::{decode_session, encode_text, SessionEnvelope, SESSION_PREFIX};
use crate::error::{decryption_failed, Ac3Error, Result};
use crate::hpke;
use crate::keys::{key_id, KeyManager};
use crate::util::{ct_eq, derive_stream, hmac_sha256, random_bytes};
use zeroize::Zeroizing;

const NONCE_SIZE: usize = 16;
const BIND_SIZE: usize = 16;
const INFO_HPKE: &[u8] = b"ac3x/v5";
const EXPORT_LABEL: &[u8] = b"ac3x/v5/session-master";
const BIND_INFO: &[u8] = b"ac3x/v5/session-bind";

fn bind(master: &[u8], enc: &[u8], recipient_pk: &[u8]) -> [u8; BIND_SIZE] {
    let bind_key = Zeroizing::new(hmac_sha256(master, BIND_INFO));
    let mut data = enc.to_vec();
    data.extend_from_slice(recipient_pk);
    let digest = hmac_sha256(&bind_key[..], &data);
    let mut out = [0u8; BIND_SIZE];
    out.copy_from_slice(&digest[..BIND_SIZE]);
    out
}

fn array32(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if bytes.len() != 32 {
        return Err(Ac3Error::InvalidKey(
            "Session master must be 32 bytes.".into(),
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(Zeroizing::new(out))
}

/// HPKE-keyed variant of the AC3-X pipeline.
///
/// Requires an env-backed [`KeyManager`] (it provisions the static X25519
/// keypair and resolves rotated keys).
#[derive(Clone)]
pub struct SessionCipher {
    master: Zeroizing<[u8; 32]>,
    keys: Arc<KeyManager>,
}

impl std::fmt::Debug for SessionCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCipher")
            .field("master", &"[REDACTED]")
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

impl SessionCipher {
    /// Build from a master key and an env-backed key manager.
    pub fn new(master: [u8; 32], keys: Arc<KeyManager>) -> Result<Self> {
        if !keys.manages_archive() {
            return Err(Ac3Error::InvalidKey(
                "session mode requires an env-backed KeyManager (it provisions the static X25519 keypair and resolves rotated keys)."
                    .into(),
            ));
        }
        Ok(Self {
            master: Zeroizing::new(master),
            keys,
        })
    }

    /// Build from an env-backed key manager's active master key.
    pub fn from_key_manager(keys: Arc<KeyManager>) -> Result<Self> {
        let master = keys.master_key();
        Self::new(*master, keys)
    }

    fn resolve(&self, key_id_value: Option<&[u8]>) -> Result<Zeroizing<[u8; 32]>> {
        if let Some(id) = key_id_value {
            if ct_eq(&key_id(&self.master[..]), id) {
                return Ok(self.master.clone());
            }
            if let Some(found) = self.keys.lookup_by_key_id(id) {
                return Ok(found);
            }
        }
        Err(Ac3Error::Envelope(
            "Encrypted with an unknown key version: the key that produced this ciphertext is neither the active key nor in the archive."
                .into(),
        ))
    }

    /// Seal `text` to the holder of `recipient_pub` (32-byte X25519 key).
    pub fn encrypt(&self, text: &str, recipient_pub: &[u8]) -> Result<String> {
        if recipient_pub.len() != 32 {
            return Err(Ac3Error::InvalidArgument(
                "recipient_pub must be a 32-byte X25519 public key.".into(),
            ));
        }
        let (enc, ctx) = hpke::setup_base_s(recipient_pub, INFO_HPKE, None)?;
        let session_master = array32(&ctx.export(EXPORT_LABEL, 32)?)?;
        let inner = Ac3Cipher::from_master(*session_master);
        let nonce = random_bytes(NONCE_SIZE);
        let (body, tag) = inner.seal(text.as_bytes(), &nonce)?;

        let mut mac_field = tag;
        mac_field.extend_from_slice(&bind(&self.master[..], &enc, recipient_pub));
        Ok(encode_text(
            &[&enc, &nonce, &body, &mac_field, &key_id(&self.master[..])],
            SESSION_PREFIX,
        ))
    }

    /// Decrypt a session envelope, handling both the v5 and legacy v4 shapes.
    pub fn decrypt(&self, token: &str) -> Result<String> {
        (|| match decode_session(token)? {
            SessionEnvelope::V5 {
                enc,
                nonce,
                body,
                mac,
                key_id,
            } => self.decrypt_v5(&enc, &nonce, &body, &mac, key_id.as_deref()),
            SessionEnvelope::V4 {
                eph_pk,
                salt,
                nonce,
                body,
                mac,
                key_id,
            } => self.decrypt_v4(&eph_pk, &salt, &nonce, &body, &mac, key_id.as_deref()),
        })()
        .map_err(decryption_failed)
    }

    fn decrypt_v5(
        &self,
        enc: &[u8],
        nonce: &[u8],
        body: &[u8],
        mac_field: &[u8],
        key_id_value: Option<&[u8]>,
    ) -> Result<String> {
        let master = self.resolve(key_id_value)?;
        let own_pub = self.keys.x25519_public_key()?;

        // Authenticate the handshake BEFORE any decryption work.
        let expected_bind = bind(&master[..], enc, &own_pub);
        let provided_bind = &mac_field[32..];
        if !ct_eq(&expected_bind, provided_bind) {
            return Err(Ac3Error::Integrity(
                "Session handshake authentication failed: this envelope was not produced under the deployed master key."
                    .into(),
            ));
        }

        let own_sk = self.keys.x25519_private_key()?;
        let ctx = hpke::setup_base_r(enc, &own_sk, INFO_HPKE)?;
        let session_master = array32(&ctx.export(EXPORT_LABEL, 32)?)?;
        let inner = Ac3Cipher::from_master(*session_master);
        let plain = inner.open_with_master(nonce, body, &mac_field[..32], &session_master)?;
        String::from_utf8(plain)
            .map_err(|_| Ac3Error::Envelope("Decrypted plaintext is not valid UTF-8.".into()))
    }

    fn decrypt_v4(
        &self,
        eph_pk: &[u8],
        salt: &[u8],
        nonce: &[u8],
        body: &[u8],
        mac_field: &[u8],
        key_id_value: Option<&[u8]>,
    ) -> Result<String> {
        let master = self.resolve(key_id_value)?;
        let own_pub = self.keys.x25519_public_key()?;

        let bind_key = derive_stream(&master[..], salt, b"ac3x/v4/session-bind", 32)?;
        let mut verifier_input = eph_pk.to_vec();
        verifier_input.extend_from_slice(&own_pub);
        verifier_input.extend_from_slice(salt);
        let digest = hmac_sha256(&bind_key, &verifier_input);
        if !ct_eq(&digest[..16], &mac_field[32..]) {
            return Err(Ac3Error::Integrity(
                "Session handshake authentication failed: this envelope was not produced under the deployed master key."
                    .into(),
            ));
        }

        let own_sk = self.keys.x25519_private_key()?;
        if eph_pk.len() != 32 {
            return Err(Ac3Error::Envelope(
                "Ephemeral X25519 public key must be 32 bytes.".into(),
            ));
        }
        let secret = StaticSecret::from(*own_sk);
        let eph = PublicKey::from(<[u8; 32]>::try_from(eph_pk).expect("32 bytes"));
        let dh = secret.diffie_hellman(&eph);
        if !dh.was_contributory() {
            return Err(Ac3Error::InvalidKey(
                "X25519 produced a non-contributory (all-zero) shared secret.".into(),
            ));
        }
        let session_master = array32(&derive_stream(dh.as_bytes(), salt, b"ac3x/v4/session", 32)?)?;
        let inner = Ac3Cipher::from_master(*session_master);
        let plain = inner.open_with_master(nonce, body, &mac_field[..32], &session_master)?;
        String::from_utf8(plain)
            .map_err(|_| Ac3Error::Envelope("Decrypted plaintext is not valid UTF-8.".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyManager;

    #[test]
    fn session_roundtrip_with_env_keypair() {
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join(".env");
        let keys = Arc::new(KeyManager::new(&env).unwrap());
        let cipher = SessionCipher::from_key_manager(keys.clone()).unwrap();
        let pubkey = keys.x25519_public_key().unwrap();
        let token = cipher.encrypt("session text", &pubkey).unwrap();
        assert!(token.starts_with("AC3E."));
        assert_eq!(cipher.decrypt(&token).unwrap(), "session text");
    }

    #[test]
    fn session_rejects_wrong_recipient() {
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join(".env");
        let keys = Arc::new(KeyManager::new(&env).unwrap());
        let cipher = SessionCipher::from_key_manager(keys.clone()).unwrap();
        let token = cipher.encrypt("x", &[9u8; 32]).unwrap();
        assert!(cipher.decrypt(&token).is_err());
    }
}
