//! Ciphertext envelope formats.
//!
//! Text envelope families (unpadded base64url, `.`-separated):
//!
//! ```text
//! classic   AC3X.<nonce>.<body>.<tag>[.<keyid>]
//! siv       AC3S.<nonce12>.<siv_output>[.<keyid>]
//! session   AC3E.<enc>.<nonce>.<body>.<mac>[.<keyid>]          (v5 / HPKE)
//!           AC3E.<eph_pk>.<salt>.<nonce>.<body>.<mac>[.<keyid>] (v4 legacy)
//! fips      AC3F.<nonce12>.<ct+tag+commit>[.<keyid>]
//! passphrase AC3P.<salt16>.<nonce12>.<ct+tag+commit>
//! ```
//!
//! Binary data (files) uses the chunked stream formats in [`crate::core`] and
//! [`crate::fips`].  Legacy v2 (`AC3v2.`) and interim AES (`AC3A.`) envelopes
//! are rejected: v3+ is a clean break.

use crate::error::{Ac3Error, Result};
use crate::util::{b64d, b64e};

/// Classic text prefix.
pub const TEXT_PREFIX: &str = "AC3X.";
/// SIV text prefix.
pub const SIV_PREFIX: &str = "AC3S.";
/// Session text prefix.
pub const SESSION_PREFIX: &str = "AC3E.";
/// FIPS text prefix.
pub const FIPS_PREFIX: &str = "AC3F.";
/// Passphrase-derived text prefix.
pub const PASSPHRASE_PREFIX: &str = "AC3P.";

/// Classic nonce size.
pub const NONCE_SIZE: usize = 16;
/// Classic HMAC tag size.
pub const TAG_SIZE: usize = 32;
/// Key ID size.
pub const KEY_ID_SIZE: usize = 4;
/// FIPS nonce size.
pub const FIPS_NONCE_SIZE: usize = 12;
/// FIPS GCM tag size.
pub const FIPS_TAG_SIZE: usize = 16;

const LEGACY_PREFIXES: [&str; 2] = ["AC3v2.", "AC3A."];

/// Join b64url-encoded parts with a prefix.
pub fn encode_text(parts: &[&[u8]], prefix: &str) -> String {
    let mut out = String::from(prefix);
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push('.');
        }
        out.push_str(&b64e(part));
    }
    out
}

fn split_decoded(token: &str, prefix: &str, what: &str) -> Result<Vec<Vec<u8>>> {
    if !token.starts_with(prefix) {
        // `reject_legacy` raises in Python; in Rust we return the same
        // actionable envelope error instead of panicking.
        for legacy in LEGACY_PREFIXES {
            if token.starts_with(legacy) {
                return Err(Ac3Error::Envelope(format!(
                    "Legacy envelope '{legacy}' is not supported by AC3-X (v3+); re-encrypt the data with the current version."
                )));
            }
        }
        return Err(Ac3Error::Envelope(format!(
            "Ciphertext must start with '{prefix}'."
        )));
    }
    let body = &token[prefix.len()..];
    body.split('.')
        .enumerate()
        .map(|(i, part)| b64d(part, &format!("{what} field {}", i + 1)))
        .collect()
}

/// `(nonce, body, tag, optional key ID)` for an `AC3X` envelope.
pub type ClassicParts = (Vec<u8>, Vec<u8>, Vec<u8>, Option<Vec<u8>>);
/// `(nonce, output, optional key ID)` for an `AC3S`/`AC3F` envelope.
pub type OutputParts = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);
/// `(salt, nonce, ciphertext + GCM tag + commitment)` for an `AC3P` envelope.
pub type PassphraseParts = (Vec<u8>, Vec<u8>, Vec<u8>);

/// Parse `AC3X.<nonce>.<body>.<tag>[.<keyid>]`.
///
/// Returns `(nonce, body, tag, key_id_or_none)`.
pub fn decode_classic(token: &str) -> Result<ClassicParts> {
    let decoded = split_decoded(token, TEXT_PREFIX, "Ciphertext")?;
    if decoded.len() != 3 && decoded.len() != 4 {
        return Err(Ac3Error::Envelope(format!(
            "Ciphertext must have the form {TEXT_PREFIX}nonce.body.tag[.keyid]."
        )));
    }
    let nonce = decoded[0].clone();
    let body = decoded[1].clone();
    let tag = decoded[2].clone();
    if nonce.len() != NONCE_SIZE {
        return Err(Ac3Error::Envelope(format!(
            "Nonce must be {NONCE_SIZE} bytes."
        )));
    }
    if tag.len() != TAG_SIZE {
        return Err(Ac3Error::Envelope(format!("Tag must be {TAG_SIZE} bytes.")));
    }
    let key_id = if decoded.len() == 4 {
        let id = decoded[3].clone();
        if id.len() != KEY_ID_SIZE {
            return Err(Ac3Error::Envelope(format!(
                "Key ID must be {KEY_ID_SIZE} bytes."
            )));
        }
        Some(id)
    } else {
        None
    };
    Ok((nonce, body, tag, key_id))
}

/// Parse `AC3S.<nonce12>.<siv_output>[.<keyid>]`.
pub fn decode_siv(token: &str) -> Result<OutputParts> {
    let decoded = split_decoded(token, SIV_PREFIX, "SIV ciphertext")?;
    if decoded.len() != 2 && decoded.len() != 3 {
        return Err(Ac3Error::Envelope(format!(
            "Ciphertext must have the form {SIV_PREFIX}nonce.output[.keyid]."
        )));
    }
    let nonce = decoded[0].clone();
    let output = decoded[1].clone();
    if nonce.len() != 12 {
        return Err(Ac3Error::Envelope("SIV nonce must be 12 bytes.".into()));
    }
    if output.len() < 16 {
        return Err(Ac3Error::Envelope(
            "SIV output is truncated (missing synthetic IV).".into(),
        ));
    }
    let key_id = if decoded.len() == 3 {
        let id = decoded[2].clone();
        if id.len() != KEY_ID_SIZE {
            return Err(Ac3Error::Envelope(format!(
                "Key ID must be {KEY_ID_SIZE} bytes."
            )));
        }
        Some(id)
    } else {
        None
    };
    Ok((nonce, output, key_id))
}

/// Parsed session envelope, including the legacy v4 shape.
#[derive(Debug, Clone)]
pub enum SessionEnvelope {
    /// HPKE profile: `AC3E.<enc>.<nonce>.<body>.<mac>[.<keyid>]`.
    V5 {
        /// Ephemeral X25519 public key.
        enc: Vec<u8>,
        /// Inner classic nonce.
        nonce: Vec<u8>,
        /// Inner classic body.
        body: Vec<u8>,
        /// 32-byte inner tag || 16-byte handshake bind.
        mac: Vec<u8>,
        /// Optional key ID.
        key_id: Option<Vec<u8>>,
    },
    /// Pre-HPKE profile with a salt field.
    V4 {
        /// Ephemeral X25519 public key.
        eph_pk: Vec<u8>,
        /// Legacy salt.
        salt: Vec<u8>,
        /// Inner classic nonce.
        nonce: Vec<u8>,
        /// Inner classic body.
        body: Vec<u8>,
        /// 32-byte inner tag || 16-byte handshake bind.
        mac: Vec<u8>,
        /// Optional key ID.
        key_id: Option<Vec<u8>>,
    },
}

fn session_common(enc: &[u8], salt: Option<&[u8]>, nonce: &[u8], mac: &[u8]) -> Result<()> {
    if enc.len() != 32 {
        return Err(Ac3Error::Envelope(
            "Ephemeral X25519 public key must be 32 bytes.".into(),
        ));
    }
    if let Some(salt) = salt {
        if salt.len() < 16 {
            return Err(Ac3Error::Envelope(
                "Session salt must be at least 16 bytes.".into(),
            ));
        }
    }
    if nonce.len() != NONCE_SIZE {
        return Err(Ac3Error::Envelope(format!(
            "Nonce must be {NONCE_SIZE} bytes."
        )));
    }
    if mac.len() != TAG_SIZE + 16 {
        return Err(Ac3Error::Envelope(
            "Session MAC field must be 48 bytes (tag + bind).".into(),
        ));
    }
    Ok(())
}

/// Parse a session envelope, distinguishing v5 (HPKE) from v4 (legacy).
pub fn decode_session(token: &str) -> Result<SessionEnvelope> {
    if !token.starts_with(SESSION_PREFIX) {
        for legacy in LEGACY_PREFIXES {
            if token.starts_with(legacy) {
                return Err(Ac3Error::Envelope(format!(
                    "Legacy envelope '{legacy}' is not supported by AC3-X (v3+); re-encrypt the data with the current version."
                )));
            }
        }
        return Err(Ac3Error::Envelope(format!(
            "Ciphertext must start with '{SESSION_PREFIX}'."
        )));
    }
    let decoded: Vec<Vec<u8>> = token[SESSION_PREFIX.len()..]
        .split('.')
        .enumerate()
        .map(|(i, part)| b64d(part, &format!("Session field {}", i + 1)))
        .collect::<Result<_>>()?;

    // v5: enc, nonce, body, mac[, keyid]
    if decoded.len() == 5 && decoded[4].len() == KEY_ID_SIZE {
        let enc = decoded[0].clone();
        let nonce = decoded[1].clone();
        let body = decoded[2].clone();
        let mac = decoded[3].clone();
        session_common(&enc, None, &nonce, &mac)?;
        return Ok(SessionEnvelope::V5 {
            enc,
            nonce,
            body,
            mac,
            key_id: Some(decoded[4].clone()),
        });
    }
    if decoded.len() == 4 {
        let enc = decoded[0].clone();
        let nonce = decoded[1].clone();
        let body = decoded[2].clone();
        let mac = decoded[3].clone();
        session_common(&enc, None, &nonce, &mac)?;
        return Ok(SessionEnvelope::V5 {
            enc,
            nonce,
            body,
            mac,
            key_id: None,
        });
    }
    // v4: eph_pk, salt, nonce, body, mac[, keyid]
    if decoded.len() == 6 {
        let eph_pk = decoded[0].clone();
        let salt = decoded[1].clone();
        let nonce = decoded[2].clone();
        let body = decoded[3].clone();
        let mac = decoded[4].clone();
        session_common(&eph_pk, Some(&salt), &nonce, &mac)?;
        return Ok(SessionEnvelope::V4 {
            eph_pk,
            salt,
            nonce,
            body,
            mac,
            key_id: Some(decoded[5].clone()),
        });
    }
    if decoded.len() == 5 && decoded[4].len() == TAG_SIZE + 16 {
        let eph_pk = decoded[0].clone();
        let salt = decoded[1].clone();
        let nonce = decoded[2].clone();
        let body = decoded[3].clone();
        let mac = decoded[4].clone();
        session_common(&eph_pk, Some(&salt), &nonce, &mac)?;
        return Ok(SessionEnvelope::V4 {
            eph_pk,
            salt,
            nonce,
            body,
            mac,
            key_id: None,
        });
    }
    Err(Ac3Error::Envelope(format!(
        "Session ciphertext must have the form {SESSION_PREFIX}enc.nonce.body.mac[.keyid] (v5) or {SESSION_PREFIX}eph_pk.salt.nonce.body.mac[.keyid] (v4)."
    )))
}

/// Parse `AC3F.<nonce12>.<output>[.<keyid>]`.
pub fn decode_fips(token: &str) -> Result<OutputParts> {
    let decoded = split_decoded(token, FIPS_PREFIX, "FIPS field")?;
    if decoded.len() != 2 && decoded.len() != 3 {
        return Err(Ac3Error::Envelope(format!(
            "Ciphertext must have the form {FIPS_PREFIX}nonce.output[.keyid]."
        )));
    }
    let nonce = decoded[0].clone();
    let output = decoded[1].clone();
    if nonce.len() != FIPS_NONCE_SIZE {
        return Err(Ac3Error::Envelope(format!(
            "FIPS nonce must be {FIPS_NONCE_SIZE} bytes."
        )));
    }
    if output.len() < FIPS_TAG_SIZE {
        return Err(Ac3Error::Envelope(
            "FIPS output is truncated (missing GCM tag).".into(),
        ));
    }
    let key_id = if decoded.len() == 3 {
        let id = decoded[2].clone();
        if id.len() != KEY_ID_SIZE {
            return Err(Ac3Error::Envelope(format!(
                "Key ID must be {KEY_ID_SIZE} bytes."
            )));
        }
        Some(id)
    } else {
        None
    };
    Ok((nonce, output, key_id))
}

/// Parse `AC3P.<salt16>.<nonce12>.<ciphertext+tag+commitment>`.
pub fn decode_passphrase(token: &str) -> Result<PassphraseParts> {
    let decoded = split_decoded(token, PASSPHRASE_PREFIX, "Passphrase field")?;
    if decoded.len() != 3 {
        return Err(Ac3Error::Envelope(format!(
            "Ciphertext must have the form {PASSPHRASE_PREFIX}salt.nonce.output."
        )));
    }
    let salt = decoded[0].clone();
    let nonce = decoded[1].clone();
    let output = decoded[2].clone();
    if salt.len() != 16 {
        return Err(Ac3Error::Envelope(
            "Passphrase salt must be 16 bytes.".into(),
        ));
    }
    if nonce.len() != 12 {
        return Err(Ac3Error::Envelope(
            "Passphrase nonce must be 12 bytes.".into(),
        ));
    }
    if output.len() < 32 {
        return Err(Ac3Error::Envelope(
            "Passphrase output is truncated (missing GCM tag or commitment).".into(),
        ));
    }
    Ok((salt, nonce, output))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classic_roundtrip_shape() {
        let token = encode_text(&[&[1u8; 16], b"body", &[2u8; 32], &[3u8; 4]], TEXT_PREFIX);
        let (nonce, body, tag, kid) = decode_classic(&token).unwrap();
        assert_eq!(nonce, vec![1u8; 16]);
        assert_eq!(body, b"body");
        assert_eq!(tag, vec![2u8; 32]);
        assert_eq!(kid, Some(vec![3u8; 4]));
    }

    #[test]
    fn legacy_is_rejected() {
        let err = decode_classic("AC3v2.aaaa.bbbb.cccc").unwrap_err();
        assert!(err.to_string().contains("re-encrypt"));
    }
}
