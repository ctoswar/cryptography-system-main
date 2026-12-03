//! RFC 9180 HPKE — the subset AC3-X session mode uses.
//!
//! Suite: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, Export-Only AEAD
//! (`kem_id` 0x0020, `kdf_id` 0x0001, `aead_id` 0xFFFF) — the RFC's
//! registered suite for applications that derive their own keys from the
//! HPKE context instead of using its built-in AEAD (RFC 9180, Appendix A.7).
//!
//! Conformance is checked in the crate tests against the A.7.1 Base Setup
//! vectors, including the three exported values.

use x25519_dalek::{PublicKey, StaticSecret};

use crate::error::{Ac3Error, Result};
use crate::util::{hkdf_expand, hmac_sha256, random_array};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// DHKEM(X25519, HKDF-SHA256).
pub const KEM_ID: u16 = 0x0020;
/// HKDF-SHA256.
pub const KDF_ID: u16 = 0x0001;
/// Export-Only AEAD.
pub const AEAD_ID_EXPORT_ONLY: u16 = 0xFFFF;

const HPKE_V1: &[u8] = b"HPKE-v1";
const MODE_BASE: u8 = 0x00;
const N_SECRET: usize = 32;
const N_EXPORTER: usize = 32;

fn suite_kem() -> Vec<u8> {
    let mut out = b"KEM".to_vec();
    out.extend_from_slice(&KEM_ID.to_be_bytes());
    out
}

fn suite() -> Vec<u8> {
    let mut out = b"HPKE".to_vec();
    out.extend_from_slice(&KEM_ID.to_be_bytes());
    out.extend_from_slice(&KDF_ID.to_be_bytes());
    out.extend_from_slice(&AEAD_ID_EXPORT_ONLY.to_be_bytes());
    out
}

/// RFC 9180 §4: `Extract(salt, Labeled("HPKE-v1", suite, label, ikm))`.
pub fn labeled_extract(salt: &[u8], label: &[u8], ikm: &[u8], suite: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut data = HPKE_V1.to_vec();
    data.extend_from_slice(suite);
    data.extend_from_slice(label);
    data.extend_from_slice(ikm);
    Zeroizing::new(hmac_sha256(salt, &data))
}

/// RFC 9180 §4: `Expand(prk, Labeled("HPKE-v1", suite, label, info), L)`.
///
/// `Labeled(...) = I2OSP(L, 2) || "HPKE-v1" || suite || label || info`.
pub fn labeled_expand(
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    length: usize,
    suite: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut labeled =
        Vec::with_capacity(2 + HPKE_V1.len() + suite.len() + label.len() + info.len());
    labeled.extend_from_slice(&(length as u16).to_be_bytes());
    labeled.extend_from_slice(HPKE_V1);
    labeled.extend_from_slice(suite);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    hkdf_expand(prk, &labeled, length)
}

/// RFC 9180 §7.1.4 `DeriveKeyPair` for X25519.
pub fn derive_key_pair(ikm: &[u8]) -> Result<(Zeroizing<[u8; 32]>, [u8; 32])> {
    let kem_suite = suite_kem();
    let dkp_prk = labeled_extract(b"", b"dkp_prk", ikm, &kem_suite);
    let sk_bytes = labeled_expand(&dkp_prk[..], b"sk", b"", 32, &kem_suite)?;
    let mut sk = Zeroizing::new([0u8; 32]);
    sk.copy_from_slice(&sk_bytes);
    let secret = StaticSecret::from(*sk);
    let pk = PublicKey::from(&secret).to_bytes();
    Ok((sk, pk))
}

fn shared_secret_from_dh(
    dh: &x25519_dalek::SharedSecret,
    kem_context: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    if !dh.was_contributory() {
        return Err(Ac3Error::InvalidKey(
            "X25519 produced a non-contributory (all-zero) shared secret.".into(),
        ));
    }
    let kem_suite = suite_kem();
    let eae_prk = labeled_extract(b"", b"eae_prk", dh.as_bytes(), &kem_suite);
    let shared = labeled_expand(
        &eae_prk[..],
        b"shared_secret",
        kem_context,
        N_SECRET,
        &kem_suite,
    )?;
    let mut out = Zeroizing::new([0u8; N_SECRET]);
    out.copy_from_slice(&shared);
    Ok(out)
}

fn encap(
    recipient_pk: &[u8],
    ephemeral_ikm: Option<&[u8]>,
) -> Result<(Zeroizing<[u8; 32]>, [u8; 32], StaticSecret)> {
    if recipient_pk.len() != 32 {
        return Err(Ac3Error::InvalidKey(
            "recipient_pk must be a 32-byte X25519 public key.".into(),
        ));
    }
    let recipient = PublicKey::from(<[u8; 32]>::try_from(recipient_pk).expect("32 bytes"));
    let (pk_em, secret) = match ephemeral_ikm {
        Some(ikm) => {
            let (sk, pk) = derive_key_pair(ikm)?;
            (pk, StaticSecret::from(*sk))
        }
        None => {
            let raw_secret = Zeroizing::new(random_array::<32>());
            let secret = StaticSecret::from(*raw_secret);
            let pk = PublicKey::from(&secret).to_bytes();
            (pk, secret)
        }
    };
    let dh = secret.diffie_hellman(&recipient);
    let mut kem_context = Vec::with_capacity(64);
    kem_context.extend_from_slice(&pk_em);
    kem_context.extend_from_slice(recipient_pk);
    let shared = shared_secret_from_dh(&dh, &kem_context)?;
    Ok((shared, pk_em, secret))
}

fn decap(enc: &[u8], recipient_sk: &[u8; 32]) -> Result<(Zeroizing<[u8; 32]>, [u8; 32])> {
    if enc.len() != 32 {
        return Err(Ac3Error::InvalidKey(
            "enc must be a 32-byte X25519 public key.".into(),
        ));
    }
    let secret = StaticSecret::from(*recipient_sk);
    let pk_rm = PublicKey::from(&secret).to_bytes();
    let enc_pk = PublicKey::from(<[u8; 32]>::try_from(enc).expect("32 bytes"));
    let dh = secret.diffie_hellman(&enc_pk);
    let mut kem_context = Vec::with_capacity(64);
    kem_context.extend_from_slice(enc);
    kem_context.extend_from_slice(&pk_rm);
    let shared = shared_secret_from_dh(&dh, &kem_context)?;
    Ok((shared, pk_rm))
}

/// RFC 9180 §5.1 mode_base key schedule.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeySchedule {
    /// `mode || psk_id_hash || info_hash`.
    pub key_schedule_context: Zeroizing<Vec<u8>>,
    /// Extracted secret.
    pub secret: Zeroizing<[u8; 32]>,
    /// AEAD key (empty for the Export-Only suite).
    pub key: Zeroizing<Vec<u8>>,
    /// AEAD base nonce (empty for the Export-Only suite).
    pub base_nonce: Zeroizing<Vec<u8>>,
    /// Exporter secret.
    pub exporter_secret: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for KeySchedule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeySchedule")
            .field("key_schedule_context", &"[REDACTED]")
            .field("secret", &"[REDACTED]")
            .field("key", &"[REDACTED]")
            .field("base_nonce", &"[REDACTED]")
            .field("exporter_secret", &"[REDACTED]")
            .finish()
    }
}

/// Run the mode_base key schedule.
pub fn key_schedule(shared_secret: &[u8], info: &[u8]) -> Result<KeySchedule> {
    let hpke_suite = suite();
    let psk_id_hash = labeled_extract(b"", b"psk_id_hash", b"", &hpke_suite);
    let info_hash = labeled_extract(b"", b"info_hash", info, &hpke_suite);
    let mut ks_context = Vec::with_capacity(1 + 32 + 32);
    ks_context.push(MODE_BASE);
    ks_context.extend_from_slice(&psk_id_hash[..]);
    ks_context.extend_from_slice(&info_hash[..]);

    let secret = labeled_extract(shared_secret, b"secret", b"", &hpke_suite);
    let key = labeled_expand(&secret[..], b"key", &ks_context, 0, &hpke_suite)?;
    let base_nonce = labeled_expand(&secret[..], b"base_nonce", &ks_context, 0, &hpke_suite)?;
    let exporter_secret =
        labeled_expand(&secret[..], b"exp", &ks_context, N_EXPORTER, &hpke_suite)?;

    Ok(KeySchedule {
        key_schedule_context: Zeroizing::new(ks_context),
        secret,
        key,
        base_nonce,
        exporter_secret,
    })
}

/// RFC 9180 §5.3 Export.
pub fn export(
    exporter_secret: &[u8],
    exporter_context: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    labeled_expand(exporter_secret, b"sec", exporter_context, length, &suite())
}

/// The sender/receiver side of a base-mode HPKE context (export only).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HpkeContext {
    /// Ephemeral X25519 public key.
    pub enc: Zeroizing<Vec<u8>>,
    /// Key schedule context.
    pub key_schedule_context: Zeroizing<Vec<u8>>,
    /// Extracted secret.
    pub secret: Zeroizing<[u8; 32]>,
    /// AEAD key (empty).
    pub key: Zeroizing<Vec<u8>>,
    /// AEAD base nonce (empty).
    pub base_nonce: Zeroizing<Vec<u8>>,
    /// Exporter secret.
    pub exporter_secret: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for HpkeContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HpkeContext")
            .field("enc", &"[REDACTED]")
            .field("key_schedule_context", &"[REDACTED]")
            .field("secret", &"[REDACTED]")
            .field("key", &"[REDACTED]")
            .field("base_nonce", &"[REDACTED]")
            .field("exporter_secret", &"[REDACTED]")
            .finish()
    }
}

impl HpkeContext {
    fn new(shared_secret: &[u8], info: &[u8], enc: &[u8]) -> Result<Self> {
        let schedule = key_schedule(shared_secret, info)?;
        Ok(Self {
            enc: Zeroizing::new(enc.to_vec()),
            key_schedule_context: schedule.key_schedule_context.clone(),
            secret: schedule.secret.clone(),
            key: schedule.key.clone(),
            base_nonce: schedule.base_nonce.clone(),
            exporter_secret: schedule.exporter_secret.clone(),
        })
    }

    /// Derive `length` bytes from the exporter.
    pub fn export(&self, exporter_context: &[u8], length: usize) -> Result<Zeroizing<Vec<u8>>> {
        export(&self.exporter_secret, exporter_context, length)
    }
}

/// RFC 9180 §5.1.1 SetupBaseS -> `(enc, context)`.
///
/// `ephemeral_ikm` exists ONLY for RFC test-vector conformance; production
/// callers pass `None` and the ephemeral key is generated internally.
pub fn setup_base_s(
    recipient_pk: &[u8],
    info: &[u8],
    ephemeral_ikm: Option<&[u8]>,
) -> Result<(Vec<u8>, HpkeContext)> {
    let (shared, enc, _secret) = encap(recipient_pk, ephemeral_ikm)?;
    let ctx = HpkeContext::new(&shared[..], info, &enc)?;
    Ok((enc.to_vec(), ctx))
}

/// RFC 9180 §5.1.2 SetupBaseR.
pub fn setup_base_r(enc: &[u8], recipient_sk: &[u8; 32], info: &[u8]) -> Result<HpkeContext> {
    let (shared, _pk_rm) = decap(enc, recipient_sk)?;
    HpkeContext::new(&shared[..], info, enc)
}

#[cfg(test)]
mod tests {
    use super::*;

    const INFO: &[u8] = b"Ode on a Grecian Urn";
    const IKM_E: &str = "55bc245ee4efda25d38f2d54d5bb6665291b99f8108a8c4b686c2b14893ea5d9";
    const PK_EM: &str = "e5e8f9bfff6c2f29791fc351d2c25ce1299aa5eaca78a757c0b4fb4bcd830918";
    const SK_EM: &str = "095182b502f1f91f63ba584c7c3ec473d617b8b4c2cec3fad5af7fa6748165ed";
    const IKM_R: &str = "683ae0da1d22181e74ed2e503ebf82840deb1d5e872cade20f4b458d99783e31";
    const PK_RM: &str = "194141ca6c3c3beb4792cd97ba0ea1faff09d98435012345766ee33aae2d7664";
    const SK_RM: &str = "33d196c830a12f9ac65d6e565a590d80f04ee9b19c83c87f2c170d972a812848";
    const EXPORTER_SECRET: &str =
        "79dc8e0509cf4a3364ca027e5a0138235281611ca910e435e8ed58167c72f79b";

    #[test]
    fn derive_key_pair_matches_rfc() {
        let (sk, pk) = derive_key_pair(&hex::decode(IKM_E).unwrap()).unwrap();
        assert_eq!(hex::encode(sk), SK_EM);
        assert_eq!(hex::encode(pk), PK_EM);
        let (sk_r, pk_r) = derive_key_pair(&hex::decode(IKM_R).unwrap()).unwrap();
        assert_eq!(hex::encode(sk_r), SK_RM);
        assert_eq!(hex::encode(pk_r), PK_RM);
    }

    #[test]
    fn setup_and_export_match_rfc() {
        let pk_rm = hex::decode(PK_RM).unwrap();
        let ikm_e = hex::decode(IKM_E).unwrap();
        let (enc, ctx) = setup_base_s(&pk_rm, INFO, Some(&ikm_e)).unwrap();
        assert_eq!(hex::encode(&enc), PK_EM);
        assert_eq!(hex::encode(&ctx.exporter_secret), EXPORTER_SECRET);
        assert!(ctx.key.is_empty());
        assert!(ctx.base_nonce.is_empty());

        let exported = [
            (
                "",
                "7a36221bd56d50fb51ee65edfd98d06a23c4dc87085aa5866cb7087244bd2a36",
            ),
            (
                "00",
                "d5535b87099c6c3ce80dc112a2671c6ec8e811a2f284f948cec6dd1708ee33f0",
            ),
            (
                "54657374436f6e74657874",
                "ffaabc85a776136ca0c378e5d084c9140ab552b78f039d2e8775f26efff4c70e",
            ),
        ];
        for (ctx_hex, expected) in exported {
            let out = ctx.export(&hex::decode(ctx_hex).unwrap(), 32).unwrap();
            assert_eq!(hex::encode(out), expected);
        }

        let sk_rm = hex::decode(SK_RM).unwrap();
        let mut sk = [0u8; 32];
        sk.copy_from_slice(&sk_rm);
        let recv = setup_base_r(&enc, &sk, INFO).unwrap();
        assert_eq!(recv.exporter_secret, ctx.exporter_secret);
    }
}
