//! AC3-X (v5) — Rust implementation.
//!
//! This crate is a byte-compatible rewrite of the Python reference
//! implementation.  Envelope formats, key schedules, labels, and the SPEC
//! conformance vectors are unchanged; only the implementation language and
//! the surrounding application surface are new.
//!
//! Public surface:
//!
//! * [`FipsCipher`] — FIPS-grade production mode (`AC3F`, AES-256-GCM)
//! * [`Ac3Cipher`] — classic thesis pipeline (`AC3X` text + `AC3X3`/`AC3X4`
//!   streams)
//! * [`SivCipher`] — nonce-misuse-resistant mode (`AC3S`, RFC 5297)
//! * [`SessionCipher`] — X25519/HPKE recipient-keyed mode (`AC3E`, RFC 9180)
//! * [`PassphraseCipher`] — Argon2id-derived AES-256-GCM text envelopes (`AC3P`)
//! * [`CMainController`] — application facade (strings, files, mode routing)
//! * [`KeyManager`] — `.env`-backed master key, rotation archive, X25519 key

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "experimental-classic-ablation")]
pub mod ablation;
pub mod controller;
pub mod core;
pub mod envelope;
pub mod error;
pub mod fips;
pub mod hpke;
pub mod keys;
pub mod passphrase;
pub mod session;
pub mod siv;
mod util;

#[cfg(test)]
mod conformance;

pub use controller::{CMainController, Mode, ENCRYPTED_SUFFIX};
pub use core::{
    Ac3Cipher, DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE, STREAM_MAGIC, STREAM_MAGIC_V4, TEXT_PREFIX,
    VERSION,
};
pub use envelope::{
    decode_classic, decode_fips, decode_passphrase, decode_session, decode_siv, encode_text,
    FIPS_PREFIX, PASSPHRASE_PREFIX, SESSION_PREFIX, SIV_PREFIX,
};
pub use error::{Ac3Error, Result};
pub use fips::FipsCipher;
pub use keys::{
    default_env_path, key_id, KeyManager, RotateSummary, MASTER_KEY_BYTES, MASTER_KEY_ENV,
    X25519_SK_ENV,
};
pub use passphrase::PassphraseCipher;
pub use session::SessionCipher;
pub use siv::SivCipher;

/// Backwards-compatible alias for the Python class name.
pub type SIVTextCipher = SivCipher;
