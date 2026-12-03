//! Error hierarchy mirroring the Python `AC3Error` family.
//!
//! The variants are deliberately distinguishable: key-management failures
//! (`InvalidKey` / unknown key version) are not the same as authentication
//! failures (`Integrity`), and malformed input is `Envelope`.

use std::fmt;

/// Result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Ac3Error>;

/// Every AC3 failure.
#[derive(Debug)]
pub enum Ac3Error {
    /// The ciphertext envelope is malformed, truncated, or not AC3-X.
    Envelope(String),
    /// A tag/MAC/GCM check failed: tampering or the wrong key.
    Integrity(String),
    /// The master key is missing, malformed, or cannot be rotated.
    InvalidKey(String),
    /// Invalid argument (bad chunk size, bad nonce length, ...).
    InvalidArgument(String),
    /// An I/O error while reading, writing, or committing a file.
    Io(std::io::Error),
    /// Base64url decoding/encoding failure.
    Base64(String),
    /// Decrypted plaintext was not valid UTF-8.
    Utf8(String),
}

impl Ac3Error {
    /// True for authentication failures.
    pub fn is_integrity(&self) -> bool {
        matches!(self, Ac3Error::Integrity(_))
    }

    /// True for key-management failures.
    pub fn is_key_error(&self) -> bool {
        matches!(self, Ac3Error::InvalidKey(_))
    }
}

pub(crate) fn decryption_failed(error: Ac3Error) -> Ac3Error {
    log::debug!("Decryption rejected: {error}");
    Ac3Error::Integrity("Decryption failed.".into())
}

impl fmt::Display for Ac3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ac3Error::Envelope(msg)
            | Ac3Error::Integrity(msg)
            | Ac3Error::InvalidKey(msg)
            | Ac3Error::InvalidArgument(msg)
            | Ac3Error::Base64(msg)
            | Ac3Error::Utf8(msg) => f.write_str(msg),
            Ac3Error::Io(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for Ac3Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Ac3Error::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Ac3Error {
    fn from(value: std::io::Error) -> Self {
        Ac3Error::Io(value)
    }
}
