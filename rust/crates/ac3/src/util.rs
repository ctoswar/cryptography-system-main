//! Small shared primitives: base64url, HMAC/HKDF, randomness, byte equality,
//! and strict I/O helpers.

use std::io::Read;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Ac3Error, Result};

type HmacSha256 = Hmac<Sha256>;

/// HMAC-SHA256(key, data).
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// RFC 5869 HKDF-Extract with SHA-256: `PRK = HMAC(salt, IKM)`.
pub(crate) fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hmac_sha256(salt, ikm))
}

/// RFC 5869 HKDF-Expand with SHA-256.
///
/// The Python reference implements this by hand; we do the same so the
/// output is byte-identical (the `hkdf` crate would also match, but keeping
/// the loop explicit makes the wire-compatibility review easier).
pub(crate) fn hkdf_expand(prk: &[u8], info: &[u8], length: usize) -> Result<Zeroizing<Vec<u8>>> {
    let max = 255 * 32;
    if length > max {
        return Err(Ac3Error::InvalidArgument(format!(
            "derivation length {length} exceeds HKDF-Expand limit {max}"
        )));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(length));
    let mut prev = Zeroizing::new(Vec::<u8>::new());
    let mut counter: u8 = 1;
    while out.len() < length {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(prk).expect("HMAC accepts any key length");
        mac.update(&prev);
        mac.update(info);
        mac.update(&[counter]);
        let block: Zeroizing<[u8; 32]> = Zeroizing::new(mac.finalize().into_bytes().into());
        prev.zeroize();
        prev.extend_from_slice(&*block);
        out.extend_from_slice(&block[..]);
        if out.len() >= length {
            break;
        }
        counter = counter.checked_add(1).ok_or_else(|| {
            Ac3Error::InvalidArgument("derivation length exceeds HKDF-Expand limit".into())
        })?;
    }
    out.truncate(length);
    Ok(out)
}

/// `derive_stream` from the Python reference.
///
/// The master secret is extracted once with the nonce as salt, then expanded
/// in chunks so arbitrarily long streams (files) are supported.  For every
/// chunk the info string is suffixed with `/` and the 4-byte big-endian
/// chunk index — this is part of the wire format and must not change.
pub(crate) fn derive_stream(
    master: &[u8],
    nonce: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if length == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    let prk = hkdf_extract(nonce, master);
    let mut out = Zeroizing::new(Vec::with_capacity(length));
    let mut chunk: u32 = 0;
    while out.len() < length {
        let remaining = length - out.len();
        let mut block_info = Vec::with_capacity(info.len() + 5);
        block_info.extend_from_slice(info);
        block_info.push(b'/');
        block_info.extend_from_slice(&chunk.to_be_bytes());
        let take = remaining.min(255 * 32);
        out.extend_from_slice(&hkdf_expand(&prk[..], &block_info, take)?);
        chunk = chunk.checked_add(1).ok_or_else(|| {
            Ac3Error::InvalidArgument("derivation length is unreasonably large".into())
        })?;
        if chunk > 1_000_000 {
            return Err(Ac3Error::InvalidArgument(
                "derivation length is unreasonably large".into(),
            ));
        }
    }
    out.truncate(length);
    Ok(out)
}

/// Fill `buf` with cryptographically secure random bytes.
pub(crate) fn fill_random(buf: &mut [u8]) {
    OsRng.fill_bytes(buf);
}

/// Fresh random byte vector.
pub(crate) fn random_bytes(length: usize) -> Vec<u8> {
    let mut buf = vec![0u8; length];
    fill_random(&mut buf);
    buf
}

/// Fresh random fixed-size array.
pub(crate) fn random_array<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    fill_random(&mut buf);
    buf
}

/// Unpadded base64url encoding.
pub(crate) fn b64e(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Strict unpadded base64url decoding.
///
/// Rejects characters outside the alphabet (including padding `=`) and
/// non-canonical encodings (wrong trailing bits).  The canonicality check
/// prevents two different token strings from mapping to one ciphertext.
pub(crate) fn b64d(text: &str, what: &str) -> Result<Vec<u8>> {
    if !text
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(Ac3Error::Envelope(format!(
            "{what} contains characters outside base64url."
        )));
    }
    let raw = URL_SAFE_NO_PAD
        .decode(text.as_bytes())
        .map_err(|_| Ac3Error::Envelope(format!("{what} is not valid base64url.")))?;
    if b64e(&raw) != text {
        return Err(Ac3Error::Envelope(format!(
            "{what} is not canonical base64url."
        )));
    }
    Ok(raw)
}

/// Byte equality using `subtle::ConstantTimeEq`.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

/// Read exactly `size` bytes or raise an envelope/truncation error.
pub(crate) fn read_exact(src: &mut impl Read, size: usize, what: &str) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; size];
    src.read_exact(&mut buf)
        .map_err(|_| Ac3Error::Envelope(format!("AC3-X stream truncated while reading {what}.")))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_matches_rfc5869_case_1() {
        // RFC 5869 Test Case 1.
        let ikm = [0x0b; 22];
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(
            hex::encode(prk.as_slice()),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let okm = hkdf_expand(&prk[..], &info, 42).unwrap();
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn b64_is_strict_and_canonical() {
        assert_eq!(b64d("AA", "x").unwrap(), vec![0]);
        assert!(b64d("AB", "x").is_err(), "non-canonical trailing bits");
        assert!(b64d("a+b/", "x").is_err(), "standard base64 alphabet");
        assert!(
            b64d("AA==", "x").is_err(),
            "padding is not part of the format"
        );
    }

    #[test]
    fn derive_stream_is_chunked() {
        let master = [1u8; 32];
        let nonce = [2u8; 16];
        let out = derive_stream(&master, &nonce, b"info", 40_000).unwrap();
        assert_eq!(out.len(), 40_000);
        assert!(out.iter().collect::<std::collections::HashSet<_>>().len() > 200);
    }
}
