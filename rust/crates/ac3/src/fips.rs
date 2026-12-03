//! FIPS mode — AES-256-GCM with zero custom cryptographic construction.
//!
//! Text envelope:
//!
//! ```text
//! AC3F.<nonce12>.<ct||gcm_tag||commit16>[.<keyid>]
//! ```
//!
//! Stream envelope:
//!
//! ```text
//! b"AC3F1\x01" || keyid(4) || salt(16) || nonce_prefix(8) || chunk_size(4)
//!     || frames(flag|len|ct||tag)… || commit(16)
//! ```
//!
//! The AAD binds the envelope metadata: text AAD = `b"AC3F" || keyid`;
//! per-chunk stream AAD = `header || chunk_index(8) || flag`.  Key
//! commitment (Bellare & Hoang 2022) appends `HMAC(commit_key, N || C)[:16]`
//! so GCM's lack of key commitment cannot be used for a partitioning attack.

use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};

use crate::envelope::{decode_fips, encode_text, FIPS_PREFIX};
use crate::error::{decryption_failed, Ac3Error, Result};
use crate::keys::{key_id, KeyManager};
use crate::util::{ct_eq, derive_stream, hmac_sha256, random_bytes};
use zeroize::Zeroizing;

/// FIPS text prefix.
pub const TEXT_PREFIX: &str = FIPS_PREFIX;
/// FIPS stream magic.
pub const STREAM_MAGIC: &[u8; 6] = b"AC3F1\x01";
/// Frame header size: flag + length.
pub const FRAME_HEADER_SIZE: usize = 1 + 4;
/// GCM tag size.
pub const TAG_SIZE: usize = 16;
/// GCM nonce size.
pub const NONCE_SIZE: usize = 12;
/// Per-stream salt size.
pub const SALT_SIZE: usize = 16;
/// Per-stream nonce prefix size.
pub const NONCE_PREFIX_SIZE: usize = 8;
/// Derived key size.
pub const KEY_BYTES: usize = 32;
/// Default stream chunk size (4 MiB).
pub const DEFAULT_CHUNK_SIZE: usize = 4 * 1024 * 1024;
/// Maximum stream chunk size (64 MiB).
pub const MAX_CHUNK_SIZE: usize = 64 * 1024 * 1024;
/// Stream header size.
pub const HEADER_SIZE: usize = STREAM_MAGIC.len() + 4 + SALT_SIZE + NONCE_PREFIX_SIZE + 4;

const INFO_TEXT: &[u8] = b"ac3x/fips/v1/key";
const INFO_STREAM: &[u8] = b"ac3x/fips/v1/stream";
const INFO_COMMIT: &[u8] = b"ac3x/fips/v1/commit";
const AAD_PREFIX: &[u8] = b"AC3F";
const COMMIT_SIZE: usize = 16;

fn aad(key_id_value: Option<&[u8]>) -> Vec<u8> {
    let mut out = AAD_PREFIX.to_vec();
    if let Some(id) = key_id_value {
        out.extend_from_slice(id);
    }
    out
}

fn read_exact(src: &mut impl Read, size: usize, what: &str) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; size];
    let mut filled = 0usize;
    while filled < size {
        match src.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(Ac3Error::Envelope(format!(
                    "FIPS stream truncated while reading {what}."
                )))
            }
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(buf)
}

pub(crate) fn gcm_encrypt(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| Ac3Error::InvalidKey("Invalid AES-256-GCM key length.".into()))?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Ac3Error::Integrity("AES-GCM encryption failed.".into()))
}

pub(crate) fn gcm_decrypt(key: &[u8], nonce: &[u8], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| Ac3Error::InvalidKey("Invalid AES-256-GCM key length.".into()))?;
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: sealed, aad })
        .map_err(|_| {
            Ac3Error::Integrity(
                "Integrity check failed: ciphertext was modified or the key is wrong.".into(),
            )
        })
}

/// AES-256-GCM cipher with the standard key-management contract.
#[derive(Clone)]
pub struct FipsCipher {
    master: Zeroizing<[u8; 32]>,
    keys: Option<Arc<KeyManager>>,
}

impl std::fmt::Debug for FipsCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FipsCipher")
            .field("master", &"[REDACTED]")
            .field("keys", &self.keys.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl FipsCipher {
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

    fn resolve(&self, key_id_value: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        if ct_eq(&key_id(&self.master[..]), key_id_value) {
            return Ok(self.master.clone());
        }
        if let Some(keys) = &self.keys {
            if let Some(found) = keys.lookup_by_key_id(key_id_value) {
                return Ok(found);
            }
        }
        Err(Ac3Error::Envelope(
            "Encrypted with an unknown key version: the key that produced this ciphertext is neither the active key nor in the archive."
                .into(),
        ))
    }

    fn legacy_candidates(&self) -> Vec<Zeroizing<[u8; 32]>> {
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
        candidates
    }

    // -- text ---------------------------------------------------------------

    /// Encrypt UTF-8 text into an `AC3F.` envelope.
    pub fn encrypt(&self, text: &str) -> Result<String> {
        self.encrypt_with_nonce(text, &random_bytes(NONCE_SIZE))
    }

    /// Deterministic text encryption for conformance vectors.
    pub(crate) fn encrypt_with_nonce(&self, text: &str, nonce: &[u8]) -> Result<String> {
        if nonce.len() != NONCE_SIZE {
            return Err(Ac3Error::InvalidArgument(format!(
                "FIPS nonce must be {NONCE_SIZE} bytes."
            )));
        }
        let nonce = nonce.to_vec();
        let key = derive_stream(&self.master[..], &nonce, INFO_TEXT, KEY_BYTES)?;
        let commit_key = derive_stream(&self.master[..], &nonce, INFO_COMMIT, KEY_BYTES)?;
        let kid = key_id(&self.master[..]);
        let output = gcm_encrypt(&key, &nonce, text.as_bytes(), &aad(Some(&kid)))?;
        let mut commit_input = nonce.clone();
        commit_input.extend_from_slice(&output);
        let commit = &hmac_sha256(&commit_key, &commit_input)[..COMMIT_SIZE];
        let mut sealed = output;
        sealed.extend_from_slice(commit);
        Ok(encode_text(&[&nonce, &sealed, &kid], FIPS_PREFIX))
    }

    /// Decrypt an `AC3F.` envelope and decode UTF-8.
    pub fn decrypt(&self, token: &str) -> Result<String> {
        (|| {
        let (nonce, output, key_id_value) = decode_fips(token)?;
        if output.len() < TAG_SIZE + COMMIT_SIZE {
            return Err(Ac3Error::Envelope(
                "FIPS output is truncated (missing GCM tag/commitment).".into(),
            ));
        }
        let split = output.len() - COMMIT_SIZE;
        let sealed = &output[..split];
        let commit = &output[split..];
        let aad = aad(key_id_value.as_deref());
        let candidates = match &key_id_value {
            Some(id) => vec![self.resolve(id)?],
            None => self.legacy_candidates(),
        };
        let mut last_error = None;
        for master in candidates {
            let key = derive_stream(&master[..], &nonce, INFO_TEXT, KEY_BYTES)?;
            let commit_key = derive_stream(&master[..], &nonce, INFO_COMMIT, KEY_BYTES)?;
            let plain = match gcm_decrypt(&key, &nonce, sealed, &aad) {
                Ok(plain) => plain,
                Err(err) => {
                    last_error = Some(err);
                    continue;
                }
            };
            let mut commit_input = nonce.clone();
            commit_input.extend_from_slice(sealed);
            let expected = &hmac_sha256(&commit_key, &commit_input)[..COMMIT_SIZE];
            if !ct_eq(commit, expected) {
                return Err(Ac3Error::Integrity(
                    "Key commitment failed: ciphertext does not bind to this key (possible partitioning attempt)."
                        .into(),
                ));
            }
            return String::from_utf8(plain)
                .map_err(|_| Ac3Error::Envelope("Decrypted plaintext is not valid UTF-8.".into()));
        }
        Err(last_error.unwrap_or_else(|| {
            Ac3Error::Integrity(
                "Integrity check failed: ciphertext was modified or the key is wrong.".into(),
            )
        }))
        })()
        .map_err(decryption_failed)
    }

    // -- bytes --------------------------------------------------------------

    /// Encrypt an in-memory byte string with the chunked stream format.
    pub fn encrypt_bytes(&self, data: &[u8], chunk_size: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.encrypt_stream(&mut Cursor::new(data), &mut out, chunk_size)?;
        Ok(out)
    }

    /// Decrypt an in-memory chunked stream.
    pub fn decrypt_bytes(&self, blob: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.decrypt_stream(&mut Cursor::new(blob), &mut out)?;
        Ok(out)
    }

    // -- streaming ----------------------------------------------------------

    /// Encrypt a binary stream into `dst`. Returns bytes written.
    pub fn encrypt_stream<R: Read, W: Write>(
        &self,
        src: &mut R,
        dst: &mut W,
        chunk_size: usize,
    ) -> Result<usize> {
        let salt = random_bytes(SALT_SIZE);
        let nonce_prefix = random_bytes(NONCE_PREFIX_SIZE);
        self.encrypt_stream_with_material(src, dst, chunk_size, &salt, &nonce_prefix)
    }

    /// Deterministic stream encryption for conformance vectors.
    pub(crate) fn encrypt_stream_with_material<R: Read, W: Write>(
        &self,
        src: &mut R,
        dst: &mut W,
        chunk_size: usize,
        salt: &[u8],
        nonce_prefix: &[u8],
    ) -> Result<usize> {
        if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
            return Err(Ac3Error::InvalidArgument(format!(
                "chunk_size must be 1..{MAX_CHUNK_SIZE} bytes."
            )));
        }
        if salt.len() != SALT_SIZE {
            return Err(Ac3Error::InvalidArgument(format!(
                "salt must be {SALT_SIZE} bytes."
            )));
        }
        if nonce_prefix.len() != NONCE_PREFIX_SIZE {
            return Err(Ac3Error::InvalidArgument(format!(
                "nonce_prefix must be {NONCE_PREFIX_SIZE} bytes."
            )));
        }
        let kid = key_id(&self.master[..]);
        let salt = salt.to_vec();
        let nonce_prefix = nonce_prefix.to_vec();
        let key = derive_stream(&self.master[..], &salt, INFO_STREAM, KEY_BYTES)?;
        let commit_key = derive_stream(&self.master[..], &salt, INFO_COMMIT, KEY_BYTES)?;

        let mut header = Vec::with_capacity(HEADER_SIZE);
        header.extend_from_slice(STREAM_MAGIC);
        header.extend_from_slice(&kid);
        header.extend_from_slice(&salt);
        header.extend_from_slice(&nonce_prefix);
        header.extend_from_slice(&(chunk_size as u32).to_be_bytes());

        let mut committer = HmacWriter::new(&commit_key);
        committer.update(&header);
        dst.write_all(&header)?;
        let mut written = header.len();
        let mut index: u64 = 0;
        let mut carry: Option<u8> = None;

        loop {
            let mut chunk = Vec::with_capacity(chunk_size);
            if let Some(byte) = carry.take() {
                chunk.push(byte);
            }
            let mut buf = vec![0u8; chunk_size - chunk.len()];
            let mut filled = 0usize;
            while filled < buf.len() {
                match src.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err.into()),
                }
            }
            chunk.extend_from_slice(&buf[..filled]);

            let flag = if chunk.len() == chunk_size {
                let mut one = [0u8; 1];
                match src.read(&mut one) {
                    Ok(0) => 1u8,
                    Ok(_) => {
                        carry = Some(one[0]);
                        0u8
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err.into()),
                }
            } else {
                1u8
            };

            let mut nonce = nonce_prefix.clone();
            nonce.extend_from_slice(&(index as u32).to_be_bytes());
            let mut chunk_aad = header.clone();
            chunk_aad.extend_from_slice(&index.to_be_bytes());
            chunk_aad.push(flag);
            let sealed = gcm_encrypt(&key, &nonce, &chunk, &chunk_aad)?;

            let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + sealed.len());
            frame.push(flag);
            frame.extend_from_slice(&(sealed.len() as u32).to_be_bytes());
            frame.extend_from_slice(&sealed);
            committer.update(&frame);
            dst.write_all(&frame)?;
            written += frame.len();
            index += 1;
            if flag == 1 {
                break;
            }
        }

        let commit = committer.finalize_prefix(COMMIT_SIZE);
        dst.write_all(&commit)?;
        Ok(written + COMMIT_SIZE)
    }

    /// Decrypt an `AC3F` stream into `dst`. Returns bytes written.
    pub fn decrypt_stream<R: Read, W: Write>(&self, src: &mut R, dst: &mut W) -> Result<usize> {
        self.decrypt_stream_inner(src, dst)
            .map_err(decryption_failed)
    }

    fn decrypt_stream_inner<R: Read, W: Write>(&self, src: &mut R, dst: &mut W) -> Result<usize> {
        let header = read_exact(src, HEADER_SIZE, "header")?;
        if !header.starts_with(STREAM_MAGIC) {
            return Err(Ac3Error::Envelope(
                "Stream is missing the AC3F header.".into(),
            ));
        }
        let mut offset = STREAM_MAGIC.len();
        let key_id_value = header[offset..offset + 4].to_vec();
        offset += 4;
        let salt = header[offset..offset + SALT_SIZE].to_vec();
        offset += SALT_SIZE;
        let nonce_prefix = header[offset..offset + NONCE_PREFIX_SIZE].to_vec();
        offset += NONCE_PREFIX_SIZE;
        let chunk_size = u32::from_be_bytes(
            header[offset..offset + 4]
                .try_into()
                .expect("4-byte chunk size"),
        ) as usize;
        if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
            return Err(Ac3Error::Envelope(format!(
                "Stream declares invalid chunk size {chunk_size}."
            )));
        }

        let master = self.resolve(&key_id_value)?;
        let key = derive_stream(&master[..], &salt, INFO_STREAM, KEY_BYTES)?;
        let commit_key = derive_stream(&master[..], &salt, INFO_COMMIT, KEY_BYTES)?;
        let mut committer = HmacWriter::new(&commit_key);
        committer.update(&header);

        let mut index: u64 = 0;
        let mut written = 0usize;
        loop {
            let frame_header = match read_some(src, FRAME_HEADER_SIZE)? {
                None => {
                    return Err(Ac3Error::Envelope(
                        "FIPS stream ended without a final chunk (truncated).".into(),
                    ))
                }
                Some(buf) if buf.len() < FRAME_HEADER_SIZE => {
                    return Err(Ac3Error::Envelope(
                        "FIPS stream frame header truncated.".into(),
                    ))
                }
                Some(buf) => buf,
            };
            let flag = frame_header[0];
            if flag != 0 && flag != 1 {
                return Err(Ac3Error::Envelope(format!("Invalid frame flag {flag}.")));
            }
            let length =
                u32::from_be_bytes(frame_header[1..5].try_into().expect("4-byte frame length"))
                    as usize;
            if flag == 0 && length != chunk_size + TAG_SIZE {
                return Err(Ac3Error::Envelope(
                    "Non-final frame length does not match the declared chunk size.".into(),
                ));
            }
            if flag == 1 && !(TAG_SIZE..=chunk_size + TAG_SIZE).contains(&length) {
                return Err(Ac3Error::Envelope(format!(
                    "Final frame length {length} exceeds chunk size."
                )));
            }
            let sealed = read_exact(src, length, &format!("frame {index}"))?;
            committer.update(&frame_header);
            committer.update(&sealed);

            let mut nonce = nonce_prefix.clone();
            nonce.extend_from_slice(&(index as u32).to_be_bytes());
            let mut chunk_aad = header.clone();
            chunk_aad.extend_from_slice(&index.to_be_bytes());
            chunk_aad.push(flag);
            let chunk = gcm_decrypt(&key, &nonce, &sealed, &chunk_aad)?;
            dst.write_all(&chunk)?;
            written += chunk.len();

            if flag == 1 {
                let commit = read_exact(src, COMMIT_SIZE, "stream commitment")?;
                let expected = committer.finalize_prefix(COMMIT_SIZE);
                if !ct_eq(&commit, &expected) {
                    return Err(Ac3Error::Integrity(
                        "Stream commitment failed: the transcript does not bind to this key (possible partitioning attempt)."
                            .into(),
                    ));
                }
                let mut one = [0u8; 1];
                match src.read(&mut one) {
                    Ok(0) => return Ok(written),
                    Ok(_) => {
                        return Err(Ac3Error::Envelope(
                            "Data found after the final chunk.".into(),
                        ))
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err.into()),
                }
            }
            index += 1;
        }
    }

    // -- files --------------------------------------------------------------

    /// Encrypt a file to `target`.
    pub fn encrypt_file(
        &self,
        source: impl AsRef<Path>,
        target: impl AsRef<Path>,
        chunk_size: usize,
    ) -> Result<PathBuf> {
        let src_path = source.as_ref();
        let dst_path = target.as_ref();
        if !src_path.is_file() {
            return Err(Ac3Error::InvalidArgument(format!(
                "Input file not found: {}",
                src_path.display()
            )));
        }
        let mut fin = std::fs::File::open(src_path)?;
        let mut fout = std::fs::File::create(dst_path)?;
        self.encrypt_stream(&mut fin, &mut fout, chunk_size)?;
        Ok(dst_path.to_path_buf())
    }

    /// Decrypt a file to `target`.
    pub fn decrypt_file(
        &self,
        source: impl AsRef<Path>,
        target: impl AsRef<Path>,
    ) -> Result<PathBuf> {
        let src_path = source.as_ref();
        let dst_path = target.as_ref();
        if !src_path.is_file() {
            return Err(Ac3Error::InvalidArgument(format!(
                "Input file not found: {}",
                src_path.display()
            )));
        }
        let mut fin = std::fs::File::open(src_path)?;
        let mut fout = std::fs::File::create(dst_path)?;
        self.decrypt_stream(&mut fin, &mut fout)?;
        Ok(dst_path.to_path_buf())
    }
}

/// Incremental HMAC-SHA256 that can be finalized without consuming itself.
struct HmacWriter {
    mac: hmac::Hmac<sha2::Sha256>,
}

impl HmacWriter {
    fn new(key: &[u8]) -> Self {
        use hmac::Mac;
        let mac = <hmac::Hmac<sha2::Sha256> as Mac>::new_from_slice(key)
            .expect("HMAC accepts any key length");
        Self { mac }
    }

    fn update(&mut self, data: &[u8]) {
        use hmac::Mac;
        self.mac.update(data);
    }

    fn finalize_prefix(&self, prefix: usize) -> Vec<u8> {
        use hmac::Mac;
        let tag = self.mac.clone().finalize().into_bytes();
        tag[..prefix].to_vec()
    }
}

/// Read up to `size` bytes, returning `None` only at immediate EOF.
fn read_some(src: &mut impl Read, size: usize) -> Result<Option<Vec<u8>>> {
    let mut buf = vec![0u8; size];
    let mut filled = 0usize;
    while filled < size {
        match src.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    }
    if filled == 0 {
        return Ok(None);
    }
    buf.truncate(filled);
    Ok(Some(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn master() -> [u8; 32] {
        let mut key = [0u8; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = i as u8;
        }
        key
    }

    #[test]
    fn text_roundtrip_and_tamper() {
        let cipher = FipsCipher::from_master(master());
        let token = cipher.encrypt("hello fips").unwrap();
        assert!(token.starts_with("AC3F."));
        assert_eq!(cipher.decrypt(&token).unwrap(), "hello fips");

        let mut bytes = token.into_bytes();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(bytes).unwrap();
        assert!(cipher.decrypt(&tampered).is_err());
    }

    #[test]
    fn stream_roundtrip_many_chunk_sizes() {
        let cipher = FipsCipher::from_master(master());
        let data: Vec<u8> = (0..1000).map(|i| (i * 7) as u8).collect();
        for chunk in [1usize, 2, 7, 16, 100, 999, 1000, 1001] {
            let blob = cipher.encrypt_bytes(&data, chunk).unwrap();
            assert_eq!(cipher.decrypt_bytes(&blob).unwrap(), data, "chunk={chunk}");
        }
    }
}
