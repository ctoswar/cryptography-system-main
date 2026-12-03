//! AC3-X classic pipeline — the five thesis layers with an AES-256-CTR engine.
//!
//! Layer map:
//!
//! ```text
//! L1  Framing        version byte + uint32 length
//! L2  Byte Caesar    keyed additive shift mod 256
//! L3  XOR stream     XOR with AES-256-CTR keystream
//! L4  Transposition  keyed column shuffle (8 columns)
//! L5  XOR + HMAC     AES-CTR XOR pass + HMAC-SHA256
//! ```
//!
//! Text: `AC3X.<nonce>.<body>.<tag>[.<keyid>]`
//! Stream: `AC3X4\x01 || keyid(4) || nonce(16) || chunk_size(4) || frames… || tag(32)`
//! Legacy: `AC3X3\x01 || nonce(16) || chunk_size(4) || frames… || tag(32)`

use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::envelope::{decode_classic, encode_text, TEXT_PREFIX as ENVELOPE_TEXT_PREFIX};
use crate::error::{decryption_failed, Ac3Error, Result};
use crate::keys::{key_id, KeyManager};
use crate::util::{ct_eq, hkdf_expand, hkdf_extract, random_bytes, read_exact};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// AC3-X version constant.
pub const VERSION: u32 = 4;
/// Classic text prefix.
pub const TEXT_PREFIX: &str = ENVELOPE_TEXT_PREFIX;
/// v4 stream magic (with key ID).
pub const STREAM_MAGIC_V4: &[u8; 6] = b"AC3X4\x01";
/// Legacy v3 stream magic (no key ID).
pub const STREAM_MAGIC: &[u8; 6] = b"AC3X3\x01";
/// v4 stream header size.
pub const HEADER_SIZE: usize = 30;
/// Legacy stream header size.
pub const LEGACY_HEADER_SIZE: usize = 26;
/// Default stream chunk size (4 MiB).
pub const DEFAULT_CHUNK_SIZE: usize = 4 * 1024 * 1024;
/// Maximum stream chunk size (64 MiB).
pub const MAX_CHUNK_SIZE: usize = 64 * 1024 * 1024;

pub(crate) const FRAME_VERSION: u8 = 3;
pub(crate) const LENGTH_SIZE: usize = 4;
const COLUMNS: usize = 8;
const MAC_SIZE: usize = 32;
const NONCE_SIZE: usize = 16;
const KEY_ID_SIZE: usize = 4;
const FRAME_HEADER_SIZE: usize = 1 + 4;
const INFO: &[u8] = b"ac3x/v3/";

type Aes256Ctr = ctr::Ctr128BE<Aes256>;

/// All per-message key material, derived once from `(master, nonce)`.
///
/// `domain` separates the text and stream protocols: `b"text"` and
/// `b"stream"` derive from disjoint label namespaces, so key material is
/// never shared across protocols even if a nonce were reused between them.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KeySchedule {
    prk: [u8; 32],
    base: Vec<u8>,
    /// Caesar shift, 1..=255 (never 0).
    pub shift: u8,
    /// AES-256 key for the L3 XOR pass.
    pub k3: [u8; 32],
    /// AES-256 key for the L5 XOR pass.
    pub k5: [u8; 32],
    /// Keyed Fisher-Yates column order.
    pub columns: [usize; COLUMNS],
    /// HMAC-SHA256 key.
    pub mac_key: [u8; 32],
}

impl std::fmt::Debug for KeySchedule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeySchedule")
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl KeySchedule {
    /// Derive the schedule from `(master, nonce, domain)`.
    pub fn new(master: &[u8], nonce: &[u8], domain: &[u8]) -> Result<Self> {
        let prk = hkdf_extract(nonce, master);
        let mut base = Vec::with_capacity(INFO.len() + domain.len() + 1);
        base.extend_from_slice(INFO);
        base.extend_from_slice(domain);
        base.push(b'/');

        let shift_byte = hkdf_expand(&prk[..], &label(&base, b"l2-shift"), 1)?[0];
        let shift = (shift_byte % 255) + 1;
        let k3 = Zeroizing::new(array32(&hkdf_expand(
            &prk[..],
            &label(&base, b"l3-ctr-key"),
            32,
        )?));
        let k5 = Zeroizing::new(array32(&hkdf_expand(
            &prk[..],
            &label(&base, b"l5-ctr-key"),
            32,
        )?));
        let mac_key = Zeroizing::new(array32(&hkdf_expand(&prk[..], &label(&base, b"mac"), 32)?));

        let rnd = hkdf_expand(&prk[..], &label(&base, b"l4-columns"), COLUMNS)?;
        let mut columns = [0usize, 1, 2, 3, 4, 5, 6, 7];
        for i in (1..COLUMNS).rev() {
            let j = (rnd[COLUMNS - 1 - i] as usize) % (i + 1);
            columns.swap(i, j);
        }

        Ok(Self {
            prk: *prk,
            base,
            shift,
            k3: *k3,
            k5: *k5,
            columns,
            mac_key: *mac_key,
        })
    }

    /// 16-byte CTR counter block, unique per `(layer, chunk index)`.
    pub fn iv(&self, layer: u8, index: u64) -> Result<[u8; 16]> {
        let mut info = self.base.clone();
        info.extend_from_slice(format!("l{layer}-ctr-iv/").as_bytes());
        info.extend_from_slice(&index.to_be_bytes());
        Ok(array16(&hkdf_expand(&self.prk, &info, 16)?))
    }
}

fn label(base: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(base.len() + suffix.len());
    out.extend_from_slice(base);
    out.extend_from_slice(suffix);
    out
}

fn array16(bytes: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes[..16]);
    out
}

fn array32(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes[..32]);
    out
}

fn ctr_apply(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut buf = data.to_vec();
    let mut cipher = Aes256Ctr::new_from_slices(key, iv).expect("valid AES-256-CTR key/IV");
    cipher.apply_keystream(&mut buf);
    buf
}

fn caesar(data: &[u8], shift: u8, inverse: bool) -> Vec<u8> {
    if inverse {
        data.iter().map(|&b| b.wrapping_sub(shift)).collect()
    } else {
        data.iter().map(|&b| b.wrapping_add(shift)).collect()
    }
}

fn transpose(data: &[u8], order: &[usize; COLUMNS]) -> Vec<u8> {
    if data.len() < 2 {
        return data.to_vec();
    }
    let columns: Vec<Vec<u8>> = (0..COLUMNS)
        .map(|j| data.iter().skip(j).step_by(COLUMNS).copied().collect())
        .collect();
    let mut out = Vec::with_capacity(data.len());
    for &idx in order {
        out.extend_from_slice(&columns[idx]);
    }
    out
}

fn untranspose(data: &[u8], order: &[usize; COLUMNS]) -> Vec<u8> {
    if data.len() < 2 {
        return data.to_vec();
    }
    let n = data.len();
    let lengths: [usize; COLUMNS] =
        std::array::from_fn(|j| if n > j { (n - j).div_ceil(COLUMNS) } else { 0 });
    let mut columns: [Vec<u8>; COLUMNS] = std::array::from_fn(|_| Vec::new());
    let mut pos = 0usize;
    for &idx in order {
        columns[idx] = data[pos..pos + lengths[idx]].to_vec();
        pos += lengths[idx];
    }
    let mut out = vec![0u8; n];
    for (j, column) in columns.iter().enumerate() {
        for (i, &byte) in column.iter().enumerate() {
            out[j + i * COLUMNS] = byte;
        }
    }
    out
}

/// AC3-X classic cipher.
///
/// Accepts a [`KeyManager`] (rotation archive available) or a raw 32-byte
/// master key (no archive).  Cloning is cheap: the key manager is shared.
#[derive(Clone)]
pub struct Ac3Cipher {
    master: Zeroizing<[u8; 32]>,
    keys: Option<Arc<KeyManager>>,
}

impl std::fmt::Debug for Ac3Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ac3Cipher")
            .field("master", &"[REDACTED]")
            .field("keys", &self.keys.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Ac3Cipher {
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

    /// Build from a key manager or raw master, sharing the manager if present.
    pub fn with_keys(master: [u8; 32], keys: Option<Arc<KeyManager>>) -> Self {
        Self {
            master: Zeroizing::new(master),
            keys,
        }
    }

    /// The active master key used by this cipher instance.
    pub fn master_key(&self) -> Zeroizing<[u8; 32]> {
        self.master.clone()
    }

    /// The key manager, when this cipher is archive-aware.
    pub fn key_manager(&self) -> Option<Arc<KeyManager>> {
        self.keys.clone()
    }

    fn resolve_master(&self, key_id_value: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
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

    // -- text API ----------------------------------------------------------

    /// Encrypt UTF-8 text into an `AC3X.` envelope (with key ID).
    pub fn encrypt(&self, text: &str) -> Result<String> {
        let nonce = random_bytes(NONCE_SIZE);
        let (body, tag) = self.seal(text.as_bytes(), &nonce)?;
        Ok(encode_text(
            &[&nonce, &body, &tag, &key_id(&self.master[..])],
            TEXT_PREFIX,
        ))
    }

    /// Decrypt an `AC3X.` envelope and decode UTF-8.
    pub fn decrypt(&self, token: &str) -> Result<String> {
        (|| {
            let (nonce, body, tag, key_id_value) = decode_classic(token)?;
            let plain = self.decrypt_core(&nonce, &body, &tag, key_id_value.as_deref())?;
            String::from_utf8(plain)
                .map_err(|_| Ac3Error::Envelope("Decrypted plaintext is not valid UTF-8.".into()))
        })()
        .map_err(decryption_failed)
    }

    fn decrypt_core(
        &self,
        nonce: &[u8],
        body: &[u8],
        tag: &[u8],
        key_id_value: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        if let Some(id) = key_id_value {
            let master = self.resolve_master(id)?;
            return self.open_with_master(nonce, body, tag, &master);
        }
        let mut last_error = None;
        for candidate in self.legacy_candidates() {
            match self.open_with_master(nonce, body, tag, &candidate) {
                Ok(plain) => return Ok(plain),
                Err(err) if err.is_integrity() => last_error = Some(err),
                Err(err) => return Err(err),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            Ac3Error::Integrity(
                "Integrity check failed: ciphertext was modified or the key is wrong.".into(),
            )
        }))
    }

    // -- bytes API ---------------------------------------------------------

    /// Encrypt an in-memory byte string with the chunked stream format.
    pub fn encrypt_bytes(&self, data: &[u8], chunk_size: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.encrypt_stream(&mut Cursor::new(data), &mut out, chunk_size, None)?;
        Ok(out)
    }

    /// Decrypt an in-memory chunked stream.
    pub fn decrypt_bytes(&self, blob: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.decrypt_stream(&mut Cursor::new(blob), &mut out)?;
        Ok(out)
    }

    // -- streaming API -----------------------------------------------------

    /// Encrypt a binary stream into `dst`. Returns bytes written.
    ///
    /// `nonce` exists ONLY for SPEC conformance vectors; production callers
    /// must pass `None` so a fresh random nonce is generated.
    pub fn encrypt_stream<R: Read, W: Write>(
        &self,
        src: &mut R,
        dst: &mut W,
        chunk_size: usize,
        nonce: Option<&[u8]>,
    ) -> Result<usize> {
        if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
            return Err(Ac3Error::InvalidArgument(format!(
                "chunk_size must be 1..{MAX_CHUNK_SIZE} bytes."
            )));
        }
        let nonce = match nonce {
            Some(n) if n.len() == NONCE_SIZE => n.to_vec(),
            Some(_) => {
                return Err(Ac3Error::InvalidArgument(format!(
                    "nonce must be {NONCE_SIZE} bytes."
                )))
            }
            None => random_bytes(NONCE_SIZE),
        };
        let ks = KeySchedule::new(&self.master[..], &nonce, b"stream")?;
        let kid = key_id(&self.master[..]);
        let mut header = Vec::with_capacity(HEADER_SIZE);
        header.extend_from_slice(STREAM_MAGIC_V4);
        header.extend_from_slice(&kid);
        header.extend_from_slice(&nonce);
        header.extend_from_slice(&(chunk_size as u32).to_be_bytes());

        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&ks.mac_key)
            .expect("HMAC accepts any key length");
        mac.update(&header);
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

            let processed = self.transform_chunk(&chunk, &ks, index)?;
            let mut frame = Vec::with_capacity(FRAME_HEADER_SIZE + processed.len());
            frame.push(flag);
            frame.extend_from_slice(&(processed.len() as u32).to_be_bytes());
            frame.extend_from_slice(&processed);
            mac.update(&frame);
            dst.write_all(&frame)?;
            written += frame.len();
            index += 1;
            if flag == 1 {
                break;
            }
        }

        let tag = mac.finalize().into_bytes();
        dst.write_all(&tag)?;
        Ok(written + MAC_SIZE)
    }

    /// Decrypt a chunked stream into `dst`. Returns bytes written.
    pub fn decrypt_stream<R: Read, W: Write>(&self, src: &mut R, dst: &mut W) -> Result<usize> {
        self.decrypt_stream_inner(src, dst)
            .map_err(decryption_failed)
    }

    fn decrypt_stream_inner<R: Read, W: Write>(&self, src: &mut R, dst: &mut W) -> Result<usize> {
        let magic = read_exact(src, STREAM_MAGIC_V4.len(), "magic")?;
        let (header_prefix, candidates) = if magic.as_slice() == STREAM_MAGIC_V4 {
            let key_id_field = read_exact(src, KEY_ID_SIZE, "key ID")?;
            let master = self.resolve_master(&key_id_field)?;
            let mut prefix = magic;
            prefix.extend_from_slice(&key_id_field);
            (prefix, vec![master])
        } else if magic.as_slice() == STREAM_MAGIC {
            (magic, self.legacy_candidates())
        } else {
            return Err(Ac3Error::Envelope(
                "Stream is missing the AC3-X header.".into(),
            ));
        };

        let nonce = read_exact(src, NONCE_SIZE, "nonce")?;
        let chunk_size_raw = read_exact(src, 4, "chunk size")?;
        let chunk_size = u32::from_be_bytes(
            chunk_size_raw
                .as_slice()
                .try_into()
                .expect("4-byte chunk size"),
        ) as usize;
        if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
            return Err(Ac3Error::Envelope(format!(
                "Stream declares invalid chunk size {chunk_size}."
            )));
        }
        let mut header = header_prefix;
        header.extend_from_slice(&nonce);
        header.extend_from_slice(&chunk_size_raw);

        if candidates.len() == 1 {
            return self.decrypt_stream_body(src, dst, &header, chunk_size, &candidates[0], &nonce);
        }

        // Legacy multi-candidate retry: buffer the frame region once, decrypt
        // each attempt to scratch, commit only the successful one.
        let mut rest = Vec::new();
        src.read_to_end(&mut rest)?;
        let mut last_error = None;
        for candidate in candidates {
            let mut scratch = Vec::new();
            match self.decrypt_stream_body(
                &mut Cursor::new(&rest),
                &mut scratch,
                &header,
                chunk_size,
                &candidate,
                &nonce,
            ) {
                Ok(written) => {
                    dst.write_all(&scratch)?;
                    return Ok(written);
                }
                Err(err) if err.is_integrity() => last_error = Some(err),
                Err(err) => return Err(err),
            }
        }
        Err(last_error.unwrap_or_else(|| {
            Ac3Error::Integrity(
                "Integrity check failed: stream was modified, reordered, truncated, spliced, or the key is wrong."
                    .into(),
            )
        }))
    }

    fn decrypt_stream_body<R: Read, W: Write>(
        &self,
        src: &mut R,
        dst: &mut W,
        header: &[u8],
        chunk_size: usize,
        master: &[u8; 32],
        nonce: &[u8],
    ) -> Result<usize> {
        let ks = KeySchedule::new(master, nonce, b"stream")?;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&ks.mac_key)
            .expect("HMAC accepts any key length");
        mac.update(header);

        let mut index: u64 = 0;
        let mut written = 0usize;
        loop {
            let mut frame_header = [0u8; FRAME_HEADER_SIZE];
            let mut got = 0usize;
            while got < FRAME_HEADER_SIZE {
                match src.read(&mut frame_header[got..]) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err.into()),
                }
            }
            if got == 0 {
                return Err(Ac3Error::Envelope(
                    "AC3-X stream ended without a final chunk (truncated).".into(),
                ));
            }
            if got < FRAME_HEADER_SIZE {
                return Err(Ac3Error::Envelope(
                    "AC3-X stream frame header truncated.".into(),
                ));
            }
            let flag = frame_header[0];
            if flag != 0 && flag != 1 {
                return Err(Ac3Error::Envelope(format!("Invalid frame flag {flag}.")));
            }
            let length =
                u32::from_be_bytes(frame_header[1..5].try_into().expect("4-byte frame length"))
                    as usize;
            if flag == 0 && length != chunk_size {
                return Err(Ac3Error::Envelope(
                    "Non-final frame length does not match the declared chunk size.".into(),
                ));
            }
            if flag == 1 && length > chunk_size {
                return Err(Ac3Error::Envelope(format!(
                    "Final frame length {length} exceeds chunk size."
                )));
            }
            let processed = read_exact(src, length, &format!("frame {index}"))?;
            mac.update(&frame_header);
            mac.update(&processed);
            let chunk = self.untransform_chunk(&processed, &ks, index)?;
            dst.write_all(&chunk)?;
            written += chunk.len();
            if flag == 1 {
                let tag = read_exact(src, MAC_SIZE, "stream tag")?;
                let computed = mac.clone().finalize().into_bytes();
                if !ct_eq(&computed, &tag) {
                    return Err(Ac3Error::Integrity(
                        "Integrity check failed: stream was modified, reordered, truncated, spliced, or the key is wrong."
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

    // -- file API ----------------------------------------------------------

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
        self.encrypt_stream(&mut fin, &mut fout, chunk_size, None)?;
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

    // -- pipeline ----------------------------------------------------------

    fn transform_chunk(&self, chunk: &[u8], ks: &KeySchedule, index: u64) -> Result<Vec<u8>> {
        let level2 = caesar(chunk, ks.shift, false);
        let level3 = ctr_apply(&ks.k3, &ks.iv(3, index)?, &level2);
        let level4 = transpose(&level3, &ks.columns);
        Ok(ctr_apply(&ks.k5, &ks.iv(5, index)?, &level4))
    }

    fn untransform_chunk(&self, processed: &[u8], ks: &KeySchedule, index: u64) -> Result<Vec<u8>> {
        let level4 = ctr_apply(&ks.k5, &ks.iv(5, index)?, processed);
        let level3 = untranspose(&level4, &ks.columns);
        let level2 = ctr_apply(&ks.k3, &ks.iv(3, index)?, &level3);
        Ok(caesar(&level2, ks.shift, true))
    }

    pub(crate) fn seal(&self, data: &[u8], nonce: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        if data.len() > u32::MAX as usize {
            return Err(Ac3Error::InvalidArgument(format!(
                "Plaintext exceeds {} bytes.",
                u32::MAX
            )));
        }
        let ks = KeySchedule::new(&self.master[..], nonce, b"text")?;
        let mut framed = Vec::with_capacity(1 + LENGTH_SIZE + data.len());
        framed.push(FRAME_VERSION);
        framed.extend_from_slice(&(data.len() as u32).to_be_bytes());
        framed.extend_from_slice(data);
        let body = self.transform_chunk(&framed, &ks, 0)?;

        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&ks.mac_key)
            .expect("HMAC accepts any key length");
        mac.update(&[FRAME_VERSION]);
        mac.update(nonce);
        mac.update(&body);
        Ok((body, mac.finalize().into_bytes().to_vec()))
    }

    pub(crate) fn open_with_master(
        &self,
        nonce: &[u8],
        body: &[u8],
        tag: &[u8],
        master: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let ks = KeySchedule::new(master, nonce, b"text")?;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&ks.mac_key)
            .expect("HMAC accepts any key length");
        mac.update(&[FRAME_VERSION]);
        mac.update(nonce);
        mac.update(body);
        mac.verify_slice(tag).map_err(|_| {
            Ac3Error::Integrity(
                "Integrity check failed: ciphertext was modified or the key is wrong.".into(),
            )
        })?;

        let framed = self.untransform_chunk(body, &ks, 0)?;
        if framed.len() < 1 + LENGTH_SIZE {
            return Err(Ac3Error::Envelope(
                "Ciphertext decrypted to a truncated frame.".into(),
            ));
        }
        let version = framed[0];
        if version != FRAME_VERSION {
            return Err(Ac3Error::Envelope(format!(
                "Unsupported frame version {version} (expected {FRAME_VERSION})."
            )));
        }
        let declared = u32::from_be_bytes(
            framed[1..1 + LENGTH_SIZE]
                .try_into()
                .expect("4-byte declared length"),
        ) as usize;
        let payload = &framed[1 + LENGTH_SIZE..];
        if payload.len() != declared {
            return Err(Ac3Error::Envelope(
                "Decrypted frame length does not match its header.".into(),
            ));
        }
        Ok(payload.to_vec())
    }

    /// Produce the text envelope for a FIXED nonce.
    ///
    /// For SPEC conformance vectors and cross-implementation tests only.
    /// Never use in production: reusing a nonce across messages reuses CTR
    /// keystreams and is catastrophic.  Emits the legacy 3-part shape (no key
    /// ID) — the cryptographic core without key-management metadata.
    pub fn seal_deterministic(&self, data: &[u8], nonce: &[u8]) -> Result<String> {
        if nonce.len() != NONCE_SIZE {
            return Err(Ac3Error::InvalidArgument(format!(
                "nonce must be exactly {NONCE_SIZE} bytes."
            )));
        }
        let (body, tag) = self.seal(data, nonce)?;
        Ok(encode_text(&[nonce, &body, &tag], TEXT_PREFIX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transpose_roundtrips_every_length() {
        let order = [3usize, 0, 7, 1, 6, 2, 5, 4];
        for len in 0..=200 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37) as u8).collect();
            let shuffled = transpose(&data, &order);
            assert_eq!(untranspose(&shuffled, &order), data, "len={len}");
        }
    }

    #[test]
    fn domain_separation() {
        let master = [9u8; 32];
        let nonce = [1u8; 16];
        let text = KeySchedule::new(&master, &nonce, b"text").unwrap();
        let stream = KeySchedule::new(&master, &nonce, b"stream").unwrap();
        assert_ne!(text.k3, stream.k3);
        assert_ne!(text.k5, stream.k5);
        assert_ne!(text.mac_key, stream.mac_key);
        assert_ne!(text.iv(3, 0).unwrap(), stream.iv(3, 0).unwrap());
    }
}
