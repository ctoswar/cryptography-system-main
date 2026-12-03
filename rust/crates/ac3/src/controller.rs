//! Application facade over the AC3-X cipher modes.
//!
//! Modes (decrypt auto-detects from the envelope prefix):
//!
//! * `classic` — `AC3X.` five-layer thesis pipeline
//! * `siv` — `AC3S.` nonce-misuse-resistant (RFC 5297)
//! * `session` — `AC3E.` X25519/HPKE recipient-keyed
//! * `fips` — `AC3F.` AES-256-GCM
//!
//! Durability contract: every file write is staged in a sibling temp file and
//! renamed into place only after the whole stream authenticates, so a failed
//! decrypt/encrypt never leaves partial output behind or truncates a target.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::core::{Ac3Cipher, DEFAULT_CHUNK_SIZE};
use crate::error::{decryption_failed, Ac3Error, Result};
use crate::fips::FipsCipher;
use crate::keys::KeyManager;
use crate::session::SessionCipher;
use crate::siv::SivCipher;
use crate::util::random_bytes;
use zeroize::Zeroizing;

/// Suffix appended to encrypted files by default.
pub const ENCRYPTED_SUFFIX: &str = ".ac3";

/// One of the four cipher modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// AES-256-GCM (`AC3F`).
    Fips,
    /// Five-layer thesis pipeline (`AC3X`).
    Classic,
    /// RFC 5297 SIV (`AC3S`).
    Siv,
    /// X25519/HPKE session (`AC3E`).
    Session,
}

impl Mode {
    /// Parse a mode name.
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "fips" => Ok(Mode::Fips),
            "classic" => Ok(Mode::Classic),
            "siv" => Ok(Mode::Siv),
            "session" => Ok(Mode::Session),
            other => Err(Ac3Error::InvalidArgument(format!(
                "Unknown mode '{other}'; expected one of ['fips', 'classic', 'siv', 'session']."
            ))),
        }
    }

    /// Canonical name.
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Fips => "fips",
            Mode::Classic => "classic",
            Mode::Siv => "siv",
            Mode::Session => "session",
        }
    }
}

impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Facade used by the CLI, the HTTP server, and tests.
pub struct CMainController {
    master: Zeroizing<[u8; 32]>,
    keys: Option<Arc<KeyManager>>,
    classic: Ac3Cipher,
    siv: SivCipher,
    fips: FipsCipher,
}

impl std::fmt::Debug for CMainController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CMainController")
            .field("master", &"[REDACTED]")
            .field("keys", &self.keys.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl CMainController {
    /// Open (or create) the key store at `env_path`.
    pub fn new(env_path: impl Into<PathBuf>) -> Result<Self> {
        let keys = Arc::new(KeyManager::new(env_path)?);
        Ok(Self::from_key_manager(keys))
    }

    /// Open the default key store (`.env` in the working directory, or
    /// `AC3_ENV_PATH`).
    pub fn new_default() -> Result<Self> {
        let keys = Arc::new(KeyManager::new_default()?);
        Ok(Self::from_key_manager(keys))
    }

    /// Build from a shared env-backed key manager.
    pub fn from_key_manager(keys: Arc<KeyManager>) -> Self {
        let master = keys.master_key();
        Self {
            master: master.clone(),
            classic: Ac3Cipher::with_keys(*master, Some(keys.clone())),
            siv: SivCipher::with_keys(*master, Some(keys.clone())),
            fips: FipsCipher::with_keys(*master, Some(keys.clone())),
            keys: Some(keys),
        }
    }

    /// Build from a raw 32-byte master key (no archive, no session mode).
    pub fn from_raw_master(master: [u8; 32]) -> Self {
        Self {
            master: Zeroizing::new(master),
            classic: Ac3Cipher::from_master(master),
            siv: SivCipher::from_master(master),
            fips: FipsCipher::from_master(master),
            keys: None,
        }
    }

    /// The active master key.
    pub fn master_key(&self) -> Zeroizing<[u8; 32]> {
        self.master.clone()
    }

    /// The key manager, when this controller is archive-aware.
    pub fn key_manager(&self) -> Option<Arc<KeyManager>> {
        self.keys.clone()
    }

    fn session_cipher(&self) -> Result<SessionCipher> {
        match &self.keys {
            Some(keys) => SessionCipher::new(*self.master, keys.clone()),
            None => Err(Ac3Error::InvalidKey(
                "session mode requires an env-backed key store (X25519).".into(),
            )),
        }
    }

    /// This deployment's static X25519 public key.
    pub fn recipient_public_key(&self) -> Result<[u8; 32]> {
        match &self.keys {
            Some(keys) => keys.x25519_public_key(),
            None => Err(Ac3Error::InvalidKey(
                "session mode requires an env-backed key store (X25519).".into(),
            )),
        }
    }

    // -- text ---------------------------------------------------------------

    /// Encrypt text in one of the four modes.
    pub fn encrypt(&self, text: &str, mode: Mode) -> Result<String> {
        match mode {
            Mode::Fips => self.fips.encrypt(text),
            Mode::Siv => self.siv.encrypt(text),
            Mode::Session => {
                let recipient = self.recipient_public_key()?;
                self.session_cipher()?.encrypt(text, &recipient)
            }
            Mode::Classic => self.classic.encrypt(text),
        }
    }

    /// Auto-detecting decrypt: the envelope prefix selects the mode.
    pub fn decrypt(&self, token: &str) -> Result<String> {
        (|| {
            if token.starts_with("AC3S.") {
                self.siv.decrypt(token)
            } else if token.starts_with("AC3E.") {
                self.session_cipher()?.decrypt(token)
            } else if token.starts_with("AC3F.") {
                self.fips.decrypt(token)
            } else {
                self.classic.decrypt(token)
            }
        })()
        .map_err(decryption_failed)
    }

    // -- bytes --------------------------------------------------------------

    /// Encrypt binary data with the chunked stream format (mode-routed).
    pub fn encrypt_bytes(
        &self,
        data: &[u8],
        mode: Mode,
        chunk_size: Option<usize>,
    ) -> Result<Vec<u8>> {
        let chunk = chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE);
        match mode {
            Mode::Fips => self.fips.encrypt_bytes(data, chunk),
            Mode::Classic => self.classic.encrypt_bytes(data, chunk),
            other => Err(Ac3Error::InvalidArgument(format!(
                "Mode '{other}' is text-only; use 'fips' or 'classic' for bytes."
            ))),
        }
    }

    /// Auto-detecting decrypt: the stream magic selects the mode.
    pub fn decrypt_bytes(&self, blob: &[u8]) -> Result<Vec<u8>> {
        if blob.len() >= 6 && &blob[..6] == b"AC3F1\x01" {
            self.fips.decrypt_bytes(blob)
        } else {
            self.classic.decrypt_bytes(blob)
        }
        .map_err(decryption_failed)
    }

    // -- files --------------------------------------------------------------

    fn default_encrypt_target(source: &Path) -> Result<PathBuf> {
        let name = source
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("output.bin");
        let target = source.with_file_name(format!("{name}{ENCRYPTED_SUFFIX}"));
        if target.exists() {
            return Err(Ac3Error::InvalidArgument(format!(
                "Refusing to overwrite existing file: {}. Pass an explicit output path instead.",
                target.display()
            )));
        }
        Ok(target)
    }

    fn default_decrypt_target(source: &Path) -> PathBuf {
        let name = source
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("output.bin")
            .to_string();
        let base = if let Some(stripped) = name.strip_suffix(ENCRYPTED_SUFFIX) {
            stripped.to_string()
        } else {
            format!("{name}.decrypted")
        };
        let base = if base.is_empty() {
            format!("{name}.decrypted")
        } else {
            base
        };
        source.with_file_name(base)
    }

    /// Encrypt a file with the chunked stream format (constant memory).
    pub fn encrypt_file(
        &self,
        source: impl AsRef<Path>,
        target: Option<impl AsRef<Path>>,
        mode: Mode,
        chunk_size: Option<usize>,
    ) -> Result<PathBuf> {
        if matches!(mode, Mode::Siv | Mode::Session) {
            return Err(Ac3Error::InvalidArgument(format!(
                "Mode '{mode}' is text-only; use 'fips' or 'classic' for files."
            )));
        }
        let src = source.as_ref();
        if !src.is_file() {
            return Err(Ac3Error::InvalidArgument(format!(
                "Input file not found: {}",
                src.display()
            )));
        }
        let dst = match target {
            Some(path) => path.as_ref().to_path_buf(),
            None => Self::default_encrypt_target(src)?,
        };
        let chunk = chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE);
        let fips = mode == Mode::Fips;
        let this = self;
        Self::atomic_write(&dst, move |tmp| {
            if fips {
                this.fips.encrypt_file(src, tmp, chunk).map(|_| ())
            } else {
                this.classic.encrypt_file(src, tmp, chunk).map(|_| ())
            }
        })?;
        Ok(dst)
    }

    /// Decrypt a file; output is committed atomically after full authentication.
    pub fn decrypt_file(
        &self,
        source: impl AsRef<Path>,
        target: Option<impl AsRef<Path>>,
    ) -> Result<PathBuf> {
        let src = source.as_ref();
        if !src.is_file() {
            return Err(Ac3Error::InvalidArgument(format!(
                "Input file not found: {}",
                src.display()
            )));
        }
        let fips_mode = is_fips_stream_file(src)?;

        if let Some(path) = target {
            let dst = path.as_ref().to_path_buf();
            self.decrypt_file_to(src, &dst, fips_mode)?;
            return Ok(dst);
        }

        let dst = Self::default_decrypt_target(src);
        if dst.exists() {
            let staged = self.decrypt_file_to_temp(src, fips_mode)?;
            let same = fs::read(&dst)? == fs::read(&staged)?;
            let _ = fs::remove_file(&staged);
            if same {
                return Ok(dst);
            }
            return Err(Ac3Error::InvalidArgument(format!(
                "Refusing to overwrite existing file with different content: {}. Pass an explicit output path instead.",
                dst.display()
            )));
        }

        self.decrypt_file_to(src, &dst, fips_mode)?;
        Ok(dst)
    }

    /// Re-encrypt a classic or FIPS stream file into a new output file.
    ///
    /// The source is never modified. The destination must not already exist
    /// and is published only after the source authenticates and the new
    /// ciphertext is complete.
    pub fn migrate_file(
        &self,
        source: impl AsRef<Path>,
        target: impl AsRef<Path>,
        to_mode: Mode,
        chunk_size: Option<usize>,
    ) -> Result<PathBuf> {
        if !matches!(to_mode, Mode::Classic | Mode::Fips) {
            return Err(Ac3Error::InvalidArgument(format!(
                "Mode '{to_mode}' is text-only; file migration supports 'classic' and 'fips'."
            )));
        }

        let src = source.as_ref();
        if !src.is_file() {
            return Err(Ac3Error::InvalidArgument(format!(
                "Input file not found: {}",
                src.display()
            )));
        }
        let dst = target.as_ref();
        if dst.exists() {
            return Err(Ac3Error::InvalidArgument(format!(
                "Refusing to overwrite migration output: {}",
                dst.display()
            )));
        }
        if let Some(parent) = dst.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let plaintext =
            TemporaryFile::new(self.decrypt_file_to_temp(src, is_fips_stream_file(src)?)?);
        let staging_dir = temp_dir_for(dst);
        let staged_ciphertext = TemporaryFile::new(unique_temp_path(&staging_dir, ".ac3mig-"));
        let chunk = chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE);
        self.encrypt_file(
            plaintext.path(),
            Some(staged_ciphertext.path()),
            to_mode,
            Some(chunk),
        )?;
        plaintext.remove()?;

        fs::hard_link(staged_ciphertext.path(), dst)?;
        Ok(dst.to_path_buf())
    }

    fn decrypt_file_to(&self, src: &Path, dst: &Path, fips_mode: bool) -> Result<()> {
        let this = self;
        Self::atomic_write(dst, move |tmp| {
            if fips_mode {
                this.fips.decrypt_file(src, tmp).map(|_| ())
            } else {
                this.classic.decrypt_file(src, tmp).map(|_| ())
            }
        })?;
        Ok(())
    }

    fn decrypt_file_to_temp(&self, src: &Path, fips_mode: bool) -> Result<PathBuf> {
        let dir = temp_dir_for(src);
        let tmp = unique_temp_path(&dir, ".ac3tmp-");
        let result = (|| -> Result<()> {
            if fips_mode {
                self.fips.decrypt_file(src, &tmp)?;
            } else {
                self.classic.decrypt_file(src, &tmp)?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => Ok(tmp),
            Err(err) => {
                let _ = fs::remove_file(&tmp);
                Err(err)
            }
        }
    }

    fn atomic_write<F>(dst: &Path, writer: F) -> Result<u64>
    where
        F: FnOnce(&Path) -> Result<()>,
    {
        if let Some(parent) = dst.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let dir = temp_dir_for(dst);
        let tmp = unique_temp_path(&dir, ".ac3stg-");
        let result = (|| -> Result<u64> {
            writer(&tmp)?;
            let size = fs::metadata(&tmp)?.len();
            replace_path(&tmp, dst)?;
            Ok(size)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }
}

fn temp_dir_for(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn is_fips_stream_file(path: &Path) -> Result<bool> {
    use std::io::Read;

    let mut probe = [0u8; 6];
    let mut file = fs::File::open(path)?;
    let mut filled = 0usize;
    while filled < probe.len() {
        match file.read(&mut probe[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(&probe == b"AC3F1\x01")
}

struct TemporaryFile {
    path: PathBuf,
    remove_on_drop: bool,
}

impl TemporaryFile {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            remove_on_drop: true,
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn remove(mut self) -> Result<()> {
        fs::remove_file(&self.path)?;
        self.remove_on_drop = false;
        Ok(())
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        if self.remove_on_drop {
            if let Err(error) = fs::remove_file(&self.path) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    log::warn!(
                        "Could not remove temporary migration file {}: {error}",
                        self.path.display()
                    );
                }
            }
        }
    }
}

fn unique_temp_path(dir: &Path, prefix: &str) -> PathBuf {
    loop {
        let candidate = dir.join(format!("{prefix}{}", hex::encode(random_bytes(8))));
        if !candidate.exists() {
            return candidate;
        }
    }
}

fn replace_path(src: &Path, dst: &Path) -> Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(err) => {
            // Windows `rename` refuses to replace an existing target.  Remove
            // first, then retry.  POSIX never reaches this branch because
            // `rename` already replaces atomically.
            if dst.exists() {
                fs::remove_file(dst)?;
                fs::rename(src, dst)?;
                Ok(())
            } else {
                Err(err.into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_modes_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let c = CMainController::new(dir.path().join(".env")).unwrap();
        for mode in [Mode::Classic, Mode::Siv, Mode::Fips, Mode::Session] {
            let token = c.encrypt("facade", mode).unwrap();
            assert_eq!(c.decrypt(&token).unwrap(), "facade", "mode={mode}");
        }
    }

    #[test]
    fn file_roundtrip_and_no_clobber() {
        let dir = tempfile::tempdir().unwrap();
        let c = CMainController::new(dir.path().join(".env")).unwrap();
        let src = dir.path().join("input.bin");
        let data: Vec<u8> = (0..5000).map(|i| (i * 13) as u8).collect();
        fs::write(&src, &data).unwrap();

        for mode in [Mode::Classic, Mode::Fips] {
            let enc = c.encrypt_file(&src, None::<&Path>, mode, Some(64)).unwrap();
            assert!(enc.exists());
            let out = dir.path().join(format!("out-{}", mode.as_str()));
            let dec = c.decrypt_file(&enc, Some(&out)).unwrap();
            assert_eq!(fs::read(dec).unwrap(), data, "mode={mode}");
            fs::remove_file(&enc).unwrap();
        }
    }
}
