//! Master-key management, rotation archive, key IDs, and the static X25519
//! keypair.
//!
//! The `.env` layout is unchanged from the Python reference:
//!
//! ```text
//! AC3_MASTER_KEY=<64 hex chars>
//! AC3_MASTER_KEY_V1=<64 hex chars>     # retired keys, rotation archive
//! AC3_X25519_SK=<64 hex chars>
//! ```

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::{Ac3Error, Result};
use crate::util::{hmac_sha256, random_array};

/// Environment variable holding the active master key.
pub const MASTER_KEY_ENV: &str = "AC3_MASTER_KEY";
/// Prefix for archived (retired) master keys.
pub const ARCHIVE_PREFIX: &str = "AC3_MASTER_KEY_V";
/// Environment variable holding the static X25519 private key.
pub const X25519_SK_ENV: &str = "AC3_X25519_SK";
/// Master key size in bytes.
pub const MASTER_KEY_BYTES: usize = 32;

const KEY_ID_BYTES: usize = 4;

/// Default `.env` path.
///
/// The Python reference resolves this relative to the package root.  A Rust
/// binary cannot reliably know the package root at runtime, so the default is
/// `AC3_ENV_PATH` when set, otherwise `.env` in the current working
/// directory.  This is the one intentional path-resolution change.
pub fn default_env_path() -> PathBuf {
    std::env::var_os("AC3_ENV_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(".env"))
}

/// Deterministic 4-byte identifier for a master key.
///
/// `HMAC-SHA256(master_key, "ac3x/v4/key-id")[:4]`.  Envelopes carry this ID
/// so decryption can locate the right key in the archive after rotation.
pub fn key_id(master_key: &[u8]) -> [u8; KEY_ID_BYTES] {
    let digest = hmac_sha256(master_key, b"ac3x/v4/key-id");
    let mut id = [0u8; KEY_ID_BYTES];
    id.copy_from_slice(&digest[..KEY_ID_BYTES]);
    id
}

/// Summary returned by [`KeyManager::rotate`].
#[derive(Debug, Clone)]
pub struct RotateSummary {
    /// The archive variable that now holds the retired key.
    pub archived_as: String,
    /// The retired key's ID.
    pub old_key_id: [u8; KEY_ID_BYTES],
    /// The fresh active key's ID.
    pub new_key_id: [u8; KEY_ID_BYTES],
}

/// Loads the master key from the environment/`.env`, creating it on first use.
pub struct KeyManager {
    env_path: PathBuf,
    master_key: Mutex<Zeroizing<[u8; MASTER_KEY_BYTES]>>,
    raw_source: bool,
}

impl KeyManager {
    /// Open (or create) the key store at `env_path`.
    pub fn new(env_path: impl Into<PathBuf>) -> Result<Self> {
        let env_path = env_path.into();
        let master = load_or_create(&env_path)?;
        Ok(Self {
            env_path,
            master_key: Mutex::new(master),
            raw_source: false,
        })
    }

    /// Open the default key store.
    pub fn new_default() -> Result<Self> {
        Self::new(default_env_path())
    }

    /// Build a manager from a raw 32-byte master key (no archive).
    pub fn from_raw_master(master: [u8; MASTER_KEY_BYTES]) -> Self {
        Self {
            env_path: PathBuf::new(),
            master_key: Mutex::new(Zeroizing::new(master)),
            raw_source: true,
        }
    }

    /// Build a manager from a raw hex master key (no archive).
    pub fn from_raw_hex(hex_key: &str) -> Result<Self> {
        let master = validate_master_key(hex_key)?;
        Ok(Self::from_raw_master(*master))
    }

    /// The active master key.
    pub fn master_key(&self) -> Zeroizing<[u8; MASTER_KEY_BYTES]> {
        self.master_key
            .lock()
            .expect("master key mutex poisoned")
            .clone()
    }

    /// The `.env` path backing this manager.
    pub fn env_path(&self) -> &Path {
        &self.env_path
    }

    /// True when this manager can resolve archived keys (env-backed).
    pub fn manages_archive(&self) -> bool {
        !self.raw_source
    }

    /// Active key + every archived key, keyed by their 4-byte IDs.
    pub fn all_keys(&self) -> HashMap<[u8; KEY_ID_BYTES], Zeroizing<[u8; MASTER_KEY_BYTES]>> {
        let active = self.master_key();
        let mut keys = HashMap::new();
        keys.insert(key_id(&active[..]), active.clone());
        if self.manages_archive() {
            for (name, value) in read_env_values(&self.env_path) {
                if name.starts_with(ARCHIVE_PREFIX) {
                    if let Ok(archived) = validate_master_key(value.as_str()) {
                        keys.entry(key_id(&archived[..]))
                            .or_insert_with(|| archived.clone());
                    }
                }
            }
        }
        keys
    }

    /// Resolve a 4-byte envelope key ID to key bytes, or `None`.
    pub fn lookup_by_key_id(&self, wanted: &[u8]) -> Option<Zeroizing<[u8; MASTER_KEY_BYTES]>> {
        if wanted.len() != KEY_ID_BYTES {
            return None;
        }
        let mut id = [0u8; KEY_ID_BYTES];
        id.copy_from_slice(wanted);
        self.all_keys().get(&id).cloned()
    }

    /// Retire the active key into the archive and generate a fresh one.
    ///
    /// The old key is kept under `AC3_MASTER_KEY_V{n}` so every ciphertext
    /// encrypted under it stays decryptable.  Requires an env-backed manager.
    pub fn rotate(&self) -> Result<RotateSummary> {
        if self.raw_source {
            return Err(Ac3Error::InvalidKey(
                "rotate() requires an env-backed KeyManager; this instance was constructed from a raw key."
                    .into(),
            ));
        }
        let old_key = self.master_key();
        let old_id = key_id(&old_key[..]);
        let existing = read_env_values(&self.env_path);
        let mut versions: Vec<u32> = existing
            .iter()
            .filter_map(|(name, _)| name.strip_prefix(ARCHIVE_PREFIX))
            .filter_map(|suffix| suffix.parse::<u32>().ok())
            .collect();
        versions.sort_unstable();
        let next_version = versions.last().copied().unwrap_or(0) + 1;
        let archive_name = format!("{ARCHIVE_PREFIX}{next_version}");
        let old_key_hex = Zeroizing::new(hex::encode(old_key.as_slice()));
        write_env_value(&self.env_path, &archive_name, &old_key_hex)?;
        let new_key = Zeroizing::new(random_array::<MASTER_KEY_BYTES>());
        let new_key_hex = Zeroizing::new(hex::encode(new_key.as_slice()));
        write_env_value(&self.env_path, MASTER_KEY_ENV, &new_key_hex)?;
        *self.master_key.lock().expect("master key mutex poisoned") = new_key.clone();

        Ok(RotateSummary {
            archived_as: archive_name,
            old_key_id: old_id,
            new_key_id: key_id(&new_key[..]),
        })
    }

    /// The static X25519 private key, provisioned on first use.
    pub fn x25519_private_key(&self) -> Result<Zeroizing<[u8; 32]>> {
        if self.raw_source {
            return Err(Ac3Error::InvalidKey(
                "session mode requires an env-backed KeyManager to provision the static X25519 keypair."
                    .into(),
            ));
        }
        if let Some(stored) = read_env_value(&self.env_path, X25519_SK_ENV) {
            return validate_master_key(&stored);
        }
        let generated = Zeroizing::new(random_array::<32>());
        let secret = StaticSecret::from(*generated);
        let raw = Zeroizing::new(secret.to_bytes());
        let raw_hex = Zeroizing::new(hex::encode(raw.as_slice()));
        write_env_value(&self.env_path, X25519_SK_ENV, &raw_hex)?;
        Ok(raw)
    }

    /// The public key matching this deployment's static X25519 key.
    pub fn x25519_public_key(&self) -> Result<[u8; 32]> {
        let sk = StaticSecret::from(*self.x25519_private_key()?);
        Ok(PublicKey::from(&sk).to_bytes())
    }
}

/// Validate a 32-byte hex key (master or X25519 secret).
fn validate_master_key(key_hex: &str) -> Result<Zeroizing<[u8; MASTER_KEY_BYTES]>> {
    let raw = Zeroizing::new(hex::decode(key_hex.trim()).map_err(|_| {
        Ac3Error::InvalidKey(format!("{MASTER_KEY_ENV} is not valid hexadecimal."))
    })?);
    if raw.len() != MASTER_KEY_BYTES {
        return Err(Ac3Error::InvalidKey(format!(
            "{MASTER_KEY_ENV} must be {MASTER_KEY_BYTES} bytes ({} hex chars), got {} bytes.",
            MASTER_KEY_BYTES * 2,
            raw.len()
        )));
    }
    let mut key = [0u8; MASTER_KEY_BYTES];
    key.copy_from_slice(&raw);
    Ok(Zeroizing::new(key))
}

/// All `KEY=VALUE` pairs in the `.env`, preserving order.
fn read_env_values(env_path: &Path) -> Vec<(String, Zeroizing<String>)> {
    let Ok(text) = fs::read_to_string(env_path) else {
        return Vec::new();
    };
    let text = Zeroizing::new(text);
    let mut values = Vec::new();
    for line in text.lines() {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        if let Some((name, value)) = stripped.split_once('=') {
            values.push((
                name.trim().to_string(),
                Zeroizing::new(value.trim().to_string()),
            ));
        }
    }
    values
}

fn read_env_value(env_path: &Path, key: &str) -> Option<Zeroizing<String>> {
    read_env_values(env_path)
        .into_iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

/// Replace a file, tolerating Windows' refusal to rename over an existing file.
fn replace_file(tmp: &Path, target: &Path) -> std::io::Result<()> {
    match fs::rename(tmp, target) {
        Ok(()) => Ok(()),
        Err(err) if cfg!(windows) && target.exists() => {
            // Windows `rename` does not replace.  Best effort: remove first.
            // (The Python reference's `os.replace` is atomic on POSIX and
            // uses MoveFileEx on Windows; this fallback is documented.)
            let _ = err;
            fs::remove_file(target)?;
            fs::rename(tmp, target)
        }
        Err(err) => Err(err),
    }
}

/// Write one key, preserving unrelated `.env` entries.
fn write_env_value(env_path: &Path, key: &str, value: &str) -> Result<()> {
    if let Some(parent) = env_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let text = fs::read_to_string(env_path).ok().map(Zeroizing::new);
    let mut lines = Zeroizing::new(if let Some(text) = text {
        text.lines()
            .filter(|line| !line.trim().starts_with(&format!("{key}=")))
            .map(str::to_string)
            .collect()
    } else {
        Vec::new()
    });
    lines.push(format!("{key}={value}"));
    let contents = Zeroizing::new(format!("{}\n", lines.join("\n")));
    let tmp_path = env_path.with_file_name(format!(
        "{}.tmp",
        env_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("env")
    ));
    {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }
    replace_file(&tmp_path, env_path)?;
    Ok(())
}

fn load_or_create(env_path: &Path) -> Result<Zeroizing<[u8; MASTER_KEY_BYTES]>> {
    // 1) Process environment wins (12-factor style).  Deliberately not written
    //    back to the process environment.
    if let Ok(from_env) = std::env::var(MASTER_KEY_ENV) {
        if !from_env.trim().is_empty() {
            let from_env = Zeroizing::new(from_env);
            return validate_master_key(from_env.trim());
        }
    }
    // 2) Persisted key from .env.
    if let Some(stored) = read_env_value(env_path, MASTER_KEY_ENV) {
        if !stored.is_empty() {
            return validate_master_key(&stored);
        }
    }
    // 3) First run: generate once and persist. Never regenerated afterwards.
    let key = Zeroizing::new(random_array::<MASTER_KEY_BYTES>());
    let key_hex = Zeroizing::new(hex::encode(key.as_slice()));
    write_env_value(env_path, MASTER_KEY_ENV, &key_hex)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_id_is_deterministic() {
        let key = [7u8; 32];
        assert_eq!(key_id(&key), key_id(&key));
        assert_ne!(key_id(&key), key_id(&[8u8; 32]));
    }

    #[test]
    fn rotation_preserves_archive() {
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join(".env");
        let km = KeyManager::new(&env).unwrap();
        let old = km.master_key();
        let old_id = key_id(&old[..]);
        let summary = km.rotate().unwrap();
        assert_eq!(summary.archived_as, "AC3_MASTER_KEY_V1");
        assert_eq!(summary.old_key_id, old_id);
        assert_ne!(km.master_key(), old);
        assert_eq!(km.lookup_by_key_id(&old_id), Some(old));
    }
}
