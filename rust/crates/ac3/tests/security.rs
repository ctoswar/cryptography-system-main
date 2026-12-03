//! Adversarial integration tests mirroring the Python security suite.
//!
//! Every test uses only the public crate API.  The goal is parity of
//! *behaviour under attack*: tampering, truncation, reordering, splicing,
//! downgrade, wrong keys, unknown key versions, non-canonical encodings,
//! and the durability guarantees of file operations.

use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use ac3::{
    Ac3Cipher, CMainController, FipsCipher, KeyManager, Mode, SessionCipher, SivCipher,
    MAX_CHUNK_SIZE,
};

const CLASSIC_HEADER: usize = 30;
const FIPS_HEADER: usize = 38;

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/// Serializes tests that mutate the process environment.
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn env_guard() -> MutexGuard<'static, ()> {
    let guard = ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    std::env::remove_var("AC3_MASTER_KEY");
    guard
}

fn master() -> [u8; 32] {
    let mut key = [0u8; 32];
    key.copy_from_slice(
        &hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").unwrap(),
    );
    key
}

fn other_master() -> [u8; 32] {
    [0xa5; 32]
}

fn b64d(value: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(value).expect("valid base64url")
}

fn b64e(value: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(value)
}

fn fields(token: &str) -> Vec<String> {
    token.split('.').map(str::to_string).collect()
}

/// Change one character in the middle of a base64url field.
fn mutate_b64(value: &str) -> String {
    let mut chars: Vec<char> = value.chars().collect();
    assert!(!chars.is_empty());
    let index = chars.len() / 2;
    chars[index] = match chars[index] {
        'A' => 'B',
        'B' => 'C',
        _ => 'A',
    };
    chars.into_iter().collect()
}

/// `(offset, total_len)` for each `flag || u32_len || payload` frame.
fn frame_spans(blob: &[u8], header: usize) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut pos = header;
    while pos + 5 <= blob.len() {
        let flag = blob[pos];
        let len = u32::from_be_bytes(blob[pos + 1..pos + 5].try_into().unwrap()) as usize;
        let total = 5 + len;
        if pos + total > blob.len() {
            break;
        }
        spans.push((pos, total));
        pos += total;
        if flag == 1 {
            break;
        }
    }
    spans
}

fn assert_every_bitflip_rejected<F>(blob: &[u8], decrypt: F)
where
    F: Fn(&[u8]) -> bool,
{
    for index in 0..blob.len() {
        let mut tampered = blob.to_vec();
        tampered[index] ^= 0x01;
        assert!(
            !decrypt(&tampered),
            "single-bit flip at offset {index} was accepted"
        );
    }
}

fn assert_reorder_and_truncation_rejected<F>(blob: &[u8], header: usize, decrypt: F)
where
    F: Fn(&[u8]) -> bool,
{
    let frames = frame_spans(blob, header);
    assert!(frames.len() >= 2, "need at least two frames");

    // Swap the first two frames.
    let (s0, l0) = frames[0];
    let (s1, l1) = frames[1];
    let mut reordered = blob[..header].to_vec();
    reordered.extend_from_slice(&blob[s1..s1 + l1]);
    reordered.extend_from_slice(&blob[s0..s0 + l0]);
    reordered.extend_from_slice(&blob[s1 + l1..]);
    assert!(!decrypt(&reordered), "reordered frames were accepted");

    // Drop the final flag so the stream looks truncated.
    let (last, _) = *frames.last().unwrap();
    let mut no_final = blob.to_vec();
    no_final[last] = 0;
    assert!(!decrypt(&no_final), "missing final flag was accepted");

    // Claim a non-final frame is short.
    let (first, _) = frames[0];
    let mut short = blob.to_vec();
    short[first + 1..first + 5].copy_from_slice(&10u32.to_be_bytes());
    assert!(!decrypt(&short), "short non-final frame was accepted");

    // Truncate the trailer.
    let mut truncated = blob.to_vec();
    truncated.pop();
    assert!(!decrypt(&truncated), "truncated stream was accepted");

    // Append trailing bytes.
    let mut trailing = blob.to_vec();
    trailing.push(0);
    assert!(!decrypt(&trailing), "trailing data was accepted");
}

fn assert_splice_rejected<F>(a: &[u8], b: &[u8], header: usize, decrypt: F)
where
    F: Fn(&[u8]) -> bool,
{
    let fa = frame_spans(a, header);
    let fb = frame_spans(b, header);
    let (as_, al) = fa[0];
    let (bs, bl) = fb[0];
    let mut spliced = a[..header].to_vec();
    spliced.extend_from_slice(&b[bs..bs + bl]);
    spliced.extend_from_slice(&a[as_ + al..]);
    assert!(
        !decrypt(&spliced),
        "frame spliced from another stream was accepted"
    );
}

// ---------------------------------------------------------------------------
// classic text
// ---------------------------------------------------------------------------

#[test]
fn classic_text_roundtrip_is_unique_and_tamper_evident() {
    let cipher = Ac3Cipher::from_master(master());
    let token = cipher.encrypt("attack at dawn").unwrap();
    assert_eq!(cipher.decrypt(&token).unwrap(), "attack at dawn");
    assert_ne!(cipher.encrypt("attack at dawn").unwrap(), token);

    let parts = fields(&token);
    assert_eq!(parts.len(), 5);
    assert_eq!(parts[0], "AC3X");

    for index in 1..=3 {
        let mut tampered = parts.clone();
        tampered[index] = mutate_b64(&tampered[index]);
        assert!(
            cipher.decrypt(&tampered.join(".")).is_err(),
            "tampered field {index} was accepted"
        );
    }

    // Unknown key ID.
    let mut replaced = parts.clone();
    replaced[4] = b64e(&[0xde, 0xad, 0xbe, 0xef]);
    assert!(cipher.decrypt(&replaced.join(".")).is_err());

    // Wrong key.
    let wrong = Ac3Cipher::from_master(other_master());
    assert!(wrong.decrypt(&token).is_err());
}

#[test]
fn text_decrypt_errors_are_uniform_across_ciphertext_regions() {
    let classic = Ac3Cipher::from_master(master());
    let classic_token = classic.encrypt("same public error").unwrap();
    let classic_parts = fields(&classic_token);
    for index in 1..=3 {
        let mut tampered = classic_parts.clone();
        tampered[index] = mutate_b64(&tampered[index]);
        let error = classic.decrypt(&tampered.join(".")).unwrap_err();
        assert_eq!(error.to_string(), "Decryption failed.");
    }

    let fips = FipsCipher::from_master(master());
    let fips_token = fips.encrypt("same public error").unwrap();
    let fips_parts = fields(&fips_token);
    for index in 1..=2 {
        let mut tampered = fips_parts.clone();
        tampered[index] = mutate_b64(&tampered[index]);
        let error = fips.decrypt(&tampered.join(".")).unwrap_err();
        assert_eq!(error.to_string(), "Decryption failed.");
    }
}

#[test]
fn stream_decrypt_errors_are_uniform_across_header_body_and_tag() {
    let classic = Ac3Cipher::from_master(master());
    let classic_blob = classic.encrypt_bytes(b"uniform stream failure", 8).unwrap();
    for index in [10usize, CLASSIC_HEADER, classic_blob.len() - 1] {
        let mut tampered = classic_blob.clone();
        tampered[index] ^= 0x01;
        let error = classic.decrypt_bytes(&tampered).unwrap_err();
        assert_eq!(error.to_string(), "Decryption failed.");
    }

    let fips = FipsCipher::from_master(master());
    let fips_blob = fips.encrypt_bytes(b"uniform stream failure", 8).unwrap();
    for index in [26usize, FIPS_HEADER, fips_blob.len() - 1] {
        let mut tampered = fips_blob.clone();
        tampered[index] ^= 0x01;
        let error = fips.decrypt_bytes(&tampered).unwrap_err();
        assert_eq!(error.to_string(), "Decryption failed.");
    }
}

#[test]
fn secret_debug_representations_are_redacted() {
    let key = master();
    let key_hex = hex::encode(key);
    let classic = Ac3Cipher::from_master(key);
    let fips = FipsCipher::from_master(key);
    let siv = SivCipher::from_master(key);
    let schedule = ac3::core::KeySchedule::new(&key, &[0u8; 16], b"text").unwrap();

    for debug in [
        format!("{classic:?}"),
        format!("{fips:?}"),
        format!("{siv:?}"),
        format!("{schedule:?}"),
    ] {
        assert!(!debug.contains(&key_hex));
        assert!(debug.contains("[REDACTED]"));
    }
}

#[test]
fn classic_text_rejects_non_canonical_base64() {
    let cipher = Ac3Cipher::from_master(master());
    let token = cipher.encrypt("strict").unwrap();
    let parts = fields(&token);

    for suffix in ["+", "/", "="] {
        let mut bad = parts.clone();
        bad[2].push_str(suffix);
        assert!(cipher.decrypt(&bad.join(".")).is_err(), "accepted {suffix}");
    }

    // "AB" and "AA" both decode to b"\x00" with different padding bits;
    // only the canonical "AA" is accepted.
    let mut non_canonical = parts.clone();
    non_canonical[2] = "AB".to_string();
    assert!(cipher.decrypt(&non_canonical.join(".")).is_err());

    // Legacy/garbage shapes.
    for bad in [
        "AC3X",
        "AC3X.deadbeef",
        "AC3X.AAAA.AAAA.AAAA",
        "AC3X3.AAAA.AAAA.AAAA.AAAA",
        "not-an-envelope",
    ] {
        assert!(cipher.decrypt(bad).is_err(), "accepted {bad}");
    }
}

#[test]
fn classic_decrypt_rejects_non_utf8_plaintext() {
    let cipher = Ac3Cipher::from_master(master());
    let token = cipher
        .seal_deterministic(&[0xff, 0xfe, 0xfd], &[0u8; 16])
        .unwrap();
    assert!(cipher.decrypt(&token).is_err());
}

// ---------------------------------------------------------------------------
// classic stream
// ---------------------------------------------------------------------------

#[test]
fn classic_stream_roundtrips_at_chunk_boundaries() {
    let cipher = Ac3Cipher::from_master(master());
    for chunk in [1usize, 2, 15, 16, 17, 1024] {
        for size in [0usize, 1, 15, 16, 17, 33, 1000] {
            let data: Vec<u8> = (0..size).map(|i| (i * 7) as u8).collect();
            let blob = cipher.encrypt_bytes(&data, chunk).unwrap();
            assert_eq!(
                cipher.decrypt_bytes(&blob).unwrap(),
                data,
                "chunk={chunk} size={size}"
            );
        }
    }
}

#[test]
fn classic_stream_rejects_every_bitflip_and_shape_attack() {
    let cipher = Ac3Cipher::from_master(master());
    let data = vec![0x5a; 300];
    let blob = cipher.encrypt_bytes(&data, 17).unwrap();
    assert_every_bitflip_rejected(&blob, |candidate| cipher.decrypt_bytes(candidate).is_ok());
    assert_reorder_and_truncation_rejected(&blob, CLASSIC_HEADER, |candidate| {
        cipher.decrypt_bytes(candidate).is_ok()
    });

    let other = cipher.encrypt_bytes(&vec![0x33; 300], 17).unwrap();
    assert_splice_rejected(&blob, &other, CLASSIC_HEADER, |candidate| {
        cipher.decrypt_bytes(candidate).is_ok()
    });
}

#[test]
fn classic_stream_rejects_header_attacks() {
    let cipher = Ac3Cipher::from_master(master());
    let blob = cipher.encrypt_bytes(b"header attacks", 16).unwrap();

    // Downgrade AC3X4 -> AC3X3 and strip the key ID consistently.
    let mut downgraded = blob.clone();
    downgraded[3] = b'3';
    let mut legacy_attempt = downgraded[..6].to_vec();
    legacy_attempt.extend_from_slice(&downgraded[10..]);
    assert!(cipher.decrypt_bytes(&legacy_attempt).is_err());

    // Declared chunk size outside the allowed range.
    let mut oversized = blob.clone();
    oversized[26..30].copy_from_slice(&((MAX_CHUNK_SIZE as u32) + 1).to_be_bytes());
    assert!(cipher.decrypt_bytes(&oversized).is_err());

    // Garbage magic.
    assert!(cipher.decrypt_bytes(b"NOTAC3").is_err());

    // Encoding bounds.
    assert!(cipher.encrypt_bytes(b"data", 0).is_err());
    assert!(cipher.encrypt_bytes(b"data", MAX_CHUNK_SIZE + 1).is_err());
}

#[test]
fn classic_stream_object_api_reports_written_bytes() {
    let cipher = Ac3Cipher::from_master(master());
    let data = vec![7u8; 1000];
    let mut encrypted = Vec::new();
    let written = cipher
        .encrypt_stream(&mut Cursor::new(&data), &mut encrypted, 128, None)
        .unwrap();
    assert_eq!(written, encrypted.len());

    let mut decrypted = Vec::new();
    let read = cipher
        .decrypt_stream(&mut Cursor::new(&encrypted), &mut decrypted)
        .unwrap();
    assert_eq!(read, data.len());
    assert_eq!(decrypted, data);
}

// ---------------------------------------------------------------------------
// FIPS text
// ---------------------------------------------------------------------------

#[test]
fn fips_text_rejects_tampering_and_commitment_downgrade() {
    let cipher = FipsCipher::from_master(master());
    let token = cipher.encrypt("fips attack").unwrap();
    let parts = fields(&token);
    assert_eq!(parts.len(), 4);
    assert_eq!(parts[0], "AC3F");

    for index in 1..=3 {
        let mut tampered = parts.clone();
        tampered[index] = mutate_b64(&tampered[index]);
        assert!(
            cipher.decrypt(&tampered.join(".")).is_err(),
            "tampered field {index} was accepted"
        );
    }

    // Strip the 16-byte commitment (downgrade to plain AES-GCM).
    let mut stripped = parts.clone();
    let mut output = b64d(&parts[2]);
    output.truncate(output.len() - 16);
    stripped[2] = b64e(&output);
    assert!(cipher.decrypt(&stripped.join(".")).is_err());

    // Flip one commitment bit (last byte of the output field).
    let mut commit_tampered = parts.clone();
    let mut output = b64d(&parts[2]);
    let last = output.len() - 1;
    output[last] ^= 0x01;
    commit_tampered[2] = b64e(&output);
    assert!(cipher.decrypt(&commit_tampered.join(".")).is_err());

    // Wrong key and unknown key ID.
    assert!(FipsCipher::from_master(other_master())
        .decrypt(&token)
        .is_err());
    let mut replaced = parts.clone();
    replaced[3] = b64e(&[0xde, 0xad, 0xbe, 0xef]);
    assert!(cipher.decrypt(&replaced.join(".")).is_err());
}

// ---------------------------------------------------------------------------
// FIPS stream
// ---------------------------------------------------------------------------

#[test]
fn fips_stream_roundtrips_at_chunk_boundaries() {
    let cipher = FipsCipher::from_master(master());
    for chunk in [1usize, 2, 15, 16, 17, 1024] {
        for size in [0usize, 1, 15, 16, 17, 33, 1000] {
            let data: Vec<u8> = (0..size).map(|i| (i * 11) as u8).collect();
            let blob = cipher.encrypt_bytes(&data, chunk).unwrap();
            assert_eq!(
                cipher.decrypt_bytes(&blob).unwrap(),
                data,
                "chunk={chunk} size={size}"
            );
        }
    }
}

#[test]
fn fips_stream_rejects_every_bitflip_and_shape_attack() {
    let cipher = FipsCipher::from_master(master());
    let data = vec![0x6b; 300];
    let blob = cipher.encrypt_bytes(&data, 17).unwrap();
    assert_every_bitflip_rejected(&blob, |candidate| cipher.decrypt_bytes(candidate).is_ok());
    assert_reorder_and_truncation_rejected(&blob, FIPS_HEADER, |candidate| {
        cipher.decrypt_bytes(candidate).is_ok()
    });

    let other = cipher.encrypt_bytes(&vec![0x22; 300], 17).unwrap();
    assert_splice_rejected(&blob, &other, FIPS_HEADER, |candidate| {
        cipher.decrypt_bytes(candidate).is_ok()
    });
}

#[test]
fn fips_stream_rejects_header_attacks_and_bounds() {
    let cipher = FipsCipher::from_master(master());
    let blob = cipher.encrypt_bytes(b"header attacks", 16).unwrap();

    // Magic version bump.
    let mut magic = blob.clone();
    magic[5] = b'2';
    assert!(cipher.decrypt_bytes(&magic).is_err());

    // Declared chunk size outside the allowed range (offset 34..38).
    let mut oversized = blob.clone();
    oversized[34..38].copy_from_slice(&((MAX_CHUNK_SIZE as u32) + 1).to_be_bytes());
    assert!(cipher.decrypt_bytes(&oversized).is_err());

    // Garbage magic.
    assert!(cipher.decrypt_bytes(b"NOTAC3").is_err());

    // Encoding bounds.
    assert!(cipher.encrypt_bytes(b"data", 0).is_err());
    assert!(cipher.encrypt_bytes(b"data", MAX_CHUNK_SIZE + 1).is_err());
}

// ---------------------------------------------------------------------------
// SIV
// ---------------------------------------------------------------------------

#[test]
fn siv_rejects_tampering_truncation_and_wrong_key() {
    let cipher = SivCipher::from_master(master());
    let token = cipher.encrypt("siv attack").unwrap();
    let parts = fields(&token);
    assert_eq!(parts.len(), 4);
    assert_eq!(parts[0], "AC3S");

    for index in 1..=3 {
        let mut tampered = parts.clone();
        tampered[index] = mutate_b64(&tampered[index]);
        assert!(
            cipher.decrypt(&tampered.join(".")).is_err(),
            "tampered field {index} was accepted"
        );
    }

    // Output shorter than the synthetic IV.
    let mut truncated = parts.clone();
    let mut output = b64d(&parts[2]);
    output.truncate(8);
    truncated[2] = b64e(&output);
    assert!(cipher.decrypt(&truncated.join(".")).is_err());

    assert!(SivCipher::from_master(other_master())
        .decrypt(&token)
        .is_err());
}

// ---------------------------------------------------------------------------
// session
// ---------------------------------------------------------------------------

#[test]
fn session_rejects_forgery_and_wrong_recipient() {
    let _guard = env_guard();
    let dir = tempfile::tempdir().unwrap();
    let keys = Arc::new(KeyManager::new(dir.path().join(".env")).unwrap());
    let cipher = SessionCipher::from_key_manager(keys.clone()).unwrap();
    let recipient = keys.x25519_public_key().unwrap();

    let token = cipher.encrypt("session attack", &recipient).unwrap();
    let parts = fields(&token);
    assert_eq!(parts.len(), 6);
    assert_eq!(parts[0], "AC3E");
    assert_eq!(cipher.decrypt(&token).unwrap(), "session attack");

    for index in 1..=4 {
        let mut tampered = parts.clone();
        tampered[index] = mutate_b64(&tampered[index]);
        assert!(
            cipher.decrypt(&tampered.join(".")).is_err(),
            "tampered session field {index} was accepted"
        );
    }

    // Unknown key ID.
    let mut replaced = parts.clone();
    replaced[5] = b64e(&[0xde, 0xad, 0xbe, 0xef]);
    assert!(cipher.decrypt(&replaced.join(".")).is_err());

    // Encrypting to a recipient that cannot unwrap must fail on decrypt.
    let token = cipher.encrypt("to someone else", &[9u8; 32]).unwrap();
    assert!(cipher.decrypt(&token).is_err());

    // A different deployment cannot open the envelope.
    let other_dir = tempfile::tempdir().unwrap();
    let other_keys = Arc::new(KeyManager::new(other_dir.path().join(".env")).unwrap());
    let other = SessionCipher::from_key_manager(other_keys).unwrap();
    let token = cipher.encrypt("cross-key", &recipient).unwrap();
    assert!(other.decrypt(&token).is_err());
}

#[test]
fn session_requires_an_env_backed_key_manager() {
    let raw = Arc::new(KeyManager::from_raw_master(master()));
    assert!(SessionCipher::new(master(), raw).is_err());

    let controller = CMainController::from_raw_master(master());
    assert!(controller.encrypt("x", Mode::Session).is_err());
    assert!(controller.recipient_public_key().is_err());
}

// ---------------------------------------------------------------------------
// rotation
// ---------------------------------------------------------------------------

#[test]
fn rotation_keeps_old_ciphertexts_decryptable() {
    let _guard = env_guard();
    let dir = tempfile::tempdir().unwrap();
    let keys = Arc::new(KeyManager::new(dir.path().join(".env")).unwrap());
    let before = CMainController::from_key_manager(keys.clone());

    let classic = before.encrypt("classic rotate", Mode::Classic).unwrap();
    let siv = before.encrypt("siv rotate", Mode::Siv).unwrap();
    let fips = before.encrypt("fips rotate", Mode::Fips).unwrap();
    let session = before.encrypt("session rotate", Mode::Session).unwrap();
    let stream = before
        .encrypt_bytes(b"stream rotate", Mode::Fips, Some(16))
        .unwrap();

    let summary = keys.rotate().unwrap();
    let after = CMainController::from_key_manager(keys.clone());

    assert_eq!(after.decrypt(&classic).unwrap(), "classic rotate");
    assert_eq!(after.decrypt(&siv).unwrap(), "siv rotate");
    assert_eq!(after.decrypt(&fips).unwrap(), "fips rotate");
    assert_eq!(after.decrypt(&session).unwrap(), "session rotate");
    assert_eq!(after.decrypt_bytes(&stream).unwrap(), b"stream rotate");

    // New envelopes use the new active key.
    let fresh = after.encrypt("fresh", Mode::Fips).unwrap();
    let parts = fields(&fresh);
    assert_eq!(b64d(&parts[3]), summary.new_key_id.to_vec());
    assert_ne!(summary.old_key_id, summary.new_key_id);

    // Unknown key versions are rejected with a key/envelope error.
    let mut unknown = parts.clone();
    unknown[3] = b64e(&[0xde, 0xad, 0xbe, 0xef]);
    assert!(after.decrypt(&unknown.join(".")).is_err());
}

#[test]
fn rotate_requires_an_env_backed_manager() {
    let raw = KeyManager::from_raw_master(master());
    assert!(raw.rotate().is_err());
}

// ---------------------------------------------------------------------------
// key management
// ---------------------------------------------------------------------------

#[test]
fn key_manager_persists_preserves_entries_and_validates() {
    let _guard = env_guard();
    let dir = tempfile::tempdir().unwrap();
    let env = dir.path().join(".env");
    fs::write(&env, "UNRELATED=value\n").unwrap();

    let first = KeyManager::new(&env).unwrap();
    let key = first.master_key();
    let text = fs::read_to_string(&env).unwrap();
    assert!(text.contains("UNRELATED=value"));
    assert!(text.contains("AC3_MASTER_KEY="));

    let second = KeyManager::new(&env).unwrap();
    assert_eq!(second.master_key(), key);

    fs::write(&env, "AC3_MASTER_KEY=zz\n").unwrap();
    assert!(KeyManager::new(&env).is_err());

    fs::write(&env, "AC3_MASTER_KEY=0011\n").unwrap();
    assert!(KeyManager::new(&env).is_err());
}

// ---------------------------------------------------------------------------
// controller durability
// ---------------------------------------------------------------------------

#[test]
fn controller_file_roundtrip_and_atomic_failure() {
    let _guard = env_guard();
    let dir = tempfile::tempdir().unwrap();
    let controller = CMainController::new(dir.path().join(".env")).unwrap();

    let source = dir.path().join("input.bin");
    let data: Vec<u8> = (0..5000).map(|i| (i * 31) as u8).collect();
    fs::write(&source, &data).unwrap();

    for mode in [Mode::Classic, Mode::Fips] {
        let encrypted = controller
            .encrypt_file(&source, None::<&Path>, mode, Some(97))
            .unwrap();
        assert_eq!(
            encrypted.file_name().unwrap().to_string_lossy().to_string(),
            "input.bin.ac3"
        );

        // Default decrypt target is the original name; it already holds the
        // same plaintext, so the operation is idempotent.
        let decrypted = controller.decrypt_file(&encrypted, None::<&Path>).unwrap();
        assert_eq!(fs::read(&decrypted).unwrap(), data);

        // A second default encrypt refuses to clobber the satellite file.
        assert!(controller
            .encrypt_file(&source, None::<&Path>, mode, Some(97))
            .is_err());

        fs::remove_file(&encrypted).unwrap();
    }

    // Corrupt ciphertext: an explicit target must not be created, and no
    // staging file may be left behind.
    let encrypted = controller
        .encrypt_file(&source, None::<&Path>, Mode::Fips, Some(97))
        .unwrap();
    let mut blob = fs::read(&encrypted).unwrap();
    let middle = blob.len() / 2;
    blob[middle] ^= 0x01;
    fs::write(&encrypted, &blob).unwrap();

    let target = dir.path().join("should-not-exist.bin");
    assert!(controller.decrypt_file(&encrypted, Some(&target)).is_err());
    assert!(!target.exists());
    let staging: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(".ac3stg-"))
        .collect();
    assert!(staging.is_empty(), "staging files were left behind");
}

#[test]
fn migration_reencrypts_archived_key_to_new_output_and_preserves_source() {
    let _guard = env_guard();
    let dir = tempfile::tempdir().unwrap();
    let env = dir.path().join(".env");
    let original_controller = CMainController::new(&env).unwrap();
    let plaintext = dir.path().join("input.bin");
    let source = dir.path().join("legacy.ac3");
    let output = dir.path().join("migrated.ac3");
    let recovered = dir.path().join("recovered.bin");
    let data: Vec<u8> = (0..4096).map(|i| (i * 13) as u8).collect();
    fs::write(&plaintext, &data).unwrap();
    original_controller
        .encrypt_file(&plaintext, Some(&source), Mode::Classic, Some(97))
        .unwrap();
    let original_ciphertext = fs::read(&source).unwrap();

    original_controller.key_manager().unwrap().rotate().unwrap();
    let rotated_controller = CMainController::new(&env).unwrap();
    rotated_controller
        .migrate_file(&source, &output, Mode::Fips, Some(113))
        .unwrap();

    assert_eq!(fs::read(&source).unwrap(), original_ciphertext);
    assert!(fs::read(&output).unwrap().starts_with(b"AC3F1\x01"));
    rotated_controller
        .decrypt_file(&output, Some(&recovered))
        .unwrap();
    assert_eq!(fs::read(recovered).unwrap(), data);
}

#[test]
fn failed_migration_preserves_source_and_does_not_publish_or_overwrite_output() {
    let _guard = env_guard();
    let dir = tempfile::tempdir().unwrap();
    let controller = CMainController::new(dir.path().join(".env")).unwrap();
    let plaintext = dir.path().join("input.bin");
    let source = dir.path().join("source.ac3");
    let output = dir.path().join("failed.ac3");
    let data = b"migration must not damage the source";
    fs::write(&plaintext, data).unwrap();
    controller
        .encrypt_file(&plaintext, Some(&source), Mode::Classic, Some(32))
        .unwrap();
    let original_ciphertext = fs::read(&source).unwrap();

    assert!(CMainController::from_raw_master([0x24; 32])
        .migrate_file(&source, &output, Mode::Fips, Some(32))
        .is_err());
    assert_eq!(fs::read(&source).unwrap(), original_ciphertext);
    assert!(!output.exists());

    assert!(controller
        .migrate_file(&source, &output, Mode::Fips, Some(0))
        .is_err());
    assert_eq!(fs::read(&source).unwrap(), original_ciphertext);
    assert!(!output.exists());

    fs::write(&output, b"existing output").unwrap();
    assert!(controller
        .migrate_file(&source, &output, Mode::Fips, Some(32))
        .is_err());
    assert_eq!(fs::read(&source).unwrap(), original_ciphertext);
    assert_eq!(fs::read(&output).unwrap(), b"existing output");

    let staging: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with(".ac3tmp-") || name.starts_with(".ac3mig-")
        })
        .collect();
    assert!(
        staging.is_empty(),
        "migration staging files were left behind"
    );
}

#[test]
fn controller_refuses_to_overwrite_a_different_plaintext() {
    let _guard = env_guard();
    let dir = tempfile::tempdir().unwrap();
    let controller = CMainController::new(dir.path().join(".env")).unwrap();

    let source = dir.path().join("payload.bin");
    fs::write(&source, b"original payload").unwrap();
    let encrypted = controller
        .encrypt_file(&source, None::<&Path>, Mode::Fips, Some(32))
        .unwrap();

    fs::write(&source, b"someone changed this file").unwrap();
    assert!(controller.decrypt_file(&encrypted, None::<&Path>).is_err());
    // The local file is untouched.
    assert_eq!(fs::read(&source).unwrap(), b"someone changed this file");
}

#[test]
fn controller_rejects_missing_inputs_and_bad_options() {
    let _guard = env_guard();
    let dir = tempfile::tempdir().unwrap();
    let controller = CMainController::new(dir.path().join(".env")).unwrap();

    let missing = dir.path().join("missing.bin");
    assert!(controller
        .encrypt_file(&missing, None::<&Path>, Mode::Fips, None)
        .is_err());
    assert!(controller.decrypt_file(&missing, None::<&Path>).is_err());

    let source = dir.path().join("input.bin");
    fs::write(&source, b"data").unwrap();
    let target = dir.path().join("out.ac3");

    assert!(controller
        .encrypt_file(&source, Some(&target), Mode::Siv, None)
        .is_err());
    assert!(controller
        .encrypt_file(&source, Some(&target), Mode::Session, None)
        .is_err());
    assert!(controller
        .encrypt_file(&source, Some(&target), Mode::Fips, Some(0))
        .is_err());
    assert!(!target.exists());

    assert!(controller.encrypt_bytes(b"data", Mode::Siv, None).is_err());
    assert!(controller
        .encrypt_bytes(b"data", Mode::Session, None)
        .is_err());
}

#[test]
fn mode_names_roundtrip_and_reject_unknown() {
    for name in ["fips", "classic", "siv", "session"] {
        assert_eq!(Mode::parse(name).unwrap().as_str(), name);
    }
    for bad in ["", "FIPS", "aes", "unknown"] {
        assert!(Mode::parse(bad).is_err(), "accepted {bad:?}");
    }
}
