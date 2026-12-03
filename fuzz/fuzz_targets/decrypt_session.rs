#![no_main]
use libfuzzer_sys::fuzz_target;

use std::sync::{Arc, OnceLock};

static SESSION: OnceLock<(tempfile::TempDir, ac3::SessionCipher)> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    if let Ok(token) = std::str::from_utf8(data) {
        let (_, session) = SESSION.get_or_init(|| {
            let directory = tempfile::tempdir().expect("create isolated fuzz key directory");
            let keys = Arc::new(
                ac3::KeyManager::new(directory.path().join(".env"))
                    .expect("create isolated fuzz key store"),
            );
            let session = ac3::SessionCipher::from_key_manager(keys)
                .expect("create session cipher");
            (directory, session)
        });
        let _ = session.decrypt(token);
    }
});
