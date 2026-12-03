#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(token) = std::str::from_utf8(data) {
        let _ = ac3::PassphraseCipher::decrypt(b"fuzz passphrase", token);
    }
});
