#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let cipher = ac3::FipsCipher::from_master([0x42; 32]);
    let _ = cipher.decrypt_bytes(data);
});
