#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let cipher = ac3::Ac3Cipher::from_master([0x42; 32]);
    let _ = cipher.decrypt_bytes(data);
});
