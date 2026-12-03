#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(token) = std::str::from_utf8(data) {
        let controller = ac3::CMainController::from_raw_master([0x42; 32]);
        let _ = controller.decrypt(token);
    }
});
