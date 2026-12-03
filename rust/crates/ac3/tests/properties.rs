use std::sync::Arc;

use ac3::{Ac3Cipher, FipsCipher, KeyManager, SessionCipher, SivCipher};
use proptest::prelude::*;

fn master() -> [u8; 32] {
    [0x42; 32]
}

fn assert_every_text_byte_fails(token: &str, decrypt: impl Fn(&str) -> bool) {
    for (index, original) in token.bytes().enumerate() {
        let mut tampered = token.as_bytes().to_vec();
        tampered[index] = if original == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).expect("ASCII envelope");
        assert!(!decrypt(&tampered), "accepted altered token byte {index}");
    }
}

fn first_two_frame_reorder(blob: &[u8], header_len: usize) -> Vec<u8> {
    let mut spans = Vec::new();
    let mut pos = header_len;
    loop {
        let flag = blob[pos];
        let payload_len = u32::from_be_bytes(blob[pos + 1..pos + 5].try_into().unwrap()) as usize;
        let frame_len = 5 + payload_len;
        spans.push((pos, frame_len));
        pos += frame_len;
        if flag == 1 {
            break;
        }
    }
    assert!(spans.len() >= 2);

    let (a_start, a_len) = spans[0];
    let (b_start, b_len) = spans[1];
    let mut reordered = blob[..header_len].to_vec();
    reordered.extend_from_slice(&blob[b_start..b_start + b_len]);
    reordered.extend_from_slice(&blob[a_start..a_start + a_len]);
    reordered.extend_from_slice(&blob[b_start + b_len..]);
    reordered
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn arbitrary_binary_streams_roundtrip(data in prop::collection::vec(any::<u8>(), 0..=512), chunk in 1usize..=64) {
        let classic = Ac3Cipher::from_master(master());
        let fips = FipsCipher::from_master(master());
        let classic_blob = classic.encrypt_bytes(&data, chunk).unwrap();
        let fips_blob = fips.encrypt_bytes(&data, chunk).unwrap();

        prop_assert_eq!(classic.decrypt_bytes(&classic_blob).unwrap(), data.clone());
        prop_assert_eq!(fips.decrypt_bytes(&fips_blob).unwrap(), data);
        prop_assert!(Ac3Cipher::from_master([0x24; 32]).decrypt_bytes(&classic_blob).is_err());
        prop_assert!(FipsCipher::from_master([0x24; 32]).decrypt_bytes(&fips_blob).is_err());
    }

    #[test]
    fn every_single_stream_byte_tamper_fails(data in prop::collection::vec(any::<u8>(), 64..=160), chunk in 1usize..=16) {
        let classic = Ac3Cipher::from_master(master());
        let fips = FipsCipher::from_master(master());
        let classic_blob = classic.encrypt_bytes(&data, chunk).unwrap();
        let fips_blob = fips.encrypt_bytes(&data, chunk).unwrap();

        for index in 0..classic_blob.len() {
            let mut altered = classic_blob.clone();
            altered[index] ^= 1;
            prop_assert!(classic.decrypt_bytes(&altered).is_err());
        }
        for index in 0..fips_blob.len() {
            let mut altered = fips_blob.clone();
            altered[index] ^= 1;
            prop_assert!(fips.decrypt_bytes(&altered).is_err());
        }
    }

    #[test]
    fn stream_truncation_and_frame_reordering_fail(data in prop::collection::vec(any::<u8>(), 64..=160), chunk in 1usize..=16) {
        let classic = Ac3Cipher::from_master(master());
        let fips = FipsCipher::from_master(master());
        let classic_blob = classic.encrypt_bytes(&data, chunk).unwrap();
        let fips_blob = fips.encrypt_bytes(&data, chunk).unwrap();

        prop_assert!(classic.decrypt_bytes(&classic_blob[..classic_blob.len() - 1]).is_err());
        prop_assert!(fips.decrypt_bytes(&fips_blob[..fips_blob.len() - 1]).is_err());
        prop_assert!(classic.decrypt_bytes(&first_two_frame_reorder(&classic_blob, 30)).is_err());
        prop_assert!(fips.decrypt_bytes(&first_two_frame_reorder(&fips_blob, 38)).is_err());
    }

    #[test]
    fn all_text_modes_roundtrip_and_reject_wrong_keys_and_single_byte_tampering(chars in prop::collection::vec(any::<char>(), 0..=48)) {
        let text: String = chars.into_iter().collect();
        let classic = Ac3Cipher::from_master(master());
        let siv = SivCipher::from_master(master());
        let fips = FipsCipher::from_master(master());

        let classic_token = classic.encrypt(&text).unwrap();
        let siv_token = siv.encrypt(&text).unwrap();
        let fips_token = fips.encrypt(&text).unwrap();
        prop_assert_eq!(classic.decrypt(&classic_token).unwrap(), text.clone());
        prop_assert_eq!(siv.decrypt(&siv_token).unwrap(), text.clone());
        prop_assert_eq!(fips.decrypt(&fips_token).unwrap(), text.clone());
        prop_assert!(Ac3Cipher::from_master([0x24; 32]).decrypt(&classic_token).is_err());
        prop_assert!(SivCipher::from_master([0x24; 32]).decrypt(&siv_token).is_err());
        prop_assert!(FipsCipher::from_master([0x24; 32]).decrypt(&fips_token).is_err());
        assert_every_text_byte_fails(&classic_token, |token| classic.decrypt(token).is_ok());
        assert_every_text_byte_fails(&siv_token, |token| siv.decrypt(token).is_ok());
        assert_every_text_byte_fails(&fips_token, |token| fips.decrypt(token).is_ok());

        let sender_dir = tempfile::tempdir().unwrap();
        let recipient_dir = tempfile::tempdir().unwrap();
        let sender_keys = Arc::new(KeyManager::new(sender_dir.path().join(".env")).unwrap());
        let recipient_keys = Arc::new(KeyManager::new(recipient_dir.path().join(".env")).unwrap());
        let sender = SessionCipher::from_key_manager(sender_keys.clone()).unwrap();
        let recipient = SessionCipher::from_key_manager(sender_keys.clone()).unwrap();
        let wrong_recipient = SessionCipher::from_key_manager(recipient_keys).unwrap();
        let recipient_public = sender_keys.x25519_public_key().unwrap();
        let session_token = sender.encrypt(&text, &recipient_public).unwrap();
        prop_assert_eq!(recipient.decrypt(&session_token).unwrap(), text);
        prop_assert!(wrong_recipient.decrypt(&session_token).is_err());
        assert_every_text_byte_fails(&session_token, |token| recipient.decrypt(token).is_ok());
    }
}
