use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq;

fn decode_hex(field: &Value) -> Vec<u8> {
    hex::decode(field.as_str().expect("hex string in Wycheproof vector"))
        .expect("valid hex in Wycheproof vector")
}

#[test]
fn wycheproof_aes_256_gcm_vectors() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../conformance/wycheproof/aes_gcm_test.json"
    ))
    .expect("official AES-GCM vector file is valid JSON");
    let mut tested = 0;

    for group in vectors["testGroups"].as_array().unwrap() {
        if group["keySize"] != 256 || group["ivSize"] != 96 || group["tagSize"] != 128 {
            continue;
        }
        for test in group["tests"].as_array().unwrap() {
            let key = decode_hex(&test["key"]);
            let nonce = decode_hex(&test["iv"]);
            let aad = decode_hex(&test["aad"]);
            let ciphertext = decode_hex(&test["ct"]);
            let tag = decode_hex(&test["tag"]);
            let mut sealed = ciphertext;
            sealed.extend_from_slice(&tag);

            let cipher = Aes256Gcm::new_from_slice(&key).expect("AES-256 key");
            let result = cipher.decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &sealed,
                    aad: &aad,
                },
            );
            match test["result"].as_str().unwrap() {
                "valid" => {
                    assert_eq!(
                        result.unwrap(),
                        decode_hex(&test["msg"]),
                        "tcId {}",
                        test["tcId"]
                    );
                }
                "invalid" => {
                    assert!(result.is_err(), "accepted invalid tcId {}", test["tcId"]);
                }
                other => panic!("unexpected Wycheproof result {other:?}"),
            }
            tested += 1;
        }
    }

    assert_eq!(tested, 66);
}

#[test]
fn wycheproof_hmac_sha256_vectors() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../conformance/wycheproof/hmac_sha256_test.json"
    ))
    .expect("official HMAC-SHA256 vector file is valid JSON");
    let mut tested = 0;

    for group in vectors["testGroups"].as_array().unwrap() {
        for test in group["tests"].as_array().unwrap() {
            let key = decode_hex(&test["key"]);
            let message = decode_hex(&test["msg"]);
            let tag = decode_hex(&test["tag"]);
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("HMAC key");
            mac.update(&message);
            let actual = mac.finalize().into_bytes();
            let matches = bool::from(actual[..tag.len()].ct_eq(&tag));

            match test["result"].as_str().unwrap() {
                "valid" => assert!(matches, "rejected valid tcId {}", test["tcId"]),
                "invalid" => assert!(!matches, "accepted invalid tcId {}", test["tcId"]),
                other => panic!("unexpected Wycheproof result {other:?}"),
            }
            tested += 1;
        }
    }

    assert_eq!(tested, 174);
}
