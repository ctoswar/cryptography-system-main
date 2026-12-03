//! Byte-exact conformance vectors generated from the Python reference.
//!
//! The JSON in `rust/conformance/python-vectors.json` was produced by
//! `rust/conformance/gen_python_vectors.py` running the original Python
//! implementation.  These tests reproduce every value (or decrypt it) from
//! the Rust rewrite, so a regression in the wire format fails loudly.

use std::io::Cursor;

use crate::core::Ac3Cipher;
use crate::fips::FipsCipher;
use crate::keys::{key_id, KeyManager};
use crate::passphrase::PassphraseCipher;
use crate::session::SessionCipher;
use crate::siv::SivCipher;

fn master() -> [u8; 32] {
    let mut key = [0u8; 32];
    key.copy_from_slice(
        &hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").unwrap(),
    );
    key
}

fn nonce16() -> Vec<u8> {
    hex::decode("00112233445566778899aabbccddeeff").unwrap()
}

#[test]
fn key_id_matches_python() {
    assert_eq!(hex::encode(key_id(&master())), "651c4037");
}

#[test]
fn classic_text_vectors_match_python() {
    let cipher = Ac3Cipher::from_master(master());
    assert_eq!(
        cipher.seal_deterministic(b"AC3-X", &nonce16()).unwrap(),
        "AC3X.ABEiM0RVZneImaq7zN3u_w.9TPrCObvpumVeQ.Q7U1gtd5xx6HggcZEWy69k4ubwj-AY1EkFEFl9_Je9Q"
    );
    assert_eq!(
        cipher.seal_deterministic(b"", &nonce16()).unwrap(),
        "AC3X.ABEiM0RVZneImaq7zN3u_w.HPKtceE.KjTQlfFhYF9ldHFdAM9hFBBuI3Rhd3jkNMaOEr8r3Ws"
    );
}

#[test]
fn classic_stream_vector_matches_python() {
    let cipher = Ac3Cipher::from_master(master());
    let mut out = Vec::new();
    cipher
        .encrypt_stream(
            &mut Cursor::new(b"AC3-X hybrid vector payload"),
            &mut out,
            8,
            Some(&nonce16()),
        )
        .unwrap();
    assert_eq!(
        hex::encode(&out),
        "414333583401651c403700112233445566778899aabbccddeeff00000008000000000884479d6de69f121f0000000008f6d2032b063f38b000000000081ce4f663705f7b380100000003c9687ca0f40245534db8bf10a4246a79233c3b6e6fc478d41080c456ea11ff4cf1533a"
    );
    assert_eq!(
        cipher.decrypt_bytes(&out).unwrap(),
        b"AC3-X hybrid vector payload"
    );
}

#[test]
fn classic_legacy_v3_stream_decrypts() {
    // The pre-v4 AC3X3 format has no key ID; it is retained for decrypt only.
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../conformance/python-vectors.json"))
            .expect("reference vectors parse");
    let blob = hex::decode(
        vectors["classic_stream_v3_legacy"]
            .as_str()
            .expect("legacy stream vector"),
    )
    .unwrap();
    let expected = hex::decode(
        vectors["classic_stream_v3_legacy_plaintext"]
            .as_str()
            .expect("legacy plaintext vector"),
    )
    .unwrap();
    let cipher = Ac3Cipher::from_master(master());
    assert_eq!(cipher.decrypt_bytes(&blob).unwrap(), expected);
}

#[test]
fn siv_text_vector_matches_python() {
    let cipher = SivCipher::from_master(master());
    let token = cipher
        .encrypt_with_nonce(
            "AC3-X SIV vector",
            &[0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
        )
        .unwrap();
    assert_eq!(
        token,
        "AC3S.AAECAwQFBgcICQoL.oY3jMCafZqaPtcWE-quKx5EsGtvZN89VyOLQdxZ9xTU.ZRxANw"
    );
    assert_eq!(cipher.decrypt(&token).unwrap(), "AC3-X SIV vector");
}

#[test]
fn fips_text_vector_matches_python() {
    let cipher = FipsCipher::from_master(master());
    let token = cipher
        .encrypt_with_nonce(
            "AC3-X FIPS vector",
            &[0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
        )
        .unwrap();
    assert_eq!(
        token,
        "AC3F.AAECAwQFBgcICQoL.LWlp5r8_hReyEKWYfhP_ZoHPAYij-6mj_4-7oIVoCKJkclJVaRjI7Rb9saPxHjRBlQ.ZRxANw"
    );
    assert_eq!(cipher.decrypt(&token).unwrap(), "AC3-X FIPS vector");
}

#[test]
fn passphrase_text_vector_matches() {
    let token = PassphraseCipher::encrypt_with_material(
        b"AC3-X passphrase vector",
        "AC3-X passphrase vector",
        &(0u8..16).collect::<Vec<_>>().try_into().unwrap(),
        &(0u8..12).collect::<Vec<_>>().try_into().unwrap(),
    )
    .unwrap();
    assert_eq!(
        token,
        "AC3P.AAECAwQFBgcICQoLDA0ODw.AAECAwQFBgcICQoL.TR7LURrhW3SYugdtJ7p96Nzi9b_82OoKl0mf-PEtxAd7UMAbLjJG6P0GEDUbrQl0eeRYYyF6dg"
    );
}

#[test]
fn fips_stream_vector_matches_python() {
    let cipher = FipsCipher::from_master(master());
    let salt: Vec<u8> = (0u8..16).collect();
    let prefix: Vec<u8> = (0u8..8).collect();
    let mut out = Vec::new();
    cipher
        .encrypt_stream_with_material(
            &mut Cursor::new(b"AC3-X FIPS stream vector payload"),
            &mut out,
            8,
            &salt,
            &prefix,
        )
        .unwrap();
    assert_eq!(
        hex::encode(&out),
        "414333463101651c4037000102030405060708090a0b0c0d0e0f000102030405060700000008000000001824b58f00cde5f109c4d1265bcc20bfa977ca2dd620185a700000000018d0b99e7a69f494b8e8681d3bd239891e876f28c4a2cc3f6c00000000188ec82c07d2838547310678be961315af3b9c0fe5177dbfb901000000189dfbb2989c1f48997efe3308f2b78c8d042ba4c5efd6022b1432005fca2c8289c97390e765c90988"
    );
    assert_eq!(
        cipher.decrypt_bytes(&out).unwrap(),
        b"AC3-X FIPS stream vector payload"
    );
}

#[test]
fn session_token_from_python_decrypts_in_rust() {
    // Ensure a developer/CI AC3_MASTER_KEY does not override the fixture file.
    std::env::remove_var("AC3_MASTER_KEY");
    let dir = tempfile::tempdir().unwrap();
    let env = dir.path().join(".env");
    std::fs::write(
        &env,
        "AC3_MASTER_KEY=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n\
         AC3_X25519_SK=989045f8de2e8a11a3dddf30527317ff1d75e79e85112f94a2bed5dd0e717d75\n",
    )
    .unwrap();
    let keys = std::sync::Arc::new(KeyManager::new(&env).unwrap());
    assert_eq!(
        hex::encode(keys.x25519_public_key().unwrap()),
        "0786199af82c74e0669c0c5586a8cd59013ca6af6c1d3b75f76becff19889501"
    );
    let cipher = SessionCipher::from_key_manager(keys).unwrap();
    let token = "AC3E.R-UJTlG0o5-TcFx-9eiMtcRWD8VnZ8uE0kWG7iCbwyw.KtxURsVjuEyJECMOH_hJpA.qc9e9zXbq0S-SKdp8GIpCMTjcain9WQR7A.lYWxlQI-ef6cBZtvtLo8WlhnHMtAmOTBYzoAT9XOalP7WiUj4O9G_SUdWzYDkZd8.ZRxANw";
    assert_eq!(cipher.decrypt(token).unwrap(), "AC3-X session vector");
}

#[test]
fn python_tokens_decrypt_in_rust() {
    let classic = Ac3Cipher::from_master(master());
    assert_eq!(
        classic
            .decrypt("AC3X.ABEiM0RVZneImaq7zN3u_w.9TPrCObvpumVeQ.Q7U1gtd5xx6HggcZEWy69k4ubwj-AY1EkFEFl9_Je9Q")
            .unwrap(),
        "AC3-X"
    );
    let fips = FipsCipher::from_master(master());
    assert_eq!(
        fips.decrypt("AC3F.AAECAwQFBgcICQoL.LWlp5r8_hReyEKWYfhP_ZoHPAYij-6mj_4-7oIVoCKJkclJVaRjI7Rb9saPxHjRBlQ.ZRxANw")
            .unwrap(),
        "AC3-X FIPS vector"
    );
    let siv = SivCipher::from_master(master());
    assert_eq!(
        siv.decrypt("AC3S.AAECAwQFBgcICQoL.oY3jMCafZqaPtcWE-quKx5EsGtvZN89VyOLQdxZ9xTU.ZRxANw")
            .unwrap(),
        "AC3-X SIV vector"
    );
}
