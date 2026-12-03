# Wycheproof test vectors

These are unmodified official Google Wycheproof vectors from
[C2SP/wycheproof](https://github.com/C2SP/wycheproof), pinned to commit
`c0cfeee0654850a5f407628a00381e6e685227cd`:

- `aes_gcm_test.json`: tests covering AES-256-GCM with 96-bit nonces and
  128-bit tags (66 cases). Other key sizes, nonce lengths, and tag lengths are
  present in the source file but are outside AC3-X's AES-256-GCM API profile.
- `hmac_sha256_test.json`: all 174 full-tag and left-truncated-tag HMAC-SHA256
  cases.

The tests in `rust/crates/ac3/tests/wycheproof.rs` consume these files without
hand-authoring or modifying vector contents.
