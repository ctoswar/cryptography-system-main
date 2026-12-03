# References

These sources describe standards and research relevant to AC3-X. A reference
does not establish that this project's complete construction has been
independently reviewed or that it inherits every property of the cited work.

## Primitives and formats

- NIST, [SP 800-38A: Block Cipher Modes of Operation](https://csrc.nist.gov/pubs/sp/800/38/a/final) — AES-CTR.
- NIST, [FIPS 197: Advanced Encryption Standard](https://csrc.nist.gov/pubs/fips/197/final) — AES.
- NIST, [SP 800-38D: Galois/Counter Mode](https://csrc.nist.gov/pubs/sp/800/38/d/final) — GCM.
- NIST, [SP 800-56C Rev. 2](https://csrc.nist.gov/pubs/sp/800/56/c/r2/final) — key derivation.
- NIST, [FIPS 198-1: The Keyed-Hash Message Authentication Code](https://csrc.nist.gov/pubs/fips/198-1/final) — HMAC.
- [RFC 2104: HMAC](https://www.rfc-editor.org/rfc/rfc2104) and [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869).
- [RFC 5297: SIV Authenticated Encryption](https://www.rfc-editor.org/rfc/rfc5297).
- [RFC 7748: Elliptic Curves for Security](https://www.rfc-editor.org/rfc/rfc7748) — X25519.
- [RFC 9180: Hybrid Public Key Encryption](https://www.rfc-editor.org/rfc/rfc9180).
- [RFC 9106: Argon2](https://www.rfc-editor.org/rfc/rfc9106).

## Composition and evaluation context

- M. Bellare and C. Namprempre, “Authenticated Encryption: Relations among
  notions and analysis of the generic composition paradigm,” ASIACRYPT 2000,
  [IACR ePrint 2000/025](https://eprint.iacr.org/2000/025).
- P. Rogaway and T. Shrimpton, “Deterministic Authenticated-Encryption: A
  Provable-Security Treatment of the Key-Wrap Problem,” EUROCRYPT 2006,
  [IACR ePrint 2006/221](https://eprint.iacr.org/2006/221).
- M. Bellare and V. T. Hoang, “Efficient Schemes for Committing Authenticated
  Encryption,” [IACR ePrint 2022/268](https://eprint.iacr.org/2022/268).
- O. Reparaz, B. Gierlichs, and I. Verbauwhede, “dudect: constantly testing
  your constant time code,” [IACR ePrint 2016/1123](https://eprint.iacr.org/2016/1123).

## Implementation comparisons

- [age file encryption](https://github.com/FiloSottile/age)
- [Fernet specification](https://cryptography.io/en/latest/fernet/)
- [libsodium documentation](https://doc.libsodium.org/)
- [Google Tink design](https://developers.google.com/tink/design)

For AC3-X's specific formats and limitations, see [`SPEC.md`](../SPEC.md) and
[`SECURITY.md`](../SECURITY.md). The Rust implementation's relevant RFC vector
tests are in [`rust/crates/ac3/src/hpke.rs`](../rust/crates/ac3/src/hpke.rs),
[`rust/crates/ac3/src/siv.rs`](../rust/crates/ac3/src/siv.rs), and
[`rust/crates/ac3/src/passphrase.rs`](../rust/crates/ac3/src/passphrase.rs).
