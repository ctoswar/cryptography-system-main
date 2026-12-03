# AC3-X: Rebuilding a Broken Thesis Cipher in Rust

> **Educational/portfolio project; not independently audited. For production, use an audited AEAD implementation.**

AC3-X is a Rust encryption project rebuilt from a 2023 thesis-era cipher; the current Rust workspace version is **5.0.0**. The workspace contains a core library, CLI, and HTTP server, while the deprecated Python implementation remains as a reference. Classic mode retains the thesis layers, while the default `fips` file mode uses AES-256-GCM without those layers.

[![Rust CI](https://github.com/ctoswar/cryptography-system-main/actions/workflows/rust.yml/badge.svg)](https://github.com/ctoswar/cryptography-system-main/actions/workflows/rust.yml)
[![cargo-audit](https://img.shields.io/badge/cargo--audit-in%20CI-blue)](https://github.com/ctoswar/cryptography-system-main/blob/main/.github/workflows/rust.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## Rust quick start

Requires Rust 1.88 or newer.

```bash
cd rust
cargo run -p ac3-cli -- encrypt "example message"
cargo run -p ac3-cli -- encrypt-file ./input.dat
cargo run -p ac3-cli -- decrypt-file ./input.dat.ac3
cargo run -p ac3-cli -- migrate ./input.dat.ac3 ./migrated.ac3 --to-mode classic
cargo test --workspace
```

Text encryption defaults to `classic`; file encryption defaults to `fips`.
The key manager stores its key in `.env`; protect that file and its backups.
The current verified test totals are **70 Rust tests** and **211 Python legacy/reference tests**.

## Modes and thesis layers

| Mode | Prefix(es) | Uses the five thesis layers? | Notes |
|---|---|---:|---|
| `classic` | `AC3X` | Yes | Framing, Caesar, AES-CTR XOR, transposition, AES-CTR XOR plus HMAC |
| `session` | `AC3E` | Yes, for the inner classic payload | X25519/HPKE-derived session key |
| `siv` | `AC3S` | No | RFC 5297 AES-SIV; text |
| `fips` (default for files/server) | `AC3F`, `AC3F1` | No | AES-256-GCM with project-defined envelope and key handling |
| `passphrase` | `AC3P` | No | Argon2id-derived AES-256-GCM; Rust text mode |

## Honest limits

The Caesar and transposition layers add no provable strength. AC3-X has not
received an independent cryptographic audit, and the `fips` mode name does not
mean this project or its implementation is FIPS 140 validated. Valid
ciphertexts can be replayed; the formats do not provide replay prevention.
Anyone who obtains a relevant master key from `.env` or its archive can decrypt
ciphertexts protected by that key. See [`SECURITY.md`](SECURITY.md).

## Threat model

Assume an attacker can read ciphertext and may tamper with or truncate it,
reorder stream frames, replay valid ciphertext, or steal the `.env` master key.
Authenticated formats are tested against tampering, truncation, and reordering;
the formats do not prevent replay. AC3-X cannot protect ciphertext from a
stolen current or archived master key. The custom envelope and mode
composition have not received an independent audit.

## Crypto agility

Prefixes distinguish the `AC3X`, `AC3S`, `AC3E`, `AC3F`, and `AC3P` formats.
Key IDs and archived keys support rotation for key-managed modes. `ac3 migrate`
can re-encrypt classic/FIPS stream files to a new output path; it preserves the
source and refuses to replace an existing destination. Passphrase envelopes
are separate and do not use the `.env` key archive.

## Rust hardening (Stages 1–3)

- Secret and derived-key buffers use `zeroize` wrappers; selected key-bearing
  debug output is tested for redaction:
  [key handling](rust/crates/ac3/src/keys.rs),
  [regression test](rust/crates/ac3/tests/security.rs).
- Secret-dependent byte equality uses the shared
  [`subtle` equality helper](rust/crates/ac3/src/util.rs).
- Public decryption failures are uniform across tested regions:
  [security tests](rust/crates/ac3/tests/security.rs).
- The library forbids unsafe code: [`lib.rs`](rust/crates/ac3/src/lib.rs).
- Property, Wycheproof, and fuzz coverage is maintained in
  [tests](rust/crates/ac3/tests/),
  [fuzz targets](fuzz/fuzz_targets/), and
  [Rust CI](.github/workflows/rust.yml), which runs stable/MSRV checks,
  dependency audits, and short fuzz smoke runs.

## Roadmap

- **Planned:** hybrid X25519 + ML-KEM-768 session mode.
- **Planned:** WASM build for a client-side UI.

## Docs and repository paths

| Path | Contents |
|---|---|
| [`docs/case-study.md`](docs/case-study.md) | Thesis-cipher case study |
| [`docs/evaluation.md`](docs/evaluation.md) | Legacy Python evaluation and statistical profile |
| [`docs/legacy-reference.md`](docs/legacy-reference.md) | Deprecated Python setup and examples |
| [`docs/results/rust-benchmarks.md`](docs/results/rust-benchmarks.md) | Rust benchmark results |
| [`docs/ablation.md`](docs/ablation.md) | Feature-gated classic ablation |
| [`docs/timing-check.md`](docs/timing-check.md) | Manual decrypt-failure timing diagnostic |
| [`docs/REFERENCES.md`](docs/REFERENCES.md) | Standards and research references |
| [`docs/thesis-outline.md`](docs/thesis-outline.md) | Thesis continuation scaffold |
| [`rust/`](rust/) | Primary Rust workspace |
| [`legacy/python/`](legacy/python/) | Deprecated Python reference; do not use for new features |
| [`SPEC.md`](SPEC.md) | Envelope and mode specification |
| [`RUST-REWRITE.md`](RUST-REWRITE.md) | Rust rewrite and interoperability notes |
| [`CITATION.cff`](CITATION.cff) | Software and thesis citation metadata |

Original thesis: *AC3 level 5 Encryption Algorithm with Caesar Cipher and XOR Cipher using Python*, STI College Bacoor, December 2023 — Miguel Florencio F. Agapay, Duncan John D. Carpiso, Carlo R. Cobey, and Leonavelle Camatog.
