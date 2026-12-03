# Rust Rewrite — Change Log, Architecture, and Parity Guide

**Status:** complete Rust rewrite for shared formats, with Rust-only `AC3P`
passphrase support and file migration. The Python implementation remains in
place as the reference; the Rust workspace lives in [`rust/`](rust/) and
implements the formats documented in [`SPEC.md`](SPEC.md).

This document records **what changed, what did not, why, and how to verify it**.

---

## 1. Executive summary

| Question | Answer |
|---|---|
| What was rebuilt? | The entire AC3-X system: library, CLI, HTTP API, and web UI. |
| Where does it live? | `rust/` (Cargo workspace with `ac3`, `ac3-cli`, `ac3-server`); Python reference under `legacy/python/`. |
| Is it wire-compatible? | Shared formats are checked in both directions. Rust-only `AC3P` passphrase envelopes have no Python equivalent. Byte-exact vectors are asserted in tests. |
| Did the Python code change? | No source changes. It was moved to `legacy/python/` and marked deprecated; docs, CI, and `.gitignore` were updated. |
| Are existing formats unchanged? | Yes. `AC3P` is an additive Rust-only format; existing shared prefixes, layouts, HKDF labels, key IDs, and `.env` layout remain unchanged. |
| What is the default server mode? | `fips` (`AC3F`, AES-256-GCM + commitment), exactly like the Flask app. |
| What is the default CLI mode? | `classic` for text, `fips` for files, exactly like the Python CLI. |
| How many tests? | 70 Rust workspace tests (33 unit, 4 property, 26 security, 2 Wycheproof, 5 server) plus 211 Python legacy/reference tests. |

The rewrite intentionally keeps the thesis-derived five-layer construction as
the `classic` mode. It does **not** claim that the layered scheme adds provable
strength; see §14.

---

## 2. What changed vs. what stayed

### Stayed the same

- All envelope prefixes and field layouts.
- All HKDF/HMAC labels and domain separators.
- The classic five-layer pipeline, including the exact Caesar shift selection,
  column-transposition rule, and per-chunk IV construction.
- Stream framing (`flag || u32_be_len || payload`), final-tag placement, and
  associated-data/MAC transcripts.
- FIPS key-commitment tag semantics.
- RFC 5297 SIV (S2V + CTR) and the AC3-specific AD vector.
- RFC 9180 HPKE subset (`DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`,
  export-only), including the session bind construction.
- `.env` keys, process-environment precedence, rotation archive, and key-ID
  lookup.
- Atomic staged file writes, default `.ac3` suffix, and no-clobber rules.
- CLI command names, defaults, mode choices, and `-` stdin behaviour.
- HTTP endpoints, JSON shapes, limits, defaults, security headers, CSP nonce,
  rate limiting, and CORS-off-by-default posture.
- The web UI layout and client-side interactions.

### Changed

- Implementation language and runtime (Python → stable Rust).
- Cryptographic backends (Python `cryptography` → RustCrypto crates).
- HTTP stack (Flask/Werkzeug → Axum/Hyper/Tokio).
- CLI parser (`argparse` → `clap`).
- Logging (rotating `project_logs.log` → `tracing` on stdout/stderr).
- Default `.env` path resolution (see §8.2).
- New Rust-specific test and conformance tooling.

### Removed

Nothing from the protocol. The Python tree is retained under `legacy/python/`. Legacy **encrypt**
formats (`AC3X3` streams, session v4 envelopes) are still not emitted, matching
the current Python implementation; both remain **decryptable**.

---

## 3. Repository layout

```text
rust/
  Cargo.toml                     workspace + pinned dependency versions
  Cargo.lock                     reproducible dependency graph
  README.md                      quick start for the Rust crates
  crates/
    ac3/                         library
      Cargo.toml
      src/
        lib.rs                   public surface + re-exports
        error.rs                 Ac3Error hierarchy
        util.rs                  HMAC/HKDF/derive_stream/base64/byte comparison helper
        envelope.rs              strict base64url envelope codecs
        keys.rs                  .env key manager, rotation, X25519
        core.rs                  classic pipeline + AC3X3/AC3X4 streams
        fips.rs                  AC3F text/stream + commitment tag
        siv.rs                   RFC 5297 SIV + AC3S envelope
        hpke.rs                  RFC 9180 subset (A.7.1 verified)
        session.rs               AC3E v5 HPKE + v4 legacy fallback
        controller.rs            mode routing, atomic files, no-clobber
        conformance.rs           byte-exact Python-vector tests
      tests/
        security.rs              adversarial integration suite
    ac3-cli/
      src/main.rs                `ac3` binary
    ac3-server/
      src/main.rs                Axum HTTP API
      src/index.html             embedded web UI (nonce placeholder)
  conformance/
    gen_python_vectors.py        regenerates vectors from the Python reference
    python-vectors.json          captured byte-exact reference vectors
    interop_check.py             black-box Rust <-> Python interop harness
RUST-REWRITE.md                  this document
```

The Python tree now lives under `legacy/python/` as a **deprecated reference**
(`ac3/`, `app.py`, `cli.py`, `templates/`, `tests/`, `evaluation/`). Its source
contents are unchanged; only its location and support status changed.

---

## 4. Python → Rust module map

Python paths below are relative to `legacy/python/`.

| Python | Rust | Responsibility |
|---|---|---|
| `ac3/__init__.py` | `crates/ac3/src/lib.rs` | Public exports and aliases |
| `ac3/exceptions.py` | `error.rs` | `AC3Error` family → `Ac3Error` |
| `ac3/keys.py` | `keys.rs` | HKDF, `derive_stream`, key ID, `.env`, rotation, X25519 |
| `ac3/envelope.py` | `envelope.rs` | Strict base64url, field counts, legacy rejection |
| `ac3/core.py` | `core.rs` | Five layers, key schedule, text and stream formats |
| `ac3/fips.py` | `fips.rs` | AES-256-GCM text/stream + commitment |
| `ac3/siv.py` | `siv.rs` | RFC 5297 S2V + CTR, `AC3S` |
| `ac3/hpke.py` | `hpke.rs` | RFC 9180 base mode, exporter |
| `ac3/session.py` | `session.rs` | `AC3E` v5 + v4 decrypt fallback |
| `ac3/controller.py` | `controller.rs` | Mode routing, file API, atomic writes |
| `app.py` | `ac3-server/src/main.rs` | HTTP API and security middleware |
| `templates/index.html` | `ac3-server/src/index.html` | Web UI (embedded with `include_str!`) |
| `cli.py` | `ac3-cli/src/main.rs` | CLI |
| `tests/test_*.py` | module tests + `tests/security.rs` | Behavioural and adversarial coverage |
| `SPEC.md` vectors | `conformance.rs` + `conformance/python-vectors.json` | Byte-exact conformance |

### Public API map

| Python | Rust |
|---|---|
| `AC3Cipher(master)` | `Ac3Cipher::from_master([u8; 32])` |
| `AC3Cipher()` (auto `.env`) | `Ac3Cipher::new_default()` |
| `cipher.encrypt(text)` | `cipher.encrypt(&str)` |
| `cipher.decrypt(token)` | `cipher.decrypt(&str)` |
| `cipher.encrypt_bytes(data, chunk_size)` | `cipher.encrypt_bytes(&[u8], usize)` |
| `cipher.decrypt_bytes(blob)` | `cipher.decrypt_bytes(&[u8])` |
| `cipher.encrypt_stream(src, dst, chunk_size)` | `cipher.encrypt_stream(&mut R, &mut W, usize, Option<&[u8]>)` |
| `FIPSCipher` | `FipsCipher` |
| `SIVTextCipher` | `SivCipher` (alias `SIVTextCipher` kept) |
| `SessionCipher` | `SessionCipher` |
| `CMainController` | `CMainController` |
| `controller.encrypt(text, mode="fips")` | `controller.encrypt(&str, Mode::Fips)` |
| `controller.decrypt(token)` | `controller.decrypt(&str)` (auto-detect) |
| `controller.encrypt_file(src, dst, mode, chunk_size)` | `controller.encrypt_file(src, Option<dst>, Mode, Option<usize>)` |
| `KeyManager(env_path=...)` | `KeyManager::new(path)` |
| `manager.master_key` (property) | `manager.master_key()` |
| `manager.rotate()` | `manager.rotate()` → `RotateSummary` |
| `key_id(master)` | `key_id(&[u8]) -> [u8; 4]` |

Rust errors are a single `Ac3Error` enum with `Envelope`, `Integrity`,
`InvalidKey`, `InvalidArgument`, `Io`, `Base64`, and `Utf8` variants. The Python
family distinction is preserved; `is_integrity()` and `is_key_error()` are
provided.

---

## 5. Wire-format parity

### 5.1 Classic text (`AC3X`)

```text
AC3X.<nonce16>.<body>.<tag32>[.<keyid4>]     # keyid is always emitted in v4+
body  = base64url(0x03 || u32_be(len) || payload)
tag   = HMAC-SHA256(K_mac, 0x03 || nonce || body)
```

The Rust implementation reproduces the five layers and key schedule exactly.
`seal_deterministic` exists for conformance tests only; normal encryption uses a
fresh 16-byte random nonce.

### 5.2 Classic stream (`AC3X4`, legacy `AC3X3`)

```text
v4 header (30 B): "AC3X4\x01" || keyid4 || nonce16 || chunk_size4
v3 header (26 B): "AC3X3\x01" || nonce16 || chunk_size4        # decrypt only
frame           : flag(1) || u32_be(len) || payload
trailer         : HMAC-SHA256(header || all frames)            # 32 B
```

The final frame carries `flag = 1`; all preceding frames carry `flag = 0`.
Rust emits v4 and decrypts both v4 and v3. A genuine v3 vector is captured from
the Python reference and asserted in `conformance.rs`.

### 5.3 FIPS text (`AC3F`)

```text
AC3F.<nonce12>.<ct || gcm_tag16 || commit16>[.<keyid4>]
AAD     = "AC3F" || keyid
commit  = HMAC-SHA256(commit_key, nonce || ct || gcm_tag)[:16]
```

### 5.4 FIPS stream (`AC3F1`)

```text
header (38 B): "AC3F1\x01" || keyid4 || salt16 || nonce_prefix8 || chunk_size4
frame        : flag(1) || u32_be(len) || payload
chunk nonce  : nonce_prefix8 || u32_be(index)
trailer      : commit16
```

The commitment input covers the header, every frame header/payload, and the
final flag. The implementation verifies the commitment before accepting
decrypted output; this is not an independent analysis of key-commitment
properties.

### 5.5 SIV (`AC3S`)

```text
AC3S.<nonce12>.<SIV16 || ciphertext>[.<keyid4>]
key  = HKDF-SHA256(master, salt = nonce12, info = "ac3x/v4/siv/key", 64)
ads  = [b"ac3x/v4/siv", nonce12]
```

Implemented directly from RFC 5297 (S2V + CTR), not through an AEAD wrapper, so
multiple associated-data inputs match the Python `AESSIV` semantics exactly.
Key splitting accepts 32/48/64-byte keys to exercise the published RFC vectors;
the AC3 envelope always derives 64 bytes.

### 5.6 Session (`AC3E`)

Current v5 profile:

```text
AC3E.<enc32>.<nonce16>.<body>.<mac>[.<keyid4>]
HPKE info       = "ac3x/v5"
session master  = HPKE-Export("ac3x/v5/session-master", 32)
inner           = classic pipeline under the exported session master
mac             = inner HMAC tag (32) || bind tag (16)
bind            = HMAC-SHA256(HMAC-SHA256(master, "ac3x/v5/session-bind"),
                              enc || recipient_pk)[:16]
```

The bind tag is verified **before** HPKE/decryption work, so a forged handshake
fails without touching the recipient private key. The v4 salt-based envelope is
accepted on decrypt via a legacy fallback; v4 envelopes are never emitted.

### 5.7 Key schedule and constants

Exactly as in `SPEC.md` and `legacy/python/ac3/core.py`:

- Domain labels: `ac3x/v3/text/...` and `ac3x/v3/stream/...`.
- Caesar shift: `HKDF-Expand(..., 1)[0] % 255 + 1`.
- Column transposition: `for i in (1..8).rev() { j = rnd[7 - i] % (i + 1); swap(i, j) }`.
- Per-layer IV info: `l{layer}-ctr-iv/` + counter index (`u64` BE).
- `derive_stream`: `PRK = HMAC-SHA256(key = nonce, msg = master)`, then per
  chunk `HKDF-Expand(PRK, info || "/" || u32_be(chunk_index), min(255*32, remaining))`.
- Key IDs: `HMAC-SHA256(master, "ac3x/v4/key-id")[:4]`.

### 5.8 `.env` layout

```dotenv
AC3_MASTER_KEY=<64 hex chars>
AC3_MASTER_KEY_V1=<64 hex chars>     # rotation archive (V2, V3, ...)
AC3_X25519_SK=<64 hex chars>         # static session keypair
```

Process environment `AC3_MASTER_KEY` takes precedence over the file, matching
Python. On POSIX the Rust writer sets mode `0600`; Windows relies on ACLs.

---

## 6. CLI parity

Shared commands and defaults match `legacy/python/cli.py`; Rust additionally
supports a passphrase text mode and file-stream migration:

```bash
ac3 encrypt "message"                    # classic (AC3X), default
ac3 encrypt "message" --mode siv         # AC3S
ac3 encrypt "message" --mode session     # AC3E (self recipient)
ac3 decrypt "AC3X...."                   # auto-detects the prefix
echo "piped" | ac3 encrypt -
ac3 encrypt-file video.mp4               # fips (AC3F), -> video.mp4.ac3
ac3 encrypt-file video.mp4 --mode classic
ac3 decrypt-file video.mp4.ac3           # -> video.mp4
ac3 keygen                               # create .env key if missing
ac3 keygen --show                        # print the key (sensitive)
ac3 keygen --rotate                      # archive old key, generate a new one
ac3 migrate old.ac3 new.ac3 --to-mode fips
ac3 migrate old.ac3 new.ac3 --to-mode fips
```

`--env PATH`, `--mode`, and `--chunk-size` are supported. Rust CLI text modes
are `classic`, `siv`, `session`, and `passphrase`; file streams support
`classic` and `fips`. The library and HTTP API also route `fips` text.

---

## 7. HTTP API parity

| Endpoint | Request | Response | Notes |
|---|---|---|---|
| `GET /` | — | HTML | CSP nonce injected into the embedded template |
| `GET /health` | — | `{"status":"ok","version":5,"algorithm":"ac3x","modes":[...]}` | Same fields |
| `POST /encrypt` | `{"message": "...", "mode": "fips"}` | `{"ciphertext": "...", "mode": "fips"}` | Default mode `fips` |
| `POST /decrypt` | `{"ciphertext": "..."}` | `{"plaintext": "...", "mode": "..."}` | Auto-detects prefix |
| `POST /encrypt-file` | multipart `file`, optional `mode` | `application/octet-stream`, `.ac3` attachment | Default `fips` |
| `POST /decrypt-file` | multipart `file` | decrypted attachment | Strips `.ac3` |

Behaviour preserved:

- `Content-Type` must be `application/json` for the text endpoints (`415`
  otherwise).
- Missing/empty fields → `400`; oversized text → `413`.
- Request bodies capped at **64 MB**; text messages at **8 MB**.
- Invalid/tampered input → `400` with a reason, never a stack trace.
- Per-IP fixed-window rate limit: `AC3_RATE_LIMIT` requests/minute, default
  `120`, `0` disables.
- CORS off unless `AC3_ALLOWED_ORIGINS` lists exact origins.
- Security headers on every response: `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy`, `Cache-Control: no-store`, and CSP. The UI response
  uses a fresh nonce for its inline `<style>`/`<script>`; API responses use the
  restrictive no-script CSP.
- Download filenames are reduced to a basename, control characters and quotes
  are stripped, and the UTF-8 form is sent via `filename*=UTF-8''...`.
- The listener binds **127.0.0.1 only**.

The web UI is a direct port: tabs/cards, mode selectors, swap/copy/clear,
status messaging, blob download construction via DOM APIs, and the comment
explaining why `innerHTML` is never used for server-provided filenames.

---

## 8. Intentional deviations

These are the only behavioural differences. Each is deliberate and low-risk.

### 8.1 Runtime and dependencies

Python uses `cryptography` + Flask + Werkzeug + `argparse`; Rust uses RustCrypto
(`aes`, `aes-gcm`, `cmac`, `ctr`, `hmac`, `sha2`, `x25519-dalek`) and
Axum/Hyper/Tokio/clap. This changes performance and deployment, not bytes on
the wire.

### 8.2 Default `.env` path

Python resolves `DEFAULT_ENV_PATH` relative to the package root. A Rust binary
cannot reliably know the source checkout at runtime, so the Rust default is:

1. `AC3_ENV_PATH` if set, otherwise
2. `.env` in the current working directory.

This is the only path-resolution change. Pass `--env PATH` (CLI) or set
`AC3_ENV_PATH` (server) for explicit control.

### 8.3 Logging

Python writes a rotating `project_logs.log`. Rust logs through `tracing` to
stdout/stderr, controlled by `RUST_LOG` (default
`ac3_server=info,tower_http=info`). As before, **message contents are never
logged**; only modes, sizes, filenames, and outcome classes.

### 8.4 Windows atomic replace

On POSIX, both implementations use an atomic rename. On Windows, `rename`
refuses to replace an existing file; the Rust fallback removes the target and
renames again. That leaves a very small non-atomic window. The Python reference
uses `os.replace` (which maps to `MoveFileEx`). This affects only explicit
overwrites on Windows; both implementations stage output and only commit after
successful authentication.

### 8.5 Server upload handling

Werkzeug may spool large multipart bodies to disk. Axum buffers the single
uploaded `file` field in memory, bounded by the same 64 MB `DefaultBodyLimit`.
The cap and observable behaviour are identical; peak memory differs.

### 8.6 413 response formatting

Axum's body-limit rejection is plain text by default. A middleware rewrites any
`413` into the same JSON shape as Flask (`{"error": "Request exceeds the 64 MB
upload limit"}`).

### 8.7 CORS availability

The Python app raises if `AC3_ALLOWED_ORIGINS` is set but `flask-cors` is not
installed. The Rust server always supports exact-origin CORS; when the variable
is unset, CORS remains disabled.

### 8.8 CLI error text and parser

`clap` produces its own usage/help/error text and argument validation messages.
Commands, defaults, choices, and exit codes match; wording may differ.

### 8.9 SIV key flexibility

The Rust SIV primitive accepts 32/48/64-byte keys so the RFC 5297 A.1/A.2
vectors can be tested directly. AC3 `AC3S` envelopes always use the 64-byte
key derived by `ac3x/v4/siv/key`, so this does not change the protocol.

### 8.10 Legacy formats

- `AC3X3` streams: decrypt only, same as the current Python implementation.
- Session v4 envelopes: decrypt only; new envelopes are v5/HPKE.
- Legacy text envelopes (`AC3v2.`, `AC3V2`, `AC3A.`) remain rejected.

### 8.11 Research/evaluation scripts

`legacy/python/evaluation/` remains Python. Those scripts benchmark and analyse the reference
implementation; porting them would add no protocol coverage. Throughput
comparisons should be measured locally rather than assumed.

### 8.12 Test count and naming

The Rust suite contains 70 workspace tests; the Python reference suite contains
211 tests. These totals count different test cases and are not a coverage
comparison. See §10 for the Rust test mapping.

---

## 9. Build, run, test

### Prerequisites

- Stable Rust (`rustc`/`cargo`). The workspace declares `rust-version = "1.88"`;
  it is developed and verified with current stable.
- Python 3.11+ only for the optional interop/conformance generators.

### Build and check

```bash
cd rust
cargo build --workspace --release
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

Binaries:

```text
rust/target/release/ac3          # CLI        (ac3.exe on Windows)
rust/target/release/ac3-server   # HTTP + UI  (ac3-server.exe on Windows)
```

### Run the CLI

```bash
cd rust
cargo run -p ac3-cli --release -- encrypt "hello" --env ../.env
cargo run -p ac3-cli --release -- decrypt "AC3X...." --env ../.env
cargo run -p ac3-cli --release -- encrypt-file ../video.mp4 --chunk-size 1048576
cargo run -p ac3-cli --release -- keygen --rotate
```

Or use the built binary directly:

```bash
rust/target/release/ac3 encrypt "hello"
```

### Run the server

```bash
cd rust
AC3_ENV_PATH=../.env AC3_PORT=8080 cargo run -p ac3-server --release
# open http://127.0.0.1:8080
```

PowerShell:

```powershell
$env:AC3_ENV_PATH = "..\.env"
$env:AC3_PORT = "8080"
cargo run -p ac3-server --release
```

Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `AC3_ENV_PATH` | `./.env` | Key-store path |
| `AC3_PORT` | `8080` | Listen port (host is fixed to 127.0.0.1) |
| `AC3_RATE_LIMIT` | `120` | Requests/minute per IP; `0` disables |
| `AC3_ALLOWED_ORIGINS` | unset | Comma-separated exact CORS origins |
| `AC3_DEBUG` | unset | Logs a warning if truthy; never enables a debugger |
| `AC3_MASTER_KEY` | from `.env` | Process-environment override |
| `AC3_X25519_SK` | from `.env` | Static session private key |
| `RUST_LOG` | `ac3_server=info,tower_http=info` | Tracing filter |

### Library example

```rust
use ac3::{CMainController, Mode};

fn main() -> ac3::Result<()> {
    let controller = CMainController::new_default()?;

    let token = controller.encrypt("hello", Mode::Fips)?;
    assert_eq!(controller.decrypt(&token)?, "hello");

    let encrypted = controller.encrypt_file(
        "notes.txt",
        None::<&std::path::Path>,
        Mode::Fips,
        None,
    )?;
    controller.decrypt_file(&encrypted, None::<&std::path::Path>)?;
    Ok(())
}
```

Low-level ciphers (`Ac3Cipher`, `FipsCipher`, `SivCipher`, `SessionCipher`) are
also public for callers that need per-mode control.

---

## 10. Conformance and interoperability evidence

### 10.1 Byte-exact vectors from the Python reference

`rust/conformance/python-vectors.json` is generated by
`rust/conformance/gen_python_vectors.py` running the **Python** implementation
with fixed inputs:

- master `000102…1e1f`, nonce16 `001122…eeff`, nonce12 `000102…0b`,
  X25519 sk `989045f8…7d75`.
- Classic text and empty text.
- Classic v4 stream (chunk size 8).
- Classic v3 legacy stream (chunk size 128), built as in the Python test.
- SIV text.
- FIPS text and FIPS stream (chunk size 8).
- X25519 public key and a full session v5 token.

`crates/ac3/src/conformance.rs` asserts these values (or decrypts them) from
Rust. Any wire-format regression fails immediately.

Regenerate after a deliberate format change:

```bash
python rust/conformance/gen_python_vectors.py > rust/conformance/python-vectors.json
```

### 10.2 Published RFC vectors

| Standard | Vector | Test |
|---|---|---|
| RFC 5869 | HKDF-SHA256 Test Case 1 | `util::tests::hkdf_matches_rfc5869_case_1` |
| RFC 5297 | A.1 deterministic AEAD | `siv::tests::rfc5297_a1_deterministic_vector` |
| RFC 5297 | A.2 nonce-based AEAD | `siv::tests::rfc5297_a2_nonce_vector` |
| RFC 9180 | A.7.1 DHKEM(X25519, HKDF-SHA256) key pairs | `hpke::tests::derive_key_pair_matches_rfc` |
| RFC 9180 | A.7.1 SetupBaseS/SetupBaseR + exporter | `hpke::tests::setup_and_export_match_rfc` |

### 10.3 Adversarial coverage

`crates/ac3/tests/security.rs` contains 26 tests covering:

- Classic text: body/nonce/tag/key-ID tampering, wrong key, empty input,
  non-UTF-8 plaintext, non-canonical base64, legacy/garbage envelopes.
- Classic streams: round-trips at chunk boundaries (`0`, `1`, `15`, `16`, `17`,
  multi-chunk), a single-bit flip at **every** byte offset, truncation,
  trailing data, reordering, cross-stream splicing, missing final flag,
  non-final length forgery, magic downgrade, oversized chunk declarations,
  garbage headers, and encoding bounds.
- FIPS text: field tampering, commitment stripping, commitment bit flip,
  unknown key ID, wrong key.
- FIPS streams: the same structural attacks, magic bump, chunk bounds.
- SIV: field tampering, truncated output, wrong key.
- Session: field tampering, unknown key ID, wrong recipient, cross-deployment
  rejection, env-backed requirement.
- Passphrase: RFC 9106 Argon2id primitive vector, wrong-passphrase rejection,
  and envelope tampering.
- Rotation: classic/SIV/FIPS/session text and FIPS streams survive rotation;
  new envelopes use the new key ID; unknown versions are rejected.
- Key management: persistence, preservation of unrelated `.env` entries,
  invalid hex/length rejection, raw-manager rotation refusal.
- Controller: default targets, `.ac3` suffix, no-clobber, idempotent decrypt,
  failed-decrypt atomicity (no target, no staging files), missing inputs,
  text-only mode rejection, zero chunk size, and file migration failure cleanup.

### 10.4 Black-box cross-language check

```bash
cargo build -p ac3-cli
python rust/conformance/interop_check.py
```

Verified locally:

```text
OK text  classic  rust<->rust  rust->python  python->rust
OK text  siv      rust<->rust  rust->python  python->rust
OK text  session  rust<->rust  rust->python  python->rust
OK text  fips     python->rust
OK file  classic  rust<->rust  rust->python  python->rust
OK file  fips     rust<->rust  rust->python  python->rust
OK rotate   old Python ciphertext survives; new Rust token decrypts
ALL INTEROP CHECKS PASSED
```

The harness runs both programs as black boxes and compares plaintext and file
hashes; it is independent of the embedded test vectors.

---

## 11. Security posture (unchanged guarantees, new implementation)

- **Encrypt-then-MAC / AEAD discipline** is preserved.
- **Strict envelope parsing**: exact field counts, canonical base64url, no
  non-standard alphabet or padding, legacy prefixes rejected with actionable
  errors.
- Tag, bind, and key-ID byte comparisons use the shared `subtle` equality
  helper.
- **Handshake-before-decrypt** for session v5.
- **Atomic file commits**: output is staged in a sibling temp file and renamed
  only after the whole stream authenticates. A failed decrypt leaves no partial
  target and no staging file.
- **No secret logging**: only modes, sizes, filenames, and outcome classes.
- **Server hardening**: loopback bind, 64 MB body cap, 8 MB text cap, per-IP
  rate limit, CORS off by default, CSP nonce, nosniff, frame-deny, no-referrer,
  permissions policy, no-store, and no `Server` header.
- **`#![forbid(unsafe_code)]`** in the library; no hand-written unsafe blocks.
- **RustCrypto backends** are widely used but, like any dependency, should be
  tracked for advisories (`cargo audit`).

The honest limitations in §14 still apply. The rewrite does not add
cryptographic strength to the thesis layers.

---

## 12. Operations

### First run

```bash
ac3 keygen            # creates AC3_MASTER_KEY in AC3_ENV_PATH or ./.env
ac3 keygen --show     # only if you must export the key
```

### Rotation

```bash
ac3 keygen --rotate
```

The old key moves to `AC3_MASTER_KEY_V{n}`. Key-managed formats use a 4-byte
key ID, and decryption resolves active-then-archive keys, so data encrypted
under archived keys can still be read. Passphrase envelopes are separate.
Back up the whole `.env`, not just the active key, or rotated data becomes
unrecoverable.

### Session mode

The first session operation provisions `AC3_X25519_SK` in the same `.env`.
Back it up with the master key: opening an `AC3E` envelope requires both the
master key (for bind authentication) and the static X25519 private key.

### Deployment

- Run `ac3-server` behind a TLS reverse proxy if it must be reachable beyond
  localhost. The binary intentionally binds `127.0.0.1`.
- Keep `.env` out of source control and restrict its permissions.
- Use `AC3_RATE_LIMIT` for a single-process deployment; the limiter is
  in-memory and per-process, like the Flask app.

---

## 13. Performance and memory

- File encryption/decryption uses streaming APIs that read, transform, write,
  and commit chunks incrementally.
- The Rust server buffers one upload up to the 64 MB cap; the CLI has no such
  limit and streams files of any size.
- Python reference measurements are in
  [`docs/evaluation.md`](docs/evaluation.md); Rust measurements are in
  [`docs/results/rust-benchmarks.md`](docs/results/rust-benchmarks.md). Results
  are host-specific.

---

## 14. Honest security assessment

Unchanged from [`SECURITY.md`](SECURITY.md):

- AC3-X is an **educational/portfolio** system and has not been independently
  audited.
- The Caesar/transposition layers add no provable strength. Standard
  primitives are used, but the complete constructions have not been
  independently audited.
- Classic-mode nonce reuse is catastrophic; use SIV when nonce uniqueness
  cannot be guaranteed.
- There is no forward secrecy. A compromised `.env` reveals all data encrypted
  under it, and session mode additionally requires the static X25519 key.
- There is no cross-party authenticated key exchange; session bind assumes the
  shared symmetric deployment.
- Streaming decrypt can emit plaintext before the final tag verifies; the
  controller masks this by staging and committing atomically.
- For adversarial production data, use an audited AEAD such as
  `AESGCM`/ChaCha20-Poly1305 directly.

---

## 15. Known gaps and future work

- No Rust port of `legacy/python/evaluation/` (research evidence remains Python).
- No legacy **encrypt** paths for `AC3X3` or session v4; decrypt-only, matching
  the current Python implementation.
- No Ed25519 signatures or cross-party authenticated key exchange.
- Windows explicit-overwrite rename has a small non-atomic window (§8.4).
- The rate limiter is per-process, not distributed.
- No TLS in the server binary; use a reverse proxy.
- Secret buffers use `zeroize` wrappers; this is not an OS-level erasure
  guarantee.
- Dependency advisories should be monitored with `cargo audit`.

---

## 16. File inventory

### Added

- `rust/Cargo.toml`, `rust/Cargo.lock`
- `rust/README.md`
- `rust/crates/ac3/Cargo.toml`
- `rust/crates/ac3/src/{lib,error,util,envelope,keys,core,fips,siv,hpke,session,controller,conformance}.rs`
- `rust/crates/ac3/tests/security.rs`
- `rust/crates/ac3-cli/Cargo.toml`, `rust/crates/ac3-cli/src/main.rs`
- `rust/crates/ac3-server/Cargo.toml`, `rust/crates/ac3-server/src/main.rs`,
  `rust/crates/ac3-server/src/index.html`
- `rust/conformance/{gen_python_vectors.py,python-vectors.json,interop_check.py}`
- `RUST-REWRITE.md`

### Modified

- `README.md` — Rust is now the primary implementation; Python usage marked
  deprecated; build/run/test commands and project layout updated.
- `SECURITY.md` — Rust implementation status, deprecation note, platform notes.
- `SPEC.md` — Rust is the primary reference implementation (formats unchanged).
- `.github/workflows/ci.yml` — Rust format, clippy, test, release, and
  cross-language interop jobs; Python matrix renamed `reference` and repointed
  to `legacy/python/`.
- `.github/dependabot.yml` — pip directory repointed to `/legacy/python`.
- `.gitignore` — ignore `rust/target/`.
- `rust/conformance/{gen_python_vectors.py,interop_check.py}` — add
  `legacy/python` to `sys.path` so the reference stays importable.
- `legacy/python/tests/conftest.py` — import path adjusted for the new location.

### Moved / deprecated

- The Python implementation moved to `legacy/python/` with unchanged source
  contents and a new `legacy/python/README.md` deprecation notice. This covers
  `ac3/`, `app.py`, `cli.py`, `templates/`, `tests/`, `evaluation/`, and
  `requirements*.txt`. It remains only to reproduce conformance vectors and
  cross-language interop.

### Unchanged

- The original thesis PDF at the repository root.

---

## 17. Verification checklist

```bash
# Python reference (deprecated)
python -m pytest legacy/python/tests/ -q     # 211 passed

# Rust library + CLI + server
cd rust
cargo fmt --all -- --check                  # clean
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                      # 70 passed

# Cross-language black-box parity
cargo build -p ac3-cli
cd ..
python rust/conformance/interop_check.py    # ALL INTEROP CHECKS PASSED
```

If all four succeed, the Rust rewrite is formatted, lint-clean, conformance-
tested, and interoperable with the Python reference in both directions.
