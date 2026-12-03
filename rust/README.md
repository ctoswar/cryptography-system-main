# AC3-X — Rust workspace

Rust implementation of AC3-X. Shared envelopes and streams are checked for
Python interoperability; the Rust-only `AC3P` passphrase envelope has no
Python equivalent. The original Python implementation is retained under
[`../legacy/python/`](../legacy/python/) as a deprecated reference.

See [`../RUST-REWRITE.md`](../RUST-REWRITE.md) for the full change log,
architecture, Python→Rust API map, intentional deviations, and verification
evidence.

## Layout

```text
crates/ac3/         library: classic, SIV, FIPS, HPKE session, key management
crates/ac3-cli/     `ac3` binary
crates/ac3-server/  Axum HTTP API + embedded web UI
conformance/        Python vector generator and cross-language interop harness
```

## Build and test

Requires stable Rust 1.88 or newer and Cargo.

```bash
cargo build --workspace --release
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

Binaries: `target/release/ac3` and `target/release/ac3-server` (`.exe` on
Windows).

## CLI

```bash
cargo run -p ac3-cli -- encrypt "secret message"            # classic (AC3X)
cargo run -p ac3-cli -- encrypt "message" --mode siv        # AC3S
cargo run -p ac3-cli -- encrypt "message" --mode session    # AC3E (self)
cargo run -p ac3-cli -- decrypt "AC3X...."                  # auto-detects
cargo run -p ac3-cli -- encrypt-file video.mp4              # fips -> .mp4.ac3
cargo run -p ac3-cli -- decrypt-file video.mp4.ac3
cargo run -p ac3-cli -- keygen --rotate
```

Defaults match the Python CLI: `classic` for text, `fips` for files. Rust also
adds passphrase text encryption and the `migrate` command; see the root README
for examples.

## Server

```bash
# PowerShell
$env:AC3_ENV_PATH = "..\.env"
$env:AC3_PORT = "8080"
cargo run -p ac3-server --release
# open http://127.0.0.1:8080
```

The listener binds `127.0.0.1` only. Environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `AC3_ENV_PATH` | `./.env` | Key-store path |
| `AC3_PORT` | `8080` | Listen port |
| `AC3_RATE_LIMIT` | `120` | Requests/minute per IP; `0` disables |
| `AC3_ALLOWED_ORIGINS` | unset | Comma-separated exact CORS origins |
| `AC3_MASTER_KEY` | from `.env` | Process-environment override |
| `RUST_LOG` | `ac3_server=info,tower_http=info` | Tracing filter |

## Library

```rust
use ac3::{CMainController, Mode};

fn main() -> ac3::Result<()> {
    let controller = CMainController::new_default()?;
    let token = controller.encrypt("hello", Mode::Fips)?;
    assert_eq!(controller.decrypt(&token)?, "hello");
    Ok(())
}
```

## Cross-language conformance

From the repository root, with the Python reference installed and the Rust CLI
built:

```bash
cargo build -p ac3-cli --manifest-path rust/Cargo.toml
python rust/conformance/interop_check.py
```

The harness runs both implementations as black boxes and checks shared text
modes and both shared file-stream modes in both directions. `AC3P` is
Rust-only.
