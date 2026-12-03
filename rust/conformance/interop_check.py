#!/usr/bin/env python3
"""Cross-language interoperability check: Python reference vs Rust rewrite.

This script checks wire compatibility for the text and file modes implemented
by both versions. The Rust-only AC3P passphrase format is not covered.

Usage (from the repository root, after ``cargo build``)::

    python rust/conformance/interop_check.py

Set ``AC3_BIN`` to point at a specific ``ac3`` binary; otherwise the script
looks in ``rust/target/debug`` and ``rust/target/release``.

The check is intentionally independent of the embedded unit-test vectors: it
runs both programs as black boxes and compares their bytes.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PY_ROOT = ROOT / "legacy" / "python"
if str(PY_ROOT) not in sys.path:
    sys.path.insert(0, str(PY_ROOT))

from ac3 import CMainController  # noqa: E402  (path set above)

MASTER = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
X25519_SK = "989045f8de2e8a11a3dddf30527317ff1d75e79e85112f94a2bed5dd0e717d75"
TEXT_MODES = ("classic", "siv", "session")
FILE_MODES = ("classic", "fips")


def find_binary() -> Path:
    override = os.environ.get("AC3_BIN")
    if override:
        candidate = Path(override)
        if candidate.is_file():
            return candidate
        raise SystemExit(f"AC3_BIN does not exist: {candidate}")
    names = ["ac3.exe", "ac3"] if os.name == "nt" else ["ac3", "ac3.exe"]
    for profile in ("debug", "release"):
        for name in names:
            candidate = ROOT / "rust" / "target" / profile / name
            if candidate.is_file():
                return candidate
    raise SystemExit(
        "ac3 binary not found; run `cargo build -p ac3-cli` first "
        "or set AC3_BIN"
    )


def run(binary: Path, *args: str) -> str:
    result = subprocess.run(
        [str(binary), *args],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    return result.stdout.strip()


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def main() -> int:
    binary = find_binary()
    # The Python KeyManager gives process-environment keys precedence; make
    # sure a developer shell does not override the fixture file.
    os.environ.pop("AC3_MASTER_KEY", None)

    with tempfile.TemporaryDirectory(prefix="ac3-interop-") as td:
        tmp = Path(td)
        env_file = tmp / ".env"
        env_file.write_text(
            f"AC3_MASTER_KEY={MASTER}\nAC3_X25519_SK={X25519_SK}\n",
            encoding="utf-8",
        )
        controller = CMainController(env_path=env_file)

        print(f"binary: {binary}")
        print("=" * 68)

        # ---- text: Rust -> Rust, Rust -> Python, Python -> Rust ----------
        for mode in TEXT_MODES:
            message = f"interop text [{mode}] ✓"
            rust_token = run(
                binary, "encrypt", message, "--mode", mode, "--env", str(env_file)
            )
            assert rust_token.startswith(
                {"classic": "AC3X.", "siv": "AC3S.", "session": "AC3E."}[mode]
            ), rust_token
            assert run(binary, "decrypt", rust_token, "--env", str(env_file)) == message
            assert controller.decrypt(rust_token) == message
            python_token = controller.encrypt(message, mode=mode)
            assert (
                run(binary, "decrypt", python_token, "--env", str(env_file))
                == message
            )
            print(f"OK text  {mode:8s} rust<->rust  rust->python  python->rust")

        # FIPS text is controller/library-only (the reference CLI does not
        # expose it either); Python -> Rust covers the wire format here, and
        # AC3F vectors are asserted byte-for-byte in the Rust test suite.
        fips_message = "interop text [fips] ✓"
        python_fips = controller.encrypt(fips_message, mode="fips")
        assert python_fips.startswith("AC3F.")
        assert (
            run(binary, "decrypt", python_fips, "--env", str(env_file))
            == fips_message
        )
        print("OK text  fips     python->rust")

        # ---- files: both directions, both stream modes -------------------
        plain = tmp / "payload.bin"
        plain.write_bytes(bytes((i * 37) % 251 for i in range(25_000)))
        expected_hash = sha256(plain)

        for mode in FILE_MODES:
            # Rust encrypt -> Rust decrypt
            rust_enc = tmp / f"rust-{mode}.ac3"
            run(
                binary,
                "encrypt-file",
                str(plain),
                str(rust_enc),
                "--mode",
                mode,
                "--chunk-size",
                "97",
                "--env",
                str(env_file),
            )
            rust_dec = tmp / f"rust-{mode}.out"
            run(binary, "decrypt-file", str(rust_enc), str(rust_dec), "--env", str(env_file))
            assert sha256(rust_dec) == expected_hash

            # Python decrypt of Rust ciphertext
            py_dec = tmp / f"py-{mode}.out"
            controller.decrypt_file(rust_enc, py_dec)
            assert sha256(py_dec) == expected_hash

            # Python encrypt -> Rust decrypt
            py_enc = tmp / f"py-{mode}.ac3"
            controller.encrypt_file(plain, py_enc, mode=mode, chunk_size=97)
            rust_from_py = tmp / f"rust-from-py-{mode}.out"
            run(
                binary,
                "decrypt-file",
                str(py_enc),
                str(rust_from_py),
                "--env",
                str(env_file),
            )
            assert sha256(rust_from_py) == expected_hash
            print(f"OK file  {mode:8s} rust<->rust  rust->python  python->rust")

        # ---- rotation: a token from before rotation still decrypts ------
        before = controller.encrypt("rotation interop", mode="fips")
        run(binary, "keygen", "--rotate", "--env", str(env_file))
        rotated = CMainController(env_path=env_file)
        assert rotated.decrypt(before) == "rotation interop"
        rotated_token = rotated.encrypt("after rotation", mode="fips")
        assert (
            run(binary, "decrypt", rotated_token, "--env", str(env_file))
            == "after rotation"
        )
        print("OK rotate   old Python ciphertext survives; new Rust token decrypts")

        print("=" * 68)
        print("ALL INTEROP CHECKS PASSED")

    return 0


if __name__ == "__main__":
    sys.exit(main())
