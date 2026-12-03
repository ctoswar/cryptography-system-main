"""Generate byte-exact reference vectors from the Python implementation.

Run from the repository root with the project virtualenv:

    .venv/Scripts/python.exe rust/conformance/gen_python_vectors.py \
        > rust/conformance/python-vectors.json

The Python reference now lives under ``legacy/python/``; this script adds that
directory to ``sys.path`` automatically. The Rust conformance tests reproduce
these values, proving the rewrite is wire-compatible with the reference
implementation.
"""

import hashlib
import hmac
import io
import json
import os
import sys
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
PY_ROOT = ROOT / "legacy" / "python"
if str(PY_ROOT) not in sys.path:
    sys.path.insert(0, str(PY_ROOT))

from ac3 import AC3Cipher, FIPSCipher, SIVTextCipher, SessionCipher
from ac3.core import LEGACY_HEADER_SIZE, STREAM_MAGIC, _KeySchedule
from ac3.keys import KeyManager, key_id

MASTER = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
NONCE16 = bytes.fromhex("00112233445566778899aabbccddeeff")
NONCE12 = bytes(range(12))
XSK = bytes.fromhex("989045f8de2e8a11a3dddf30527317ff1d75e79e85112f94a2bed5dd0e717d75")

out = {}
out["master"] = MASTER.hex()
out["key_id"] = key_id(MASTER).hex()

classic = AC3Cipher(MASTER)
out["classic_text"] = classic.seal_deterministic(b"AC3-X", NONCE16)
out["classic_empty"] = classic.seal_deterministic(b"", NONCE16)

src = io.BytesIO(b"AC3-X hybrid vector payload")
dst = io.BytesIO()
classic.encrypt_stream(src, dst, chunk_size=8, nonce=NONCE16)
out["classic_stream_nonce"] = NONCE16.hex()
out["classic_stream_v4"] = dst.getvalue().hex()

# Legacy pre-v4 (AC3X3, no key ID) stream, built exactly like
# tests/test_hybrid.py::test_legacy_stream_still_decrypts.
legacy_data = b"pre-v4 stream content" * 20
legacy_nonce = NONCE16
legacy_chunk_size = 128
ks = _KeySchedule(MASTER, legacy_nonce, domain=b"stream")
header = STREAM_MAGIC + legacy_nonce + legacy_chunk_size.to_bytes(4, "big")
mac = hmac.new(ks.mac_key, digestmod=hashlib.sha256)
mac.update(header)
frames = bytearray()
chunks = [
    legacy_data[i : i + legacy_chunk_size]
    for i in range(0, len(legacy_data), legacy_chunk_size)
]
for index, chunk in enumerate(chunks):
    flag = 1 if index == len(chunks) - 1 else 0
    processed = classic._transform_chunk(chunk, ks, index)
    frame = bytes([flag]) + len(processed).to_bytes(4, "big") + processed
    mac.update(frame)
    frames += frame
assert len(header) == LEGACY_HEADER_SIZE
out["classic_stream_v3_legacy"] = (header + bytes(frames) + mac.digest()).hex()
out["classic_stream_v3_legacy_plaintext"] = legacy_data.hex()

siv = SIVTextCipher(MASTER)
with mock.patch("ac3.siv.secrets.token_bytes", return_value=NONCE12):
    out["siv_text"] = siv.encrypt("AC3-X SIV vector")

fips = FIPSCipher(MASTER)
with mock.patch("ac3.fips.secrets.token_bytes", return_value=NONCE12):
    out["fips_text"] = fips.encrypt("AC3-X FIPS vector")
with mock.patch(
    "ac3.fips.secrets.token_bytes",
    side_effect=[bytes(range(16)), bytes(range(8))],
):
    out["fips_stream"] = fips.encrypt_bytes(
        b"AC3-X FIPS stream vector payload", chunk_size=8
    ).hex()

with tempfile.TemporaryDirectory() as td:
    env = Path(td) / ".env"
    env.write_text(
        f"AC3_MASTER_KEY={MASTER.hex()}\nAC3_X25519_SK={XSK.hex()}\n",
        encoding="utf-8",
    )
    os.environ.pop("AC3_MASTER_KEY", None)
    km = KeyManager(env_path=env)
    session = SessionCipher(km.master_key, km)
    out["x25519_sk"] = XSK.hex()
    out["x25519_pk"] = km.x25519_public_key().hex()
    out["session_plaintext"] = "AC3-X session vector"
    out["session_token"] = session.encrypt(
        out["session_plaintext"], km.x25519_public_key()
    )

print(json.dumps(out, indent=2))
