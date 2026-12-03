# Deprecated Python reference

`legacy/python/` is retained for historical reference and interoperability.
It is not the maintained implementation and receives no new features.

From the repository root, install the declared runtime and test dependencies
and run the reference tests:

```bash
python -m pip install -r legacy/python/requirements.txt
python -m pytest legacy/python/tests/ -q
```

## Legacy CLI examples

```bash
python legacy/python/cli.py encrypt "secret message"
python legacy/python/cli.py encrypt "secret message" --mode siv
python legacy/python/cli.py encrypt "secret message" --mode session
python legacy/python/cli.py decrypt "AC3S...."
python legacy/python/cli.py encrypt-file video.mp4
python legacy/python/cli.py decrypt-file video.mp4.ac3
python legacy/python/cli.py keygen --rotate
```

The Python CLI uses `classic` for text and `fips` for file encryption by
default. Its supported text modes are `classic`, `siv`, and `session`.

## Legacy library example

```python
from ac3 import AC3Cipher, CMainController, SIVTextCipher

cipher = AC3Cipher()
token = cipher.encrypt("hello")
assert cipher.decrypt(token) == "hello"

siv = SIVTextCipher(cipher)
assert siv.decrypt(siv.encrypt("example")) == "example"

controller = CMainController()
controller.encrypt_file("notes.txt")
```

## Legacy web application

```bash
python legacy/python/app.py
```

The Python app exposes the historical `/encrypt`, `/decrypt`, `/encrypt-file`,
and `/decrypt-file` routes. Use the Rust server for maintained application
behavior; see [`rust/README.md`](../rust/README.md).
