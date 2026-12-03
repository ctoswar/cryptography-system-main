# Deprecated — Python reference implementation

> **Status: deprecated / reference only.**
>
> The supported implementation is the Rust workspace in [`../../rust/`](../../rust/).
> This Python tree is retained solely as the historical reference that produced
> the byte-exact conformance vectors and to keep cross-language interoperability
> tests reproducible. It is no longer the primary implementation and receives
> no new features.

## What is here

| Path | Purpose |
|---|---|
| `ac3/` | Original Python library (classic, SIV, FIPS, HPKE session) |
| `app.py` | Flask HTTP API + web UI |
| `cli.py` | Python command-line interface |
| `templates/` | Flask web UI template |
| `tests/` | Original pytest suite (211 tests) |
| `evaluation/` | Research/benchmark scripts for the thesis |
| `requirements*.txt` | Python dependencies |

## Running the reference (optional)

```bash
python -m venv .venv
.venv\Scripts\activate          # or: source .venv/bin/activate
pip install -r legacy/python/requirements.txt
python -m pytest legacy/python/tests/ -q
```

From this directory, the module imports work as before:

```bash
python -m pytest tests/ -q
python app.py                   # http://127.0.0.1:8080
```

The Rust conformance scripts add this directory to `sys.path` automatically, so
they continue to work from the repository root.

## Where to go instead

- Rust quick start: [`../../rust/README.md`](../../rust/README.md)
- Full rewrite notes, parity evidence, and deviations:
  [`../../RUST-REWRITE.md`](../../RUST-REWRITE.md)
- Wire format: [`../../SPEC.md`](../../SPEC.md)
