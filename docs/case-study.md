# Case study: rebuilding a broken thesis cipher

AC3-X is a Rust-primary educational rebuild of *AC3 level 5 Encryption
Algorithm with Caesar Cipher and XOR Cipher using Python*, a thesis from STI
College Bacoor (December 2023). The original thesis authors are credited in
the [project citation](../CITATION.cff).

The archived Python reference contains a reconstruction of the earlier
five-layer design and an executable [collapse demonstration](../legacy/python/evaluation/break_v1.py).
The key algebraic issue is that composing repeating-key XOR passes combines
their masks with XOR; repeated layers do not make those passes independent
cryptographic protections. A Caesar substitution does not fix that
composition. The demonstration is historical evidence about that design, not
an assessment of the current Rust modes.

The Rust rewrite preserves the thesis-derived transforms in `classic` mode.
`session` uses that classic pipeline for its inner payload. `siv`, `fips`, and
`passphrase` use other constructions and do not apply the Caesar or
transposition layers. The [mode table](../README.md#modes-and-thesis-layers)
summarizes the distinction.

The layered construction has not received an independent audit. The
Caesar/transposition transforms add no provable strength; details and
limitations are in [`SECURITY.md`](../SECURITY.md) and [`SPEC.md`](../SPEC.md).
