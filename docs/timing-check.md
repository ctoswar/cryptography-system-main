# Decrypt-failure timing check (manual)

Run the measurement on an otherwise idle machine:

```powershell
cd rust
cargo run --release -p ac3 --example decrypt_timing -- 10000
```

The harness interleaves equal numbers of tampered-nonce, tampered-ciphertext,
and tampered AES-GCM-tag decryptions and reports sample means, variances, and
pairwise Welch t-statistics. The returned error is intentionally uniform. A
result with a small t-statistic is not proof of constant-time behavior, and a
large value can reflect scheduler noise, CPU frequency changes, cache state,
or other machine effects. This is a manual diagnostic, not a CI assertion or
a side-channel certification; repeat it under controlled conditions and do
not make a constant-time claim from it.
