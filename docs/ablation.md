# Experimental classic-mode ablation

The `experimental-classic-ablation` feature adds an AES-256-CTR + HMAC-SHA256
baseline that retains the classic L1 frame but omits the Caesar and
transposition transformations. It is an in-memory benchmark variant only:
it is not a serialized AC3-X envelope, is disabled by default, and is not
wired into the CLI or server. It is not a recommended encryption mode.

Run the comparison on the same host used for the Criterion results:

```powershell
cd rust
cargo bench -p ac3 --features experimental-classic-ablation --bench modes
cargo run --release -p ac3 --features experimental-classic-ablation --example ablation_analysis
```

The analysis reports ciphertext-byte Shannon entropy, the chi-square statistic
against a uniform 256-byte distribution, and the fraction of body bytes that
change after flipping one master-key bit while holding plaintext and nonce
fixed. These are descriptive statistics only; they do not establish security
or additional cryptographic strength. AC3-X's Caesar and transposition layers
add no provable strength.

## Results

On an AMD Ryzen 7 2700 (8 cores, 16 logical processors) running Windows 11 Pro
with `rustc 1.100.0 (0ef1bc386 2026-11-09)`, the 10 MiB Criterion measurements
were:

| Variant | Encrypt (MiB/s) | Decrypt (MiB/s) |
|---|---:|---:|
| Full classic core | 280.329 | 253.851 |
| AES-CTR + HMAC ablation | 917.192 | 763.557 |

For a fixed 1 MiB input, nonce, and plaintext, the analysis reported:

| Variant | Ciphertext entropy (bits/byte) | Chi-square | Key sensitivity |
|---|---:|---:|---:|
| Full classic core | 7.999795 | 297.133 | 99.6088% |
| AES-CTR + HMAC ablation | 7.999843 | 229.112 | 99.6100% |

These are descriptive measurements from a single host, not evidence that
either construction is secure or that the omitted layers add cryptographic
strength. Criterion used 10 samples, a 100 ms warm-up, and a 1 second
measurement window per case. Full measurements and confidence intervals are in
[`results/rust-throughput.csv`](results/rust-throughput.csv); the benchmark
environment and scope are documented in
[`results/rust-benchmarks.md`](results/rust-benchmarks.md).
