# Evaluation and measurements

## Python reference (legacy)

The following measurements belong to the deprecated Python reference
implementation, not the Rust workspace. The recorded environment and raw
values are in [`benchmarks.json`](../legacy/python/evaluation/results/benchmarks.json)
and [`statistics.json`](../legacy/python/evaluation/results/statistics.json).
Benchmark throughput uses decimal MB/s; the 100 MiB payload is 104,857,600
bytes. These measurements are host-specific descriptive results, not security
evidence.

| Payload | Encrypt (MB/s) | Decrypt (MB/s) |
|---:|---:|---:|
| 1 KiB | 5.5 | 7.6 |
| 64 KiB | 242.1 | 218.6 |
| 1 MiB | 208.3 | 175.2 |
| 10 MiB | 198.5 | 191.0 |
| 100 MiB | 161.1 | 158.8 |

The benchmark script records 30 repetitions per payload. On the recorded
machine, the separate 1 KiB latency sample (1,000 observations) has p50 0.111
ms, p95 0.151 ms, and p99 0.200 ms. For the 100 MiB file, recorded peak memory
was 29.4 MB during encryption and 25.2 MB during decryption.

## Statistical profile (Python reference, legacy)

| Measurement | Recorded value | Reference |
|---|---:|---:|
| Key sensitivity | 50.07% ± 1.06% | 50% comparison value |
| Shannon entropy | 7.9771 ± 0.0017 bits/byte | 8.0 maximum |
| Chi-square, 255 degrees of freedom | 289.16 | 293.16 threshold at α = 0.05 |
| Plaintext-bit propagation | 0.087% ± 0.057% | AES-CTR baseline: 0.049% |

These are descriptive statistics only. In particular, entropy and chi-square
results do not demonstrate cryptographic security; stream modes are not
expected to diffuse a plaintext bit across the whole ciphertext.

The legacy scripts are [`benchmarks.py`](../legacy/python/evaluation/benchmarks.py),
[`cipher_stats.py`](../legacy/python/evaluation/cipher_stats.py), and
[`run_all.py`](../legacy/python/evaluation/run_all.py). Python reference tests:
**211 passed** with the dependencies in `legacy/python/requirements.txt`.

## Rust measurements

Rust benchmark results are separate and must not be compared as if measured on
the same runtime or host. See [Rust benchmark results](results/rust-benchmarks.md)
and the [experimental ablation report](ablation.md).
