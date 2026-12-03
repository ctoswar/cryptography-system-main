# Rust benchmark results

Measurements were collected with Criterion 0.5.1 using `rustc 1.100.0
(0ef1bc386 2026-11-09)` on an AMD Ryzen 7 2700 (8 cores, 16 logical
processors), Windows 11 Pro. Criterion used 10 samples, a 100 ms warm-up, and
a 1 second measurement window per case; stream APIs used 1 MiB chunks. Gnuplot
was unavailable, so Criterion used its plotters backend.

The complete set of 68 measurements, mean times, 95% confidence intervals,
and derived MiB/s throughput is in [`rust-throughput.csv`](rust-throughput.csv).
Throughput is computed from Criterion's mean time and the input size. Results
are specific to this machine and run configuration; they are not portable
performance guarantees.

Representative throughput:

| API / input | Mode | Encrypt (MiB/s) | Decrypt (MiB/s) |
|---|---|---:|---:|
| Streaming, 100 MiB | classic | 226.818 | 249.207 |
| Streaming, 100 MiB | fips | 294.434 | 364.701 |
| Text, 10 MiB | classic | 165.964 | 113.012 |
| Text, 10 MiB | siv | 262.234 | 142.186 |
| Text, 10 MiB | fips | 223.986 | 130.453 |
| Text, 10 MiB | session | 193.314 | 111.754 |

Only classic and fips currently expose streaming APIs; SIV and session results
are text API measurements, not 100 MiB streaming results. The feature-gated
classic ablation comparison is described in
[`../ablation.md`](../ablation.md). These benchmarks do not establish security
properties.
