# Thesis continuation outline

This is a writing scaffold, not an audit or a source of benchmark claims. The
current project description and mode distinctions are in the [README](../README.md);
the format details are in [`SPEC.md`](../SPEC.md). Historical Python reference
measurements are separately labelled in [`evaluation.md`](evaluation.md), and
Rust measurements are in [`results/rust-benchmarks.md`](results/rust-benchmarks.md).

## Possible research questions

| Question | Evidence to consult |
|---|---|
| What limitation did the thesis-era layered XOR design have? | [Case study](case-study.md) and the [legacy attack demonstration](../legacy/python/evaluation/break_v1.py) |
| Which thesis layers remain in the Rust implementation? | [Mode table](../README.md#modes-and-thesis-layers) and [`SPEC.md`](../SPEC.md) |
| How do measured Python-reference results compare with the current Rust results? | [Evaluation](evaluation.md), [Rust benchmarks](results/rust-benchmarks.md) |
| Which format behaviors are checked by vectors and tests? | [`SPEC.md`](../SPEC.md), [`RUST-REWRITE.md`](../RUST-REWRITE.md), and [Rust CI](../.github/workflows/rust.yml) |

## Suggested chapter map

| Chapter | Repository material |
|---|---|
| Background | Original thesis citation in [`CITATION.cff`](../CITATION.cff) |
| Design | [`SPEC.md`](../SPEC.md) |
| Case study | [`case-study.md`](case-study.md) |
| Measurements | [`evaluation.md`](evaluation.md) and [`results/rust-benchmarks.md`](results/rust-benchmarks.md) |
| Implementation and verification | [`RUST-REWRITE.md`](../RUST-REWRITE.md), Rust tests, and CI |
| Limitations | [`SECURITY.md`](../SECURITY.md) |

## Claim and measurement limits

- The project has not received an independent cryptographic audit.
- Caesar and transposition layers add no provable strength.
- Python-reference benchmarks and statistics are historical, machine-specific
  measurements; they are not Rust measurements or evidence of cryptographic
  security.
- Conformance tests and fuzzing improve implementation checks but do not prove
  the complete construction secure.
