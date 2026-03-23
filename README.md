# oxide-sifter

`oxide-sifter` is a Rust x86 instruction analysis and anomaly-scanning framework inspired by Christopher Domas' [`sandsifter`](https://github.com/xoreaxeaxeax/sandsifter).

It is not a line-by-line port and it does not claim feature parity with the original research tool. The goal here is different: build a clean, testable, modern Rust codebase around the same core idea.

## What it does

- generates candidate x86 instruction bytes
- decodes them with multiple decoder oracles
- supports replayable host execution on Linux `x86_64`
- records structured JSONL scan artifacts
- summarizes results for follow-on analysis

## Why this repo exists

The original `sandsifter` is important research code, but it is shaped like research code:

- large C injector
- Python orchestration and summarization
- curses UI
- strong Linux/x86 assumptions

`oxide-sifter` keeps the spirit while making different engineering tradeoffs:

- Rust workspace with explicit crate boundaries
- safe Rust by default
- narrow, reviewable `unsafe` boundary for host execution
- deterministic generation and replay
- machine-readable output artifacts

## Current scope

Implemented:

- workspace and crate layout
- deterministic random candidate generation
- dual decoder oracles: `iced-x86` and `yaxpeax-x86`
- JSONL run logging
- `scan`, `replay`, `replay-fixtures`, `summarize`, and `benchmark` commands
- Linux `x86_64` host executor

Not claimed:

- feature parity with `sandsifter`
- native-hardware undocumented-instruction research results
- polished replacement for the original tool

## Validation status

Validated locally:

- full workspace `cargo test`
- sample scan generation
- fixture replay
- benchmark generation

Validated in Docker on `linux/amd64`:

- Linux executor tests pass
- `replay --exec host 90` returns `retired:1`
- denylisted instructions such as `0f05`, `f4`, and `cc` return `unsupported`

Still pending:

- native Linux `x86_64` hardware validation outside Docker emulation

That distinction matters. Docker validation is useful, but it is not the same as running on a real x86_64 Linux host.

## Architecture

```mermaid
flowchart LR
    Generator["generator\ncandidate bytes"] --> Core["core\nrecord + classify"]
    Oracle["oracle\niced-x86 + yaxpeax-x86"] --> Core
    Executor["executor\nDryRun + Linux host execution"] --> Core
    Core --> Storage["storage\nJSONL artifacts"]
    Core --> CLI["cli\nscan / replay / summarize / benchmark"]
```

Design rules:

- keep parsing, classification, and persistence in safe Rust
- isolate host execution behind one trait and one crate
- make every run replayable from structured artifacts
- keep unsafe operations explicit and localized

## Workspace layout

- `crates/oxide-sifter-core`: shared types, parsing, classification, summaries
- `crates/oxide-sifter-generator`: candidate generation strategies
- `crates/oxide-sifter-oracle`: decoder backends
- `crates/oxide-sifter-executor`: execution abstraction and Linux `x86_64` host probe
- `crates/oxide-sifter-storage`: JSONL persistence
- `crates/oxide-sifter-cli`: user-facing commands

## Quick start

```bash
cargo run -p oxide-sifter-cli -- scan --count 5 --seed 7
```

Replay a specific instruction:

```bash
cargo run -p oxide-sifter-cli -- replay 0f0b
```

Run the built-in fixtures:

```bash
cargo run -p oxide-sifter-cli -- replay-fixtures --output data/samples/replay-fixtures.jsonl
```

Summarize a prior run:

```bash
cargo run -p oxide-sifter-cli -- summarize data/samples/random-smoke.jsonl
```

Generate a benchmark snapshot:

```bash
cargo run -p oxide-sifter-cli -- benchmark --count 20000 --seed 7
```

## Sample artifacts

- [`data/samples/random-smoke.jsonl`](data/samples/random-smoke.jsonl)
- [`data/samples/replay-fixtures.jsonl`](data/samples/replay-fixtures.jsonl)

Current sample snapshot:

- `random-smoke.jsonl`: `16` records, `14` known, `2` unknown, `0` oracle disagreements
- `replay-fixtures.jsonl`: `6` records, all known

Current benchmark snapshot on the development machine:

- host: `macos/aarch64`
- bitness: `64`
- oracle count: `2`
- iterations: `20000`
- elapsed: `0.608s`
- throughput: about `32878 candidates/sec`

## Safety notes

Host execution is intentionally conservative.

- `dry-run` never executes instruction bytes on the host
- `host` execution is available only on Linux `x86_64`
- non-Linux hosts return `Unsupported`
- the Linux executor uses a child process, signal handlers, a timeout alarm, and a denylist for obviously dangerous instructions

Current remaining risks:

- native Linux `x86_64` validation is still pending
- retired-length behavior should still be tested on a wider instruction set
- the denylist should still be reviewed against real Linux runs

## Comparison with `sandsifter`

What this repo keeps:

- instruction-byte scanning as the core idea
- replayable workflows
- focus on decoder vs execution behavior

What it changes:

- Rust workspace instead of mixed C/Python
- modular crates instead of a monolithic injector plus scripts
- JSONL artifacts instead of ad hoc logs
- multiple decoder oracles
- portfolio-quality docs, testing, and build hygiene

What `sandsifter` still does better:

- deeper low-level search modes
- stronger native Linux/x86 lineage
- closer alignment with real undocumented-instruction research

## Public positioning

Accurate:

- “Rust x86 instruction analysis framework inspired by `sandsifter`”
- “Modern Rust reinterpretation with replayability, structured outputs, and a contained unsafe boundary”

Not accurate yet:

- “polished Rust rewrite of `sandsifter`”
- “drop-in replacement”
- “feature-parity successor”

## References

- [`sandsifter`](https://github.com/xoreaxeaxeax/sandsifter)
- [Breaking the x86 ISA whitepaper](https://github.com/xoreaxeaxeax/sandsifter/blob/master/references/domas_breaking_the_x86_isa_wp.pdf)
- [`iced-x86` docs](https://docs.rs/iced-x86/latest/iced_x86/)
- [`yaxpeax-x86` docs](https://docs.rs/yaxpeax-x86/latest/yaxpeax_x86/)
