# Contributing to credsweep

Thanks for helping improve credsweep! Issues and pull requests are welcome. This
repository is a Rust fork of [LVogels/credsweep](https://github.com/LVogels/credsweep), the
original credsweep written in Python.

## Ground rules

- **Never commit a real credential.** Not even an expired or revoked one. All values in
  `tests/fixtures/` are obviously fake (AWS's documented example key, tokens containing
  `FAKE`, synthetic key material). New tests and fixtures must follow the same rule.
- **Keep behavior safe by default.** Findings are masked unless `--raw` is given, and
  private key bodies are never printed, even with `--raw`.
- **Keep it local.** credsweep performs no network requests and must not add any.
- **Only test against systems you own or are explicitly authorized to test.**

## Development setup

You need a stable Rust toolchain (1.87 or newer).

```sh
cargo fmt --all
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
cargo build --release --locked
```

CI runs the same format check, clippy with warnings denied, tests, and a release build on
Ubuntu.

## Project layout

| Path | What it contains |
|---|---|
| `src/main.rs` | CLI arguments, banner/stream handling, exit codes |
| `src/lib.rs` | Crate root and constants |
| `src/rules.rs` | Detection rules, severity, defaults, skip/high-value lists |
| `src/scan.rs` | Rule engine, file decoding and file scanning |
| `src/keys.rs` | Base64 decoding and private-key description (DER/OpenSSH/PuTTY) |
| `src/util.rs` | Entropy, masking, placeholder filters, glob matching |
| `src/walk.rs` | Loop-safe filesystem walker and scan statistics |
| `src/run.rs` | Parallel scanning with progress reporting |
| `src/progress.rs` | Stderr progress bar formatting and rendering |
| `src/output.rs` | Table, JSON and Markdown formatters, summary |
| `src/banner.rs` | ASCII banner and terminal-width wrapping |
| `tests/integration.rs`, `tests/cli.rs` | Rust library and end-to-end CLI tests |
| `tests/fixtures/` | Fake-secret fixture corpus used by the Rust tests |

## Changing detection rules

This Rust crate is the implementation maintained in this fork; the original Python
implementation lives upstream at
[LVogels/credsweep](https://github.com/LVogels/credsweep). When you add or change a rule:

1. Update `src/rules.rs` (and related scan/output code if needed).
2. Add a positive test and a negative test with obviously fake values to
   `tests/integration.rs` (or `tests/cli.rs`).
3. If the rule has a documented `rule_id`, keep it stable and add it to the README table.
4. Run the checks above (format, clippy, tests, release build).

## Pull requests

- Keep changes focused and explain what behavior changed and why.
- Add or update tests for new detections, flags, output formats or edge cases.
- Update `README.md` when user-facing behavior, defaults, options or rules change.
- Make sure `cargo fmt --all --check` and
  `cargo clippy --all-targets --locked -- -D warnings` pass before opening the PR.

## Reporting bugs and security issues

Open a regular GitHub issue for bugs and feature requests (use fake sample data in logs).
For security vulnerabilities in credsweep itself, follow [SECURITY.md](SECURITY.md)
instead of opening a public issue.
