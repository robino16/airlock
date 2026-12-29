# Rust

Add the release age to `.cargo/config.toml`, commit `Cargo.lock`, and pin the toolchain in `rust-toolchain.toml`. Steps for the pipeline (the local check script runs `cargo fmt --all` without `--check`, and only warns on `cargo audit`):

```bash
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo audit # in pull requests, blocks only when Cargo.toml or Cargo.lock changed, like the other audits
```

`cargo audit` is a separate tool, so ask first: `cargo install cargo-audit --version <VERSION> --locked`.
