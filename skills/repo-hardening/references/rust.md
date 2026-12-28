# Rust

Add the release age to `.cargo/config.toml`, commit `Cargo.lock`, and pin the toolchain in `rust-toolchain.toml`. For the check script:

```bash
check "Format" cargo fmt --all --check
check "Clippy" cargo clippy --locked --all-targets -- -D warnings
check "Rust tests" cargo test --locked
check_if_changed "Rust vulnerabilities" cargo audit # and with check in the audit target
```

`cargo audit` is a separate tool, so ask first: `cargo install cargo-audit --version <VERSION> --locked`.
