# Contributing

Before opening a pull request, run what CI runs:

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
```

CI also checks that the code builds with the oldest supported Rust, which is
`rust-version` in `Cargo.toml`, and runs `cargo deny check`.

The tests need no Tuta account and never touch your credential store.

Guidelines:

- Keep SDK types inside `tuta` and `mail::tuta`, and use the SDK unmodified.
- A tool that sends or removes something must go through `server::confirm`, belong to
  `WRITE_TOOLS`, and have a test showing that nothing happens without approval.
- Never log or put into an error any mail content, address, token or password.
- Note user-visible changes in `CHANGELOG.md`.

Contributions are licensed under GPL-3.0-or-later.
