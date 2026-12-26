# termirust

A local-first SSH client written in Rust with [GPUI](https://gpui.rs). No account, no
telemetry. The goal is an open alternative to Termius, with self-hosted sync later.

**Status: early development.** Only local terminals work so far. See the
[roadmap](docs/ROADMAP.md).

## Build

Rust is installed at the pinned version by `rustup`. On Windows you also need the Visual
Studio C++ build tools; on Ubuntu run `.github/linux-deps.sh` first.

```sh
cargo run
```

## Shortcuts

| Action | Windows / Linux | macOS |
|---|---|---|
| New terminal | Ctrl+Shift+T | Cmd+T |
| Close tab | Ctrl+Shift+W | Cmd+W |
| Copy / paste | Ctrl+Shift+C / V | Cmd+C / V |
| Scroll a page | Shift+PageUp / PageDown | Shift+PageUp / PageDown |

## Layout

| Crate | Purpose |
|---|---|
| `crates/app` | The GPUI application |
| `crates/terminal` | Terminal emulation and local shells, without any UI |
| `crates/i18n` | English and Turkish texts |

## Development

CI runs these on every pull request:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

Texts live in `crates/i18n/locales`. A test fails when a language misses one.

## Releases

Set the version in `Cargo.toml`, add its section to `CHANGELOG.md`, merge, and push the
tag `vX.Y.Z`. The release is published only if all platforms build.

## License

[Apache-2.0](LICENSE)
