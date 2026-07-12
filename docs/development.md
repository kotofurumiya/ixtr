# Development

## Build

```sh
# Debug build
cargo build

# Release build
cargo build --release
```

The compiled binary is placed at `target/debug/ixtr` or `target/release/ixtr` respectively.

## Run

```sh
# Run directly via Cargo (debug)
cargo run -- serve

# Or with the service register subcommand
cargo run -- service register --once
```

## Tests

```sh
cargo test
```

## Benchmarks

```sh
cargo bench
```

Benchmark results are written to `target/criterion/`.

## Lint and Format

```sh
cargo fmt
cargo clippy
```

Run these after adding or modifying any `.rs` files.
