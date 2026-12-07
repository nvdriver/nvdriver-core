# nvdriver-core

Shared, OS-independent Rust core for the nvdriver Linux kernel module and the nvdriver-windows WDDM miniport.

- `nv-core-abi/` (`nv-core-abi`, lib `nv_core_abi`): status codes, wire structs, shared constants.
- `nv-core/` (`nv-core`, lib `nv_core`): GPU bring-up, GSP, RM API, MMU, FIFO, UVM state machines over HAL traits.

Both crates are `#![no_std]` and `#![forbid(unsafe_code)]`. All OS access goes through traits that the platform
repository implements (`src/nvidia/kernel/` in nvdriver, `kernel-wddm/` in nvdriver-windows).

## Rules for code in this repository

- No `unsafe`. No `std` outside `#[cfg(test)]`.
- No OS types or OS calls. Anything that only makes sense in one kernel stays in that platform's repository.
- Non-test code must not lower to `memcpy`/`memset`/`memmove`: the Linux kernel module links these crates with LTO and
  its module gate rejects any such call from a Rust object. Use explicit element loops (see `nv-core/src/le.rs`).
- Must build for `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc` and `x86_64-unknown-none`.

## Checks

```
tools/check.sh
```

runs `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`,
and `cargo build --lib --workspace --target <t>` for the three targets above.

Some `#[ignore]`d tests compare against oracles produced by the Linux repository's maintainer tools. They resolve
those files relative to `CARGO_MANIFEST_DIR/../..`, which is the nvdriver root when the core is checked out as its
`core/` submodule. They do not run in a standalone checkout.

## Origin

Started from the OS-independent cores of github.com/nvdriver/nvdriver (master `900e2cf1`, crates `nv-rs-core` /
`nv-rs-abi`) and github.com/nvdriver/nvdriver-windows (main `66bd7cb`, `nv-win-core` / `nv-win-abi`). The Linux core is
the base; Windows-only pieces and the fixes found by comparing the two cores were merged in. Their history stays in
those repositories.
