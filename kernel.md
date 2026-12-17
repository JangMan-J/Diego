# Kernel — `GoneIn60ms` (`diego`)

Fast static recovery, call-graph analysis, release diffing, and targeted `-noanalysis` headless Ghidra decompilation for stripped Go (`pclntab` + RTTI) and native (`.eh_frame`) binaries without full-program auto-analysis crawls.

## Capabilities & Settling Checks

1. **Multi-container Go `pclntab` recovery (ELF64, Mach-O 64, PE64 on `x86_64` & `arm64`)** — recovers Go build version, `pcHeader`, relocated `moduledata`, `[start_va, end_va)` function bounds, and `file:line` origins even when `.gopclntab` is folded into `.lrodata`/`.rdata` or `moduledata` uses `.rela.dyn`. Settled by `tests/integration.rs::cross_format_pclntab_recovery`.
2. **Go RTTI & static `(ptr, len)` string recovery (Go <=1.26 `typelinks`/`itablinks` and Go 1.27+ `typedesclen`/`itaboffset`)** — recovers structs, fields, interfaces, `itab` method tables, and inline/data non-NUL-terminated string literals. Settled by `tests/integration.rs::go_rtti_and_strings_recovery`.
3. **Whole-binary static call graph (`callers` / `callees`)** — resolves direct call/tail-jump edges and RIP/PC-relative closure references across `.text` without launching a JVM. Settled by `tests/integration.rs::callgraph_callers_and_callees`.
4. **Displacement-normalized binary release diffing (`diff`)** — classifies added, removed, modified, and unchanged functions across two builds without false positives from shifted code/data offsets. Settled by `tests/integration.rs::release_diff_ignores_layout_shift`.
5. **Stripped Rust/C++ `.eh_frame` function-boundary & toolchain recovery** — extracts FDE `[start_va, end_va)` function spans, uncapped parallel Rust `core::panic::Location` `.rs:line` descriptors across PIE and static `ET_EXEC` builds, and language/compiler/linker/runtime signatures (`go`, `rust`, `c++`, `c`) even when `.comment` and standard toolchain paths are stripped or remapped. Settled by `tests/integration.rs::stripped_rust_ehframe_recovery` and `tests/integration.rs::hermetic_rust_toolchain_and_large_rodata_recovery`.
6. **Targeted headless Ghidra bridge (`decompile` / `seed-gpr`)** — seeds functions, callee `abi-internal` stubs, `itab` labels, C structs, and fixed-length strings into `-noanalysis` `.gpr` projects compatible with `REA_GHIDRA_PROJECT_PATH` and sequenced via `rea-run`.
