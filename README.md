<div align="center">

<img src=".github/assets/diego-hex-pincer.png" width="85%" alt="Diego: Find, trace, diff, and decompile individual functions in stripped native binaries in seconds">

# Diego

**`diego` — find, trace, diff, and decompile individual functions in stripped native binaries in seconds.**

[What it does](#what-it-does) · [Get started](#get-started) · [Commands](#commands) · [How it works](#how-it-works)

</div>

`diego` answers practical reverse-engineering questions on 64-bit ELF, Mach-O, and PE binaries—what functions exist, who calls what, what structs and strings a package uses, what changed between two releases, and what a specific routine looks like as C pseudocode—without waiting half an hour for Ghidra to auto-analyze the entire executable. Target files are memory-mapped read-only and left untouched on disk.

Built for unencrypted 64-bit `x86_64` and `arm64` binaries that still carry runtime metadata or DWARF `.eh_frame` unwind tables. It does not unpack `UPX` archives, deobfuscate `garble`-scrubbed symbol tables, analyze 32-bit targets, or attach to running processes.

## What it does

- **Instant function and toolchain lookup.** Lists detected source languages (`go`, `rust`, `c++`, `c`), compiler and linker signatures, linked runtimes or allocators, function ranges, and `file:line` origins across stripped binaries via `info` and `search`.
- **Stripped Rust, C++, and Cgo hybrid coverage.** Merges non-overlapping `.eh_frame` procedures and C++/Rust vtables alongside Go `pclntab` routines on Cgo hybrid builds (assigning per-function calling conventions across `abi-internal`, `abi0`, SysV, Win64, and Apple Silicon), and falls back under `--mode auto` to `.eh_frame` alone when Go metadata is absent.
- **Whole-binary call navigation.** Traces incoming callers (`callers`) and outgoing callees or closures (`callees`) across hundreds of thousands of functions in under a second without starting a JVM, including calls routed through `.got` slots.
- **From a string to the code that uses it.** `xref` finds the functions that load a given text, regex match, or data address—directly, through one level of pointer tables, or folded inline as 4–16 byte integer immediates; `function-at` maps code addresses to containing functions, and `strings --xref` lists referencing functions next to each literal.
- **Names and vtables for stripped binaries.** Demangles Rust (`v0` and legacy) and C++ symbols when a symbol table survives, names stripped functions from structured logging/tracing metadata, C++ RTTI vtables, string-keyed registration tables, Rust trait-object vtables, and single-referrer/thunk propagation, and inspects recovered class and trait slot tables via `vtables`.
- **String-keyed dispatch tables.** `dispatch` recovers static tables that map a string key to a handler function, the usual shape behind command, RPC, and plugin registries; `--routers` also flags functions that compare one input against a family of keys.
- **Type, string, and assembly inspection.** Extracts Go struct definitions with field offsets and tags (`types -k struct`), interface dispatch bindings (`types --itabs`), non-NUL-terminated UTF-8 string constants (`strings -f <fn>`), and millisecond native assembly (`disasm`) annotated inline with callees, `.got` slots, vtables, and string slices.
- **Noise-free release diffing.** Compares two builds with `diff <old> <new>` while ignoring shifted memory addresses and alignment padding, isolating functions whose logic, callees, or constants actually changed.
- **Targeted headless Ghidra decompilation.** Decompiles requested functions and an optional `k`-hop callee neighborhood (`decompile -d <depth>`), pre-populating ABI conventions, `noreturn` panic/unwind stubs, `.got` slots, C++/Rust vtables, Go structs and method C prototypes, 16-byte `(ptr, len)` string headers, and `ReferenceManager` call/data xrefs inside a cached `-noanalysis` `.gpr` project that plugs directly into `REA_GHIDRA_PROJECT_PATH`.

## Get started

`info`, `search`, `callers`, `callees`, `xref`, `function-at`, `dispatch`, `vtables`, `disasm`, `types`, `strings`, and `diff` run standalone with no runtime dependencies. `decompile` and `seed-gpr` use a local Ghidra 12.x installation (`GHIDRA_INSTALL_DIR`) and JDK 21+ (`JAVA_HOME`). Install the `diego` binary from crates.io or git:

```sh
cargo install diego-cli
```

Search a stripped Go binary for functions of interest, check who calls one, and decompile just that routine:

```sh
diego search ~/go/bin/app 'internal/config.*Load'
diego callers ~/go/bin/app 'example.com/app/internal/config.Load'
diego decompile ~/go/bin/app 'example.com/app/internal/config.Load'
```

```text
0xe1d9a40	0xe1d9d40	   768	example.com/app/internal/config.Load	internal/config/config.go:173
# callgraph built in 240.0 ms (950000 total edges) — 1 matches:
  ["direct_call"] example.com/app/internal/server.(*Server).loadConfig (0xe620b40) -> example.com/app/internal/config.Load @ 0xe620d20
```

The first `decompile` call creates a reusable `-noanalysis` Ghidra project under `/var/tmp/$USER-diego/projects/` in ~15–20 seconds on a 350+ MB binary; subsequent decompilations against the same binary finish in ~5–7 seconds.

## Commands

| Command | Practical use |
| --- | --- |
| `diego info <bin>` | Report container format, source languages, compiler/linker signatures, linked runtimes, code span, and named/total function counts. |
| `diego search <bin> [pattern]` | Locate functions by regex, literal substring (`-F`), or original source file path (`-s`). |
| `diego callers <bin> <fn>` | See which routines call `<fn>` directly, or walk upstream call chains with `-d <depth>`. |
| `diego callees <bin> <fn>` | Inspect routines and closures invoked by `<fn>` before deciding which helpers to decompile next. |
| `diego xref <bin> <string>` | List functions that reference a literal (`-e` for regex, `--va` for a data address); `-u` gives one row per function. |
| `diego function-at <bin> <0xva...>` | Name the function (and offset) containing each code address, such as `ref` sites printed by `strings`. |
| `diego dispatch <bin>` | Recover string-to-handler tables; filter keys with `-m <regex>`, add `--routers` for string-switch functions. |
| `diego vtables <bin> [pattern]` | List recovered C++ RTTI class vtables and Rust `dyn Trait` vtables (`-k cpp\|rust`) with slot offsets and concrete targets. |
| `diego disasm <bin> <fn...>` | Print native `x86_64` (`--syntax intel\|att`) or `arm64` assembly annotated with callees, `.got` targets, vtables, and strings. |
| `diego types <bin> [pattern]` | Inspect Go struct layouts (`-k struct`), export C headers (`--c-header`), or list interface tables (`--itabs`). |
| `diego strings <bin> [-f <fn>]` | Pull readable UTF-8 literals out of a specific function (`-f`) or across all read-only data sections; `-x` adds the referencing functions. |
| `diego diff <old> <new>` | Spot added, removed, and modified functions between two releases; add `--decompile-modified` to read the new C code. |
| `diego decompile <bin> <fn...>` | Decompile named functions, `0x<va>` addresses, or regex matches (`-e`) with `-d <depth>` callee expansion across `-j <workers>`. |
| `diego seed-gpr <bin> [dir]` | Pre-populate a `.gpr` project around function selectors (`-f <fn>`) or a package regex (`-m <regex>`) with `-d <depth>` neighborhood expansion for Ghidra GUI or `rea`. |

To find the handler behind a request name or error message in a stripped binary, then see what it calls:

```sh
diego xref ./server 'config/reload' -u
diego callees ./server 0x4a2f10
```

To compare two versions of a service, filter to one subsystem, and immediately decompile the changed routines:

```sh
diego diff ./service-2.8.61 ./service-2.8.62 -m 'auth|config' --decompile-modified -o changes.c
```

To expose a seeded package slice to `rea` without triggering Ghidra's whole-binary auto-analysis:

```sh
diego seed-gpr ~/go/bin/app -f 'example.com/app/internal/config.Load' -d 2
REA_GHIDRA_PROJECT_PATH=/var/tmp/$USER-diego/projects/app-810cd92324540c22/app.gpr \
  rea-run myseat 16 4 -- rea function ~/go/bin/app \
  --procedure 'example.com/app/internal/config.Load' --provider ghidra --json
```

## How it works

Standard disassemblers stall on large Go and Rust executables for two reasons: Go binaries linked with newer toolchains or custom linker scripts often fail Ghidra's built-in Go bootstrap (for example when `.gopclntab` is folded into `.lrodata`, `runtime.firstmoduledata` fields are populated via `.rela.dyn` `R_*_RELATIVE` relocations, or `.go.buildinfo` declares a Go version newer than Ghidra's bundled JSON snapshots), and falling back to generic recursive disassembly forces a single-threaded crawl across tens or hundreds of megabytes of `.text`.

`diego` sidesteps that crawl by reading the binary's own function-boundary tables directly from a read-only `mmap` (`src/image.rs`). On Go binaries (`src/pclntab.rs`), it resolves `moduledata` and `textsectmap` through relocated pointers, verifies `maxpc - minpc` against `ftab`, and decodes function spans and `file:line` records in parallel via `rayon` (including Go 1.27 and 1.28 builds). For RTTI (`src/rtti.rs`), it detects both Go 1.18–1.26 `typelinks`/`itablinks` slices and Go 1.27+ contiguous `typedesclen`/`itaboffset` type streams, following pointer fields transitively so structs referenced only by pointer remain visible, and pairs PC-relative address loads with consecutive Go `abi-internal` length registers to recover inline strings that have no NUL terminator. On non-Go binaries (`src/ehframe.rs`), it decodes DWARF `.eh_frame` CIE/FDE ranges and scans non-executable data sections in parallel for 24-byte Rust `core::panic::Location` descriptors, matching both RIP-relative `LEA` references in PIE binaries and 32-bit immediate pointer loads in static `ET_EXEC` binaries. Language, compiler, linker, and runtime identification (`src/toolchain.rs`) combines section and loader markers (`.go.buildinfo`, `.comment`, `.interp`, `.debug_gdb_scripts` pretty-printer entries, `.dep-v0`, `__lcxx_override`, and static `ET_EXEC` base addresses such as `0x200000` for `lld`/`mold` versus `0x400000` for GNU `bfd`/`gold`) with an XOR-encoded parallel signature pass for C++ standard libraries (`libc++`, `libstdc++`), allocators (`mimalloc`, `jemalloc`, `tcmalloc`), `cgo`, and C libraries (`musl`, `glibc`) even when `.comment` and standard `/rustc/` paths have been stripped or remapped.

Cross-references (`src/xref.rs`) work from the data side first. `diego` locates each occurrence of the requested text in non-executable sections (and, for a substring, the enclosing NUL- or control-delimited string), then builds a one-hop map of data slots that point at those addresses: `(ptr, len)` string headers, C string pointer arrays, `.got` entries, and the first row of any homogeneous table that contains them. A parallel pass over all recovered functions decodes PC-relative `LEA`/`MOV` loads (x86-64), `ADRP`+`ADD`/`LDR` pairs (arm64), and 32-bit absolute immediates in non-PIE executables, reporting each load that lands on a target or mapped slot; for 4–16 byte literal queries, a companion code scan also catches strings the compiler folded directly into `movabs`, `cmp`/`mov imm32`, or `MOVZ`+`MOVK` integer immediates. `dispatch` scans the same sections for runs of fixed-stride rows (16 to 48 bytes) that pair a printable key with a pointer to a recovered function start; `--routers` adds functions that load five or more distinct keys sharing one prefix family. Router key lengths come from register-pairing heuristics and can be cut short or run long when string data is packed without separators; the handler-to-string links from `xref` do not depend on those lengths.

Function naming and vtable recovery (`src/ehframe.rs`, `src/names.rs`) prefer, in order, a surviving symbol (demangled via `rustc-demangle` for Rust and an Itanium decoder for C++), a structured metadata record the function references (a static descriptor pairing a `module::path` string with a `.rs` file path, resolved through `.got` as well as direct loads), an Itanium C++ RTTI class vtable slot, a string-keyed registration table entry, a panic `Location` file stem, or a Rust trait-object vtable slot (recording concrete type size, alignment, `drop_in_place`, and method slots for `diego vtables`). A fixed-point pass over the call graph then propagates hints to jump thunks (`__thunk`) and private helpers referenced from a single caller and not stored in data (`__callee`); functions with no evidence keep `fn_0x<va>` names. For fast code inspection without starting a JVM (`src/disasm.rs`), `diego disasm` decodes `x86_64` instructions via `iced-x86` (and `arm64` control/address instructions directly), annotating call targets, `.got` indirections, vtables, `(ptr, len)` string slices, and printable ASCII immediates inline.

When `decompile` or `seed-gpr` runs (`src/ghidra.rs`), `diego` expands a bounded `k`-hop callee neighborhood (`--depth`, default `1`), writes its embedded `DiegoHeadless.java` script, and invokes Ghidra's `analyzeHeadless` with `-noanalysis` and a container-matched processor and compiler spec (`golang`, `gcc`, `windows`, or `AppleSilicon`), coordinating heap and CPU reservations through `rea-run` when available on `PATH`. Inside Ghidra, `DisassembleCommand` runs with `enableCodeAnalysis(false)` over the `[start_va, end_va - 1]` neighborhood spans, creates ABI-tagged 1-byte stubs for external callees, marks Go/Rust/C++ panic and unwind stubs `noReturn` so bounds-check branches do not corrupt loop control flow, imports C structs and word-flattened Go method signatures, defines `StringDataType` slices and 16-byte `GoString` headers, writes pre-decoded `isa::visit_code_refs` call and data edges directly into Ghidra's `ReferenceManager`, labels `.got` (`got.*`), vtable (`vtable.*`), and `go.type.*` / `go.itab.*` symbols, and fans decompilation out across `ParallelDecompiler` workers. Cached projects live under `/var/tmp/$USER-diego/projects/` (or the system temp directory on non-Linux hosts, avoiding dot-prefixed directory names rejected by `GhidraURL`). Functions outside the seeded neighborhood remain lightweight stubs in the `.gpr` database; use `diego callers` for instant binary-wide incoming caller queries.

## Build from source

Requires Rust 1.85+ (`edition = "2024"`), plus `go`, `rustc`, and `g++` on `PATH` to compile the cross-format test fixtures during integration checks:

```sh
cargo install --path .
cargo test
```

---

<div align="center">

[Architecture](kernel.md) · [Invariants](invariants.md) · [Glossary](glossary.md) · [MIT License](LICENSE)

</div>
