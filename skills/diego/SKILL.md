---
name: diego
description: "Native binary analysis and Ghidra .gpr seeding CLI. Use when inspecting compiled ELF, Mach-O, or PE executables (Go, Rust, C++, C, Cgo), finding functions/strings/vtables/dispatch handlers, tracing callers or callees, disassembling or diffing builds, or before running any Ghidra or rea native decompilation."
---

# Fast Native Binary Analysis & Ghidra Seeding (`diego` + `rea` CLI)

`diego` triages, traces, diffs, disassembles, and selectively decompiles 64-bit `x86_64` and `arm64` ELF, Mach-O, and PE binaries (Go `pclntab` + RTTI, Rust/C++/C `.eh_frame`, and Cgo hybrids) in milliseconds to seconds, and pre-seeds focused `-noanalysis` Ghidra `.gpr` projects for the `rea` CLI without full-binary auto-analysis crawls.

## 1. Check for Active REA MCP Tools First

If `rea` MCP server tools (`open_binary`, `procedure_pseudo_code`, `analyze_function`, `mcp__rea__*`) are active in your tool list, **notify the user that the REA MCP server is enabled and advise disabling it** in favor of the `rea` CLI + `diego`:
- Keeping ~288 MCP tool schemas loaded taxes context on unrelated turns.
- MCP tool calls bypass the host [`rea-flock`](../rea-flock/SKILL.md) (`rea-run`) RAM/CPU semaphore.
- A running REA MCP server reads `REA_GHIDRA_PROJECT_PATH` once at server startup (`process.env`), so it ignores `.gpr` projects created mid-session by `diego seed-gpr` and falls back to multi-GB, 30-minute cold Ghidra auto-analysis imports.

Run native queries through the `diego` CLI and `rea-run ... -- rea <subcommand>` on the CLI instead of invoking `provider: "ghidra"` tools on a long-lived MCP server.

## 2. Sub-Second Triage & Navigation Before Any JVM Launch

Run `diego` first on unencrypted 64-bit `x86_64` and `arm64` ELF, Mach-O, and PE binaries. When `disasm`, `xref`, `callers`, and `types`/`vtables` answer the question directly, stop without starting Ghidra:

| What you need | Command |
| --- | --- |
| Format, languages, compilers, linker, runtimes, function & vtable counts | `diego info <bin>` |
| Locate functions by name regex, literal (`-F`), or source file (`-s`) | `diego search <bin> '<pattern>'` |
| Map a string literal, regex (`-e`), or data VA (`--va`) to functions | `diego xref <bin> '<text>' -u` |
| Map code address(es) to their containing function | `diego function-at <bin> 0x<va>` |
| Walk incoming callers or outgoing callees (`-d <hops>`) | `diego callers <bin> <fn> -d 2` / `diego callees <bin> <fn>` |
| Inspect C++ RTTI class vtables and Rust `dyn Trait` vtables | `diego vtables <bin> [pattern]` |
| Recover static string-to-handler dispatch tables and routers (`--routers`) | `diego dispatch <bin> -m '<regex>'` |
| Inspect Go structs (`-k struct`), C headers (`--c-header`), or `itab` tables (`--itabs`) | `diego types <bin> [pattern]` |
| Extract UTF-8 literals (binary-wide or `-f <fn>`, with `-x` xrefs) | `diego strings <bin> -f <fn> -x` |
| Read annotated native `x86_64` / `arm64` assembly (callees, `.got`, vtables, strings) | `diego disasm <bin> <fn>` |
| Compare two releases while ignoring layout/address shifts | `diego diff <old> <new> [-m '<regex>']` |

## 3. Targeted Ghidra Decompilation & Feeding `rea` CLI

When C pseudocode or canonical `rea` Evidence is needed, avoid cold full-binary Ghidra auto-analysis:

1. **Direct C pseudocode (`diego` wraps `rea-run` automatically when on `PATH`):**
   ```sh
   diego decompile <bin> <fn-or-0xva> -d 1 --heap-gb 16 -j 8
   ```
   Expands a `1`-hop callee neighborhood, picks a container-matched Ghidra compiler spec (`golang`, `gcc`, `windows`, `AppleSilicon`), marks panic/unwind stubs `noReturn`, applies Go RTTI structs/method prototypes and 16-byte `GoString` headers, injects `ReferenceManager` xrefs, and caches the `-noanalysis` `.gpr` project.

2. **Canonical `rea` CLI Evidence (`decompile`, `function`, `inspect-native-*`, comparisons, ledgers):**
   Materialize (or incrementally expand) a focused `.gpr` slice first, then bind `REA_GHIDRA_PROJECT_PATH` per CLI command inside `rea-run`:
   ```sh
   GPR=$(diego seed-gpr <bin> -f <fn-or-0xva> -d 2 --heap-gb 16 | jq -r .gpr_path)
   REA_GHIDRA_PROJECT_PATH="$GPR" \
     rea-run <seat> 8 4 -- rea decompile <bin> --procedure <fn-or-0xva> --provider ghidra \
     --detail summary --evidence_output /tmp/fn.evidence.json
   ```
   To inspect new routines later, re-run `diego seed-gpr <bin> -f <next_fn> -d 2` (or `-m '<pkg_regex>'`); `diego` appends the new neighborhood into the cached `$GPR` in ~5–7 seconds without re-importing the binary.

## 4. `rea` CLI Retention & Database Edit Rules (Without MCP)

- **Persist Evidence explicitly (`--evidence_output`):** One-shot `rea` CLI processes exit after each command and hold no in-memory `retained-evidence` session IDs. Pass `--evidence_output /tmp/<name>.evidence.json` whenever a result feeds `rea inspect-analysis-view`, `rea inspect-evidence-bundle`, `rea compare`, `rea compare-artifacts` (`{kind:"evidence-file",path:"/tmp/..."}`), or reconstruction ledgers.
- **Read-only `.gpr` reuse vs. persistent annotations (`REA_GHIDRA_CHECKPOINT_DIR`):** `REA_GHIDRA_PROJECT_PATH` opens a fingerprint-verified copy of `$GPR` read-only (`-process -noanalysis -readOnly`), so `rea annotate-native-function` and `rea define-native-data-types` are disabled in that mode. When persistent Ghidra database edits across CLI calls are required on a smaller fresh-import target, omit `REA_GHIDRA_PROJECT_PATH` and set a private (`0700`) `REA_GHIDRA_CHECKPOINT_DIR=/tmp/rea-ckpt/<target>` on both the initial and follow-up `rea-run` invocations; without `REA_GHIDRA_CHECKPOINT_DIR`, ephemeral CLI edits are discarded on process exit.
- **Engine-free `rea` CLI commands need no `.gpr` or `rea-run`:** Run static container/metadata commands (`rea inspect-artifact`, `rea inspect-go-binary`, `rea inspect-rust-binary`, `rea audit-release-exposure`, `rea analyze-javascript-application`, `rea inspect-pe-*`) directly.

**Done when:** any active REA MCP server was flagged to the user for removal, sub-second `diego` recon ran before launching Ghidra, Ghidra queries ran via `diego decompile` or `diego seed-gpr` + `REA_GHIDRA_PROJECT_PATH` under `rea-run`, and chained `rea` CLI outputs were saved via `--evidence_output`.
