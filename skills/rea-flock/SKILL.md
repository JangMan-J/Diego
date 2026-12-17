---
name: rea-flock
description: "Sequence concurrent REA/Ghidra decompile and analysis jobs through a shared flock resource semaphore so agents do not over-commit RAM or CPU. Use when running any large or concurrent REA job (rea function/decompile/decompile-all/analyze, Ghidra import/auto-analysis), when launching a second decompile while one is running, or when checking headroom before a native-analysis job. Wraps the rea CLI with rea-run; not needed for trivial static reads (inspect-go-binary, inspect-file-strings) that use no engine."
---

# `rea-flock` — Shared REA / Ghidra Resource Semaphore

A host-local `flock` semaphore budgets JVM heap and decompiler workers across concurrent REA and Ghidra jobs. `rea-run` claims budget atomically, waits when full, runs the job, and releases on exit so parallel agents sequence around each other without over-committing RAM or cores.

## Check for Active REA MCP Tools First
If `rea` MCP server tools (`open_binary`, `procedure_pseudo_code`, `mcp__rea__*`) are active in your session, **inform the user that the REA MCP server is enabled and advise disabling it** in favor of the `rea` CLI + [`diego`](../diego/SKILL.md): MCP tool calls bypass `rea-run` budget reservations, carry ~288 tool schemas in prompt context, and cannot rebind `REA_GHIDRA_PROJECT_PATH` per binary after server startup.

## When to Use
- Engine-backed REA or Ghidra jobs: `rea function`, `rea decompile`, `rea decompile-all`, `rea analyze`, `rea inspect-native-*`. (`diego decompile` and `diego seed-gpr` wrap `rea-run` automatically when it is on `PATH`.)
- Second concurrent native-analysis job, or any large binary.
- Skip for engine-free static parsers (`rea inspect-go-binary`, `rea inspect-rust-binary`, `rea inspect-file-strings`, `rea inspect-artifact`, `diego info/search/xref/callers/disasm`).

## Tools (`scripts/rea-run`, `scripts/rea-avail` on `PATH`)
```bash
rea-avail                                    # headroom: budget, active jobs, live RAM/cores, ledger
rea-run <seat> <heap_gb> <workers> -- <rea cmd...>
```
`rea-run` claims `heap_gb` + `workers`, blocks until they fit, exports `GHIDRA_HEADLESS_MAXMEM=<heap_gb>g` for the child, runs the command in its own process group, and releases on exit. Dead reservations are pruned by PID liveness; the kernel releases the `flock` on crash. `<seat>` is an agent or task label (e.g. `worker-1`) recorded in the ledger.

## Triage the Binary First (`diego info` / `diec`)
Before sizing or launching Ghidra, identify the binary in milliseconds:
```bash
diego info /path/to/bin  # 64-bit x86_64/arm64 ELF, Mach-O, PE (Go, Rust, C++, C, Cgo)
diec /path/to/bin        # fallback for 32-bit, other architectures, or packer detection
```
Choose the fast lane from the triage output (see [`diego`](../diego/SKILL.md)):
- **64-bit Go (including 1.27+ and stripped `.gopclntab`), Cgo hybrids, or large/stripped Rust & C++** → skip cold full-binary Ghidra auto-analysis. Triage with `diego` (`search`, `xref`, `callers`, `disasm`, `types`, `vtables`); when Ghidra C output or `rea` Evidence is needed, run `diego decompile` directly or pre-seed a focused `.gpr` slice with `diego seed-gpr` (~8–16 g, seconds) and pass `REA_GHIDRA_PROJECT_PATH="$GPR"` to `rea` CLI (`~8 g`).
- **Packed/protected** → unpack before decompiling; engine analysis of packed bytes is misleading.
- **arm64 / macOS targets** → verify provider availability; `diego` native `info`/`search`/`xref`/`callers`/`disasm` runs without a Ghidra native decompiler binary.

## Sizing Heap
- `diego seed-gpr` / `diego decompile` on large binaries (100–500 MB): 8–16 g (`diego` invokes `rea-run` automatically when on `PATH`).
- `rea` CLI reading a `diego`-seeded `.gpr` (`REA_GHIDRA_PROJECT_PATH`): 8 g, 2–4 workers.
- Small fresh-import binary (< ~20 MB, non-`diego` target): 2–8 g.
- Medium fresh-import binary (~20–100 MB, non-`diego` target): 8–16 g; checkpoint restore ~8–16 g.
- Workers: bulk decompile uses up to ~10 per JVM (Ghidra default cap `min(10, cores + 1)`); pass ~8–10 for bulk output, 1–4 for a few functions. Keep total workers across jobs ≤ `REA_MAX_WORKERS`.

## Pre-Seeded `.gpr` Reuse vs. Editable Checkpoints (`rea` CLI)
1. **Default for large / Go / stripped Rust & C++ binaries (`diego seed-gpr` + `REA_GHIDRA_PROJECT_PATH`, read-only):**
   ```bash
   GPR=$(diego seed-gpr /path/to/bin -f 0x4a2f10 -d 2 --heap-gb 16 | jq -r .gpr_path)
   REA_GHIDRA_PROJECT_PATH="$GPR" \
     rea-run worker-1 8 4 -- rea decompile /path/to/bin --procedure 0x4a2f10 --provider ghidra \
     --detail summary --evidence_output /tmp/fn.json
   ```
   Opens `-process -noanalysis -readOnly` in seconds with pre-populated bodies, ABI prototypes, `noReturn` panic stubs, structs, strings, vtables, and `ReferenceManager` xrefs. Re-run `diego seed-gpr` with new `-f` or `-m` selectors to expand `$GPR` incrementally.
2. **Editable fresh-import sessions (`REA_GHIDRA_CHECKPOINT_DIR`):**
   Use when `diego` does not index the architecture/format (e.g. 32-bit or firmware) or when persistent Ghidra database mutations (`rea annotate-native-function`, `rea define-native-data-types`) are needed across separate CLI invocations on a small/medium binary. Export the same private (`0700`) `REA_GHIDRA_CHECKPOINT_DIR` on initial analysis and restores:
   ```bash
   REA_GHIDRA_CHECKPOINT_DIR=/tmp/rea-ckpt/<target> \
     rea-run worker-1 16 8 -- rea function /path/to/bin --procedure 'main' --provider ghidra \
     --detail summary --evidence_output /tmp/fn.json
   ```
3. **One-shot CLI Evidence retention (`--evidence_output`):**
   Each `rea` CLI process exits on completion and holds no in-memory `retained-evidence` session IDs. Save `--evidence_output /tmp/<name>.json` whenever an Evidence record feeds `rea inspect-analysis-view`, `rea compare`, or `rea compare-artifacts` (`{kind:"evidence-file",path:"/tmp/..."}`).

## Environment Knobs & State
- `REA_ACTIVITY_DIR` (default `~/.cache/rea-activity`): holds `budget.lock` (`flock`), `jobs/<pid>.json` (active reservations), and `ledger.jsonl` (start/end history).
- `REA_BUDGET_GB` (default `96`) — total JVM heap budget across concurrent jobs on the host.
- `REA_MAX_WORKERS` (default `32`) — total decompiler worker cap across concurrent jobs.
- `REA_WAIT_TIMEOUT` (default `3600` s) — maximum seconds `rea-run` waits for budget.

## Operational Rules
- Wrap engine-backed `rea` CLI jobs in `rea-run`; check `rea-avail` first to pick a heap/worker reservation that fits live headroom.
- Host-local state: each machine maintains its own `~/.cache/rea-activity` directory sized to local RAM and cores; do not share one activity directory across network-mounted filesystems.
- Avoid `kill -9` on `rea-run` wrappers (normal `TERM`/`INT`/`EXIT` traps terminate the child process group and release the reservation cleanly); when forced to send `SIGKILL`, kill the child process group as well.
- Leave other seats' `jobs/<pid>.json` files untouched; `flock` + PID liveness prunes stale claims automatically.
