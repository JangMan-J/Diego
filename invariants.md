# Invariants — `GoneIn60ms` (`diego`)

- **Read-only targets**: Target executables are memory-mapped read-only; no command mutates an inspected binary.
- **Address translation consistency**: Virtual addresses reported by `info`, `search`, `callers`, `callees`, `types`, `strings`, and `diff` are container VAs (`ELF` `p_vaddr`, `Mach-O` `vmaddr`, `PE` `ImageBase + RVA`). Ghidra address translation shifts strictly by `program.getImageBase() - min_load_vaddr`.
- **Bounded disassembly**: Headless Ghidra runs pass `-noanalysis`, disable `DisassembleCommand` code-analysis triggers, and restrict instruction decoding to explicit `[start_va, end_va - 1]` ranges.
- **Ghidra project paths**: Project directories avoid path components starting with `.`, satisfying `GhidraURL.checkValidProjectPath`.
- **Resource coordination**: Headless JVM invocations wrap `rea-run` when present on `PATH` and not already inside an outer reservation.
