# Glossary — `GoneIn60ms` (`diego`)

- **`pcHeader`**: Go 1.18+ header (`0xfffffff0` / `0xfffffff1`) indexing `funcnametab`, `cutab`, `filetab`, `pctab`, and `ftab`.
- **`moduledata`**: Go runtime module descriptor (`runtime.firstmoduledata`, often in `.go.module`, `.noptrdata`, or `.data`) holding `text`/`minpc`/`maxpc`, `types`, and either Go <=1.26 `typelinks`/`itablinks` or Go 1.27+ `typedesclen`/`itaboffset`.
- **`min_load_vaddr`**: Lowest mapped virtual address of the container (`PT_LOAD` min `p_vaddr` in ELF, `__TEXT.vmaddr` in Mach-O, `ImageBase` in PE).
- **FDE**: DWARF Frame Description Entry in `.eh_frame`, declaring `[initial_location, initial_location + address_range)` for a native procedure.
- **Normalized fingerprint**: SHA-256 over a function's machine bytes with relative branch/call displacements replaced by target symbol hashes and PC-relative data offsets masked out.
- **Direct xref**: A code load (PC-relative `LEA`/`MOV`, `ADRP`+`ADD`/`LDR`, or a non-PIE absolute immediate) whose computed address equals the target data address.
- **Indirect xref**: A code load that lands on a data slot (string header, pointer array element, `.got` entry, or first row of a table) pointing at the target, one hop removed.
- **Immediate xref**: A 4–16 byte string check folded by the compiler into integer immediate instructions (`movabs`, `cmp`/`mov imm32`, `MOVZ`+`MOVK`) inside `.text` with no separate `.rodata` pointer.
- **Dispatch table**: A run of fixed-stride data rows, each pairing a printable key string with a pointer to a recovered function start.
- **Router**: A function that loads five or more distinct key strings sharing one prefix family (`x/a`, `x/b`, ...), typically a string-switch dispatcher.
- **`NameOrigin`**: Evidence source backing a recovered function name (`symbol`, `metadata`, `cpp_vtable`, `string_table`, `panic_location`, `rust_vtable`, `propagated`, or `none`).
- **`DataRange`**: A mapped, file-backed, non-executable virtual address interval `[vaddr, vaddr + size)` indexed on `BinaryImage` (from non-executable allocated sections when section headers exist, excluding unwind/relocation/symbol tables, or from non-executable load segments when section headers are stripped).
- **`CodeRef`**: A decoded instruction-level control or memory reference (`DirectCall`, `TailJump`, `GotCall`, `GotJump`, `AddrLoad`, `MemLoad`) emitted along true instruction boundaries by `isa::visit_code_refs`.
- **`CallingAbi`**: Per-function calling convention recovered from container format, architecture, and index origin (`sysv`, `win64`, `aapcs64`, `apple_aarch64`, `go_abi_internal`, or `go_abi0`), driving Ghidra compiler-spec selection and per-function prototype assignment across native and hybrid Go/Cgo binaries.
- **`GhidraRefSpec`**: A pre-decoded cross-reference (`call`, `indirect_call`, `jump`, or `data`) exported from `isa::visit_code_refs` into Ghidra's `ReferenceManager` so `-noanalysis` `.gpr` projects preserve call and data xrefs without running Ghidra's auto-analyzer.
