# Glossary — `GoneIn60ms` (`diego`)

- **`pcHeader`**: Go 1.18+ header (`0xfffffff0` / `0xfffffff1`) indexing `funcnametab`, `cutab`, `filetab`, `pctab`, and `ftab`.
- **`moduledata`**: Go runtime module descriptor (`runtime.firstmoduledata`, often in `.go.module`, `.noptrdata`, or `.data`) holding `text`/`minpc`/`maxpc`, `types`, and either Go <=1.26 `typelinks`/`itablinks` or Go 1.27+ `typedesclen`/`itaboffset`.
- **`min_load_vaddr`**: Lowest mapped virtual address of the container (`PT_LOAD` min `p_vaddr` in ELF, `__TEXT.vmaddr` in Mach-O, `ImageBase` in PE).
- **FDE**: DWARF Frame Description Entry in `.eh_frame`, declaring `[initial_location, initial_location + address_range)` for a native procedure.
- **Normalized fingerprint**: SHA-256 over a function's machine bytes with relative branch/call displacements replaced by target symbol hashes and PC-relative data offsets masked out.
