use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use diego::ghidra::{GhidraJobOptions, run_ghidra_job};
use diego::xref::resolve_xrefs_for_strings;
use diego::{
    Arch, BinaryImage, CallGraph, DisasmSyntax, DispatchKind, FunctionEntry, FunctionIndex,
    IndexMode, NameOrigin, VtableKind, XrefKind, XrefQuery, detect_dispatch, diff_binaries,
    disassemble_function, extract_rtti, extract_strings, extract_vtables, find_xrefs,
    render_c_structs,
};
use regex::Regex;
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

const AFTER_HELP: &str = "\
Examples:
  diego info ./app
  diego search ./app 'config.*Load'
  diego callers ./app 'internal/config.Load'
  diego types ./app 'EndpointConfig$' -k struct
  diego vtables ./app 'FrameDecoder'
  diego strings ./app -f 'internal/config.Validate'
  diego xref ./app 'config file not found'
  diego function-at ./app 0x4a2f10
  diego dispatch ./app -m '^cmd/'
  diego disasm ./app 'internal/config.Load'
  diego diff ./app-v1 ./app-v2 --decompile-modified
  diego decompile ./app 'internal/config.Load'";

#[derive(Parser)]
#[command(
    name = "diego",
    version,
    about = "Inspect, diff, and decompile functions in stripped Go and native binaries without full-binary analysis crawls",
    after_help = AFTER_HELP
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Summarize binary format, languages, toolchain, runtimes, code bounds, and function count
    Info {
        /// Path to target ELF64, Mach-O 64, or PE64 binary
        #[arg(value_name = "BINARY")]
        binary: PathBuf,
        /// Function table source (`auto` tries Go metadata first, then `.eh_frame`)
        #[arg(long, value_enum, default_value_t = IndexMode::Auto)]
        mode: IndexMode,
        /// Select architecture slice when inspecting a Universal Mach-O binary
        #[arg(long, value_enum)]
        arch: Option<Arch>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Find functions by name or source file path and print their addresses and sizes
    Search {
        /// Path to target binary
        #[arg(value_name = "BINARY")]
        binary: PathBuf,
        /// Regex (or literal with -F) matched against function names; omit to list all
        #[arg(default_value = "", value_name = "PATTERN")]
        pattern: String,
        /// Match PATTERN as a literal substring instead of a regular expression
        #[arg(short = 'F', long)]
        fixed: bool,
        /// Match PATTERN against recovered source file paths as well as function names
        #[arg(short = 's', long)]
        source: bool,
        /// Stop after N matching functions (0 = no limit)
        #[arg(short = 'n', long, default_value_t = 0)]
        limit: usize,
        /// Function table source (`auto`, `go`, or `eh-frame`)
        #[arg(long, value_enum, default_value_t = IndexMode::Auto)]
        mode: IndexMode,
        /// Select architecture slice for Universal Mach-O binaries
        #[arg(long, value_enum)]
        arch: Option<Arch>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Find which functions call a target function across the entire binary
    Callers {
        /// Path to target binary
        #[arg(value_name = "BINARY")]
        binary: PathBuf,
        /// Exact function name, 0x<va> address, or substring (or regex with -e)
        #[arg(value_name = "FUNCTION")]
        selector: String,
        /// Interpret FUNCTION as a regular expression
        #[arg(short = 'e', long)]
        regex: bool,
        /// Follow callers transitively up to DEPTH hops
        #[arg(short = 'd', long, default_value_t = 1)]
        depth: usize,
        /// Function table source (`auto`, `go`, or `eh-frame`)
        #[arg(long, value_enum, default_value_t = IndexMode::Auto)]
        mode: IndexMode,
        /// Select architecture slice for Universal Mach-O binaries
        #[arg(long, value_enum)]
        arch: Option<Arch>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// List functions and closures referenced inside a target function
    Callees {
        /// Path to target binary
        #[arg(value_name = "BINARY")]
        binary: PathBuf,
        /// Exact function name, 0x<va> address, or substring (or regex with -e)
        #[arg(value_name = "FUNCTION")]
        selector: String,
        /// Interpret FUNCTION as a regular expression
        #[arg(short = 'e', long)]
        regex: bool,
        /// Follow callees transitively up to DEPTH hops
        #[arg(short = 'd', long, default_value_t = 1)]
        depth: usize,
        /// Function table source (`auto`, `go`, or `eh-frame`)
        #[arg(long, value_enum, default_value_t = IndexMode::Auto)]
        mode: IndexMode,
        /// Select architecture slice for Universal Mach-O binaries
        #[arg(long, value_enum)]
        arch: Option<Arch>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Recover Go struct layouts, field tags, interfaces, and interface dispatch tables
    Types {
        /// Path to Go binary
        #[arg(value_name = "BINARY")]
        binary: PathBuf,
        /// Optional regex filter on type or package name
        #[arg(default_value = "", value_name = "PATTERN")]
        pattern: String,
        /// Restrict output to one Go kind (`struct`, `interface`, `slice`, `map`, `ptr`, ...)
        #[arg(short = 'k', long)]
        kind: Option<String>,
        /// List concrete-to-interface `itab` dispatch bindings instead of type definitions
        #[arg(long)]
        itabs: bool,
        /// Render matched Go structs as C struct declarations for decompiler import
        #[arg(long)]
        c_header: bool,
        /// Stop after N results (0 = no limit)
        #[arg(short = 'n', long, default_value_t = 0)]
        limit: usize,
        /// Select architecture slice for Universal Mach-O binaries
        #[arg(long, value_enum)]
        arch: Option<Arch>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Recover non-NUL-terminated UTF-8 string literals from a function or the whole binary
    Strings {
        /// Path to target binary
        #[arg(value_name = "BINARY")]
        binary: PathBuf,
        /// Restrict extraction to string literals loaded by matching function(s)
        #[arg(short = 'f', long, value_name = "FUNCTION")]
        function: Option<String>,
        /// Interpret --function as a regular expression
        #[arg(short = 'e', long)]
        regex: bool,
        /// Minimum character byte length to report
        #[arg(long, default_value_t = 4)]
        min_len: usize,
        /// Maximum number of strings to report (0 = no limit)
        #[arg(short = 'n', long, default_value_t = 200)]
        limit: usize,
        /// Also list the function(s) that reference each reported string
        #[arg(short = 'x', long)]
        xref: bool,
        /// Function table source (`auto`, `go`, or `eh-frame`)
        #[arg(long, value_enum, default_value_t = IndexMode::Auto)]
        mode: IndexMode,
        /// Select architecture slice for Universal Mach-O binaries
        #[arg(long, value_enum)]
        arch: Option<Arch>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Find which functions reference a string literal or data address
    Xref {
        /// Path to target binary
        #[arg(value_name = "BINARY")]
        binary: PathBuf,
        /// Literal substring to locate in data (regex with -e, or a 0x<va> data address with --va)
        #[arg(value_name = "STRING")]
        target: String,
        /// Interpret STRING as a regular expression over printable data runs
        #[arg(short = 'e', long)]
        regex: bool,
        /// Interpret STRING as an exact 0x<va> data address instead of text
        #[arg(long)]
        va: bool,
        /// Report one row per function instead of one row per reference site
        #[arg(short = 'u', long)]
        unique: bool,
        /// Stop after N references (0 = no limit)
        #[arg(short = 'n', long, default_value_t = 0)]
        limit: usize,
        /// Function table source (`auto`, `go`, or `eh-frame`)
        #[arg(long, value_enum, default_value_t = IndexMode::Auto)]
        mode: IndexMode,
        /// Select architecture slice for Universal Mach-O binaries
        #[arg(long, value_enum)]
        arch: Option<Arch>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Print the function containing one or more code addresses
    FunctionAt {
        /// Path to target binary
        #[arg(value_name = "BINARY")]
        binary: PathBuf,
        /// One or more 0x<va> code addresses (e.g. `ref` sites printed by `strings` or `xref`)
        #[arg(required = true, value_name = "ADDRESS")]
        addresses: Vec<String>,
        /// Function table source (`auto`, `go`, or `eh-frame`)
        #[arg(long, value_enum, default_value_t = IndexMode::Auto)]
        mode: IndexMode,
        /// Select architecture slice for Universal Mach-O binaries
        #[arg(long, value_enum)]
        arch: Option<Arch>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Detect string-keyed dispatch tables and string-switch router functions
    Dispatch {
        /// Path to target binary
        #[arg(value_name = "BINARY")]
        binary: PathBuf,
        /// Keep only groups whose keys, handlers, or anchor match this regex
        #[arg(short = 'm', long = "match", value_name = "REGEX")]
        filter: Option<String>,
        /// Minimum entries per table (routers need at least max(5, N) distinct keys)
        #[arg(long, default_value_t = 3)]
        min_entries: usize,
        /// Also report string-switch router functions (one function comparing input against
        /// many keys of the same prefix family, e.g. `cmd/a`, `cmd/b`)
        #[arg(long)]
        routers: bool,
        /// Stop after N groups (0 = no limit)
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
        /// Function table source (`auto`, `go`, or `eh-frame`)
        #[arg(long, value_enum, default_value_t = IndexMode::Auto)]
        mode: IndexMode,
        /// Select architecture slice for Universal Mach-O binaries
        #[arg(long, value_enum)]
        arch: Option<Arch>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// List recovered C++ RTTI class vtables and Rust trait-object vtables with slot mappings
    Vtables {
        /// Path to target binary
        #[arg(value_name = "BINARY")]
        binary: PathBuf,
        /// Optional regex filter on vtable class name or slot function names
        #[arg(default_value = "", value_name = "PATTERN")]
        pattern: String,
        /// Restrict to one vtable kind (`cpp` or `rust`)
        #[arg(short = 'k', long)]
        kind: Option<String>,
        /// Stop after N vtables (0 = no limit)
        #[arg(short = 'n', long, default_value_t = 50)]
        limit: usize,
        /// Function table source (`auto`, `go`, or `eh-frame`)
        #[arg(long, value_enum, default_value_t = IndexMode::Auto)]
        mode: IndexMode,
        /// Select architecture slice for Universal Mach-O binaries
        #[arg(long, value_enum)]
        arch: Option<Arch>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Disassemble function(s) natively in milliseconds with callee, GOT, vtable, and string annotations
    Disasm {
        /// Path to target binary
        #[arg(value_name = "BINARY")]
        binary: PathBuf,
        /// One or more function names, 0x<va> addresses, or patterns (with -e)
        #[arg(required = true, value_name = "FUNCTION")]
        selectors: Vec<String>,
        /// Interpret FUNCTION selectors as regular expressions
        #[arg(short = 'e', long)]
        regex: bool,
        /// Maximum number of matched functions to disassemble
        #[arg(short = 'n', long, default_value_t = 5)]
        limit: usize,
        /// Maximum instructions to print per function (0 = full function)
        #[arg(long, default_value_t = 0)]
        max_insns: usize,
        /// Assembly syntax on x86_64 (`intel` or `att`)
        #[arg(long, value_enum, default_value_t = DisasmSyntax::Intel)]
        syntax: DisasmSyntax,
        /// Function table source (`auto`, `go`, or `eh-frame`)
        #[arg(long, value_enum, default_value_t = IndexMode::Auto)]
        mode: IndexMode,
        /// Select architecture slice for Universal Mach-O binaries
        #[arg(long, value_enum)]
        arch: Option<Arch>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Compare two builds of a binary and list added, removed, and logic-modified functions
    Diff {
        /// Baseline binary path
        #[arg(value_name = "OLD_BINARY")]
        old_binary: PathBuf,
        /// Updated binary path
        #[arg(value_name = "NEW_BINARY")]
        new_binary: PathBuf,
        /// Only report functions whose names match this regex
        #[arg(short = 'm', long, value_name = "REGEX")]
        filter: Option<String>,
        /// Cap each reported category to N functions (0 = no limit)
        #[arg(short = 'n', long, default_value_t = 0)]
        limit: usize,
        /// Immediately decompile modified functions from NEW_BINARY via headless Ghidra
        #[arg(long)]
        decompile_modified: bool,
        /// JVM max heap in GB when --decompile-modified is set
        #[arg(long, default_value_t = 16)]
        heap_gb: u32,
        /// Worker threads for headless Ghidra when --decompile-modified is set
        #[arg(short = 'j', long, default_value_t = 16)]
        workers: u32,
        /// Function table source (`auto`, `go`, or `eh-frame`)
        #[arg(long, value_enum, default_value_t = IndexMode::Auto)]
        mode: IndexMode,
        /// Select architecture slice for Universal Mach-O binaries
        #[arg(long, value_enum)]
        arch: Option<Arch>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Decompile specific function(s) to C pseudocode via targeted headless Ghidra
    Decompile {
        /// Path to target binary
        #[arg(value_name = "BINARY")]
        binary: PathBuf,
        /// One or more function names, 0x<va> addresses, or patterns (with -e)
        #[arg(required = true, value_name = "FUNCTION")]
        selectors: Vec<String>,
        /// Interpret FUNCTION selectors as regular expressions
        #[arg(short = 'e', long)]
        regex: bool,
        /// Maximum number of matched functions to decompile (0 = no limit)
        #[arg(short = 'n', long, default_value_t = 20)]
        limit: usize,
        /// Expand k-hop outgoing callee neighborhood before decompiling (0 = target bodies only)
        #[arg(short = 'd', long, default_value_t = 1)]
        depth: usize,
        /// Ghidra .gpr file or directory to reuse (defaults to /var/tmp/<user>-diego/projects/...)
        #[arg(short = 'p', long)]
        project: Option<PathBuf>,
        /// Delete the temporary Ghidra project after decompilation instead of caching it
        #[arg(long)]
        ephemeral: bool,
        /// Skip importing Go RTTI types and `itab` labels into Ghidra
        #[arg(long)]
        no_rtti: bool,
        /// JVM max heap in GB for headless Ghidra
        #[arg(long, default_value_t = 16)]
        heap_gb: u32,
        /// Parallel Ghidra decompiler worker count
        #[arg(short = 'j', long, default_value_t = 16)]
        workers: u32,
        /// Per-function decompiler timeout in seconds
        #[arg(long, default_value_t = 60)]
        timeout: u32,
        /// Reservation label passed to `rea-run` resource semaphore
        #[arg(long, default_value = "diego")]
        seat: String,
        /// Bypass `rea-run` flock coordination when launching Ghidra
        #[arg(long)]
        no_flock: bool,
        /// Function table source (`auto`, `go`, or `eh-frame`)
        #[arg(long, value_enum, default_value_t = IndexMode::Auto)]
        mode: IndexMode,
        /// Select architecture slice for Universal Mach-O binaries
        #[arg(long, value_enum)]
        arch: Option<Arch>,
        /// Emit structured JSON report instead of C listing
        #[arg(long)]
        json: bool,
        /// Write decompiled output to a file instead of stdout
        #[arg(short = 'o', long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Pre-build or expand a cached Ghidra .gpr project for interactive GUI or REA queries
    SeedGpr {
        /// Path to target binary
        #[arg(value_name = "BINARY")]
        binary: PathBuf,
        /// Destination .gpr file or directory (defaults to /var/tmp/<user>-diego/projects/...)
        #[arg(value_name = "PROJECT")]
        project: Option<PathBuf>,
        /// Override the Ghidra project name
        #[arg(long)]
        name: Option<String>,
        /// Explicit function name(s) or 0x<va> address(es) to disassemble and seed
        #[arg(short = 'f', long = "function", value_name = "FUNCTION")]
        functions: Vec<String>,
        /// Disassemble and create full function bodies for names matching REGEX
        #[arg(short = 'm', long = "match", alias = "match-pattern", value_name = "REGEX")]
        match_pattern: Option<String>,
        /// Expand k-hop outgoing callee neighborhood around matched functions
        #[arg(short = 'd', long, default_value_t = 1)]
        depth: usize,
        /// Cap matched functions disassembled in this pass (0 = no limit)
        #[arg(short = 'n', long, default_value_t = 0)]
        limit: usize,
        /// Disassemble and create function bodies for all recovered entries
        #[arg(long)]
        all_functions: bool,
        /// Create lightweight 1-byte function stubs for all remaining entries so call targets resolve
        #[arg(long)]
        all_stubs: bool,
        /// Seed symbol labels for all remaining entries
        #[arg(long)]
        all_labels: bool,
        /// Skip importing Go RTTI types and `itab` labels
        #[arg(long)]
        no_rtti: bool,
        /// JVM max heap in GB for headless Ghidra
        #[arg(long, default_value_t = 32)]
        heap_gb: u32,
        /// Parallel Ghidra worker count
        #[arg(short = 'j', long, default_value_t = 16)]
        workers: u32,
        /// Reservation label passed to `rea-run` resource semaphore
        #[arg(long, default_value = "diego")]
        seat: String,
        /// Bypass `rea-run` flock coordination
        #[arg(long)]
        no_flock: bool,
        /// Function table source (`auto`, `go`, or `eh-frame`)
        #[arg(long, value_enum, default_value_t = IndexMode::Auto)]
        mode: IndexMode,
        /// Select architecture slice for Universal Mach-O binaries
        #[arg(long, value_enum)]
        arch: Option<Arch>,
    },
}

fn main() -> Result<()> {
    // Exit quietly when stdout closes early (e.g. `diego search ... | head`).
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cli = Cli::parse();
    match cli.cmd {
        Commands::Info {
            binary,
            mode,
            arch,
            json,
        } => {
            let t0 = Instant::now();
            let img = BinaryImage::open(&binary, arch)?;
            let idx = FunctionIndex::load(&img, mode)?;
            let parse_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
            let mut origin_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
            let mut named_functions = 0usize;
            for f in &idx.functions {
                let label = match f.origin {
                    NameOrigin::None => continue,
                    NameOrigin::Symbol => "symbol",
                    NameOrigin::Metadata => "metadata",
                    NameOrigin::CppVtable => "cpp_vtable",
                    NameOrigin::StringTable => "string_table",
                    NameOrigin::PanicLocation => "panic_location",
                    NameOrigin::RustVtable => "rust_vtable",
                    NameOrigin::Propagated => "propagated",
                };
                named_functions += 1;
                *origin_counts.entry(label).or_insert(0) += 1;
            }
            let payload = json!({
                "binary": idx.binary_path,
                "format": idx.format,
                "arch": idx.arch,
                "index_kind": idx.kind,
                "languages": idx.toolchain.languages,
                "compilers": idx.toolchain.compilers,
                "linker": idx.toolchain.linker,
                "runtimes": idx.toolchain.runtimes,
                "pie": idx.is_pie,
                "min_load_vaddr": format!("0x{:x}", idx.min_load_vaddr),
                "go_version": idx.go_version,
                "pcheader_va": idx.pcheader_va.map(|v| format!("0x{v:x}")),
                "pcheader_magic": idx.pcheader_magic.map(|m| format!("0x{m:08x}")),
                "moduledata_va": idx.moduledata_va.map(|v| format!("0x{v:x}")),
                "text_start": format!("0x{:x}", idx.text_start),
                "text_end": format!("0x{:x}", idx.text_end),
                "function_count": idx.functions.len(),
                "named_functions": named_functions,
                "name_origins": origin_counts,
                "vtable_count": idx.vtables.len(),
                "file_count": idx.file_count,
                "parse_ms": parse_ms,
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else if let Some(map) = payload.as_object() {
                for (k, v) in map {
                    println!("{k:16}: {v}");
                }
            }
        }
        Commands::Search {
            binary,
            pattern,
            fixed,
            source,
            limit,
            mode,
            arch,
            json,
        } => {
            let img = BinaryImage::open(&binary, arch)?;
            let idx = FunctionIndex::load(&img, mode)?;
            let rx = if pattern.is_empty() {
                None
            } else {
                let p = if fixed {
                    regex::escape(&pattern)
                } else {
                    pattern
                };
                Some(Regex::new(&p)?)
            };

            let mut hits: Vec<&FunctionEntry> = idx
                .functions
                .iter()
                .filter(|f| match &rx {
                    None => true,
                    Some(r) => r.is_match(&f.name) || (source && r.is_match(&f.source)),
                })
                .collect();
            if limit > 0 && hits.len() > limit {
                hits.truncate(limit);
            }
            if json {
                let out: Vec<_> = hits
                    .iter()
                    .map(|f| {
                        json!({
                            "start_va": format!("0x{:x}", f.start_va),
                            "end_va": format!("0x{:x}", f.end_va),
                            "size": f.size(),
                            "name": f.name,
                            "origin": f.origin,
                            "source": f.source,
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                for f in hits {
                    if f.source.is_empty() {
                        println!("0x{:x}\t0x{:x}\t{:6}\t{}", f.start_va, f.end_va, f.size(), f.name);
                    } else {
                        println!(
                            "0x{:x}\t0x{:x}\t{:6}\t{}\t{}",
                            f.start_va,
                            f.end_va,
                            f.size(),
                            f.name,
                            f.source
                        );
                    }
                }
            }
        }
        Commands::Callers {
            binary,
            selector,
            regex,
            depth,
            mode,
            arch,
            json,
        } => {
            run_callgraph_query(&binary, &selector, regex, depth, true, mode, arch, json)?;
        }
        Commands::Callees {
            binary,
            selector,
            regex,
            depth,
            mode,
            arch,
            json,
        } => {
            run_callgraph_query(&binary, &selector, regex, depth, false, mode, arch, json)?;
        }
        Commands::Types {
            binary,
            pattern,
            kind,
            itabs,
            c_header,
            limit,
            arch,
            json,
        } => {
            let img = BinaryImage::open(&binary, arch)?;
            let idx = FunctionIndex::load(&img, IndexMode::Go)?;
            let rtti = extract_rtti(&img, &idx)?;
            let rx = if pattern.is_empty() {
                None
            } else {
                Some(Regex::new(&pattern)?)
            };

            if itabs {
                let mut rows: Vec<_> = rtti
                    .itabs
                    .iter()
                    .filter(|it| match &rx {
                        None => true,
                        Some(r) => {
                            r.is_match(&it.interface_name) || r.is_match(&it.concrete_name)
                        }
                    })
                    .collect();
                if limit > 0 && rows.len() > limit {
                    rows.truncate(limit);
                }
                if json {
                    println!("{}", serde_json::to_string_pretty(&rows)?);
                } else {
                    for it in rows {
                        println!(
                            "0x{:x}\t{} -> {} ({} methods)",
                            it.va,
                            it.concrete_name,
                            it.interface_name,
                            it.methods.len()
                        );
                    }
                }
            } else {
                let mut types: Vec<_> = rtti
                    .types
                    .into_iter()
                    .filter(|t| {
                        let kind_ok = kind.as_ref().map(|k| &t.kind == k).unwrap_or(true);
                        let pat_ok = rx
                            .as_ref()
                            .map(|r| r.is_match(&t.name) || r.is_match(&t.pkg_path))
                            .unwrap_or(true);
                        kind_ok && pat_ok
                    })
                    .collect();
                if limit > 0 && types.len() > limit {
                    types.truncate(limit);
                }
                if c_header {
                    print!("{}", render_c_structs(&types));
                } else if json {
                    let payload = json!({
                        "layout": rtti.layout,
                        "count": types.len(),
                        "types": types,
                    });
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                } else {
                    println!("# layout={} matched_types={}", rtti.layout, types.len());
                    for t in types {
                        println!("0x{:x}\t{:10}\t{:6}B\t{}", t.va, t.kind, t.size, t.name);
                        for f in &t.fields {
                            let tag_s = if f.tag.is_empty() {
                                String::new()
                            } else {
                                format!(" `{}`", f.tag)
                            };
                            println!("    +0x{:03x} {:24} {}{}", f.offset, f.name, f.type_name, tag_s);
                        }
                    }
                }
            }
        }
        Commands::Strings {
            binary,
            function,
            regex,
            min_len,
            limit,
            xref,
            mode,
            arch,
            json,
        } => {
            let img = BinaryImage::open(&binary, arch)?;
            let idx = FunctionIndex::load(&img, mode)?;
            let scope_vec = if let Some(sel) = function {
                let matched = idx.select(&[sel], regex, 0)?;
                if matched.is_empty() {
                    bail!("no functions matched selector");
                }
                Some(matched)
            } else {
                None
            };
            let strings = extract_strings(&img, &idx, scope_vec.as_deref(), min_len, limit);
            let refs = if xref {
                let targets: Vec<(u64, String)> =
                    strings.iter().map(|s| (s.va, s.value.clone())).collect();
                resolve_xrefs_for_strings(&img, &idx, &targets)
            } else {
                HashMap::new()
            };
            let ref_fns = |va: u64| -> Vec<(u64, String)> {
                let mut v: Vec<(u64, String)> = refs
                    .get(&va)
                    .map(|hs| hs.iter().map(|h| (h.func_start_va, h.func_name.clone())).collect())
                    .unwrap_or_default();
                v.sort();
                v.dedup();
                v
            };
            if json {
                let out: Vec<_> = strings
                    .iter()
                    .map(|s| {
                        let mut obj = serde_json::to_value(s).unwrap_or_default();
                        if xref {
                            obj["referenced_by"] = json!(ref_fns(s.va)
                                .into_iter()
                                .map(|(va, name)| json!({"va": format!("0x{va:x}"), "name": name}))
                                .collect::<Vec<_>>());
                        }
                        obj
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                for s in &strings {
                    let site = s
                        .ref_from_va
                        .map(|v| format!(" (ref 0x{v:x})"))
                        .unwrap_or_default();
                    let mut line = format!("0x{:x}\t{:4}B{}\t{:?}", s.va, s.len, site, s.value);
                    if xref {
                        let fns = ref_fns(s.va);
                        if !fns.is_empty() {
                            const SHOW: usize = 8;
                            let mut names: Vec<String> = fns
                                .iter()
                                .take(SHOW)
                                .map(|(va, n)| format!("{n} (0x{va:x})"))
                                .collect();
                            if fns.len() > SHOW {
                                names.push(format!("+{} more (use --json or `diego xref`)", fns.len() - SHOW));
                            }
                            line.push_str(&format!("\t<- {}", names.join(", ")));
                        }
                    }
                    println!("{line}");
                }
            }
        }
        Commands::Xref {
            binary,
            target,
            regex,
            va,
            unique,
            limit,
            mode,
            arch,
            json,
        } => {
            let t0 = Instant::now();
            let img = BinaryImage::open(&binary, arch)?;
            let idx = FunctionIndex::load(&img, mode)?;
            let exact_va = if va { Some(parse_va(&target)?) } else { None };
            let query = XrefQuery {
                pattern: target.clone(),
                use_regex: regex,
                exact_va,
                limit: if unique { 0 } else { limit },
            };
            let mut hits = find_xrefs(&img, &idx, &query)?;
            if unique {
                let mut seen = HashSet::new();
                hits.retain(|h| seen.insert(h.func_start_va));
                if limit > 0 {
                    hits.truncate(limit);
                }
            }
            let ms = (t0.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
            if json {
                let rows: Vec<_> = hits
                    .iter()
                    .map(|h| {
                        json!({
                            "site_va": format!("0x{:x}", h.site_va),
                            "kind": h.kind,
                            "target_va": format!("0x{:x}", h.target_va),
                            "via_va": h.via_va.map(|v| format!("0x{v:x}")),
                            "value": h.target_value,
                            "function": h.func_name,
                            "function_va": format!("0x{:x}", h.func_start_va),
                            "function_end_va": format!("0x{:x}", h.func_end_va),
                            "source": h.func_source,
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"xref_ms": ms, "count": rows.len(), "results": rows}))?
                );
            } else {
                println!("# xref completed in {ms} ms — {} references", hits.len());
                for h in &hits {
                    let via = match (h.kind, h.via_va) {
                        (XrefKind::IndirectData, Some(v)) => format!(" via 0x{v:x}"),
                        (XrefKind::ImmediateCode, _) => " (inline imm)".to_string(),
                        _ => String::new(),
                    };
                    let src = if h.func_source.is_empty() {
                        String::new()
                    } else {
                        format!("\t{}", h.func_source)
                    };
                    println!(
                        "0x{:x}\t{} (0x{:x})\t-> 0x{:x}{via}\t{:?}{src}",
                        h.site_va, h.func_name, h.func_start_va, h.target_va, h.target_value
                    );
                }
            }
        }
        Commands::FunctionAt {
            binary,
            addresses,
            mode,
            arch,
            json,
        } => {
            let img = BinaryImage::open(&binary, arch)?;
            let idx = FunctionIndex::load(&img, mode)?;
            let mut rows = Vec::new();
            for a in &addresses {
                let va = parse_va(a)?;
                let f = idx.function_at(va);
                rows.push((va, f));
            }
            if json {
                let out: Vec<_> = rows
                    .iter()
                    .map(|(va, f)| match f {
                        Some(f) => json!({
                            "address": format!("0x{va:x}"),
                            "function": f.name,
                            "start_va": format!("0x{:x}", f.start_va),
                            "end_va": format!("0x{:x}", f.end_va),
                            "offset": va - f.start_va,
                            "source": f.source,
                        }),
                        None => json!({"address": format!("0x{va:x}"), "function": null}),
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                for (va, f) in rows {
                    match f {
                        Some(f) => println!(
                            "0x{va:x}\t{}+0x{:x}\t[0x{:x}..0x{:x})\t{}",
                            f.name,
                            va - f.start_va,
                            f.start_va,
                            f.end_va,
                            f.source
                        ),
                        None => {
                            let region = img
                                .sections
                                .iter()
                                .find(|s| s.size > 0 && va >= s.vaddr && va < s.vaddr + s.size as u64)
                                .map(|s| {
                                    if s.executable {
                                        format!("in {} but outside recovered function bounds", s.name)
                                    } else {
                                        format!("data address in {} (try `diego xref --va 0x{va:x}`)", s.name)
                                    }
                                })
                                .unwrap_or_else(|| "not mapped".to_string());
                            println!("0x{va:x}\t<no containing function: {region}>")
                        }
                    }
                }
            }
        }
        Commands::Dispatch {
            binary,
            filter,
            min_entries,
            routers,
            limit,
            mode,
            arch,
            json,
        } => {
            let t0 = Instant::now();
            let img = BinaryImage::open(&binary, arch)?;
            let idx = FunctionIndex::load(&img, mode)?;
            let mut groups =
                detect_dispatch(&img, &idx, filter.as_deref(), min_entries, routers, 0)?;
            if limit > 0 {
                groups.truncate(limit);
            }
            let ms = (t0.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"dispatch_ms": ms, "count": groups.len(), "groups": groups}))?
                );
            } else {
                println!("# dispatch scan completed in {ms} ms — {} groups", groups.len());
                for g in &groups {
                    let kind = match g.kind {
                        DispatchKind::DataTable => "table",
                        DispatchKind::CodeRouter => "router",
                    };
                    let stride = g.stride.map(|s| format!(" stride={s}")).unwrap_or_default();
                    println!(
                        "{kind} {} @ 0x{:x}{stride} ({} entries)",
                        g.anchor_name,
                        g.anchor_va,
                        g.entries.len()
                    );
                    for e in &g.entries {
                        match (&e.handler_name, e.handler_va) {
                            (Some(n), Some(v)) => println!("  {:?} -> {n} (0x{v:x})", e.key),
                            _ => println!("  {:?}", e.key),
                        }
                    }
                }
            }
        }
        Commands::Vtables {
            binary,
            pattern,
            kind,
            limit,
            mode,
            arch,
            json,
        } => {
            let t0 = Instant::now();
            let img = BinaryImage::open(&binary, arch)?;
            let idx = FunctionIndex::load(&img, mode)?;
            let rx = if pattern.is_empty() {
                None
            } else {
                Some(Regex::new(&pattern)?)
            };
            let kind_filter: Option<VtableKind> = match kind.as_deref() {
                None => None,
                Some("cpp" | "c++" | "cpp_rtti") => Some(VtableKind::CppRtti),
                Some("rust" | "rust_trait") => Some(VtableKind::RustTrait),
                Some(other) => bail!("unknown --kind {other:?} (expected `cpp` or `rust`)"),
            };

            let mut vtables: Vec<_> = extract_vtables(&img, &idx)
                .into_iter()
                .filter(|vt| {
                    let k_ok = kind_filter.map(|k| vt.kind == k).unwrap_or(true);
                    let p_ok = rx
                        .as_ref()
                        .map(|r| {
                            r.is_match(&vt.name)
                                || vt.slots.iter().any(|s| r.is_match(&s.target_name))
                        })
                        .unwrap_or(true);
                    k_ok && p_ok
                })
                .collect();
            let total_matched = vtables.len();
            if limit > 0 && vtables.len() > limit {
                vtables.truncate(limit);
            }
            let ms = (t0.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;

            if json {
                let rows: Vec<_> = vtables
                    .iter()
                    .map(|vt| {
                        let slots: Vec<_> = vt
                            .slots
                            .iter()
                            .map(|s| {
                                json!({
                                    "index": s.index,
                                    "offset": format!("+0x{:02x}", s.offset),
                                    "role": s.role,
                                    "target_va": format!("0x{:x}", s.target_va),
                                    "target_name": s.target_name,
                                })
                            })
                            .collect();
                        json!({
                            "kind": vt.kind,
                            "va": format!("0x{:x}", vt.va),
                            "name": vt.name,
                            "size_bytes": vt.size_bytes,
                            "align_bytes": vt.align_bytes,
                            "slot_count": slots.len(),
                            "slots": slots,
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "vtable_ms": ms,
                        "total_matched": total_matched,
                        "count": rows.len(),
                        "vtables": rows,
                    }))?
                );
            } else {
                println!(
                    "# recovered {total_matched} matching vtables in {ms} ms (showing {})",
                    vtables.len()
                );
                for vt in &vtables {
                    let ktag = match vt.kind {
                        VtableKind::CppRtti => "cpp_rtti",
                        VtableKind::RustTrait => "rust_trait",
                    };
                    let layout = match (vt.size_bytes, vt.align_bytes) {
                        (Some(sz), Some(al)) => format!(" size={sz}B align={al}B"),
                        _ => String::new(),
                    };
                    println!(
                        "[{ktag}] {} @ 0x{:x}{layout} ({} slots)",
                        vt.name,
                        vt.va,
                        vt.slots.len()
                    );
                    for s in &vt.slots {
                        println!(
                            "  +0x{:02x} {:14} -> {} (0x{:x})",
                            s.offset, s.role, s.target_name, s.target_va
                        );
                    }
                }
            }
        }
        Commands::Disasm {
            binary,
            selectors,
            regex,
            limit,
            max_insns,
            syntax,
            mode,
            arch,
            json,
        } => {
            let t0 = Instant::now();
            let img = BinaryImage::open(&binary, arch)?;
            let idx = FunctionIndex::load(&img, mode)?;
            let targets = idx.select(&selectors, regex, limit)?;
            if targets.is_empty() {
                bail!("no functions matched {:?}", selectors);
            }
            let mut results = Vec::with_capacity(targets.len());
            for f in &targets {
                results.push(disassemble_function(&img, &idx, f, syntax, max_insns)?);
            }
            let ms = (t0.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;

            if json {
                let funcs: Vec<_> = results
                    .iter()
                    .map(|df| {
                        let lines: Vec<_> = df
                            .lines
                            .iter()
                            .map(|l| {
                                json!({
                                    "va": format!("0x{:x}", l.va),
                                    "bytes": l.bytes_hex,
                                    "text": l.text,
                                    "comment": l.comment,
                                })
                            })
                            .collect();
                        json!({
                            "name": df.name,
                            "start_va": format!("0x{:x}", df.start_va),
                            "end_va": format!("0x{:x}", df.end_va),
                            "source": df.source,
                            "instruction_count": lines.len(),
                            "instructions": lines,
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "disasm_ms": ms,
                        "functions": funcs,
                    }))?
                );
            } else {
                for (fi, df) in results.iter().enumerate() {
                    if fi > 0 {
                        println!();
                    }
                    let src = if df.source.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", df.source)
                    };
                    println!(
                        "; === {} [0x{:x}..0x{:x}]{src} ({} insns, {ms} ms) ===",
                        df.name,
                        df.start_va,
                        df.end_va,
                        df.lines.len()
                    );
                    for l in &df.lines {
                        if let Some(ref c) = l.comment {
                            println!("  0x{:x}: {:20} {:38} ; {c}", l.va, l.bytes_hex, l.text);
                        } else {
                            println!("  0x{:x}: {:20} {}", l.va, l.bytes_hex, l.text);
                        }
                    }
                }
            }
        }
        Commands::Diff {
            old_binary,
            new_binary,
            filter,
            limit,
            decompile_modified,
            heap_gb,
            workers,
            mode,
            arch,
            json,
        } => {
            let t0 = Instant::now();
            let img1 = BinaryImage::open(&old_binary, arch)?;
            let idx1 = FunctionIndex::load(&img1, mode)?;
            let img2 = BinaryImage::open(&new_binary, arch)?;
            let idx2 = FunctionIndex::load(&img2, mode)?;
            let mut report = diff_binaries(&img1, &idx1, &img2, &idx2);

            if let Some(pat) = filter {
                let rx = Regex::new(&pat)?;
                report.added.retain(|e| rx.is_match(&e.name));
                report.removed.retain(|e| rx.is_match(&e.name));
                report.modified.retain(|e| rx.is_match(&e.name));
            }
            if limit > 0 {
                report.added.truncate(limit);
                report.removed.truncate(limit);
                report.modified.truncate(limit);
            }
            let diff_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;

            if json && !decompile_modified {
                let out = json!({
                    "diff_ms": diff_ms,
                    "unchanged_count": report.unchanged_count,
                    "added_count": report.added.len(),
                    "removed_count": report.removed.len(),
                    "modified_count": report.modified.len(),
                    "added": report.added,
                    "removed": report.removed,
                    "modified": report.modified,
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "diff completed in {diff_ms} ms: {} modified, {} added, {} removed, {} unchanged",
                    report.modified.len(),
                    report.added.len(),
                    report.removed.len(),
                    report.unchanged_count
                );
                for e in &report.modified {
                    println!(
                        "  MOD  {} (0x{:x} {}B -> 0x{:x} {}B)",
                        e.name,
                        e.old_va.unwrap_or(0),
                        e.old_size.unwrap_or(0),
                        e.new_va.unwrap_or(0),
                        e.new_size.unwrap_or(0)
                    );
                }
                for e in &report.added {
                    println!(
                        "  ADD  {} (0x{:x} {}B)",
                        e.name,
                        e.new_va.unwrap_or(0),
                        e.new_size.unwrap_or(0)
                    );
                }
                for e in &report.removed {
                    println!(
                        "  REM  {} (0x{:x} {}B)",
                        e.name,
                        e.old_va.unwrap_or(0),
                        e.old_size.unwrap_or(0)
                    );
                }
            }

            if decompile_modified && !report.modified.is_empty() {
                let mod_names: Vec<String> = report.modified.iter().map(|e| e.name.clone()).collect();
                let targets = idx2.select(&mod_names, false, if limit > 0 { limit } else { 20 })?;
                let opts = GhidraJobOptions {
                    project: None,
                    project_name_override: None,
                    ephemeral: false,
                    with_rtti: true,
                    depth: 1,
                    all_stubs: false,
                    all_labels: false,
                    heap_gb,
                    workers,
                    timeout_sec: 60,
                    seat: "diego".into(),
                    use_flock: true,
                };
                let dec = run_ghidra_job(&img2, &idx2, &targets, &targets, &opts)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&dec)?);
                } else {
                    print_decompiled_human(&dec);
                }
            }
        }
        Commands::Decompile {
            binary,
            selectors,
            regex,
            limit,
            depth,
            project,
            ephemeral,
            no_rtti,
            heap_gb,
            workers,
            timeout,
            seat,
            no_flock,
            mode,
            arch,
            json,
            output,
        } => {
            let img = BinaryImage::open(&binary, arch)?;
            let idx = FunctionIndex::load(&img, mode)?;
            let targets = idx.select(&selectors, regex, limit)?;
            if targets.is_empty() {
                bail!("no functions matched {:?}", selectors);
            }
            let opts = GhidraJobOptions {
                project,
                project_name_override: None,
                ephemeral,
                with_rtti: !no_rtti,
                depth,
                all_stubs: false,
                all_labels: false,
                heap_gb,
                workers,
                timeout_sec: timeout,
                seat,
                use_flock: !no_flock,
            };
            let report = run_ghidra_job(&img, &idx, &targets, &targets, &opts)?;
            let rendered = if json {
                serde_json::to_string_pretty(&report)?
            } else {
                format_decompiled_human(&report)
            };
            if let Some(out_path) = output {
                fs::write(out_path, rendered)?;
            } else {
                println!("{rendered}");
            }
        }
        Commands::SeedGpr {
            binary,
            project,
            name,
            functions,
            match_pattern,
            depth,
            limit,
            all_functions,
            all_stubs,
            all_labels,
            no_rtti,
            heap_gb,
            workers,
            seat,
            no_flock,
            mode,
            arch,
        } => {
            let img = BinaryImage::open(&binary, arch)?;
            let idx = FunctionIndex::load(&img, mode)?;
            let has_targeted_selectors = !functions.is_empty() || match_pattern.is_some();
            let mut disasm_targets = if all_functions {
                idx.functions.clone()
            } else {
                let mut selected = Vec::new();
                let mut seen = HashSet::new();
                if !functions.is_empty() {
                    for f in idx.select(&functions, false, limit)? {
                        if seen.insert(f.start_va) {
                            selected.push(f);
                        }
                    }
                }
                if let Some(ref pat) = match_pattern {
                    for f in idx.select(std::slice::from_ref(pat), true, limit)? {
                        if seen.insert(f.start_va) {
                            selected.push(f);
                        }
                    }
                }
                selected
            };
            if limit > 0 && disasm_targets.len() > limit {
                disasm_targets.truncate(limit);
            }
            let effective_depth = if !all_functions && has_targeted_selectors {
                depth
            } else {
                0
            };
            let opts = GhidraJobOptions {
                project,
                project_name_override: name,
                ephemeral: false,
                with_rtti: !no_rtti,
                depth: effective_depth,
                all_stubs,
                all_labels,
                heap_gb,
                workers,
                timeout_sec: 60,
                seat,
                use_flock: !no_flock,
            };
            let report = run_ghidra_job(&img, &idx, &disasm_targets, &[], &opts)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_callgraph_query(
    binary: &PathBuf,
    selector: &str,
    use_regex: bool,
    max_depth: usize,
    incoming: bool,
    mode: IndexMode,
    arch: Option<Arch>,
    as_json: bool,
) -> Result<()> {
    let t0 = Instant::now();
    let img = BinaryImage::open(binary, arch)?;
    let idx = FunctionIndex::load(&img, mode)?;
    let roots = idx.select(&[selector.to_string()], use_regex, 50)?;
    if roots.is_empty() {
        bail!("no functions matched {selector:?}");
    }
    let cg = CallGraph::build(&img, &idx);
    let build_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;

    let idx_by_va: HashMap<u64, usize> = idx
        .functions
        .iter()
        .enumerate()
        .map(|(i, f)| (f.start_va, i))
        .collect();

    let max_depth = max_depth.max(1);
    let mut visited: HashSet<usize> = HashSet::new();
    let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
    for r in &roots {
        if let Some(&ri) = idx_by_va.get(&r.start_va) {
            visited.insert(ri);
            queue.push_back((ri, 0));
        }
    }

    let mut hop_rows = Vec::new();
    while let Some((cur, d)) = queue.pop_front() {
        if d >= max_depth {
            continue;
        }
        let edges = if incoming {
            cg.callers_of(cur)
        } else {
            cg.callees_of(cur)
        };
        for e in edges {
            let neighbor = if incoming { e.caller_idx } else { e.callee_idx };
            hop_rows.push(json!({
                "depth": d + 1,
                "site_va": format!("0x{:x}", e.site_va),
                "kind": e.kind,
                "caller": idx.functions[e.caller_idx].name,
                "caller_va": format!("0x{:x}", idx.functions[e.caller_idx].start_va),
                "callee": idx.functions[e.callee_idx].name,
                "callee_va": format!("0x{:x}", idx.functions[e.callee_idx].start_va),
            }));
            if d + 1 < max_depth && visited.insert(neighbor) {
                queue.push_back((neighbor, d + 1));
            }
        }
    }

    if as_json {
        let payload = json!({
            "direction": if incoming { "callers" } else { "callees" },
            "callgraph_ms": build_ms,
            "total_edges": cg.edges.len(),
            "results": hop_rows,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "# callgraph built in {build_ms} ms ({} total edges) — {} matches:",
            cg.edges.len(),
            hop_rows.len()
        );
        for row in &hop_rows {
            let d = row["depth"].as_u64().unwrap_or(1);
            let indent = "  ".repeat(d as usize);
            if incoming {
                println!(
                    "{indent}[{:?}] {} ({}) -> {} @ {}",
                    row["kind"].as_str().unwrap_or("call"),
                    row["caller"].as_str().unwrap_or(""),
                    row["caller_va"].as_str().unwrap_or(""),
                    row["callee"].as_str().unwrap_or(""),
                    row["site_va"].as_str().unwrap_or("")
                );
            } else {
                println!(
                    "{indent}[{:?}] {} -> {} ({}) @ {}",
                    row["kind"].as_str().unwrap_or("call"),
                    row["caller"].as_str().unwrap_or(""),
                    row["callee"].as_str().unwrap_or(""),
                    row["callee_va"].as_str().unwrap_or(""),
                    row["site_va"].as_str().unwrap_or("")
                );
            }
        }
    }
    Ok(())
}

fn parse_va(s: &str) -> Result<u64> {
    let t = s.trim();
    let hex = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .ok_or_else(|| anyhow::anyhow!("address {s:?} must be 0x-prefixed hex"))?;
    Ok(u64::from_str_radix(hex, 16)?)
}

fn format_decompiled_human(report: &serde_json::Value) -> String {
    let mut chunks = Vec::new();
    if let Some(arr) = report.get("functions").and_then(|v| v.as_array()) {
        for item in arr {
            let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("?");
            let va = item.get("va").and_then(|v| v.as_str()).unwrap_or("?");
            let gaddr = item.get("ghidra_address").and_then(|v| v.as_str()).unwrap_or("?");
            let mut hdr = format!("// === {name} @ {va} (Ghidra {gaddr}) ===");
            if let Some(c) = item.get("comment").and_then(|v| v.as_str()) {
                for line in c.lines() {
                    hdr.push_str(&format!("\n// {line}"));
                }
            }
            let body = item
                .get("c")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| {
                    let err = item.get("error").and_then(|v| v.as_str()).unwrap_or("unknown");
                    format!("/* decompile error: {err} */")
                });
            chunks.push(format!("{hdr}\n{body}\n"));
        }
    }
    chunks.join("\n")
}

fn print_decompiled_human(report: &serde_json::Value) {
    println!("{}", format_decompiled_human(report));
}
