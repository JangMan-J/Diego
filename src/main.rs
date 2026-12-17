use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use diego::ghidra::{GhidraJobOptions, run_ghidra_job};
use diego::{
    Arch, BinaryImage, CallGraph, FunctionEntry, FunctionIndex, IndexMode, diff_binaries,
    extract_rtti, extract_strings, render_c_structs,
};
use regex::Regex;
use serde_json::json;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

const AFTER_HELP: &str = "\
Examples:
  diego info ./app
  diego search ./app 'config.*Load'
  diego callers ./app 'internal/config.Load'
  diego types ./app 'EndpointConfig$' -k struct
  diego strings ./app -f 'internal/config.Validate'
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
        /// Disassemble and create full function bodies for names matching REGEX
        #[arg(short = 'm', long = "match", alias = "match-pattern", value_name = "REGEX")]
        match_pattern: Option<String>,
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
            if json {
                println!("{}", serde_json::to_string_pretty(&strings)?);
            } else {
                for s in strings {
                    let site = s
                        .ref_from_va
                        .map(|v| format!(" (ref 0x{v:x})"))
                        .unwrap_or_default();
                    println!("0x{:x}\t{:4}B{}\t{:?}", s.va, s.len, site, s.value);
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
            match_pattern,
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
            let mut disasm_targets = if all_functions {
                idx.functions.clone()
            } else if let Some(pat) = match_pattern {
                idx.select(&[pat], true, limit)?
            } else {
                Vec::new()
            };
            if limit > 0 && disasm_targets.len() > limit {
                disasm_targets.truncate(limit);
            }
            let opts = GhidraJobOptions {
                project,
                project_name_override: name,
                ephemeral: false,
                with_rtti: !no_rtti,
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
