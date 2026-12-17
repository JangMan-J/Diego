use crate::image::{BinaryImage, read_le_i32, read_le_u32};
use crate::names::{VtableKind, extract_vtables, sanitize_ident};
use crate::rtti::{extract_rtti, extract_strings, render_c_structs};
use crate::{Arch, FunctionEntry, FunctionIndex, GoTypeInfo, IndexKind};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

const HEADLESS_JAVA_SRC: &str = include_str!("../scripts/DiegoHeadless.java");

pub struct GhidraJobOptions {
    pub project: Option<PathBuf>,
    pub project_name_override: Option<String>,
    pub ephemeral: bool,
    pub with_rtti: bool,
    pub all_stubs: bool,
    pub all_labels: bool,
    pub heap_gb: u32,
    pub workers: u32,
    pub timeout_sec: u32,
    pub seat: String,
    pub use_flock: bool,
}

#[derive(Debug, Clone, Default)]
pub struct GhidraEnrichment {
    pub callees: Vec<FunctionEntry>,
    pub closure_refs: Vec<FunctionEntry>,
    pub labels: Vec<(u64, String)>,
    pub strings: Vec<(u64, usize)>,
    pub structs_c: String,
}

pub fn build_ghidra_enrichment(
    img: &BinaryImage,
    idx: &FunctionIndex,
    disasm_targets: &[FunctionEntry],
    with_rtti: bool,
) -> GhidraEnrichment {
    let (callees, closure_refs, got_labels) =
        discover_local_callees_and_refs(img, idx, disasm_targets);
    let disasm_set: HashSet<u64> = disasm_targets.iter().map(|f| f.start_va).collect();

    let mut seen_label_vas: HashSet<u64> = HashSet::new();
    let mut labels: Vec<(u64, String)> = Vec::new();
    let mut push_label = |va: u64, name: String| {
        if va != 0 && !disasm_set.contains(&va) && seen_label_vas.insert(va) {
            labels.push((va, name));
        }
    };

    for fn_entry in &closure_refs {
        push_label(fn_entry.start_va, fn_entry.name.clone());
    }
    for (got_va, got_name) in got_labels {
        push_label(got_va, got_name);
    }

    let mut strings = Vec::new();
    if !disasm_targets.is_empty() && disasm_targets.len() <= 2000 {
        let lits = extract_strings(img, idx, Some(disasm_targets), 4, 2000);
        for s in lits {
            strings.push((s.va, s.len));
        }
    }

    let mut structs_c = String::new();
    let ref_data_vas = collect_referenced_data_vas(img, disasm_targets);

    if with_rtti && idx.kind == IndexKind::GoPclntab {
        if let Ok(rtti) = extract_rtti(img, idx) {
            for it in &rtti.itabs {
                if disasm_targets.is_empty() || ref_data_vas.contains(&it.va) {
                    push_label(
                        it.va,
                        format!("go.itab.{},{}", it.concrete_name, it.interface_name),
                    );
                }
            }
            for t in &rtti.types {
                if ref_data_vas.contains(&t.va) {
                    push_label(t.va, format!("go.type.{}", t.name));
                }
            }
            let selected_structs: Vec<GoTypeInfo> =
                select_relevant_structs(&rtti.types, disasm_targets);
            if !selected_structs.is_empty() {
                structs_c = render_c_structs(&selected_structs);
            }
        }
    }

    if with_rtti {
        let vtables = extract_vtables(img, idx);
        if !vtables.is_empty() {
            // Map 1-hop `.got` / pointer slots referenced by `disasm_targets`
            let mut ref_indirect: HashMap<u64, u64> = HashMap::new();
            for &dva in &ref_data_vas {
                if is_non_exec_va(img, dva) {
                    if let Some(pval) = img.read_u64_relocated(dva) {
                        ref_indirect.insert(pval, dva);
                    }
                }
            }
            let include_all = disasm_targets.is_empty() || vtables.len() <= 512;
            for vt in &vtables {
                let ztv_va = vt.va.wrapping_sub(16);
                let direct_hit = ref_data_vas.contains(&vt.va)
                    || (vt.kind == VtableKind::CppRtti && ref_data_vas.contains(&ztv_va));
                let got_slot = ref_indirect.get(&vt.va).copied().or_else(|| {
                    (vt.kind == VtableKind::CppRtti)
                        .then(|| ref_indirect.get(&ztv_va).copied())
                        .flatten()
                });
                if include_all || direct_hit || got_slot.is_some() {
                    let vt_label = match vt.kind {
                        VtableKind::CppRtti => format!("vtable.{}", sanitize_ident(&vt.name)),
                        VtableKind::RustTrait => format!("vtable.rust_0x{:x}", vt.va),
                    };
                    push_label(vt.va, vt_label.clone());
                    if vt.kind == VtableKind::CppRtti && ref_data_vas.contains(&ztv_va) {
                        push_label(ztv_va, format!("ztv.{}", sanitize_ident(&vt.name)));
                    }
                    if let Some(gva) = got_slot {
                        push_label(gva, format!("got.{vt_label}"));
                    }
                }
            }
        }
    }

    GhidraEnrichment {
        callees,
        closure_refs,
        labels,
        strings,
        structs_c,
    }
}

pub fn run_ghidra_job(
    img: &BinaryImage,
    idx: &FunctionIndex,
    disasm_targets: &[FunctionEntry],
    decompile_targets: &[FunctionEntry],
    opts: &GhidraJobOptions,
) -> Result<Value> {
    let t0 = Instant::now();
    let work_dir = create_temp_workdir("diego-job")?;
    let _cleanup = TempDirGuard(work_dir.clone());

    let script_dir = ensure_headless_script_dir()?;
    let enrichment = build_ghidra_enrichment(img, idx, disasm_targets, opts.with_rtti);
    let disasm_set: HashSet<u64> = disasm_targets.iter().map(|f| f.start_va).collect();

    let funcs_tsv = work_dir.join("functions.tsv");
    let stubs_tsv = work_dir.join("stubs.tsv");
    let labels_tsv = work_dir.join("labels.tsv");
    let strings_tsv = work_dir.join("strings.tsv");
    let structs_h = work_dir.join("structs.h");
    let out_json = work_dir.join("report.json");
    let spec_json = work_dir.join("spec.json");

    {
        let mut f = fs::File::create(&funcs_tsv)?;
        for fn_entry in disasm_targets {
            writeln!(
                f,
                "0x{:x}\t0x{:x}\t{}\t{}",
                fn_entry.start_va, fn_entry.end_va, fn_entry.name, fn_entry.source
            )?;
        }
    }

    {
        let mut f = fs::File::create(&stubs_tsv)?;
        if opts.all_stubs {
            for fn_entry in &idx.functions {
                if !disasm_set.contains(&fn_entry.start_va) {
                    writeln!(f, "0x{:x}\t{}", fn_entry.start_va, fn_entry.name)?;
                }
            }
        } else {
            for fn_entry in &enrichment.callees {
                writeln!(f, "0x{:x}\t{}", fn_entry.start_va, fn_entry.name)?;
            }
        }
    }

    let mut label_entries = enrichment.labels;
    if opts.all_labels {
        let mut seen: HashSet<u64> = label_entries.iter().map(|&(va, _)| va).collect();
        for fn_entry in &idx.functions {
            if !disasm_set.contains(&fn_entry.start_va) && seen.insert(fn_entry.start_va) {
                label_entries.push((fn_entry.start_va, fn_entry.name.clone()));
            }
        }
    }

    let has_strings = !enrichment.strings.is_empty();
    if has_strings {
        let mut sf = fs::File::create(&strings_tsv)?;
        for &(va, len) in &enrichment.strings {
            writeln!(sf, "0x{va:x}\t{len}")?;
        }
    }

    let has_structs = !enrichment.structs_c.is_empty();
    if has_structs {
        fs::write(&structs_h, &enrichment.structs_c)?;
    }

    if !label_entries.is_empty() {
        let mut lf = fs::File::create(&labels_tsv)?;
        for (va, name) in &label_entries {
            writeln!(lf, "0x{va:x}\t{name}")?;
        }
    }

    let is_go = idx.kind == IndexKind::GoPclntab;
    let spec = json!({
        "min_load_vaddr": format!("0x{:x}", idx.min_load_vaddr),
        "functions_tsv": if disasm_targets.is_empty() { "" } else { funcs_tsv.to_str().unwrap() },
        "stubs_tsv": if !opts.all_stubs && enrichment.callees.is_empty() { "" } else { stubs_tsv.to_str().unwrap() },
        "labels_tsv": if label_entries.is_empty() { "" } else { labels_tsv.to_str().unwrap() },
        "strings_tsv": if has_strings { strings_tsv.to_str().unwrap() } else { "" },
        "structs_c_path": if has_structs { structs_h.to_str().unwrap() } else { "" },
        "use_abi_internal": is_go,
        "decompile_targets": decompile_targets.iter().map(|f| format!("0x{:x}", f.start_va)).collect::<Vec<_>>(),
        "decompile_timeout_sec": opts.timeout_sec,
        "output_json": out_json.to_str().unwrap(),
    });
    fs::write(&spec_json, serde_json::to_string_pretty(&spec)?)?;

    let (proj_dir, mut proj_name) = if opts.ephemeral {
        (work_dir.join("proj"), "ephemeral".to_string())
    } else {
        resolve_project_loc(&img.path, opts.project.as_deref())?
    };
    if let Some(ref ov) = opts.project_name_override {
        proj_name = ov.clone();
    }
    fs::create_dir_all(&proj_dir)?;
    let gpr_file = proj_dir.join(format!("{proj_name}.gpr"));

    let (headless, java_home) = locate_ghidra_and_java()?;
    let mut ghidra_args: Vec<String> = vec![
        headless,
        proj_dir.to_string_lossy().into_owned(),
        proj_name.clone(),
    ];

    if gpr_file.is_file() && !opts.ephemeral {
        // Note: -cspec is import-time only; omit on -process
        ghidra_args.extend(["-process".into(), "-noanalysis".into()]);
    } else {
        ghidra_args.extend([
            "-import".into(),
            img.path.to_string_lossy().into_owned(),
            "-processor".into(),
            processor_for_arch(idx.arch).into(),
        ]);
        if is_go {
            ghidra_args.extend(["-cspec".into(), "golang".into()]);
        }
        ghidra_args.push("-noanalysis".into());
        if opts.ephemeral {
            ghidra_args.push("-deleteProject".into());
        }
    }

    ghidra_args.extend([
        "-max-cpu".into(),
        opts.workers.to_string(),
        "-scriptPath".into(),
        script_dir.to_string_lossy().into_owned(),
        "-postScript".into(),
        "DiegoHeadless.java".into(),
        spec_json.to_string_lossy().into_owned(),
    ]);

    let already_wrapped = std::env::var_os("GHIDRA_HEADLESS_MAXMEM").is_some();
    let final_cmd = if opts.use_flock && !already_wrapped {
        if let Some(rea_run) = find_in_path("rea-run") {
            let mut wrapped = vec![
                rea_run.to_string_lossy().into_owned(),
                opts.seat.clone(),
                opts.heap_gb.to_string(),
                opts.workers.to_string(),
                "--".into(),
            ];
            wrapped.extend(ghidra_args);
            wrapped
        } else {
            ghidra_args
        }
    } else {
        ghidra_args
    };

    let gc_threads = opts.workers.clamp(2, 8);
    let jit_threads = (opts.workers / 2).clamp(2, 4);
    let mut cmd = Command::new(&final_cmd[0]);
    cmd.args(&final_cmd[1..]);
    cmd.env("JAVA_HOME", &java_home);
    if std::env::var_os("GHIDRA_HEADLESS_MAXMEM").is_none() {
        cmd.env("GHIDRA_HEADLESS_MAXMEM", format!("{}g", opts.heap_gb));
    }
    if std::env::var_os("GHIDRA_HEADLESS_JAVA_OPTIONS").is_none() {
        cmd.env(
            "GHIDRA_HEADLESS_JAVA_OPTIONS",
            format!("-XX:ParallelGCThreads={gc_threads} -XX:CICompilerCount={jit_threads}"),
        );
    }

    let output = cmd.output().context("spawn analyzeHeadless")?;
    if !output.status.success() || !out_json.is_file() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        bail!("analyzeHeadless failed ({}):\n{stderr}\n{stdout}", output.status);
    }

    let mut report: Value = serde_json::from_str(&fs::read_to_string(&out_json)?)?;
    if let Some(obj) = report.as_object_mut() {
        obj.insert(
            "elapsed_sec".into(),
            json!((t0.elapsed().as_secs_f64() * 100.0).round() / 100.0),
        );
        if !opts.ephemeral {
            let gpr_str = gpr_file.to_string_lossy().into_owned();
            obj.insert("gpr_path".into(), json!(gpr_str));
            obj.insert(
                "rea_env_hint".into(),
                json!(format!("REA_GHIDRA_PROJECT_PATH={}", gpr_file.display())),
            );
        }
    }
    Ok(report)
}

fn collect_referenced_data_vas(img: &BinaryImage, targets: &[FunctionEntry]) -> HashSet<u64> {
    let mut out = HashSet::new();
    for f in targets {
        let Some(code) = img.slice_at_va(f.start_va, f.size() as usize) else {
            continue;
        };
        let base = f.start_va;
        if img.arch == Arch::X86_64 {
            let n = code.len();
            for i in 0..n.saturating_sub(5) {
                let has_rex = (0x40..=0x4f).contains(&code[i]);
                let op_pos = if has_rex { i + 1 } else { i };
                if op_pos + 6 <= n {
                    let opc = code[op_pos];
                    let modrm = code[op_pos + 1];
                    if matches!(opc, 0x8d | 0x8b | 0x3b | 0x39) && (modrm & 0xc7) == 0x05 {
                        let disp = read_le_i32(code, op_pos + 2) as i64;
                        let dest = (base + (op_pos + 6) as u64).wrapping_add(disp as u64);
                        out.insert(dest);
                    }
                }
            }
        } else if img.arch == Arch::Aarch64 {
            let mut adrp_regs = [0u64; 32];
            for i in (0..code.len().saturating_sub(3)).step_by(4) {
                let insn = read_le_u32(code, i);
                let pc = base + i as u64;
                if (insn & 0x9f00_0000) == 0x9000_0000 {
                    let rd = (insn & 0x1f) as usize;
                    let immlo = ((insn >> 29) & 0x3) as i64;
                    let immhi = (((insn >> 5) & 0x7ffff) as i64) << 2;
                    let mut imm = immhi | immlo;
                    if (imm & (1 << 20)) != 0 {
                        imm -= 1 << 21;
                    }
                    adrp_regs[rd] = (pc & !0xfff).wrapping_add((imm << 12) as u64);
                } else if (insn & 0xff80_0000) == 0x9100_0000 {
                    let rn = ((insn >> 5) & 0x1f) as usize;
                    let imm12 = ((insn >> 10) & 0xfff) as u64;
                    let shift = if ((insn >> 22) & 1) != 0 { 12 } else { 0 };
                    if adrp_regs[rn] != 0 {
                        out.insert(adrp_regs[rn].wrapping_add(imm12 << shift));
                    }
                }
            }
        }
    }
    out
}

fn select_relevant_structs(all_types: &[GoTypeInfo], targets: &[FunctionEntry]) -> Vec<GoTypeInfo> {
    if targets.is_empty() {
        return all_types
            .iter()
            .filter(|t| t.kind == "struct" && !t.fields.is_empty())
            .take(400)
            .cloned()
            .collect();
    }
    let mut pkgs: HashSet<&str> = HashSet::new();
    for f in targets {
        if let Some((pkg_part, _)) = f.name.rsplit_once('.') {
            let clean_pkg = pkg_part.split(".(").next().unwrap_or(pkg_part);
            pkgs.insert(clean_pkg);
        }
    }
    all_types
        .iter()
        .filter(|t| {
            t.kind == "struct"
                && !t.fields.is_empty()
                && (pkgs.contains(t.pkg_path.as_str())
                    || pkgs.iter().any(|p| t.name.starts_with(p) || p.ends_with(&t.pkg_path)))
        })
        .take(500)
        .cloned()
        .collect()
}

fn is_non_exec_va(img: &BinaryImage, va: u64) -> bool {
    if !img.sections.is_empty() {
        img.sections.iter().any(|s| {
            !s.executable && s.vaddr != 0 && va >= s.vaddr && va + 8 <= s.vaddr + s.size as u64
        })
    } else {
        img.segments
            .iter()
            .any(|s| !s.executable && va >= s.vaddr && va + 8 <= s.vaddr + s.filesz as u64)
    }
}

fn discover_local_callees_and_refs(
    img: &BinaryImage,
    idx: &FunctionIndex,
    targets: &[FunctionEntry],
) -> (Vec<FunctionEntry>, Vec<FunctionEntry>, Vec<(u64, String)>) {
    let by_entry: HashMap<u64, &FunctionEntry> =
        idx.functions.iter().map(|f| (f.start_va, f)).collect();
    let target_set: HashSet<u64> = targets.iter().map(|f| f.start_va).collect();
    let mut callees: HashMap<u64, FunctionEntry> = HashMap::new();
    let mut refs: HashMap<u64, FunctionEntry> = HashMap::new();
    let mut got_labels: HashMap<u64, String> = HashMap::new();

    for fn_entry in targets {
        let Some(code) = img.slice_at_va(fn_entry.start_va, fn_entry.size() as usize) else {
            continue;
        };
        let base_va = fn_entry.start_va;
        if img.arch == Arch::X86_64 {
            let n = code.len();
            for i in 0..n.saturating_sub(4) {
                let op = code[i];
                if (op == 0xe8 || op == 0xe9) && i + 5 <= n {
                    let disp = read_le_i32(code, i + 1) as i64;
                    let dest = (base_va + i as u64 + 5).wrapping_add(disp as u64);
                    if !target_set.contains(&dest) {
                        if let Some(&hit) = by_entry.get(&dest) {
                            callees.entry(dest).or_insert_with(|| hit.clone());
                        }
                    }
                } else if op == 0xff && i + 6 <= n && (code[i + 1] == 0x15 || code[i + 1] == 0x25)
                {
                    let disp = read_le_i32(code, i + 2) as i64;
                    let got_va = (base_va + i as u64 + 6).wrapping_add(disp as u64);
                    if is_non_exec_va(img, got_va) {
                        if let Some(dest) = img.read_u64_relocated(got_va) {
                            if let Some(&hit) = by_entry.get(&dest) {
                                got_labels
                                    .entry(got_va)
                                    .or_insert_with(|| format!("got.{}", sanitize_ident(&hit.name)));
                                if !target_set.contains(&dest) {
                                    callees.entry(dest).or_insert_with(|| hit.clone());
                                }
                            }
                        }
                    }
                } else if (op == 0x48 || op == 0x4c)
                    && i + 7 <= n
                    && (code[i + 1] == 0x8d || code[i + 1] == 0x8b)
                    && (code[i + 2] & 0xc7) == 0x05
                {
                    let disp = read_le_i32(code, i + 3) as i64;
                    let addr = (base_va + i as u64 + 7).wrapping_add(disp as u64);
                    if code[i + 1] == 0x8d {
                        if !target_set.contains(&addr) {
                            if let Some(&hit) = by_entry.get(&addr) {
                                refs.entry(addr).or_insert_with(|| hit.clone());
                            }
                        }
                    } else if is_non_exec_va(img, addr) {
                        if let Some(dest) = img.read_u64_relocated(addr) {
                            if let Some(&hit) = by_entry.get(&dest) {
                                got_labels
                                    .entry(addr)
                                    .or_insert_with(|| format!("got.{}", sanitize_ident(&hit.name)));
                                if !target_set.contains(&dest) {
                                    refs.entry(dest).or_insert_with(|| hit.clone());
                                }
                            }
                        }
                    }
                }
            }
        } else if img.arch == Arch::Aarch64 {
            let mut adrp_regs = [0u64; 32];
            for i in (0..code.len().saturating_sub(3)).step_by(4) {
                let insn = read_le_u32(code, i);
                let pc = base_va + i as u64;
                let top6 = insn >> 26;
                if top6 == 0b000101 || top6 == 0b100101 {
                    let mut imm26 = (insn & 0x03ff_ffff) as i64;
                    if (imm26 & (1 << 25)) != 0 {
                        imm26 -= 1 << 26;
                    }
                    let dest = pc.wrapping_add((imm26 << 2) as u64);
                    if !target_set.contains(&dest) {
                        if let Some(&hit) = by_entry.get(&dest) {
                            callees.entry(dest).or_insert_with(|| hit.clone());
                        }
                    }
                } else if (insn & 0x9f00_0000) == 0x9000_0000 {
                    let rd = (insn & 0x1f) as usize;
                    let immlo = ((insn >> 29) & 0x3) as i64;
                    let immhi = (((insn >> 5) & 0x7ffff) as i64) << 2;
                    let mut imm = immhi | immlo;
                    if (imm & (1 << 20)) != 0 {
                        imm -= 1 << 21;
                    }
                    adrp_regs[rd] = (pc & !0xfff).wrapping_add((imm << 12) as u64);
                } else if (insn & 0xffc0_0000) == 0xf940_0000 {
                    let rn = ((insn >> 5) & 0x1f) as usize;
                    let imm12 = ((insn >> 10) & 0xfff) as u64;
                    if adrp_regs[rn] != 0 {
                        let got_va = adrp_regs[rn].wrapping_add(imm12 << 3);
                        if is_non_exec_va(img, got_va) {
                            if let Some(dest) = img.read_u64_relocated(got_va) {
                                if let Some(&hit) = by_entry.get(&dest) {
                                    got_labels
                                        .entry(got_va)
                                        .or_insert_with(|| format!("got.{}", sanitize_ident(&hit.name)));
                                    if !target_set.contains(&dest) {
                                        refs.entry(dest).or_insert_with(|| hit.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    (
        callees.into_values().collect(),
        refs.into_values().collect(),
        got_labels.into_iter().collect(),
    )
}

fn ensure_headless_script_dir() -> Result<PathBuf> {
    let user = sanitize_non_dot(&std::env::var("USER").unwrap_or_else(|_| "user".into()));
    let dir = PathBuf::from(format!("/var/tmp/{user}-diego/scripts"));
    fs::create_dir_all(&dir)?;
    let java_file = dir.join("DiegoHeadless.java");
    let write_needed = match fs::read_to_string(&java_file) {
        Ok(existing) => existing != HEADLESS_JAVA_SRC,
        Err(_) => true,
    };
    if write_needed {
        fs::write(&java_file, HEADLESS_JAVA_SRC)?;
    }
    if let Ok(home) = std::env::var("HOME") {
        let share_dir = PathBuf::from(home).join(".local/share/diego");
        if fs::create_dir_all(&share_dir).is_ok() {
            let _ = fs::write(share_dir.join("DiegoHeadless.java"), HEADLESS_JAVA_SRC);
        }
    }
    Ok(dir)
}

fn locate_ghidra_and_java() -> Result<(String, String)> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
    let ghidra_dir = std::env::var("GHIDRA_INSTALL_DIR")
        .unwrap_or_else(|_| format!("{home}/.local/opt/ghidra_12.2_PUBLIC"));
    let java_home = std::env::var("JAVA_HOME")
        .unwrap_or_else(|_| format!("{home}/.local/opt/temurin-jdk-25"));
    let headless = Path::new(&ghidra_dir).join("support/analyzeHeadless");
    if !headless.is_file() {
        bail!(
            "analyzeHeadless not found at {}; set GHIDRA_INSTALL_DIR",
            headless.display()
        );
    }
    Ok((headless.to_string_lossy().into_owned(), java_home))
}

fn processor_for_arch(arch: Arch) -> &'static str {
    match arch {
        Arch::X86_64 => "x86:LE:64:default",
        Arch::Aarch64 => "AARCH64:LE:64:v8A",
    }
}

fn resolve_project_loc(binary_path: &Path, project_arg: Option<&Path>) -> Result<(PathBuf, String)> {
    let raw_base = binary_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("target");
    let prog_base = sanitize_non_dot(raw_base);

    if let Some(p) = project_arg {
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            std::env::current_dir()?.join(p)
        };
        for comp in abs.components() {
            if let std::path::Component::Normal(os) = comp {
                if os.to_string_lossy().starts_with('.') {
                    bail!(
                        "Ghidra forbids leading '.' in project path components ({}); use e.g. /var/tmp/...",
                        abs.display()
                    );
                }
            }
        }
        if abs.extension().and_then(|e| e.to_str()) == Some("gpr") {
            let parent = abs.parent().unwrap_or_else(|| Path::new("/var/tmp")).to_path_buf();
            let stem = abs
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(&prog_base)
                .to_string();
            return Ok((parent, stem));
        }
        return Ok((abs, prog_base));
    }

    let digest = sha256_file_prefix(binary_path, 16)?;
    let user = sanitize_non_dot(&std::env::var("USER").unwrap_or_else(|_| "user".into()));
    let root = std::env::var("DIEGO_PROJECT_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(format!("/var/tmp/{user}-diego")));
    Ok((root.join("projects").join(format!("{prog_base}-{digest}")), prog_base))
}

fn sha256_file_prefix(path: &Path, hex_len: usize) -> Result<String> {
    let f = fs::File::open(path)?;
    let mm = unsafe { memmap2::Mmap::map(&f)? };
    let mut h = Sha256::new();
    h.update(&mm);
    let full = format!("{:x}", h.finalize());
    Ok(full[..hex_len.min(full.len())].to_string())
}

fn sanitize_non_dot(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_start_matches('.');
    if trimmed.is_empty() {
        "target".to_string()
    } else {
        trimmed.to_string()
    }
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn create_temp_workdir(prefix: &str) -> Result<PathBuf> {
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = PathBuf::from(format!("/var/tmp/{prefix}-{pid}-{nanos}"));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
