use crate::image::BinaryImage;
use crate::isa::{CodeRefKind, visit_code_refs};
use crate::names::{VtableKind, extract_vtables, sanitize_ident};
use crate::rtti::{
    c_ident, extract_rtti, extract_strings, is_valid_printable_string_at, render_c_structs,
};
use crate::{
    Arch, BinaryFormat, CallGraph, CallingAbi, FunctionEntry, FunctionIndex, GoTypeInfo, IndexKind,
    RttiCatalog,
};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Instant;

const HEADLESS_JAVA_SRC: &str = include_str!("../scripts/DiegoHeadless.java");

pub struct GhidraJobOptions {
    pub project: Option<PathBuf>,
    pub project_name_override: Option<String>,
    pub ephemeral: bool,
    pub with_rtti: bool,
    pub depth: usize,
    pub all_stubs: bool,
    pub all_labels: bool,
    pub heap_gb: u32,
    pub workers: u32,
    pub timeout_sec: u32,
    pub seat: String,
    pub use_flock: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GhidraRefKind {
    Call,
    IndirectCall,
    Jump,
    Data,
}

impl GhidraRefKind {
    fn as_tsv_str(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::IndirectCall => "indirect_call",
            Self::Jump => "jump",
            Self::Data => "data",
        }
    }

    fn dedup_tag(self) -> u8 {
        match self {
            Self::Call => 0,
            Self::IndirectCall => 1,
            Self::Jump => 2,
            Self::Data => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GhidraRefSpec {
    pub from_va: u64,
    pub to_va: u64,
    pub kind: GhidraRefKind,
}

#[derive(Debug, Clone, Default)]
pub struct GhidraEnrichment {
    pub neighborhood: Vec<FunctionEntry>,
    pub callees: Vec<FunctionEntry>,
    pub closure_refs: Vec<FunctionEntry>,
    pub labels: Vec<(u64, String)>,
    pub strings: Vec<(u64, usize)>,
    pub string_headers: Vec<u64>,
    pub prototypes: Vec<(u64, String)>,
    pub refs: Vec<GhidraRefSpec>,
    pub structs_c: String,
}

pub fn ghidra_import_spec_for_image(
    img: &BinaryImage,
    idx: &FunctionIndex,
) -> (&'static str, Option<&'static str>) {
    let is_go = idx.kind == IndexKind::GoPclntab;
    match (img.format, img.arch) {
        (BinaryFormat::MachO64, Arch::Aarch64) => (
            "AARCH64:LE:64:AppleSilicon",
            Some(if is_go { "golang" } else { "default" }),
        ),
        (BinaryFormat::Pe64, Arch::Aarch64) => (
            "AARCH64:LE:64:v8A",
            Some(if is_go { "golang" } else { "windows" }),
        ),
        (_, Arch::Aarch64) => (
            "AARCH64:LE:64:v8A",
            Some(if is_go { "golang" } else { "default" }),
        ),
        (BinaryFormat::Pe64, Arch::X86_64) => (
            "x86:LE:64:default",
            Some(if is_go { "golang" } else { "windows" }),
        ),
        (_, Arch::X86_64) => (
            "x86:LE:64:default",
            Some(if is_go { "golang" } else { "gcc" }),
        ),
    }
}

pub fn build_ghidra_enrichment_with_depth(
    img: &BinaryImage,
    idx: &FunctionIndex,
    disasm_targets: &[FunctionEntry],
    depth: usize,
    with_rtti: bool,
) -> GhidraEnrichment {
    let mut neighborhood: Vec<FunctionEntry> = Vec::with_capacity(disasm_targets.len());
    let mut neighborhood_set: HashSet<u64> = HashSet::with_capacity(disasm_targets.len());
    for f in disasm_targets {
        if neighborhood_set.insert(f.start_va) {
            neighborhood.push(f.clone());
        }
    }

    if depth > 0 && !disasm_targets.is_empty() && disasm_targets.len() < idx.functions.len() {
        let cg = CallGraph::build(img, idx);
        let idx_by_va: HashMap<u64, usize> = idx
            .functions
            .iter()
            .enumerate()
            .map(|(i, f)| (f.start_va, i))
            .collect();
        let cap = disasm_targets.len().saturating_mul(64).max(512);
        let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
        for f in &neighborhood {
            if let Some(&fi) = idx_by_va.get(&f.start_va) {
                queue.push_back((fi, 0));
            }
        }
        while let Some((cur_idx, d)) = queue.pop_front() {
            if d >= depth || neighborhood.len() >= cap {
                continue;
            }
            for edge in cg.callees_of(cur_idx) {
                if neighborhood.len() >= cap {
                    break;
                }
                let callee = &idx.functions[edge.callee_idx];
                if neighborhood_set.insert(callee.start_va) {
                    neighborhood.push(callee.clone());
                    if d + 1 < depth {
                        queue.push_back((edge.callee_idx, d + 1));
                    }
                }
            }
        }
    }

    let ScannedCodeRefs {
        callees,
        closure_refs,
        got_labels,
        ref_data_vas,
        refs,
    } = scan_target_code_refs(img, idx, &neighborhood);

    let mut seen_label_vas: HashSet<u64> = HashSet::new();
    let mut labels: Vec<(u64, String)> = Vec::new();
    let mut push_label = |va: u64, name: String| {
        if va != 0 && !neighborhood_set.contains(&va) && seen_label_vas.insert(va) {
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
    let mut seen_strings: HashSet<(u64, usize)> = HashSet::new();
    if !neighborhood.is_empty() && neighborhood.len() <= 2000 {
        let lits = extract_strings(img, idx, Some(&neighborhood), 4, 2000);
        for s in lits {
            if seen_strings.insert((s.va, s.len)) {
                strings.push((s.va, s.len));
            }
        }
    }

    let mut string_headers: Vec<u64> = Vec::new();
    for &dva in &ref_data_vas {
        if (dva & 7) == 0 && img.is_data_va(dva, 16) {
            if let (Some(sptr), Some(slen)) =
                (img.read_u64_relocated(dva), img.read_u64_raw(dva + 8))
            {
                if (2..=4096).contains(&slen)
                    && is_valid_printable_string_at(img, sptr, slen as usize)
                {
                    string_headers.push(dva);
                    if seen_strings.insert((sptr, slen as usize)) {
                        strings.push((sptr, slen as usize));
                    }
                }
            }
        }
    }
    string_headers.sort_unstable();
    string_headers.dedup();

    let mut structs_c = String::new();
    let mut prototypes: Vec<(u64, String)> = Vec::new();

    if with_rtti && idx.kind == IndexKind::GoPclntab {
        if let Ok(rtti) = extract_rtti(img, idx) {
            for it in &rtti.itabs {
                if neighborhood.is_empty() || ref_data_vas.contains(&it.va) {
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
                select_relevant_structs(&rtti.types, &neighborhood);
            if !selected_structs.is_empty() {
                structs_c = render_c_structs(&selected_structs);
            }
            prototypes = collect_go_method_prototypes(&rtti, &neighborhood, &callees);
        }
    }

    if with_rtti {
        let vtables = extract_vtables(img, idx);
        if !vtables.is_empty() {
            // Map 1-hop `.got` / pointer slots referenced by `neighborhood`
            let mut ref_indirect: HashMap<u64, u64> = HashMap::new();
            for &dva in &ref_data_vas {
                if img.is_data_va(dva, 8) {
                    if let Some(pval) = img.read_u64_relocated(dva) {
                        ref_indirect.insert(pval, dva);
                    }
                }
            }
            let include_all = neighborhood.is_empty() || vtables.len() <= 512;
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

    if structs_c.is_empty() && (!prototypes.is_empty() || !string_headers.is_empty()) {
        structs_c = render_c_structs(&[]);
    }

    GhidraEnrichment {
        neighborhood,
        callees,
        closure_refs,
        labels,
        strings,
        string_headers,
        prototypes,
        refs,
        structs_c,
    }
}

pub fn build_ghidra_enrichment(
    img: &BinaryImage,
    idx: &FunctionIndex,
    disasm_targets: &[FunctionEntry],
    with_rtti: bool,
) -> GhidraEnrichment {
    build_ghidra_enrichment_with_depth(img, idx, disasm_targets, 0, with_rtti)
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
    let enrichment =
        build_ghidra_enrichment_with_depth(img, idx, disasm_targets, opts.depth, opts.with_rtti);
    let funcs_to_seed: &[FunctionEntry] = if enrichment.neighborhood.is_empty() {
        disasm_targets
    } else {
        &enrichment.neighborhood
    };
    let seeded_set: HashSet<u64> = funcs_to_seed.iter().map(|f| f.start_va).collect();

    let funcs_tsv = work_dir.join("functions.tsv");
    let stubs_tsv = work_dir.join("stubs.tsv");
    let labels_tsv = work_dir.join("labels.tsv");
    let strings_tsv = work_dir.join("strings.tsv");
    let string_headers_tsv = work_dir.join("string_headers.tsv");
    let refs_tsv = work_dir.join("refs.tsv");
    let prototypes_tsv = work_dir.join("prototypes.tsv");
    let structs_h = work_dir.join("structs.h");
    let out_json = work_dir.join("report.json");
    let spec_json = work_dir.join("spec.json");

    {
        let mut f = fs::File::create(&funcs_tsv)?;
        for fn_entry in funcs_to_seed {
            let abi_str = effective_abi_str(img, idx, fn_entry);
            let noreturn_flag = u8::from(fn_entry.no_return);
            writeln!(
                f,
                "0x{:x}\t0x{:x}\t{}\t{}\t{}\t{}",
                fn_entry.start_va,
                fn_entry.end_va,
                fn_entry.name,
                fn_entry.source,
                abi_str,
                noreturn_flag
            )?;
        }
    }

    {
        let mut f = fs::File::create(&stubs_tsv)?;
        if opts.all_stubs {
            for fn_entry in &idx.functions {
                if !seeded_set.contains(&fn_entry.start_va) {
                    let abi_str = effective_abi_str(img, idx, fn_entry);
                    let noreturn_flag = u8::from(fn_entry.no_return);
                    writeln!(
                        f,
                        "0x{:x}\t{}\t{}\t{}",
                        fn_entry.start_va, fn_entry.name, abi_str, noreturn_flag
                    )?;
                }
            }
        } else {
            for fn_entry in &enrichment.callees {
                let abi_str = effective_abi_str(img, idx, fn_entry);
                let noreturn_flag = u8::from(fn_entry.no_return);
                writeln!(
                    f,
                    "0x{:x}\t{}\t{}\t{}",
                    fn_entry.start_va, fn_entry.name, abi_str, noreturn_flag
                )?;
            }
        }
    }

    let mut label_entries = enrichment.labels;
    if opts.all_labels {
        let mut seen: HashSet<u64> = label_entries.iter().map(|&(va, _)| va).collect();
        for fn_entry in &idx.functions {
            if !seeded_set.contains(&fn_entry.start_va) && seen.insert(fn_entry.start_va) {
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

    let has_string_headers = !enrichment.string_headers.is_empty();
    if has_string_headers {
        let mut shf = fs::File::create(&string_headers_tsv)?;
        for &hdr_va in &enrichment.string_headers {
            writeln!(shf, "0x{hdr_va:x}")?;
        }
    }

    let has_refs = !enrichment.refs.is_empty();
    if has_refs {
        let mut rf = fs::File::create(&refs_tsv)?;
        for r in &enrichment.refs {
            writeln!(rf, "0x{:x}\t0x{:x}\t{}", r.from_va, r.to_va, r.kind.as_tsv_str())?;
        }
    }

    let has_prototypes = !enrichment.prototypes.is_empty();
    if has_prototypes {
        let mut pf = fs::File::create(&prototypes_tsv)?;
        for (fn_va, proto) in &enrichment.prototypes {
            writeln!(pf, "0x{fn_va:x}\t{proto}")?;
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
        "functions_tsv": if funcs_to_seed.is_empty() { "" } else { funcs_tsv.to_str().unwrap() },
        "stubs_tsv": if !opts.all_stubs && enrichment.callees.is_empty() { "" } else { stubs_tsv.to_str().unwrap() },
        "labels_tsv": if label_entries.is_empty() { "" } else { labels_tsv.to_str().unwrap() },
        "strings_tsv": if has_strings { strings_tsv.to_str().unwrap() } else { "" },
        "string_headers_tsv": if has_string_headers { string_headers_tsv.to_str().unwrap() } else { "" },
        "refs_tsv": if has_refs { refs_tsv.to_str().unwrap() } else { "" },
        "prototypes_tsv": if has_prototypes { prototypes_tsv.to_str().unwrap() } else { "" },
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
        let (processor, cspec) = ghidra_import_spec_for_image(img, idx);
        ghidra_args.extend([
            "-import".into(),
            img.path.to_string_lossy().into_owned(),
            "-processor".into(),
            processor.into(),
        ]);
        if let Some(cs) = cspec {
            ghidra_args.extend(["-cspec".into(), cs.into()]);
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

fn effective_abi_str(
    img: &BinaryImage,
    idx: &FunctionIndex,
    fn_entry: &FunctionEntry,
) -> &'static str {
    let abi = if idx.kind == IndexKind::GoPclntab {
        match fn_entry.abi {
            CallingAbi::GoAbi0 => CallingAbi::GoAbi0,
            CallingAbi::GoAbiInternal => CallingAbi::GoAbiInternal,
            CallingAbi::SysV => {
                if fn_entry.name.ends_with(".abi0") {
                    CallingAbi::GoAbi0
                } else if fn_entry.name.contains('.') || fn_entry.name.starts_with("go_func_") {
                    CallingAbi::GoAbiInternal
                } else {
                    CallingAbi::platform_default(img.format, img.arch)
                }
            }
            other => other,
        }
    } else if fn_entry.abi == CallingAbi::SysV {
        CallingAbi::platform_default(img.format, img.arch)
    } else {
        fn_entry.abi
    };

    match abi {
        CallingAbi::GoAbiInternal => "go_abi_internal",
        CallingAbi::GoAbi0 => "go_abi0",
        CallingAbi::Win64 => "win64",
        CallingAbi::SysV => "sysv",
        CallingAbi::Aapcs64 => "aapcs64",
        CallingAbi::AppleAarch64 => "apple_aarch64",
    }
}

fn collect_go_method_prototypes(
    rtti: &RttiCatalog,
    neighborhood: &[FunctionEntry],
    callees: &[FunctionEntry],
) -> Vec<(u64, String)> {
    if neighborhood.is_empty() && callees.is_empty() {
        return Vec::new();
    }
    let fn_by_va: HashMap<u64, &FunctionEntry> = neighborhood
        .iter()
        .chain(callees.iter())
        .map(|f| (f.start_va, f))
        .collect();
    let iface_by_name: HashMap<&str, &GoTypeInfo> = rtti
        .types
        .iter()
        .filter(|t| t.kind == "interface")
        .map(|t| (t.name.as_str(), t))
        .collect();

    let mut proto_by_va: HashMap<u64, String> = HashMap::new();
    let bind_proto =
        |fe: &FunctionEntry, tmpl: &str, out: &mut HashMap<u64, String>| {
            out.entry(fe.start_va).or_insert_with(|| {
                let clean_fn = c_ident(&fe.name);
                tmpl.replacen("__fn", &clean_fn, 1)
            });
        };

    for t in &rtti.types {
        if t.kind == "interface" {
            continue;
        }
        let base_type = t.name.trim_start_matches('*');
        let short_type = base_type
            .rsplit_once('.')
            .map(|(_, s)| s)
            .unwrap_or(base_type);

        for m in &t.methods {
            let Some(tmpl) = m.c_prototype.as_deref() else {
                continue;
            };
            for va in [m.tfn_va, m.ifn_va].into_iter().flatten() {
                if let Some(&fe) = fn_by_va.get(&va) {
                    bind_proto(fe, tmpl, &mut proto_by_va);
                }
            }
            if !short_type.is_empty() {
                let suf_ptr = format!(".(*{short_type}).{}", m.name);
                let suf_val_paren = format!(".({short_type}).{}", m.name);
                let suf_val = format!(".{short_type}.{}", m.name);
                for fe in neighborhood.iter().chain(callees.iter()) {
                    if let Some(pkg_prefix) = fe
                        .name
                        .strip_suffix(&suf_ptr)
                        .or_else(|| fe.name.strip_suffix(&suf_val_paren))
                        .or_else(|| fe.name.strip_suffix(&suf_val))
                    {
                        let pkg_ok = t.pkg_path.is_empty()
                            || pkg_prefix == t.pkg_path
                            || pkg_prefix.ends_with(&format!("/{}", t.pkg_path))
                            || t.pkg_path.ends_with(&format!("/{pkg_prefix}"));
                        if pkg_ok {
                            bind_proto(fe, tmpl, &mut proto_by_va);
                        }
                    }
                }
            }
        }
    }

    for it in &rtti.itabs {
        if let Some(&iface) = iface_by_name.get(it.interface_name.as_str()) {
            for (mi, &fva) in it.methods.iter().enumerate() {
                if let (Some(&fe), Some(im)) = (fn_by_va.get(&fva), iface.methods.get(mi)) {
                    if let Some(tmpl) = im.c_prototype.as_deref() {
                        bind_proto(fe, tmpl, &mut proto_by_va);
                    }
                }
            }
        }
    }

    let mut out: Vec<(u64, String)> = proto_by_va.into_iter().collect();
    out.sort_unstable_by_key(|(va, _)| *va);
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

struct ScannedCodeRefs {
    callees: Vec<FunctionEntry>,
    closure_refs: Vec<FunctionEntry>,
    got_labels: Vec<(u64, String)>,
    ref_data_vas: HashSet<u64>,
    refs: Vec<GhidraRefSpec>,
}

fn scan_target_code_refs(
    img: &BinaryImage,
    idx: &FunctionIndex,
    targets: &[FunctionEntry],
) -> ScannedCodeRefs {
    let by_entry: HashMap<u64, &FunctionEntry> =
        idx.functions.iter().map(|f| (f.start_va, f)).collect();
    let target_set: HashSet<u64> = targets.iter().map(|f| f.start_va).collect();
    let mut callees: HashMap<u64, FunctionEntry> = HashMap::new();
    let mut closure_refs: HashMap<u64, FunctionEntry> = HashMap::new();
    let mut got_labels: HashMap<u64, String> = HashMap::new();
    let mut ref_data_vas: HashSet<u64> = HashSet::new();
    let mut ghidra_refs: Vec<GhidraRefSpec> = Vec::new();
    let mut seen_refs: HashSet<(u64, u64, u8)> = HashSet::new();

    let mut push_ref = |from_va: u64, to_va: u64, kind: GhidraRefKind| {
        if seen_refs.insert((from_va, to_va, kind.dedup_tag())) {
            ghidra_refs.push(GhidraRefSpec {
                from_va,
                to_va,
                kind,
            });
        }
    };

    for fn_entry in targets {
        let Some(code) = img.slice_at_va(fn_entry.start_va, fn_entry.size() as usize) else {
            continue;
        };
        visit_code_refs(img, fn_entry.start_va, code, |cr| match cr.kind {
            CodeRefKind::DirectCall => {
                push_ref(cr.site_va, cr.target_va, GhidraRefKind::Call);
                if !target_set.contains(&cr.target_va) {
                    if let Some(&hit) = by_entry.get(&cr.target_va) {
                        callees.entry(cr.target_va).or_insert_with(|| hit.clone());
                    }
                }
            }
            CodeRefKind::TailJump => {
                if cr.target_va < fn_entry.start_va || cr.target_va >= fn_entry.end_va {
                    push_ref(cr.site_va, cr.target_va, GhidraRefKind::Jump);
                }
                if !target_set.contains(&cr.target_va) {
                    if let Some(&hit) = by_entry.get(&cr.target_va) {
                        callees.entry(cr.target_va).or_insert_with(|| hit.clone());
                    }
                }
            }
            CodeRefKind::GotCall | CodeRefKind::GotJump => {
                push_ref(cr.site_va, cr.target_va, GhidraRefKind::IndirectCall);
                if let Some(got_va) = cr.via_va {
                    ref_data_vas.insert(got_va);
                    push_ref(cr.site_va, got_va, GhidraRefKind::Data);
                }
                if let Some(&hit) = by_entry.get(&cr.target_va) {
                    if let Some(got_va) = cr.via_va {
                        got_labels
                            .entry(got_va)
                            .or_insert_with(|| format!("got.{}", sanitize_ident(&hit.name)));
                    }
                    if !target_set.contains(&cr.target_va) {
                        callees.entry(cr.target_va).or_insert_with(|| hit.clone());
                    }
                }
            }
            CodeRefKind::AddrLoad => {
                ref_data_vas.insert(cr.target_va);
                if img.va_to_offset(cr.target_va).is_some() {
                    push_ref(cr.site_va, cr.target_va, GhidraRefKind::Data);
                }
                if !target_set.contains(&cr.target_va) {
                    if let Some(&hit) = by_entry.get(&cr.target_va) {
                        closure_refs
                            .entry(cr.target_va)
                            .or_insert_with(|| hit.clone());
                    }
                }
            }
            CodeRefKind::MemLoad => {
                ref_data_vas.insert(cr.target_va);
                if img.va_to_offset(cr.target_va).is_some() {
                    push_ref(cr.site_va, cr.target_va, GhidraRefKind::Data);
                }
                if let Some(dest) = cr.deref_va {
                    if let Some(&hit) = by_entry.get(&dest) {
                        got_labels
                            .entry(cr.target_va)
                            .or_insert_with(|| format!("got.{}", sanitize_ident(&hit.name)));
                        if !target_set.contains(&dest) {
                            closure_refs.entry(dest).or_insert_with(|| hit.clone());
                        }
                    }
                }
            }
        });
    }
    ScannedCodeRefs {
        callees: callees.into_values().collect(),
        closure_refs: closure_refs.into_values().collect(),
        got_labels: got_labels.into_iter().collect(),
        ref_data_vas,
        refs: ghidra_refs,
    }
}

fn default_temp_base_dir() -> PathBuf {
    let var_tmp = Path::new("/var/tmp");
    if var_tmp.is_dir() {
        return var_tmp.to_path_buf();
    }
    let raw = std::env::temp_dir();
    let mut sanitized = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_string_lossy();
                if s.starts_with('.') {
                    sanitized.push(sanitize_non_dot(&s));
                } else {
                    sanitized.push(os);
                }
            }
            other => sanitized.push(other.as_os_str()),
        }
    }
    sanitized
}

fn ensure_headless_script_dir() -> Result<PathBuf> {
    let user = sanitize_non_dot(&std::env::var("USER").unwrap_or_else(|_| "user".into()));
    let dir = default_temp_base_dir()
        .join(format!("{user}-diego"))
        .join("scripts");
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
    let base = Path::new(&ghidra_dir).join("support");
    let unix_headless = base.join("analyzeHeadless");
    let win_headless = base.join("analyzeHeadless.bat");
    let headless = if unix_headless.is_file() {
        unix_headless
    } else if win_headless.is_file() {
        win_headless
    } else {
        bail!(
            "analyzeHeadless not found at {} (or .bat); set GHIDRA_INSTALL_DIR",
            unix_headless.display()
        );
    };
    Ok((headless.to_string_lossy().into_owned(), java_home))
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
            if let Component::Normal(os) = comp {
                if os.to_string_lossy().starts_with('.') {
                    bail!(
                        "Ghidra forbids leading '.' in project path components ({}); use a non-dot directory",
                        abs.display()
                    );
                }
            }
        }
        if abs.extension().and_then(|e| e.to_str()) == Some("gpr") {
            let parent = abs
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(default_temp_base_dir);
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
        .unwrap_or_else(|_| default_temp_base_dir().join(format!("{user}-diego")));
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
    let dir = default_temp_base_dir().join(format!("{prefix}-{pid}-{nanos}"));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
