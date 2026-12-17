pub mod callgraph;
pub mod diff;
pub mod disasm;
pub mod ehframe;
pub mod ghidra;
pub mod image;
pub mod isa;
pub mod names;
pub mod pclntab;
pub mod rtti;
pub mod toolchain;
pub mod xref;

pub use diff::diff_binaries;
pub use disasm::{DisasmFunction, DisasmLine, DisasmSyntax, disassemble_function};
pub use ghidra::{
    GhidraEnrichment, GhidraRefKind, GhidraRefSpec, build_ghidra_enrichment,
    build_ghidra_enrichment_with_depth, ghidra_import_spec_for_image,
};
pub use image::{BinaryImage, DataRange, MappedSegment, RelocatedWords, SectionInfo};
pub use isa::{CodeRef, CodeRefKind, detect_thunk_target, visit_code_refs};
pub use names::{VtableInfo, VtableKind, VtableSlot, extract_vtables};
pub use rtti::{extract_rtti, extract_strings, render_c_structs};
pub use toolchain::{ToolchainInfo, detect_toolchain};
pub use xref::{
    DispatchEntry, DispatchGroup, DispatchKind, XrefHit, XrefKind, XrefQuery, detect_dispatch,
    find_xrefs,
};

use anyhow::Result;
use clap::ValueEnum;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum BinaryFormat {
    Elf64,
    MachO64,
    Pe64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    X86_64,
    #[value(alias = "arm64")]
    Aarch64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum IndexMode {
    Auto,
    Go,
    #[value(alias = "ehframe")]
    EhFrame,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexKind {
    GoPclntab,
    EhFrame,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NameOrigin {
    #[default]
    None,
    Symbol,
    Metadata,
    CppVtable,
    StringTable,
    PanicLocation,
    RustVtable,
    Propagated,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallingAbi {
    #[default]
    SysV,
    Win64,
    Aapcs64,
    AppleAarch64,
    GoAbiInternal,
    GoAbi0,
}

impl CallingAbi {
    pub fn platform_default(format: BinaryFormat, arch: Arch) -> Self {
        match (format, arch) {
            (BinaryFormat::Pe64, _) => Self::Win64,
            (BinaryFormat::MachO64, Arch::Aarch64) => Self::AppleAarch64,
            (_, Arch::Aarch64) => Self::Aapcs64,
            (_, Arch::X86_64) => Self::SysV,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FunctionEntry {
    pub start_va: u64,
    pub end_va: u64,
    pub name: String,
    pub source: String,
    #[serde(default)]
    pub origin: NameOrigin,
    #[serde(default)]
    pub abi: CallingAbi,
    #[serde(default)]
    pub no_return: bool,
}

impl FunctionEntry {
    #[inline]
    pub fn size(&self) -> u64 {
        self.end_va.saturating_sub(self.start_va)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionIndex {
    pub binary_path: PathBuf,
    pub format: BinaryFormat,
    pub arch: Arch,
    pub is_pie: bool,
    pub min_load_vaddr: u64,
    pub kind: IndexKind,
    pub go_version: Option<String>,
    pub pcheader_va: Option<u64>,
    pub pcheader_magic: Option<u32>,
    pub moduledata_va: Option<u64>,
    pub text_start: u64,
    pub text_end: u64,
    pub file_count: usize,
    pub toolchain: ToolchainInfo,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vtables: Vec<VtableInfo>,
    #[serde(skip)]
    pub(crate) recovered_files: Vec<String>,
    pub functions: Vec<FunctionEntry>,
}

impl FunctionIndex {
    pub fn load(img: &BinaryImage, mode: IndexMode) -> Result<Self> {
        let mut idx = match mode {
            IndexMode::Go => pclntab::load_go_pclntab(img)?,
            IndexMode::EhFrame => ehframe::load_ehframe_index(img)?,
            IndexMode::Auto => match pclntab::load_go_pclntab(img) {
                Ok(idx) => idx,
                Err(go_err) => ehframe::load_ehframe_index(img).map_err(|eh_err| {
                    anyhow::anyhow!("auto index failed: Go pclntab ({go_err}); .eh_frame ({eh_err})")
                })?,
            },
        };
        idx.toolchain = toolchain::detect_toolchain(img, Some(&idx));
        Ok(idx)
    }

    pub fn function_index_at(&self, va: u64) -> Option<usize> {
        match self.functions.binary_search_by_key(&va, |f| f.start_va) {
            Ok(i) => Some(i),
            Err(pos) if pos > 0 && va < self.functions[pos - 1].end_va => Some(pos - 1),
            _ => None,
        }
    }

    pub fn function_at(&self, va: u64) -> Option<&FunctionEntry> {
        self.function_index_at(va).map(|i| &self.functions[i])
    }

    pub fn select(
        &self,
        selectors: &[String],
        use_regex: bool,
        limit: usize,
    ) -> Result<Vec<FunctionEntry>> {
        let mut by_name: Option<HashMap<&str, Vec<usize>>> = None;
        let mut seen = HashSet::new();
        let mut out = Vec::new();

        for sel in selectors {
            if !use_regex {
                if let Some(hex_str) = sel.strip_prefix("0x").or_else(|| sel.strip_prefix("0X")) {
                    if let Ok(va) = u64::from_str_radix(hex_str, 16) {
                        if let Some(f) = self.function_at(va) {
                            if seen.insert(f.start_va) {
                                out.push(f.clone());
                            }
                            continue;
                        }
                    }
                }
                let name_map = by_name.get_or_insert_with(|| {
                    let mut m: HashMap<&str, Vec<usize>> =
                        HashMap::with_capacity(self.functions.len());
                    for (i, f) in self.functions.iter().enumerate() {
                        m.entry(f.name.as_str()).or_default().push(i);
                    }
                    m
                });
                if let Some(ixs) = name_map.get(sel.as_str()) {
                    for &i in ixs {
                        let f = &self.functions[i];
                        if seen.insert(f.start_va) {
                            out.push(f.clone());
                        }
                    }
                    continue;
                }
            }

            let pat = if use_regex {
                sel.clone()
            } else {
                regex::escape(sel)
            };
            let rx = Regex::new(&pat)?;
            for f in &self.functions {
                if rx.is_match(&f.name) {
                    if seen.insert(f.start_va) {
                        out.push(f.clone());
                    }
                    if limit > 0 && out.len() >= limit {
                        return Ok(out);
                    }
                }
            }
        }
        if limit > 0 && out.len() > limit {
            out.truncate(limit);
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoStructField {
    pub name: String,
    pub type_name: String,
    pub offset: u64,
    pub embedded: bool,
    pub tag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoMethod {
    pub name: String,
    pub ifn_va: Option<u64>,
    pub tfn_va: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c_prototype: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoTypeInfo {
    pub va: u64,
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub pkg_path: String,
    pub fields: Vec<GoStructField>,
    pub methods: Vec<GoMethod>,
    pub elem_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoItabInfo {
    pub va: u64,
    pub interface_name: String,
    pub concrete_name: String,
    pub methods: Vec<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RttiCatalog {
    pub layout: String,
    pub types: Vec<GoTypeInfo>,
    pub itabs: Vec<GoItabInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoStringLiteral {
    pub va: u64,
    pub len: usize,
    pub value: String,
    pub ref_from_va: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    DirectCall,
    TailJump,
    CodeRef,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallEdge {
    pub caller_idx: usize,
    pub callee_idx: usize,
    pub site_va: u64,
    pub kind: EdgeKind,
}

pub struct CallGraph {
    pub edges: Vec<CallEdge>,
    pub(crate) out_adj: Vec<Vec<usize>>,
    pub(crate) in_adj: Vec<Vec<usize>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffEntry {
    pub name: String,
    pub old_va: Option<u64>,
    pub new_va: Option<u64>,
    pub old_size: Option<u64>,
    pub new_size: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub added: Vec<DiffEntry>,
    pub removed: Vec<DiffEntry>,
    pub modified: Vec<DiffEntry>,
    pub unchanged_count: usize,
}
