use crate::image::{BinaryImage, read_le_i32, read_le_u32};
use crate::pclntab::find_subslice;
use crate::{Arch, CallGraph, FunctionIndex};
use anyhow::{Result, bail};
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XrefKind {
    DirectCode,
    IndirectData,
    ImmediateCode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XrefHit {
    pub target_va: u64,
    pub target_value: String,
    pub via_va: Option<u64>,
    pub kind: XrefKind,
    pub site_va: u64,
    pub func_idx: usize,
    pub func_start_va: u64,
    pub func_end_va: u64,
    pub func_name: String,
    pub func_source: String,
}

#[derive(Debug, Clone)]
pub struct XrefQuery {
    pub pattern: String,
    pub use_regex: bool,
    pub exact_va: Option<u64>,
    pub limit: usize,
}

impl XrefQuery {
    pub fn literal(s: impl Into<String>) -> Self {
        Self {
            pattern: s.into(),
            use_regex: false,
            exact_va: None,
            limit: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DispatchEntry {
    pub key: String,
    pub key_va: u64,
    pub handler_va: Option<u64>,
    pub handler_name: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchKind {
    DataTable,
    CodeRouter,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DispatchGroup {
    pub kind: DispatchKind,
    pub anchor_va: u64,
    pub anchor_name: String,
    pub stride: Option<usize>,
    pub entries: Vec<DispatchEntry>,
}

/// Locate functions referencing a string literal, regular expression match, or virtual address,
/// resolving both direct PC-relative / immediate code loads and 1-hop data / table / `.got` indirection.
pub fn find_xrefs(
    img: &BinaryImage,
    idx: &FunctionIndex,
    query: &XrefQuery,
) -> Result<Vec<XrefHit>> {
    let direct_targets = collect_direct_targets(img, query)?;
    let mut hits = if direct_targets.is_empty() {
        Vec::new()
    } else {
        resolve_xrefs_to_targets(img, idx, &direct_targets, 0)
    };

    if !query.use_regex
        && query.exact_va.is_none()
        && (4..=16).contains(&query.pattern.len())
    {
        hits.extend(find_immediate_string_xrefs(img, idx, &query.pattern));
    }

    hits.sort_unstable_by_key(|h| (h.func_start_va, h.site_va, h.target_va, h.via_va));
    hits.dedup_by_key(|h| (h.func_start_va, h.site_va, h.target_va, h.via_va));
    if query.limit > 0 && hits.len() > query.limit {
        hits.truncate(query.limit);
    }
    Ok(hits)
}

/// Resolve referencing functions for an explicit set of string `(va, value)` targets
/// (used by `diego strings --xref`).
pub fn resolve_xrefs_for_strings(
    img: &BinaryImage,
    idx: &FunctionIndex,
    targets: &[(u64, String)],
) -> HashMap<u64, Vec<XrefHit>> {
    let map: HashMap<u64, String> = targets.iter().cloned().collect();
    if map.is_empty() {
        return HashMap::new();
    }
    let hits = resolve_xrefs_to_targets(img, idx, &map, 0);
    let mut grouped: HashMap<u64, Vec<XrefHit>> = HashMap::new();
    for h in hits {
        grouped.entry(h.target_va).or_default().push(h);
    }
    grouped
}

pub(crate) fn non_exec_ranges(img: &BinaryImage) -> Vec<(u64, &[u8])> {
    let mut ranges = Vec::new();
    if !img.sections.is_empty() {
        for sec in &img.sections {
            if sec.executable || sec.vaddr == 0 || sec.size == 0 {
                continue;
            }
            if matches!(
                sec.name.as_str(),
                ".eh_frame"
                    | "__eh_frame"
                    | ".eh_frame_hdr"
                    | ".gcc_except_table"
                    | "__gcc_except_tab"
                    | ".rela.dyn"
                    | ".rela.plt"
                    | ".dynsym"
                    | ".dynstr"
                    | ".symtab"
                    | ".strtab"
            ) {
                continue;
            }
            if let Some(bytes) = img.slice_at_va(sec.vaddr, sec.size) {
                ranges.push((sec.vaddr, bytes));
            }
        }
    }
    if ranges.is_empty() {
        let has_non_exec = img.segments.iter().any(|s| !s.executable && s.filesz > 0);
        for seg in &img.segments {
            if has_non_exec && seg.executable {
                continue;
            }
            if let Some(bytes) = img.slice_at_va(seg.vaddr, seg.filesz) {
                ranges.push((seg.vaddr, bytes));
            }
        }
    }
    ranges
}

fn collect_direct_targets(img: &BinaryImage, query: &XrefQuery) -> Result<HashMap<u64, String>> {
    let mut targets = HashMap::new();
    if let Some(va) = query.exact_va {
        targets.insert(va, preview_string_at(img, va, 64));
        return Ok(targets);
    }
    if query.pattern.is_empty() {
        bail!("xref query pattern must not be empty");
    }

    let ranges = non_exec_ranges(img);
    if query.use_regex {
        let rx = Regex::new(&query.pattern)?;
        let matches: Vec<(u64, String)> = ranges
            .par_iter()
            .flat_map_iter(|&(base_va, bytes)| {
                let mut local = Vec::new();
                let mut i = 0usize;
                while i < bytes.len() {
                    if is_printable_byte(bytes[i]) {
                        let start = i;
                        while i < bytes.len() && is_printable_byte(bytes[i]) {
                            i += 1;
                        }
                        if i - start >= 2 {
                            let s = String::from_utf8_lossy(&bytes[start..i]);
                            for m in rx.find_iter(&s) {
                                let m_va = base_va + (start + m.start()) as u64;
                                let val = m.as_str().to_string();
                                local.push((m_va, val.clone()));
                                if m.start() > 0 && i - start <= 240 {
                                    let full_va = base_va + start as u64;
                                    local.push((full_va, truncate_preview(&s, 96)));
                                }
                            }
                        }
                    } else {
                        i += 1;
                    }
                }
                local
            })
            .collect();
        for (va, val) in matches {
            targets.entry(va).or_insert(val);
        }
    } else {
        let needle = query.pattern.as_bytes();
        const CHUNK: usize = 512 * 1024;
        let overlap = needle.len() + 16;
        let mut windows: Vec<(u64, &[u8], &[u8], usize)> = Vec::new();
        for &(base_va, bytes) in &ranges {
            let mut pos = 0usize;
            while pos < bytes.len() {
                let end = (pos + CHUNK + overlap).min(bytes.len());
                windows.push((base_va, bytes, &bytes[pos..end], pos));
                pos += CHUNK;
            }
        }

        let matches: Vec<(u64, String)> = windows
            .into_par_iter()
            .flat_map_iter(|(base_va, full_sec, win, win_off)| {
                let mut local = Vec::new();
                let mut p = 0usize;
                let max_local_start = CHUNK.min(win.len());
                while p < max_local_start {
                    let Some(rel) = find_subslice(&win[p..], needle) else {
                        break;
                    };
                    let hit = p + rel;
                    if hit >= max_local_start {
                        break;
                    }
                    let sec_off = win_off + hit;
                    let hit_va = base_va + sec_off as u64;
                    local.push((hit_va, query.pattern.clone()));

                    // If enclosed in a short NUL/control-delimited string (<= 240 bytes), also
                    // record the enclosing string start VA so C strings / messages resolve cleanly.
                    let mut left = sec_off;
                    while left > 0
                        && sec_off - left < 120
                        && is_printable_byte(full_sec[left - 1])
                    {
                        left -= 1;
                    }
                    let mut right = sec_off + needle.len();
                    while right < full_sec.len()
                        && right - left <= 240
                        && is_printable_byte(full_sec[right])
                    {
                        right += 1;
                    }
                    if left < sec_off
                        && right - left <= 240
                        && (left == 0 || !is_printable_byte(full_sec[left - 1]))
                        && (right == full_sec.len() || !is_printable_byte(full_sec[right]))
                    {
                        if let Ok(enclosing) = std::str::from_utf8(&full_sec[left..right]) {
                            local.push((base_va + left as u64, truncate_preview(enclosing, 96)));
                        }
                    }

                    p = hit + 1;
                }
                local
            })
            .collect();

        for (va, val) in matches {
            targets.entry(va).or_insert(val);
        }
    }
    Ok(targets)
}

fn resolve_xrefs_to_targets(
    img: &BinaryImage,
    idx: &FunctionIndex,
    direct_targets: &HashMap<u64, String>,
    limit: usize,
) -> Vec<XrefHit> {
    let ranges = non_exec_ranges(img);

    // 1. Build 1-hop indirect map: `slot_va -> (root_target_va, via_va)` for data pointers,
    // `&str` / Go string headers, enclosing homogeneous dispatch/struct arrays, and `.got` slots.
    let indirect_pairs: Vec<(u64, u64, u64)> = ranges
        .par_iter()
        .flat_map_iter(|&(base_va, bytes)| {
            let mut local = Vec::new();
            let relocs = img.relocations_in_range(base_va, base_va + bytes.len() as u64);
            let mut r_idx = 0usize;
            let align_pad = (8 - ((base_va as usize) & 7)) & 7;
            let mut off = align_pad;
            while off + 8 <= bytes.len() {
                let slot_va = base_va + off as u64;
                while r_idx < relocs.len() && relocs[r_idx].0 < slot_va {
                    r_idx += 1;
                }
                let ptr_val = if r_idx < relocs.len() && relocs[r_idx].0 == slot_va {
                    Some(relocs[r_idx].1)
                } else {
                    img.read_u64_relocated(slot_va)
                };
                if let Some(pval) = ptr_val {
                    if direct_targets.contains_key(&pval) {
                        local.push((slot_va, pval, slot_va));
                        // Check if `slot_va` is inside a homogeneous array/table of structs
                        // (strides 16, 24, 32, 40, 48) so code loading `&table[0]` resolves!
                        for stride in [16usize, 24, 32, 40, 48] {
                            if let Some(table_base_va) =
                                find_enclosing_table_base(img, base_va, off, stride)
                            {
                                if table_base_va != slot_va {
                                    local.push((table_base_va, pval, slot_va));
                                }
                            }
                        }
                    }
                }
                off += 8;
            }
            local
        })
        .collect();

    // `indirect_map`: `referenced_data_va -> Vec<(root_target_va, via_slot_va)>`
    let mut indirect_map: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
    let mut table_bases: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
    for (ref_va, root_target, via_slot) in indirect_pairs {
        let entry = indirect_map.entry(ref_va).or_default();
        if !entry.contains(&(root_target, via_slot)) {
            entry.push((root_target, via_slot));
        }
        if ref_va != via_slot {
            table_bases.entry(ref_va).or_default().push((root_target, via_slot));
        }
    }

    // Second light pass: resolve slice headers `{ table_base_va, len }` or `.got` pointers to
    // `indirect_map` entries (e.g. `static TABLE: &[Entry]` slice descriptor -> array base -> row).
    if !indirect_map.is_empty() {
        let level1_keys: HashSet<u64> = indirect_map.keys().copied().collect();
        let hop2: Vec<(u64, u64)> = ranges
            .par_iter()
            .flat_map_iter(|&(base_va, bytes)| {
                let mut local = Vec::new();
                let relocs = img.relocations_in_range(base_va, base_va + bytes.len() as u64);
                let mut r_idx = 0usize;
                let align_pad = (8 - ((base_va as usize) & 7)) & 7;
                let mut off = align_pad;
                while off + 8 <= bytes.len() {
                    let slot_va = base_va + off as u64;
                    while r_idx < relocs.len() && relocs[r_idx].0 < slot_va {
                        r_idx += 1;
                    }
                    let ptr_val = if r_idx < relocs.len() && relocs[r_idx].0 == slot_va {
                        Some(relocs[r_idx].1)
                    } else {
                        img.read_u64_relocated(slot_va)
                    };
                    if let Some(pval) = ptr_val {
                        if level1_keys.contains(&pval) {
                            local.push((slot_va, pval));
                        }
                    }
                    off += 8;
                }
                local
            })
            .collect();

        for (holder_va, target_l1) in hop2 {
            if let Some(existing) = indirect_map.get(&target_l1).cloned() {
                let list = indirect_map.entry(holder_va).or_default();
                for item in existing {
                    if !list.contains(&item) {
                        list.push(item);
                    }
                }
            }
        }
    }

    // 2. Parallel scan over all functions' machine instructions
    let mut hits: Vec<XrefHit> = idx
        .functions
        .par_iter()
        .enumerate()
        .flat_map_iter(|(func_idx, f)| {
            let mut local = Vec::new();
            let len = f.size() as usize;
            let Some(code) = img.slice_at_va(f.start_va, len) else {
                return local;
            };
            let mut refs = Vec::new();
            collect_code_data_refs(img, f.start_va, code, &mut refs);
            for (site_va, cand_va) in refs {
                if let Some(val) = direct_targets.get(&cand_va) {
                    local.push(XrefHit {
                        target_va: cand_va,
                        target_value: val.clone(),
                        via_va: None,
                        kind: XrefKind::DirectCode,
                        site_va,
                        func_idx,
                        func_start_va: f.start_va,
                        func_end_va: f.end_va,
                        func_name: f.name.clone(),
                        func_source: f.source.clone(),
                    });
                }
                if let Some(ind_list) = indirect_map.get(&cand_va) {
                    for &(root_va, via_va) in ind_list {
                        if let Some(val) = direct_targets.get(&root_va) {
                            local.push(XrefHit {
                                target_va: root_va,
                                target_value: val.clone(),
                                via_va: Some(via_va),
                                kind: XrefKind::IndirectData,
                                site_va,
                                func_idx,
                                func_start_va: f.start_va,
                                func_end_va: f.end_va,
                                func_name: f.name.clone(),
                                func_source: f.source.clone(),
                            });
                        }
                    }
                }
            }
            local
        })
        .collect();

    hits.sort_unstable_by_key(|h| (h.func_start_va, h.site_va, h.target_va, h.via_va));
    hits.dedup_by_key(|h| (h.func_start_va, h.site_va, h.target_va, h.via_va));
    if limit > 0 && hits.len() > limit {
        hits.truncate(limit);
    }
    hits
}

/// Scan `.text` function bodies in parallel for compiler-inlined 4..=16 byte ASCII/UTF-8 string
/// comparisons lowered to integer immediates (`movabs`, `cmp imm32`, `mov imm32`, `MOVZ`+`MOVK`).
fn find_immediate_string_xrefs(
    img: &BinaryImage,
    idx: &FunctionIndex,
    pattern: &str,
) -> Vec<XrefHit> {
    let needle = pattern.as_bytes();
    idx.functions
        .par_iter()
        .enumerate()
        .flat_map_iter(|(func_idx, f)| {
            let mut local = Vec::new();
            let Some(code) = img.slice_at_va(f.start_va, f.size() as usize) else {
                return local;
            };
            if img.arch == Arch::X86_64 {
                if needle.len() >= 8 {
                    let head8 = &needle[..8];
                    let mut p = 0usize;
                    while let Some(rel) = find_subslice(&code[p..], head8) {
                        let hit = p + rel;
                        p = hit + 1;
                        if hit >= 2
                            && (0x48..=0x4f).contains(&code[hit - 2])
                            && (0xb8..=0xbf).contains(&code[hit - 1])
                        {
                            let tail_ok = if needle.len() == 8 {
                                true
                            } else {
                                let tail4 = &needle[needle.len() - 4..];
                                let w0 = hit.saturating_sub(64);
                                let w1 = (hit + 72).min(code.len());
                                find_subslice(&code[w0..w1], tail4).is_some()
                            };
                            if tail_ok {
                                let site_va = f.start_va + (hit - 2) as u64;
                                local.push(XrefHit {
                                    target_va: site_va,
                                    target_value: pattern.to_string(),
                                    via_va: None,
                                    kind: XrefKind::ImmediateCode,
                                    site_va,
                                    func_idx,
                                    func_start_va: f.start_va,
                                    func_end_va: f.end_va,
                                    func_name: f.name.clone(),
                                    func_source: f.source.clone(),
                                });
                            }
                        }
                    }
                }
                if local.is_empty() {
                    let head4 = &needle[..4];
                    let tail4 = &needle[needle.len() - 4..];
                    let mut p = 0usize;
                    while let Some(rel) = find_subslice(&code[p..], head4) {
                        let hit = p + rel;
                        p = hit + 1;
                        let Some(insn_off) = x86_imm32_insn_start(code, hit) else {
                            continue;
                        };
                        let tail_ok = if needle.len() == 4 {
                            true
                        } else {
                            let w0 = hit.saturating_sub(48);
                            let w1 = (hit + 56).min(code.len());
                            find_subslice(&code[w0..w1], tail4).is_some()
                        };
                        if tail_ok {
                            let site_va = f.start_va + insn_off as u64;
                            local.push(XrefHit {
                                target_va: site_va,
                                target_value: pattern.to_string(),
                                via_va: None,
                                kind: XrefKind::ImmediateCode,
                                site_va,
                                func_idx,
                                func_start_va: f.start_va,
                                func_end_va: f.end_va,
                                func_name: f.name.clone(),
                                func_source: f.source.clone(),
                            });
                            break;
                        }
                    }
                }
            } else if img.arch == Arch::Aarch64 {
                let mut reg_val = [0u64; 32];
                let mut reg_pc = [0u64; 32];
                for i in (0..code.len().saturating_sub(3)).step_by(4) {
                    let insn = read_le_u32(code, i);
                    let pc = f.start_va + i as u64;
                    if (insn & 0x7f80_0000) == 0x5280_0000 {
                        // MOVZ
                        let rd = (insn & 0x1f) as usize;
                        let hw = ((insn >> 21) & 0x3) * 16;
                        let imm16 = ((insn >> 5) & 0xffff) as u64;
                        reg_val[rd] = imm16 << hw;
                        reg_pc[rd] = pc;
                    } else if (insn & 0x7f80_0000) == 0x7280_0000 {
                        // MOVK
                        let rd = (insn & 0x1f) as usize;
                        let hw = ((insn >> 21) & 0x3) * 16;
                        let imm16 = ((insn >> 5) & 0xffff) as u64;
                        reg_val[rd] = (reg_val[rd] & !(0xffffu64 << hw)) | (imm16 << hw);
                        let matched = if needle.len() == 4 {
                            (reg_val[rd] as u32).to_le_bytes() == needle
                        } else if needle.len() >= 8 {
                            reg_val[rd].to_le_bytes() == needle[..8]
                        } else {
                            false
                        };
                        if matched {
                            let site_va = if reg_pc[rd] != 0 { reg_pc[rd] } else { pc };
                            local.push(XrefHit {
                                target_va: site_va,
                                target_value: pattern.to_string(),
                                via_va: None,
                                kind: XrefKind::ImmediateCode,
                                site_va,
                                func_idx,
                                func_start_va: f.start_va,
                                func_end_va: f.end_va,
                                func_name: f.name.clone(),
                                func_source: f.source.clone(),
                            });
                        }
                    }
                }
            }
            local
        })
        .collect()
}

fn x86_imm32_insn_start(code: &[u8], imm_off: usize) -> Option<usize> {
    if imm_off >= 1 && (0xb8..=0xbf).contains(&code[imm_off - 1]) {
        let start = if imm_off >= 2 && (0x40..=0x4f).contains(&code[imm_off - 2]) {
            imm_off - 2
        } else {
            imm_off - 1
        };
        return Some(start);
    }
    if imm_off >= 1 && matches!(code[imm_off - 1], 0x3d | 0x35 | 0x25 | 0x05 | 0x2d | 0x68) {
        return Some(imm_off - 1);
    }
    for back in [2usize, 3, 4, 6, 7] {
        if imm_off >= back && matches!(code[imm_off - back], 0x81 | 0xc7 | 0xf7) {
            let start = if imm_off > back && (0x40..=0x4f).contains(&code[imm_off - back - 1]) {
                imm_off - back - 1
            } else {
                imm_off - back
            };
            return Some(start);
        }
    }
    None
}

fn find_enclosing_table_base(
    img: &BinaryImage,
    sec_base_va: u64,
    slot_off: usize,
    stride: usize,
) -> Option<u64> {
    let slot_va = sec_base_va + slot_off as u64;
    if !looks_like_string_row(img, slot_va) {
        return None;
    }
    let mut cur_off = slot_off;
    let mut steps = 0usize;
    while cur_off >= stride && steps < 256 {
        let prev_va = sec_base_va + (cur_off - stride) as u64;
        if looks_like_string_row(img, prev_va) {
            cur_off -= stride;
            steps += 1;
        } else {
            break;
        }
    }
    if steps > 0 {
        Some(sec_base_va + cur_off as u64)
    } else {
        None
    }
}

fn looks_like_string_row(img: &BinaryImage, row_va: u64) -> bool {
    let Some(sptr) = img.read_u64_relocated(row_va) else {
        return false;
    };
    if is_exec_va(img, sptr) {
        return false;
    }
    // Check either fat `(ptr, len)` string header or NUL-terminated C string pointer
    if let Some(slen) = img.read_u64_raw(row_va + 8) {
        if (1..=256).contains(&slen) {
            if let Some(sb) = img.slice_at_va(sptr, slen as usize) {
                if sb.iter().all(|&b| is_printable_byte(b)) {
                    return true;
                }
            }
        }
    }
    if let Some(sb) = img.slice_at_va(sptr, 64) {
        if let Some(nul) = sb.iter().position(|&b| b == 0) {
            if (1..=63).contains(&nul) && sb[..nul].iter().all(|&b| is_printable_byte(b)) {
                return true;
            }
        }
    }
    false
}

fn collect_code_data_refs(img: &BinaryImage, base_va: u64, code: &[u8], out: &mut Vec<(u64, u64)>) {
    if img.arch == Arch::X86_64 {
        let n = code.len();
        for i in 0..n.saturating_sub(4) {
            let b0 = code[i];
            if i + 7 <= n
                && (b0 == 0x48 || b0 == 0x4c)
                && (code[i + 1] == 0x8d || code[i + 1] == 0x8b)
                && (code[i + 2] & 0xc7) == 0x05
            {
                let disp = read_le_i32(code, i + 3) as i64;
                let site = base_va + i as u64;
                let target = (site + 7).wrapping_add(disp as u64);
                out.push((site, target));
            } else if !img.is_pie && (0xb8..=0xbf).contains(&b0) && i + 5 <= n {
                let site = base_va + i as u64;
                let target = read_le_u32(code, i + 1) as u64;
                out.push((site, target));
            } else if !img.is_pie
                && (b0 == 0x48 || b0 == 0x49)
                && i + 7 <= n
                && code[i + 1] == 0xc7
                && (0xc0..=0xc7).contains(&code[i + 2])
            {
                let site = base_va + i as u64;
                let target = read_le_i32(code, i + 3) as i64 as u64;
                out.push((site, target));
            }
        }
    } else if img.arch == Arch::Aarch64 {
        let mut adrp_regs: [u64; 32] = [0; 32];
        for i in (0..code.len().saturating_sub(3)).step_by(4) {
            let insn = read_le_u32(code, i);
            let site = base_va + i as u64;
            if (insn & 0x9f00_0000) == 0x9000_0000 {
                let rd = (insn & 0x1f) as usize;
                let immlo = ((insn >> 29) & 0x3) as i64;
                let immhi = (((insn >> 5) & 0x7ffff) as i64) << 2;
                let mut imm = immhi | immlo;
                if (imm & (1 << 20)) != 0 {
                    imm -= 1 << 21;
                }
                adrp_regs[rd] = (site & !0xfff).wrapping_add((imm << 12) as u64);
            } else if (insn & 0xff80_0000) == 0x9100_0000 {
                let rd = (insn & 0x1f) as usize;
                let rn = ((insn >> 5) & 0x1f) as usize;
                let imm12 = ((insn >> 10) & 0xfff) as u64;
                let shift = if ((insn >> 22) & 1) != 0 { 12 } else { 0 };
                if adrp_regs[rn] != 0 {
                    let target = adrp_regs[rn].wrapping_add(imm12 << shift);
                    adrp_regs[rd] = target;
                    out.push((site, target));
                }
            } else if (insn & 0xffc0_0000) == 0xf940_0000 {
                let rn = ((insn >> 5) & 0x1f) as usize;
                let imm12 = ((insn >> 10) & 0xfff) as u64;
                if adrp_regs[rn] != 0 {
                    let target = adrp_regs[rn].wrapping_add(imm12 << 3);
                    out.push((site, target));
                }
            }
        }
    }
}

/// Detect static string-to-handler dispatch structures across the binary:
/// 1) Contiguous data dispatch tables (`{ key_str, ..., handler_fn }` rows in read-only / relro data)
/// 2) Code string-switch router functions referencing multiple distinct token strings alongside callees
pub fn detect_dispatch(
    img: &BinaryImage,
    idx: &FunctionIndex,
    filter: Option<&str>,
    min_entries: usize,
    include_routers: bool,
    limit: usize,
) -> Result<Vec<DispatchGroup>> {
    let min_entries = min_entries.max(2);
    let rx = match filter {
        Some(p) if !p.is_empty() => Some(Regex::new(p)?),
        _ => None,
    };

    let mut groups = detect_data_dispatch_tables(img, idx, min_entries);
    if include_routers {
        let router_min = min_entries.max(5);
        let mut routers = detect_code_routers(img, idx, router_min);
        groups.append(&mut routers);
    }

    if let Some(ref r) = rx {
        groups.retain(|g| {
            r.is_match(&g.anchor_name)
                || g.entries.iter().any(|e| {
                    r.is_match(&e.key)
                        || e.handler_name
                            .as_deref()
                            .map(|h| r.is_match(h))
                            .unwrap_or(false)
                })
        });
    }

    groups.sort_by(|a, b| {
        let kind_ord = (a.kind as u8).cmp(&(b.kind as u8));
        kind_ord
            .then_with(|| b.entries.len().cmp(&a.entries.len()))
            .then_with(|| a.anchor_va.cmp(&b.anchor_va))
    });

    if limit > 0 && groups.len() > limit {
        groups.truncate(limit);
    }
    Ok(groups)
}

fn detect_data_dispatch_tables(
    img: &BinaryImage,
    idx: &FunctionIndex,
    min_entries: usize,
) -> Vec<DispatchGroup> {
    const BLOCK: usize = 64 * 1024;
    let mut blocks: Vec<(u64, &[u8], usize, usize)> = Vec::new();
    for (base_va, bytes) in non_exec_ranges(img) {
        let align_pad = (8 - ((base_va as usize) & 7)) & 7;
        let mut start = align_pad;
        while start + 16 <= bytes.len() {
            let end = (start + BLOCK).min(bytes.len());
            blocks.push((base_va, bytes, start, end));
            start += BLOCK;
        }
    }

    // Scan blocks in parallel: row starts stay inside a block, rows may run past its end.
    let mut found: Vec<(u64, usize, Vec<DispatchEntry>)> = blocks
        .into_par_iter()
        .flat_map_iter(|(base_va, bytes, start, end)| {
            scan_dispatch_block(img, idx, base_va, bytes, start, end, min_entries)
        })
        .collect();

    // A table spanning block boundaries yields suffix copies in later blocks; keep the earliest.
    found.sort_unstable_by_key(|(va, _, _)| *va);
    let mut out = Vec::new();
    let mut covered_until = 0u64;
    for (row_va, stride, entries) in found {
        if row_va < covered_until {
            continue;
        }
        covered_until = row_va + (entries.len() * stride) as u64;
        let anchor_name = img
            .symbols
            .get(&row_va)
            .map(|s| crate::ehframe::demangle_symbol(s))
            .unwrap_or_else(|| format!("table_0x{row_va:x}"));
        out.push(DispatchGroup {
            kind: DispatchKind::DataTable,
            anchor_va: row_va,
            anchor_name,
            stride: Some(stride),
            entries,
        });
    }
    out
}

fn scan_dispatch_block(
    img: &BinaryImage,
    idx: &FunctionIndex,
    base_va: u64,
    bytes: &[u8],
    start: usize,
    end: usize,
    min_entries: usize,
) -> Vec<(u64, usize, Vec<DispatchEntry>)> {
    // (stride, str_off, is_fat_str, fn_off)
    const SHAPES: &[(usize, usize, bool, usize)] = &[
        (24, 0, true, 16),
        (24, 8, true, 0),
        (32, 0, true, 16),
        (32, 0, true, 24),
        (32, 8, true, 0),
        (32, 16, true, 0),
        (40, 0, true, 16),
        (40, 0, true, 24),
        (40, 0, true, 32),
        (48, 0, true, 16),
        (48, 0, true, 24),
        (48, 0, true, 32),
        (16, 0, false, 8),
        (16, 8, false, 0),
        (24, 0, false, 8),
        (24, 0, false, 16),
    ];
    let mut out = Vec::new();
    let mut off = start;
    while off < end && off + 16 <= bytes.len() {
        let row_va = base_va + off as u64;
        let mut best: Option<(usize, Vec<DispatchEntry>)> = None;
        for &(stride, str_off, is_fat, fn_off) in SHAPES {
            if off + stride * min_entries > bytes.len() {
                continue;
            }
            let mut entries = Vec::new();
            let mut cur = off;
            while cur + stride <= bytes.len() {
                let cur_va = base_va + cur as u64;
                match try_decode_dispatch_row(img, idx, cur_va, str_off, is_fat, fn_off) {
                    Some(entry) => {
                        entries.push(entry);
                        cur += stride;
                    }
                    None => break,
                }
            }
            if entries.len() >= min_entries {
                let unique_keys: HashSet<&str> = entries.iter().map(|e| e.key.as_str()).collect();
                let unique_fns: HashSet<u64> = entries.iter().filter_map(|e| e.handler_va).collect();
                if unique_keys.len() >= 2
                    && unique_fns.len() >= 2
                    && best.as_ref().map(|(_, p)| entries.len() > p.len()).unwrap_or(true)
                {
                    best = Some((stride, entries));
                }
            }
        }
        if let Some((stride, entries)) = best {
            let span = entries.len() * stride;
            out.push((row_va, stride, entries));
            off += span;
        } else {
            off += 8;
        }
    }
    out
}

fn try_decode_dispatch_row(
    img: &BinaryImage,
    idx: &FunctionIndex,
    row_va: u64,
    str_off: usize,
    is_fat: bool,
    fn_off: usize,
) -> Option<DispatchEntry> {
    let fn_ptr = img.read_u64_relocated(row_va + fn_off as u64)?;
    let handler = idx.function_at(fn_ptr)?;
    // Require handler pointer to target a function entry start (not random mid-instruction data)
    if handler.start_va != fn_ptr {
        return None;
    }

    let str_field_va = row_va + str_off as u64;
    let sptr = img.read_u64_relocated(str_field_va)?;
    if is_exec_va(img, sptr) {
        return None;
    }

    let key = if is_fat {
        let slen = img.read_u64_raw(str_field_va + 8)? as usize;
        if !(1..=128).contains(&slen) {
            return None;
        }
        let sb = img.slice_at_va(sptr, slen)?;
        let s = std::str::from_utf8(sb).ok()?;
        if !is_dispatch_key(s) {
            return None;
        }
        s.to_string()
    } else {
        let sb = img.slice_at_va(sptr, 129)?;
        let nul = sb.iter().position(|&b| b == 0)?;
        if !(1..=128).contains(&nul) {
            return None;
        }
        let s = std::str::from_utf8(&sb[..nul]).ok()?;
        if !is_dispatch_key(s) {
            return None;
        }
        s.to_string()
    };

    Some(DispatchEntry {
        key,
        key_va: sptr,
        handler_va: Some(handler.start_va),
        handler_name: Some(handler.name.clone()),
    })
}

fn detect_code_routers(
    img: &BinaryImage,
    idx: &FunctionIndex,
    min_keys: usize,
) -> Vec<DispatchGroup> {
    let cg = CallGraph::build(img, idx);
    idx.functions
        .par_iter()
        .enumerate()
        .filter_map(|(fi, f)| {
            if f.size() < 64 {
                return None;
            }
            let callees = cg.callees_of(fi);
            if callees.len() < 2 {
                return None;
            }
            let strs = crate::rtti::extract_strings(img, idx, Some(std::slice::from_ref(f)), 2, 256);
            // Group token keys by prefix family (text up to and including the first `/`, `.`, or `:`).
            // A router compares one input against many keys of a single family (`cmd/a`, `cmd/b`, ...).
            let mut families: HashMap<String, Vec<DispatchEntry>> = HashMap::new();
            let mut seen_keys = HashSet::new();
            for s in strs {
                if !is_token_key(&s.value) || !seen_keys.insert(s.value.clone()) {
                    continue;
                }
                let Some(sep) = s.value.find(['/', '.', ':']) else {
                    continue;
                };
                if sep == 0 || sep + 1 >= s.value.len() {
                    continue;
                }
                let family = s.value[..=sep].to_string();
                families.entry(family).or_default().push(DispatchEntry {
                    key: s.value,
                    key_va: s.va,
                    handler_va: None,
                    handler_name: None,
                });
            }
            let (_, entries) = families.into_iter().max_by_key(|(_, v)| v.len())?;
            if entries.len() >= min_keys {
                Some(DispatchGroup {
                    kind: DispatchKind::CodeRouter,
                    anchor_va: f.start_va,
                    anchor_name: f.name.clone(),
                    stride: None,
                    entries,
                })
            } else {
                None
            }
        })
        .collect()
}

fn is_dispatch_key(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().any(|b| b.is_ascii_alphabetic())
        && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
        && s.split_whitespace().count() <= 4
}

fn is_token_key(s: &str) -> bool {
    (2..=96).contains(&s.len())
        && !s.contains(' ')
        && s.bytes().any(|b| b.is_ascii_alphabetic())
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':')
        })
}

#[inline]
fn is_printable_byte(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

fn is_exec_va(img: &BinaryImage, va: u64) -> bool {
    if !img.sections.is_empty() {
        for sec in &img.sections {
            if sec.size > 0 && va >= sec.vaddr && va < sec.vaddr + (sec.size as u64) {
                return sec.executable;
            }
        }
    }
    img.segments
        .iter()
        .any(|s| s.executable && va >= s.vaddr && va < s.vaddr + (s.filesz as u64))
}

fn preview_string_at(img: &BinaryImage, va: u64, max_chars: usize) -> String {
    if let Some(bytes) = img.slice_at_va(va, max_chars) {
        let end = bytes
            .iter()
            .position(|&b| !is_printable_byte(b))
            .unwrap_or(bytes.len());
        if end > 0 {
            return String::from_utf8_lossy(&bytes[..end]).into_owned();
        }
    }
    format!("0x{va:x}")
}

fn truncate_preview(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(max_chars).collect();
        format!("{prefix}...")
    }
}
