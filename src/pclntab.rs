use crate::image::{BinaryImage, read_cstr, read_le_i32, read_le_u32, read_le_u64};
use crate::{CallingAbi, FunctionEntry, FunctionIndex, IndexKind};
use anyhow::{Result, bail};
use rayon::prelude::*;

pub const GO_118_MAGIC: u32 = 0xffff_fff0;
pub const GO_120_MAGIC: u32 = 0xffff_fff1;
const GO_BUILDINFO_MAGIC: &[u8; 14] = b"\xff Go buildinf:";

pub fn load_go_pclntab(img: &BinaryImage) -> Result<FunctionIndex> {
    let go_version = read_go_buildinfo_version(img);
    let (pcheader_va, pcheader_off, mut moduledata_va) = locate_pcheader(img)?;
    let d = img.data();
    let magic = read_le_u32(d, pcheader_off);
    let nfunc = read_le_u64(d, pcheader_off + 8) as usize;
    let nfiles = read_le_u64(d, pcheader_off + 16) as usize;
    let pch_text_start = read_le_u64(d, pcheader_off + 24);
    let funcname_off = read_le_u64(d, pcheader_off + 32) as usize;
    let cu_off = read_le_u64(d, pcheader_off + 40) as usize;
    let filetab_off = read_le_u64(d, pcheader_off + 48) as usize;
    let pctab_off = read_le_u64(d, pcheader_off + 56) as usize;
    let pcln_off = read_le_u64(d, pcheader_off + 64) as usize;

    if moduledata_va.is_none() {
        moduledata_va = locate_moduledata(img, pcheader_va, funcname_off as u64, (cu_off - funcname_off) as u64);
    }

    let last_entry_off = read_le_u32(d, pcheader_off + pcln_off + nfunc * 8) as u64;
    let first_entry_off = read_le_u32(d, pcheader_off + pcln_off) as u64;
    let (text_start, text_end, text_sects) = resolve_text_bounds(
        img,
        pcheader_va,
        pch_text_start,
        first_entry_off,
        last_entry_off,
        moduledata_va,
    )?;

    let fn_base = pcheader_off + funcname_off;
    let cu_base = pcheader_off + cu_off;
    let ft_base = pcheader_off + filetab_off;
    let pct_base = pcheader_off + pctab_off;
    let pcln_base = pcheader_off + pcln_off;

    if pcln_base >= d.len() || pct_base > pcln_base || ft_base > pct_base || cu_base > ft_base || fn_base > cu_base {
        bail!("{}: truncated pclntab tables", img.path.display());
    }

    let funcnames = &d[fn_base..cu_base];
    let cutab = &d[cu_base..ft_base];
    let filetab = &d[ft_base..pct_base];
    let pctab = &d[pct_base..pcln_base];
    let pcln = &d[pcln_base..];
    let has_start_line = magic == GO_120_MAGIC;
    let min_rec_len = if has_start_line { 40usize } else { 36usize };

    let functions: Vec<FunctionEntry> = (0..nfunc)
        .into_par_iter()
        .map(|i| {
            let e0 = read_le_u32(pcln, i * 8) as u64;
            let foff = read_le_u32(pcln, i * 8 + 4) as usize;
            let e1 = read_le_u32(pcln, (i + 1) * 8) as u64;

            let start_va = translate_text_off(text_start, &text_sects, e0, false);
            let end_va = translate_text_off(text_start, &text_sects, e1, i + 1 == nfunc).max(start_va + 1);

            if foff + min_rec_len > pcln.len() {
                return FunctionEntry {
                    start_va,
                    end_va,
                    name: format!("go_func_{start_va:x}"),
                    source: String::new(),
                    origin: crate::NameOrigin::None,
                    abi: CallingAbi::GoAbiInternal,
                    no_return: false,
                };
            }

            let name_off = read_le_i32(pcln, foff + 4);
            let pcfile = read_le_u32(pcln, foff + 20) as usize;
            let cu_idx = read_le_u32(pcln, foff + 32) as usize;
            let start_line = if has_start_line {
                read_le_i32(pcln, foff + 36)
            } else {
                0
            };
            let flag_off = if has_start_line { foff + 41 } else { foff + 37 };
            let func_flag = pcln.get(flag_off).copied().unwrap_or(0);

            let (name, origin) = if name_off >= 0 && (name_off as usize) < funcnames.len() {
                (read_cstr(funcnames, name_off as usize), crate::NameOrigin::Symbol)
            } else {
                (format!("go_func_{start_va:x}"), crate::NameOrigin::None)
            };

            let mut source = String::new();
            if pcfile > 0 && pcfile < pctab.len() {
                if let Some((uv, _)) = decode_uvarint(pctab, pcfile) {
                    let sdelta = -((uv & 1) as i64) ^ ((uv >> 1) as i64);
                    let fno = -1i64 + sdelta;
                    if fno >= 0 {
                        let cu_pos = (cu_idx.saturating_add(fno as usize)).saturating_mul(4);
                        if cu_pos + 4 <= cutab.len() {
                            let fn_off = read_le_u32(cutab, cu_pos);
                            if fn_off != u32::MAX && (fn_off as usize) < filetab.len() {
                                let fname = read_cstr(filetab, fn_off as usize);
                                if !fname.is_empty() {
                                    if start_line > 0 {
                                        source = format!("{fname}:{start_line}");
                                    } else {
                                        source = fname;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let abi = classify_go_abi(&name, func_flag);
            let no_return = is_go_noreturn(&name);

            FunctionEntry {
                start_va,
                end_va,
                name,
                source,
                origin,
                abi,
                no_return,
            }
        })
        .collect();

    Ok(FunctionIndex {
        binary_path: img.path.clone(),
        format: img.format,
        arch: img.arch,
        is_pie: img.is_pie,
        min_load_vaddr: img.min_load_vaddr,
        kind: IndexKind::GoPclntab,
        go_version,
        pcheader_va: Some(pcheader_va),
        pcheader_magic: Some(magic),
        moduledata_va,
        text_start,
        text_end,
        file_count: nfiles,
        toolchain: crate::ToolchainInfo::default(),
        vtables: Vec::new(),
        recovered_files: Vec::new(),
        functions,
    })
}

pub(crate) fn classify_go_abi(name: &str, func_flag: u8) -> CallingAbi {
    // `abi.FuncFlagASM` (`1 << 2`) marks Go assembly routines in `runtime._func.flag`
    if (func_flag & 0x04) != 0
        || name.ends_with(".abi0")
        || matches!(
            name,
            "runtime.duffzero"
                | "runtime.duffcopy"
                | "runtime.morestack"
                | "runtime.morestack_noctxt"
                | "runtime.rt0_go"
                | "runtime.asmcgocall"
                | "runtime.cgocallback"
        )
    {
        CallingAbi::GoAbi0
    } else {
        CallingAbi::GoAbiInternal
    }
}

pub(crate) fn is_go_noreturn(name: &str) -> bool {
    let base = name.strip_suffix(".abi0").unwrap_or(name);
    if matches!(
        base,
        "runtime.gopanic"
            | "runtime.fatal"
            | "runtime.fatalthrow"
            | "runtime.fatalpanic"
            | "runtime.throw"
            | "runtime.abort"
            | "runtime.exit"
            | "runtime.exitThread"
            | "runtime.dieFromSignal"
            | "runtime.systemstack_switch"
            | "runtime.mstart"
            | "runtime.mstart0"
            | "runtime.goexit"
            | "runtime.goexit0"
            | "runtime.goexit1"
            | "os.Exit"
            | "syscall.Exit"
            | "log.Fatal"
            | "log.Fatalf"
            | "log.Fatalln"
            | "log.Panic"
            | "log.Panicf"
            | "log.Panicln"
    ) {
        return true;
    }
    if base.starts_with("runtime.goPanic") {
        return true;
    }
    if base.starts_with("runtime.panic")
        && !base.starts_with("runtime.panicking")
        && !base.starts_with("runtime.panicdefer")
        && !base.starts_with("runtime.paniclk")
    {
        return true;
    }
    false
}

pub(crate) fn decode_uvarint(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while pos < buf.len() && shift < 64 {
        let b = buf[pos];
        pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
        shift += 7;
    }
    None
}

fn read_go_buildinfo_version(img: &BinaryImage) -> Option<String> {
    let d = img.data();
    let mut candidate_offs = Vec::new();
    for name in [".go.buildinfo", "__go_buildinfo", "__DATA,__go_buildinfo"] {
        if let Some(sec) = img.section(name) {
            if sec.offset + 32 <= d.len() {
                candidate_offs.push(sec.offset);
            }
        }
    }
    if candidate_offs.is_empty() {
        for seg in &img.segments {
            if seg.writable {
                let end = seg.offset + seg.filesz.min(8 * 1024 * 1024);
                if let Some(rel) = find_subslice(&d[seg.offset..end], GO_BUILDINFO_MAGIC) {
                    candidate_offs.push(seg.offset + rel);
                }
            }
        }
    }

    for off in candidate_offs {
        if off + 32 > d.len() || &d[off..off + 14] != GO_BUILDINFO_MAGIC {
            continue;
        }
        let ptr_size = d[off + 14];
        let flags = d[off + 15];
        if (flags & 0x2) != 0 {
            if let Some((slen, pos)) = decode_uvarint(d, off + 32) {
                let slen = slen as usize;
                if slen > 0 && slen < 512 && pos + slen <= d.len() {
                    return Some(String::from_utf8_lossy(&d[pos..pos + slen]).into_owned());
                }
            }
        } else if ptr_size == 8 {
            if let Some(va) = img.offset_to_va(off) {
                if let Some(hdr_va) = img.read_u64_relocated(va + 16) {
                    let s_ptr = img.read_u64_relocated(hdr_va).unwrap_or(0);
                    let s_len = img.read_u64_raw(hdr_va + 8).unwrap_or(0) as usize;
                    if s_len > 0 && s_len < 512 {
                        if let Some(bytes) = img.slice_at_va(s_ptr, s_len) {
                            return Some(String::from_utf8_lossy(bytes).into_owned());
                        }
                    }
                }
            }
        }
    }
    None
}

fn is_valid_pcheader(d: &[u8], off: usize) -> bool {
    if off + 72 > d.len() {
        return false;
    }
    let magic = read_le_u32(d, off);
    if magic != GO_118_MAGIC && magic != GO_120_MAGIC {
        return false;
    }
    let pad1 = d[off + 4];
    let pad2 = d[off + 5];
    let min_lc = d[off + 6];
    let ptr_size = d[off + 7];
    if pad1 != 0 || pad2 != 0 || !matches!(min_lc, 1 | 2 | 4) || ptr_size != 8 {
        return false;
    }
    let nfunc = read_le_u64(d, off + 8);
    let nfiles = read_le_u64(d, off + 16);
    let funcname_off = read_le_u64(d, off + 32);
    let cu_off = read_le_u64(d, off + 40);
    let filetab_off = read_le_u64(d, off + 48);
    let pctab_off = read_le_u64(d, off + 56);
    let pcln_off = read_le_u64(d, off + 64);

    nfunc > 0
        && nfunc < 5_000_000
        && nfiles < 2_000_000
        && funcname_off == 0x48
        && funcname_off < cu_off
        && cu_off <= filetab_off
        && filetab_off <= pctab_off
        && pctab_off <= pcln_off
        && (off as u64)
            .saturating_add(pcln_off)
            .saturating_add((nfunc + 1) * 8)
            <= (d.len() as u64)
}

fn locate_pcheader(img: &BinaryImage) -> Result<(u64, usize, Option<u64>)> {
    let d = img.data();
    let mut mod_va = None;

    for sec_name in [".go.module", "__go_module", "__DATA,__go_module"] {
        if let Some(sec) = img.section(sec_name) {
            if sec.size >= 0xc0 {
                mod_va = Some(sec.vaddr);
                if let Some(cand_va) = img.read_u64_relocated(sec.vaddr) {
                    if let Some(cand_off) = img.va_to_offset(cand_va) {
                        if is_valid_pcheader(d, cand_off) {
                            return Ok((cand_va, cand_off, mod_va));
                        }
                    }
                }
            }
        }
    }

    for sec_name in [
        ".gopclntab",
        "__gopclntab",
        "__DATA_CONST,__gopclntab",
        "__RODATA,__gopclntab",
        ".data.rel.ro.gopclntab",
        ".lrodata",
        ".rodata",
        "__rodata",
        ".rdata",
        ".noptrdata",
        "__noptrdata",
        ".data.rel.ro",
        ".data",
    ] {
        if let Some(sec) = img.section(sec_name) {
            if is_valid_pcheader(d, sec.offset) {
                return Ok((sec.vaddr, sec.offset, mod_va));
            }
        }
    }

    const CHUNK: usize = 1024 * 1024;
    for seg in &img.segments {
        let slice = &d[seg.offset..seg.offset + seg.filesz];
        let hit = slice
            .par_chunks(CHUNK)
            .enumerate()
            .find_map_first(|(ci, chunk)| {
                let base_hit = ci * CHUNK;
                let mut off = 0usize;
                while off + 4 <= chunk.len() {
                    let m = read_le_u32(chunk, off);
                    if m == GO_120_MAGIC || m == GO_118_MAGIC {
                        let file_off = seg.offset + base_hit + off;
                        if is_valid_pcheader(d, file_off) {
                            return Some((seg.vaddr + (base_hit + off) as u64, file_off));
                        }
                    }
                    off += 4;
                }
                None
            });
        if let Some((va, file_off)) = hit {
            return Ok((va, file_off, mod_va));
        }
    }

    bail!("{}: no valid Go 1.18+ pclntab found", img.path.display())
}

pub(crate) fn locate_moduledata(
    img: &BinaryImage,
    pcheader_va: u64,
    funcname_off: u64,
    funcname_len: u64,
) -> Option<u64> {
    let expected_fn_va = pcheader_va + funcname_off;
    for sec_name in [
        ".go.module",
        "__go_module",
        ".noptrdata",
        "__noptrdata",
        ".data.rel.ro",
        "__DATA_CONST,__data",
        ".data",
        "__data",
        ".rdata",
    ] {
        if let Some(sec) = img.section(sec_name) {
            if let Some(found) = scan_range_for_moduledata(
                img,
                sec.vaddr,
                sec.size,
                pcheader_va,
                expected_fn_va,
                funcname_len,
            ) {
                return Some(found);
            }
        }
    }

    for seg in &img.segments {
        if !seg.executable {
            if let Some(found) = scan_range_for_moduledata(
                img,
                seg.vaddr,
                seg.filesz,
                pcheader_va,
                expected_fn_va,
                funcname_len,
            ) {
                return Some(found);
            }
        }
    }
    None
}

fn scan_range_for_moduledata(
    img: &BinaryImage,
    start_va: u64,
    size: usize,
    pcheader_va: u64,
    expected_fn_va: u64,
    funcname_len: u64,
) -> Option<u64> {
    if size < 0x100 {
        return None;
    }
    let end_va = start_va + size as u64;
    // Fast path for ELF PIE relocations pointing to pcheader_va
    for (r_va, r_target) in img.relocations_in_range(start_va, end_va.saturating_sub(0xc0)) {
        if r_target == pcheader_va {
            if img.read_u64_relocated(r_va + 8) == Some(expected_fn_va)
                && img.read_u64_raw(r_va + 16) == Some(funcname_len)
            {
                return Some(r_va);
            }
        }
    }

    // Raw / Mach-O / PE scan: look for funcname_len at +16 first (very fast integer filter!)
    let bytes = img.slice_at_va(start_va, size)?;
    let needle = funcname_len.to_le_bytes();
    let mut pos = 16usize;
    while pos + 0xc0 <= bytes.len() {
        if let Some(rel) = find_subslice(&bytes[pos..], &needle) {
            let hit = pos + rel;
            if hit >= 16 && (hit - 16) % 8 == 0 {
                let cand_va = start_va + (hit - 16) as u64;
                if img.read_u64_relocated(cand_va) == Some(pcheader_va)
                    && img.read_u64_relocated(cand_va + 8) == Some(expected_fn_va)
                {
                    return Some(cand_va);
                }
            }
            pos = hit + 1;
        } else {
            break;
        }
    }
    None
}

#[derive(Debug, Clone, Copy)]
struct TextSect {
    vaddr: u64,
    end: u64,
    baseaddr: u64,
}

#[inline]
fn translate_text_off(text_start: u64, sects: &[TextSect], off: u64, is_end: bool) -> u64 {
    if sects.len() <= 1 {
        return text_start.wrapping_add(off);
    }
    for (idx, s) in sects.iter().enumerate() {
        let at_last_end = is_end && idx + 1 == sects.len() && off == s.end;
        if (off >= s.vaddr && off < s.end) || at_last_end {
            return s.baseaddr.wrapping_add(off - s.vaddr);
        }
    }
    text_start.wrapping_add(off)
}

fn read_textsectmap(img: &BinaryImage, md_va: u64, text_va: u64) -> Vec<TextSect> {
    // Locate textsectmap []textsect slice in moduledata (slots 32..54):
    // ptr points to `{ vaddr: 0, end: >0, baseaddr: text_va }` and 1 <= len <= cap <= 64.
    for slot in 32..54u64 {
        let base = md_va + slot * 8;
        let Some(ptr) = img.read_u64_relocated(base) else { continue };
        let len = img.read_u64_raw(base + 8).unwrap_or(0);
        let cap = img.read_u64_raw(base + 16).unwrap_or(0);
        if ptr == 0 || len == 0 || len > 64 || cap < len || img.va_to_offset(ptr).is_none() {
            continue;
        }
        let v0 = img.read_u64_raw(ptr).unwrap_or(u64::MAX);
        let e0 = img.read_u64_raw(ptr + 8).unwrap_or(0);
        let b0 = img.read_u64_relocated(ptr + 16).unwrap_or(0);
        if v0 == 0 && e0 > 0 && b0 == text_va {
            let mut out = Vec::with_capacity(len as usize);
            for k in 0..len {
                let ea = ptr + k * 24;
                let sv = img.read_u64_raw(ea).unwrap_or(0);
                let se = img.read_u64_raw(ea + 8).unwrap_or(0);
                let sb = img.read_u64_relocated(ea + 16).unwrap_or(0);
                if se > sv && sb != 0 {
                    out.push(TextSect {
                        vaddr: sv,
                        end: se,
                        baseaddr: sb,
                    });
                }
            }
            if out.len() == len as usize {
                return out;
            }
        }
    }
    Vec::new()
}

fn resolve_text_bounds(
    img: &BinaryImage,
    pcheader_va: u64,
    pch_text_start: u64,
    first_entry_off: u64,
    last_entry_off: u64,
    moduledata_va: Option<u64>,
) -> Result<(u64, u64, Vec<TextSect>)> {
    // 1. Prioritize moduledata (`pcHeader + 0x18` is reserved in Go 1.26+; also immune to Go master findfunctab removal)
    if let Some(md_va) = moduledata_va {
        let words: Vec<u64> = (0..32)
            .map(|i| img.read_u64_relocated(md_va + i * 8).unwrap_or(0))
            .collect();
        for i in 16..words.len().saturating_sub(1) {
            let minpc = words[i];
            let maxpc = words[i + 1];
            if minpc > 0
                && maxpc > minpc
                && (maxpc - minpc) == last_entry_off
                && img.is_exec_va(minpc + first_entry_off)
            {
                // In moduledata, `text` immediately follows `(minpc, maxpc)`
                let text_va = words
                    .get(i + 2)
                    .copied()
                    .filter(|&t| t > 0 && img.is_exec_va(t + first_entry_off))
                    .unwrap_or(minpc);
                let sects = read_textsectmap(img, md_va, text_va);
                let end_va = translate_text_off(text_va, &sects, last_entry_off, true);
                return Ok((text_va, end_va, sects));
            }
        }
    }

    // 2. Fallback for Go 1.18-1.25 pcHeader.textStart (when non-zero and in executable segment)
    let rel_ts = img.read_u64_relocated(pcheader_va + 24).unwrap_or(0);
    let ts = if rel_ts != 0 { rel_ts } else { pch_text_start };
    if ts != 0 && img.is_exec_va(ts + first_entry_off) {
        return Ok((ts, ts + last_entry_off, Vec::new()));
    }

    // 3. Fallback to .text / __text section start
    for name in [".text", "__text", "__TEXT,__text"] {
        if let Some(sec) = img.section(name) {
            return Ok((sec.vaddr, sec.vaddr + last_entry_off, Vec::new()));
        }
    }
    if let Some(seg) = img.segments.iter().find(|s| s.executable) {
        return Ok((seg.vaddr, seg.vaddr + last_entry_off, Vec::new()));
    }
    bail!("{}: unable to determine Go textStart", img.path.display())
}

pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0usize;
    let limit = haystack.len() - needle.len();
    while i <= limit {
        let rel = haystack[i..=limit].iter().position(|&b| b == first)?;
        let idx = i + rel;
        if &haystack[idx..idx + needle.len()] == needle {
            return Some(idx);
        }
        i = idx + 1;
    }
    None
}
