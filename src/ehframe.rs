use crate::image::{BinaryImage, read_cstr, read_le_i32, read_le_i64, read_le_u16, read_le_u32, read_le_u64};
use crate::{Arch, FunctionEntry, FunctionIndex, IndexKind};
use anyhow::{Result, bail};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};

pub fn load_ehframe_index(img: &BinaryImage) -> Result<FunctionIndex> {
    let eh_sec = img
        .section(".eh_frame")
        .or_else(|| img.section("__eh_frame"))
        .ok_or_else(|| anyhow::anyhow!("{}: no .eh_frame section found", img.path.display()))?;

    let d = img.data();
    if eh_sec.offset + eh_sec.size > d.len() {
        bail!("{}: .eh_frame out of file bounds", img.path.display());
    }
    let eh = &d[eh_sec.offset..eh_sec.offset + eh_sec.size];
    let eh_base_va = eh_sec.vaddr;
    let text_sec_va = img
        .section(".text")
        .or_else(|| img.section("__text"))
        .map(|s| s.vaddr)
        .unwrap_or(0);
    let data_base_va = img
        .section(".eh_frame_hdr")
        .map(|s| s.vaddr)
        .unwrap_or(eh_base_va);

    let mut cie_fde_encoding: HashMap<usize, u8> = HashMap::new();
    let mut raw_spans: Vec<(u64, u64)> = Vec::new();

    let mut pos = 0usize;
    while pos + 4 <= eh.len() {
        let len32 = read_le_u32(eh, pos) as usize;
        pos += 4;
        if len32 == 0 {
            break;
        }
        let (rec_len, hdr_end) = if len32 == 0xffff_ffff {
            if pos + 8 > eh.len() {
                break;
            }
            (read_le_u64(eh, pos) as usize, pos + 8)
        } else {
            (len32, pos)
        };
        let rec_start = hdr_end;
        let rec_end = rec_start.saturating_add(rec_len);
        if rec_len < 4 || rec_end > eh.len() {
            break;
        }
        let cie_offset_entry = pos - 4;
        let id = read_le_u32(eh, rec_start);

        if id == 0 {
            // CIE
            let enc = parse_cie_fde_encoding(eh, rec_start + 4, rec_end).unwrap_or(0x00);
            cie_fde_encoding.insert(cie_offset_entry, enc);
        } else {
            // FDE: in .eh_frame, id is backward offset from &id (rec_start) to CIE start
            let cie_start = rec_start.checked_sub(id as usize);
            let enc = cie_start
                .and_then(|cs| cie_fde_encoding.get(&cs).copied())
                .unwrap_or(0x1b); // default pcrel | sdata4
            let field_pos = rec_start + 4;
            let field_va = eh_base_va + field_pos as u64;
            if let Some((init_loc, next_pos)) =
                decode_eh_ptr(eh, field_pos, rec_end, enc, field_va, text_sec_va, data_base_va)
            {
                let range_enc = enc & 0x0f; // range length uses same width, absolute (no base)
                if let Some((range_len, _)) =
                    decode_eh_ptr(eh, next_pos, rec_end, range_enc, 0, 0, 0)
                {
                    if init_loc > 0 && range_len > 0 && is_in_exec(img, init_loc) {
                        raw_spans.push((init_loc, init_loc + range_len));
                    }
                }
            }
        }
        pos = rec_end;
    }

    if raw_spans.is_empty() {
        bail!("{}: .eh_frame yielded no executable FDE entries", img.path.display());
    }

    raw_spans.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut dedup: Vec<(u64, u64)> = Vec::with_capacity(raw_spans.len());
    for (s, e) in raw_spans {
        if let Some(last) = dedup.last_mut() {
            if last.0 == s {
                last.1 = last.1.max(e);
                continue;
            }
            if s < last.1 {
                last.1 = s;
            }
        }
        dedup.push((s, e));
    }

    // Build Rust panic Location & structured Metadata map: anchor VA -> SourceAnchor
    let (rust_anchors, recovered_files) = scan_rust_source_anchors(img);

    let text_start = dedup.first().map(|&(s, _)| s).unwrap_or(0);
    let text_end = dedup.iter().map(|&(_, e)| e).max().unwrap_or(0);

    let functions: Vec<FunctionEntry> = dedup
        .into_par_iter()
        .map(|(start_va, end_va)| {
            let anchor = if !rust_anchors.is_empty() {
                find_referenced_rust_anchor(img, start_va, end_va, &rust_anchors)
            } else {
                None
            };
            let source = anchor
                .as_ref()
                .map(|a| a.source.clone())
                .unwrap_or_default();

            let name = if let Some(sym) = img.symbols.get(&start_va) {
                demangle_symbol(sym)
            } else if let Some(hint) = anchor.as_ref().and_then(|a| a.symbol_hint.as_deref()) {
                let clean = sanitize_ident(hint);
                format!("fn_0x{start_va:x}__{clean}")
            } else if !source.is_empty() {
                let stem = source
                    .split(':')
                    .next()
                    .unwrap_or("")
                    .rsplit('/')
                    .next()
                    .unwrap_or("fn")
                    .trim_end_matches(".rs");
                let clean = sanitize_ident(stem);
                format!("fn_0x{start_va:x}__{clean}")
            } else {
                format!("fn_0x{start_va:x}")
            };

            FunctionEntry {
                start_va,
                end_va,
                name,
                source,
            }
        })
        .collect();

    let file_count = recovered_files.len();

    Ok(FunctionIndex {
        binary_path: img.path.clone(),
        format: img.format,
        arch: img.arch,
        is_pie: img.is_pie,
        min_load_vaddr: img.min_load_vaddr,
        kind: IndexKind::EhFrame,
        go_version: None,
        pcheader_va: None,
        pcheader_magic: None,
        moduledata_va: None,
        text_start,
        text_end,
        file_count,
        toolchain: crate::ToolchainInfo::default(),
        recovered_files,
        functions,
    })
}

fn is_in_exec(img: &BinaryImage, va: u64) -> bool {
    img.segments
        .iter()
        .any(|s| s.executable && va >= s.vaddr && va < s.vaddr + (s.filesz as u64))
}

fn parse_cie_fde_encoding(eh: &[u8], mut p: usize, end: usize) -> Option<u8> {
    if p >= end {
        return None;
    }
    let version = eh[p];
    p += 1;
    let aug = read_cstr(&eh[..end], p);
    p += aug.len() + 1;
    if p >= end {
        return None;
    }
    if version >= 4 {
        p += 2; // address_size + segment_size
    }
    let (_, next1) = decode_uleb128(eh, p, end)?; // code_alignment_factor
    let (_, next2) = decode_sleb128(eh, next1, end)?; // data_alignment_factor
    p = if version == 1 {
        next2 + 1
    } else {
        decode_uleb128(eh, next2, end)?.1
    };

    if !aug.starts_with('z') {
        return Some(0x00);
    }
    let (aug_len, mut ap) = decode_uleb128(eh, p, end)?;
    let aug_end = (ap + aug_len as usize).min(end);
    for ch in aug[1..].chars() {
        if ap >= aug_end {
            break;
        }
        match ch {
            'R' => return Some(eh[ap]),
            'L' => ap += 1,
            'P' => {
                let p_enc = eh[ap];
                ap += 1;
                let (_, np) = decode_eh_ptr(eh, ap, aug_end, p_enc, 0, 0, 0)?;
                ap = np;
            }
            'S' | 'B' => {}
            _ => break,
        }
    }
    Some(0x00)
}

fn decode_eh_ptr(
    buf: &[u8],
    pos: usize,
    end: usize,
    enc: u8,
    pcrel_va: u64,
    text_va: u64,
    data_va: u64,
) -> Option<(u64, usize)> {
    if enc == 0xff || pos >= end {
        return None;
    }
    let (raw_signed, is_signed, next_pos): (i64, bool, usize) = match enc & 0x0f {
        0x00 | 0x04 => {
            if pos + 8 > end {
                return None;
            }
            (read_le_u64(buf, pos) as i64, false, pos + 8)
        }
        0x01 => {
            let (v, np) = decode_uleb128(buf, pos, end)?;
            (v as i64, false, np)
        }
        0x02 => {
            if pos + 2 > end {
                return None;
            }
            (read_le_u16(buf, pos) as i64, false, pos + 2)
        }
        0x03 => {
            if pos + 4 > end {
                return None;
            }
            (read_le_u32(buf, pos) as i64, false, pos + 4)
        }
        0x09 => {
            let (v, np) = decode_sleb128(buf, pos, end)?;
            (v, true, np)
        }
        0x0a => {
            if pos + 2 > end {
                return None;
            }
            ((read_le_u16(buf, pos) as i16) as i64, true, pos + 2)
        }
        0x0b => {
            if pos + 4 > end {
                return None;
            }
            (read_le_i32(buf, pos) as i64, true, pos + 4)
        }
        0x0c => {
            if pos + 8 > end {
                return None;
            }
            (read_le_i64(buf, pos), true, pos + 8)
        }
        _ => return None,
    };

    let base = match enc & 0x70 {
        0x00 => 0u64,
        0x10 => pcrel_va,
        0x20 => text_va,
        0x30 => data_va,
        _ => return None,
    };

    let val = if is_signed {
        base.wrapping_add(raw_signed as u64)
    } else {
        base.wrapping_add(raw_signed as u64)
    };
    Some((val, next_pos))
}

fn decode_uleb128(buf: &[u8], mut pos: usize, end: usize) -> Option<(u64, usize)> {
    let mut res = 0u64;
    let mut shift = 0u32;
    while pos < end && shift < 64 {
        let b = buf[pos];
        pos += 1;
        res |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some((res, pos));
        }
        shift += 7;
    }
    None
}

fn decode_sleb128(buf: &[u8], mut pos: usize, end: usize) -> Option<(i64, usize)> {
    let mut res = 0i64;
    let mut shift = 0u32;
    let mut byte;
    loop {
        if pos >= end {
            return None;
        }
        byte = buf[pos];
        pos += 1;
        if shift < 64 {
            res |= ((byte & 0x7f) as i64) << shift;
            shift += 7;
        }
        if (byte & 0x80) == 0 {
            break;
        }
    }
    if shift < 64 && (byte & 0x40) != 0 {
        res |= !0i64 << shift;
    }
    Some((res, pos))
}

#[derive(Debug, Clone)]
pub(crate) struct SourceAnchor {
    pub source: String,
    pub symbol_hint: Option<String>,
}

/// Demangle Rust (`v0` `_RNv...` and `legacy` `_ZN...17h<hex>E`) and common Itanium C++ `_ZN...E`
/// symbols into human-readable qualified names.
pub fn demangle_symbol(raw: &str) -> String {
    if let Ok(d) = rustc_demangle::try_demangle(raw) {
        return format!("{d:#}");
    }
    if let Some(stripped) = raw.strip_prefix('_') {
        if let Ok(d) = rustc_demangle::try_demangle(stripped) {
            return format!("{d:#}");
        }
    }
    if let Some(cpp) = try_demangle_itanium_simple(raw) {
        return cpp;
    }
    raw.to_string()
}

fn try_demangle_itanium_simple(raw: &str) -> Option<String> {
    let s = raw
        .strip_prefix("__ZN")
        .or_else(|| raw.strip_prefix("_ZN"))?;
    let mut rest = s.strip_prefix('K').unwrap_or(s);
    let mut parts = Vec::new();
    if let Some(after_st) = rest.strip_prefix("St") {
        parts.push("std".to_string());
        rest = after_st;
    }
    while !rest.is_empty() && !rest.starts_with('E') {
        let digits_len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits_len == 0 {
            return None;
        }
        let n: usize = rest[..digits_len].parse().ok()?;
        rest = &rest[digits_len..];
        if n == 0 || rest.len() < n {
            return None;
        }
        parts.push(rest[..n].to_string());
        rest = &rest[n..];
    }
    if parts.len() >= 2 && rest.starts_with('E') {
        Some(parts.join("::"))
    } else {
        None
    }
}

fn sanitize_ident(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_sep = false;
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
            prev_sep = false;
        } else if !prev_sep && !out.is_empty() {
            out.push('_');
            prev_sep = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "fn".to_string()
    } else {
        out
    }
}

pub(crate) fn scan_rust_panic_locations(img: &BinaryImage) -> (HashMap<u64, String>, Vec<String>) {
    let (anchors, files) = scan_rust_source_anchors(img);
    let locs = anchors
        .into_iter()
        .map(|(k, v)| (k, v.source))
        .collect();
    (locs, files)
}

/// Scan mapped non-executable sections in parallel for Rust `core::panic::Location` descriptors,
/// structured `Metadata`/`Callsite` descriptors (`module_path` + `.rs` `file`), and `.got` aliases.
fn scan_rust_source_anchors(img: &BinaryImage) -> (HashMap<u64, SourceAnchor>, Vec<String>) {
    let mut ranges: Vec<(u64, &[u8])> = Vec::new();
    if !img.sections.is_empty() {
        for sec in &img.sections {
            if sec.executable || sec.vaddr == 0 || sec.size < 24 {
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
        let has_non_exec = img.segments.iter().any(|s| !s.executable && s.filesz >= 24);
        for seg in &img.segments {
            if has_non_exec && seg.executable {
                continue;
            }
            if seg.filesz >= 24 {
                if let Some(bytes) = img.slice_at_va(seg.vaddr, seg.filesz) {
                    ranges.push((seg.vaddr, bytes));
                }
            }
        }
    }

    const BLOCK: usize = 256 * 1024;
    let mut blocks: Vec<(u64, &[u8], usize, usize)> = Vec::new();
    for (base_va, bytes) in ranges {
        let align_pad = (8 - ((base_va as usize) & 7)) & 7;
        if align_pad + 24 > bytes.len() {
            continue;
        }
        let max_start = bytes.len() - 24;
        let mut start = align_pad;
        while start <= max_start {
            let end = (start + BLOCK).min(max_start + 1);
            blocks.push((base_va, bytes, start, end));
            start += BLOCK;
        }
    }

    let found: Vec<(Vec<(u64, SourceAnchor)>, String)> = blocks
        .into_par_iter()
        .flat_map_iter(|(base_va, bytes, start, end)| {
            let mut local = Vec::new();
            let mut off = start;
            while off < end {
                let flen = read_le_u64(bytes, off + 8);
                if (4..=512).contains(&flen) {
                    let loc_va = base_va + off as u64;
                    if let Some(fptr) = img.read_u64_relocated(loc_va) {
                        if let Some(fbytes) = img.slice_at_va(fptr, flen as usize) {
                            if is_rust_source_path(fbytes) {
                                if let Ok(path_str) = std::str::from_utf8(fbytes) {
                                    let mut bindings = Vec::new();
                                    let line = read_le_u32(bytes, off + 16);
                                    let col = read_le_u32(bytes, off + 20);
                                    if (1..=500_000).contains(&line) && (1..=10_000).contains(&col)
                                    {
                                        bindings.push((
                                            loc_va,
                                            SourceAnchor {
                                                source: format!("{path_str}:{line}"),
                                                symbol_hint: None,
                                            },
                                        ));
                                    } else if let Some(meta_bindings) =
                                        try_parse_rust_metadata_anchor(img, loc_va, path_str)
                                    {
                                        bindings.extend(meta_bindings);
                                    }
                                    local.push((bindings, path_str.to_string()));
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

    let mut anchors = HashMap::with_capacity(found.len() * 2);
    let mut unique_files = HashSet::new();
    for (bindings, path_str) in found {
        unique_files.insert(path_str);
        for (va, anchor) in bindings {
            anchors.entry(va).or_insert(anchor);
        }
    }

    // Propagate through `.got` / `__got` pointer slots so PIC/GOT loads resolve in O(1)
    for got_name in [".got", ".got.plt", "__got", "__DATA_CONST,__got"] {
        if let Some(sec) = img.section(got_name) {
            if let Some(bytes) = img.slice_at_va(sec.vaddr, sec.size) {
                let mut off = 0usize;
                while off + 8 <= bytes.len() {
                    let slot_va = sec.vaddr + off as u64;
                    if let Some(target) = img.read_u64_relocated(slot_va) {
                        if let Some(existing) = anchors.get(&target).cloned() {
                            anchors.entry(slot_va).or_insert(existing);
                        }
                    }
                    off += 8;
                }
            }
        }
    }

    let mut files: Vec<String> = unique_files.into_iter().collect();
    files.sort_unstable();
    (anchors, files)
}

fn try_parse_rust_metadata_anchor(
    img: &BinaryImage,
    file_field_va: u64,
    file_path: &str,
) -> Option<Vec<(u64, SourceAnchor)>> {
    // Check `module_path: Option<&'static str>` at `file_field_va - 16`
    let mod_field_va = file_field_va.checked_sub(16)?;
    let mod_ptr = img.read_u64_relocated(mod_field_va)?;
    let mod_len = img.read_u64_raw(mod_field_va + 8)? as usize;
    if !(3..=256).contains(&mod_len) {
        return None;
    }
    let mod_bytes = img.slice_at_va(mod_ptr, mod_len)?;
    let mod_str = std::str::from_utf8(mod_bytes).ok()?;
    if !is_rust_module_path(mod_str) {
        return None;
    }

    let mut line_num: Option<u32> = None;
    let mut span_name: Option<&str> = None;

    // In `tracing_core::Metadata<'static>`, `name: &'static str` is at `file_field_va - 0x50`
    if let Some(name_field_va) = file_field_va.checked_sub(0x50) {
        if let (Some(nptr), Some(nlen)) = (
            img.read_u64_relocated(name_field_va),
            img.read_u64_raw(name_field_va + 8),
        ) {
            if (1..=320).contains(&nlen) {
                if let Some(nbytes) = img.slice_at_va(nptr, nlen as usize) {
                    if let Ok(nstr) = std::str::from_utf8(nbytes) {
                        if let Some((_, tail)) = nstr.rsplit_once(':') {
                            if let Ok(ln) = tail.trim().parse::<u32>() {
                                if (1..=500_000).contains(&ln) {
                                    line_num = Some(ln);
                                }
                            }
                        }
                        if is_rust_ident(nstr) {
                            span_name = Some(nstr);
                        }
                    }
                }
            }
        }
    }

    let source = match line_num {
        Some(ln) => format!("{file_path}:{ln}"),
        None => file_path.to_string(),
    };
    let hint = match span_name {
        Some(sp) => format!("{mod_str}::{sp}"),
        None => mod_str.to_string(),
    };
    let anchor = SourceAnchor {
        source,
        symbol_hint: Some(hint),
    };

    let mut out = vec![(file_field_va, anchor.clone())];
    if let Some(meta_va) = file_field_va.checked_sub(0x60) {
        out.push((meta_va, anchor.clone()));
    }
    // Adjacent static / vtable anchor immediately following Metadata (`+0x18`)
    out.push((file_field_va + 0x18, anchor.clone()));

    // Follow `callsite` pointer at `file_field_va - 0x20` (`DefaultCallsite` + `Interest` at `+8`)
    if let Some(cs_field_va) = file_field_va.checked_sub(0x20) {
        if let Some(cs_va) = img.read_u64_relocated(cs_field_va) {
            if img.va_to_offset(cs_va).is_some() {
                out.push((cs_va, anchor.clone()));
                out.push((cs_va + 8, anchor));
            }
        }
    }
    Some(out)
}

fn is_rust_module_path(s: &str) -> bool {
    if s.is_empty() || !s.bytes().next().unwrap().is_ascii_alphabetic() && !s.starts_with('_') {
        return false;
    }
    s.split("::").all(is_rust_ident)
}

fn is_rust_ident(s: &str) -> bool {
    !s.is_empty()
        && (s.bytes().next().unwrap().is_ascii_alphabetic() || s.starts_with('_'))
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[inline]
fn is_rust_source_path(fbytes: &[u8]) -> bool {
    if !fbytes.ends_with(b".rs") || fbytes.starts_with(b"//") || fbytes.starts_with(b"http") {
        return false;
    }
    fbytes.iter().all(|&c| {
        c.is_ascii_alphanumeric() || matches!(c, b'/' | b'\\' | b'.' | b'_' | b'-' | b'@' | b':')
    })
}

fn find_referenced_rust_anchor(
    img: &BinaryImage,
    start_va: u64,
    end_va: u64,
    anchors: &HashMap<u64, SourceAnchor>,
) -> Option<SourceAnchor> {
    let len = (end_va.saturating_sub(start_va) as usize).min(65536);
    let code = img.slice_at_va(start_va, len)?;
    if img.arch == Arch::X86_64 {
        for i in 0..code.len().saturating_sub(4) {
            let b0 = code[i];
            if i + 7 <= code.len()
                && (b0 == 0x48 || b0 == 0x4c)
                && (code[i + 1] == 0x8d || code[i + 1] == 0x8b)
                && (code[i + 2] & 0xc7) == 0x05
            {
                let disp = read_le_i32(code, i + 3) as i64;
                let target = (start_va + i as u64 + 7).wrapping_add(disp as u64);
                if let Some(a) = anchors.get(&target) {
                    return Some(a.clone());
                }
            } else if i + 6 <= code.len() && b0 == 0x8b && (code[i + 1] & 0xc7) == 0x05 {
                let disp = read_le_i32(code, i + 2) as i64;
                let target = (start_va + i as u64 + 6).wrapping_add(disp as u64);
                if let Some(a) = anchors.get(&target) {
                    return Some(a.clone());
                }
            } else if i + 7 <= code.len() && (b0 == 0x80 || b0 == 0x83) && code[i + 1] == 0x3d {
                let disp = read_le_i32(code, i + 2) as i64;
                let target = (start_va + i as u64 + 7).wrapping_add(disp as u64);
                if let Some(a) = anchors.get(&target) {
                    return Some(a.clone());
                }
            } else if !img.is_pie && (0xb8..=0xbf).contains(&b0) && i + 5 <= code.len() {
                let target = read_le_u32(code, i + 1) as u64;
                if let Some(a) = anchors.get(&target) {
                    return Some(a.clone());
                }
            } else if !img.is_pie
                && (b0 == 0x48 || b0 == 0x49)
                && i + 7 <= code.len()
                && code[i + 1] == 0xc7
                && (0xc0..=0xc7).contains(&code[i + 2])
            {
                let target = read_le_i32(code, i + 3) as i64 as u64;
                if let Some(a) = anchors.get(&target) {
                    return Some(a.clone());
                }
            }
        }
    } else if img.arch == Arch::Aarch64 {
        let mut last_adrp: [u64; 32] = [0; 32];
        for i in (0..code.len().saturating_sub(3)).step_by(4) {
            let insn = read_le_u32(code, i);
            let pc = start_va + i as u64;
            if (insn & 0x9f00_0000) == 0x9000_0000 {
                let rd = (insn & 0x1f) as usize;
                let immlo = ((insn >> 29) & 0x3) as i64;
                let immhi = (((insn >> 5) & 0x7ffff) as i64) << 2;
                let mut imm = immhi | immlo;
                if (imm & (1 << 20)) != 0 {
                    imm -= 1 << 21;
                }
                last_adrp[rd] = (pc & !0xfff).wrapping_add((imm << 12) as u64);
            } else if (insn & 0xff80_0000) == 0x9100_0000 {
                let rn = ((insn >> 5) & 0x1f) as usize;
                let imm12 = ((insn >> 10) & 0xfff) as u64;
                let shift = if ((insn >> 22) & 1) != 0 { 12 } else { 0 };
                let base = last_adrp[rn];
                if base != 0 {
                    let target = base.wrapping_add(imm12 << shift);
                    if let Some(a) = anchors.get(&target) {
                        return Some(a.clone());
                    }
                }
            } else if (insn & 0xffc0_0000) == 0xf940_0000 {
                let rn = ((insn >> 5) & 0x1f) as usize;
                let imm12 = ((insn >> 10) & 0xfff) as u64;
                let base = last_adrp[rn];
                if base != 0 {
                    let target = base.wrapping_add(imm12 << 3);
                    if let Some(a) = anchors.get(&target) {
                        return Some(a.clone());
                    }
                }
            }
        }
    }
    None
}
