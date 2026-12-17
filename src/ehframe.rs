use crate::image::{BinaryImage, read_cstr, read_le_i32, read_le_i64, read_le_u16, read_le_u32, read_le_u64};
use crate::{Arch, FunctionEntry, FunctionIndex, IndexKind};
use anyhow::{Result, bail};
use std::collections::HashMap;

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

    // Build Rust panic Location map: Location VA -> "path/to/file.rs:line"
    let rust_locations = scan_rust_panic_locations(img);

    let mut text_start = u64::MAX;
    let mut text_end = 0u64;
    let mut files_seen = std::collections::HashSet::new();
    let mut functions = Vec::with_capacity(dedup.len());

    for (start_va, end_va) in dedup {
        text_start = text_start.min(start_va);
        text_end = text_end.max(end_va);

        let mut source = String::new();
        if !rust_locations.is_empty() {
            if let Some(loc) = find_referenced_rust_location(img, start_va, end_va, &rust_locations)
            {
                if let Some((f, _)) = loc.split_once(':') {
                    files_seen.insert(f.to_string());
                }
                source = loc;
            }
        }

        let name = if let Some(sym) = img.symbols.get(&start_va) {
            sym.clone()
        } else if !source.is_empty() {
            let stem = source
                .split(':')
                .next()
                .unwrap_or("")
                .rsplit('/')
                .next()
                .unwrap_or("fn")
                .trim_end_matches(".rs");
            let clean: String = stem
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect();
            format!("fn_0x{start_va:x}__{clean}")
        } else {
            format!("fn_0x{start_va:x}")
        };

        functions.push(FunctionEntry {
            start_va,
            end_va,
            name,
            source,
        });
    }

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
        text_start: if text_start == u64::MAX { 0 } else { text_start },
        text_end,
        file_count: files_seen.len(),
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

/// Scan read-only / relro sections for Rust `core::panic::Location` descriptors:
/// `{ file_ptr: u64, file_len: u64, line: u32, col: u32 }` (24 bytes, 8-byte aligned).
fn scan_rust_panic_locations(img: &BinaryImage) -> HashMap<u64, String> {
    let mut locs = HashMap::new();
    for seg in &img.segments {
        if seg.executable {
            continue;
        }
        // Bound scan per segment to keep startup sub-50ms even on 500 MB binaries
        let scan_len = seg.filesz.min(32 * 1024 * 1024);
        let Some(bytes) = img.slice_at_va(seg.vaddr, scan_len) else {
            continue;
        };
        let mut off = 0usize;
        while off + 24 <= bytes.len() {
            let flen = read_le_u64(bytes, off + 8);
            if (4..=320).contains(&flen) {
                let line = read_le_u32(bytes, off + 16);
                let col = read_le_u32(bytes, off + 20);
                if (1..=200_000).contains(&line) && (1..=5_000).contains(&col) {
                    let loc_va = seg.vaddr + off as u64;
                    if let Some(fptr) = img.read_u64_relocated(loc_va) {
                        if let Some(fbytes) = img.slice_at_va(fptr, flen as usize) {
                            if fbytes.ends_with(b".rs")
                                && fbytes.iter().all(|&c| (0x20..=0x7e).contains(&c))
                            {
                                let path_str = String::from_utf8_lossy(fbytes);
                                locs.insert(loc_va, format!("{path_str}:{line}"));
                            }
                        }
                    }
                }
            }
            off += 8;
        }
    }
    locs
}

fn find_referenced_rust_location(
    img: &BinaryImage,
    start_va: u64,
    end_va: u64,
    locs: &HashMap<u64, String>,
) -> Option<String> {
    let len = (end_va.saturating_sub(start_va) as usize).min(65536);
    let code = img.slice_at_va(start_va, len)?;
    if img.arch == Arch::X86_64 {
        for i in 0..code.len().saturating_sub(6) {
            let b0 = code[i];
            if (b0 == 0x48 || b0 == 0x4c) && code[i + 1] == 0x8d && (code[i + 2] & 0xc7) == 0x05 {
                let disp = read_le_i32(code, i + 3) as i64;
                let target = (start_va + i as u64 + 7).wrapping_add(disp as u64);
                if let Some(loc) = locs.get(&target) {
                    return Some(loc.clone());
                }
            }
        }
    } else if img.arch == Arch::Aarch64 {
        let mut last_adrp: [u64; 32] = [0; 32];
        for i in (0..code.len().saturating_sub(3)).step_by(4) {
            let insn = read_le_u32(code, i);
            let pc = start_va + i as u64;
            if (insn & 0x9f00_0000) == 0x9000_0000 {
                // ADRP
                let rd = (insn & 0x1f) as usize;
                let immlo = ((insn >> 29) & 0x3) as i64;
                let immhi = (((insn >> 5) & 0x7ffff) as i64) << 2;
                let mut imm = immhi | immlo;
                if (imm & (1 << 20)) != 0 {
                    imm -= 1 << 21;
                }
                last_adrp[rd] = (pc & !0xfff).wrapping_add((imm << 12) as u64);
            } else if (insn & 0xff80_0000) == 0x9100_0000 {
                // ADD Xd, Xn, #imm12
                let rn = ((insn >> 5) & 0x1f) as usize;
                let imm12 = ((insn >> 10) & 0xfff) as u64;
                let shift = if ((insn >> 22) & 1) != 0 { 12 } else { 0 };
                let base = last_adrp[rn];
                if base != 0 {
                    let target = base.wrapping_add(imm12 << shift);
                    if let Some(loc) = locs.get(&target) {
                        return Some(loc.clone());
                    }
                }
            }
        }
    }
    None
}
