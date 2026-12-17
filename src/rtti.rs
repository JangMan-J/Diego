use crate::image::{BinaryImage, read_le_i32, read_le_u16, read_le_u32, read_le_u64};
use crate::pclntab::decode_uvarint;
use crate::{
    Arch, FunctionEntry, FunctionIndex, GoItabInfo, GoMethod, GoStringLiteral, GoStructField,
    GoTypeInfo, IndexKind, RttiCatalog,
};
use anyhow::{Result, bail};
use std::collections::{HashMap, HashSet};

const TFLAG_UNCOMMON: u8 = 1 << 0;
const TFLAG_EXTRA_STAR: u8 = 1 << 1;

enum RttiRegion {
    Go127Stream {
        types_base: u64,
        etypes: u64,
        typedesclen: u64,
        itab_start: u64,
        itab_end: u64,
        map_size: u64,
    },
    LegacyTypelinks {
        types_base: u64,
        etypes: u64,
        typelinks_ptr: u64,
        typelinks_len: usize,
        itablinks_ptr: u64,
        itablinks_len: usize,
    },
}

pub fn extract_rtti(img: &BinaryImage, idx: &FunctionIndex) -> Result<RttiCatalog> {
    if idx.kind != IndexKind::GoPclntab {
        bail!("Go RTTI extraction requires a Go pclntab binary");
    }
    let md_va = idx
        .moduledata_va
        .ok_or_else(|| anyhow::anyhow!("runtime.firstmoduledata was not found in binary"))?;

    let region = detect_rtti_region(img, md_va)?;
    let (layout_name, types_base, etypes_bound, seed_type_vas, itab_vas) = match region {
        RttiRegion::Go127Stream {
            types_base,
            etypes,
            typedesclen,
            itab_start,
            itab_end,
            map_size,
        } => {
            let t_vas = collect_stream_type_vas(img, types_base, typedesclen, map_size)?;
            let i_vas = collect_stream_itab_vas(img, itab_start, itab_end);
            (
                format!("go1.27+_stream(map={map_size})"),
                types_base,
                etypes,
                t_vas,
                i_vas,
            )
        }
        RttiRegion::LegacyTypelinks {
            types_base,
            etypes,
            typelinks_ptr,
            typelinks_len,
            itablinks_ptr,
            itablinks_len,
        } => {
            let mut t_vas = Vec::with_capacity(typelinks_len);
            if let Some(tl_bytes) = img.slice_at_va(typelinks_ptr, typelinks_len * 4) {
                for i in 0..typelinks_len {
                    let off = read_le_i32(tl_bytes, i * 4) as i64;
                    let va = (types_base as i64).wrapping_add(off) as u64;
                    if va >= types_base && va < etypes {
                        t_vas.push(va);
                    }
                }
            }
            let mut i_vas = Vec::with_capacity(itablinks_len);
            for i in 0..itablinks_len {
                if let Some(iva) = img.read_u64_relocated(itablinks_ptr + (i as u64) * 8) {
                    if iva != 0 && img.va_to_offset(iva).is_some() {
                        i_vas.push(iva);
                    }
                }
            }
            (
                "go1.18-1.26_typelinks".to_string(),
                types_base,
                etypes,
                t_vas,
                i_vas,
            )
        }
    };

    let type_vas = expand_reachable_type_vas(img, types_base, etypes_bound, &seed_type_vas, &itab_vas);

    let mut name_cache: HashMap<u64, String> = HashMap::with_capacity(type_vas.len());
    for &tva in &type_vas {
        if let Some(n) = read_type_name(img, types_base, tva) {
            name_cache.insert(tva, n);
        }
    }

    let is_legacy_field_offset = idx
        .go_version
        .as_deref()
        .map(|v| v.starts_with("go1.18"))
        .unwrap_or(false);

    let mut types = Vec::with_capacity(type_vas.len());
    for &tva in &type_vas {
        if let Some(info) = decode_type_info(
            img,
            types_base,
            idx.text_start,
            tva,
            is_legacy_field_offset,
            &mut name_cache,
        ) {
            types.push(info);
        }
    }

    let mut itabs = Vec::with_capacity(itab_vas.len());
    for iva in itab_vas {
        if let Some(it) = decode_itab_info(img, types_base, iva, &mut name_cache) {
            itabs.push(it);
        }
    }

    Ok(RttiCatalog {
        layout: layout_name,
        types,
        itabs,
    })
}

fn detect_rtti_region(img: &BinaryImage, md_va: u64) -> Result<RttiRegion> {
    let rel_words: Vec<u64> = (0..64)
        .map(|i| img.read_u64_relocated(md_va + i * 8).unwrap_or(0))
        .collect();
    let raw_words: Vec<u64> = (0..64)
        .map(|i| img.read_u64_raw(md_va + i * 8).unwrap_or(0))
        .collect();

    // 1. Check Go 1.27+ contiguous layout: (types, typedesclen, etypes, itaboffset, itabsize)
    for i in 24..54 {
        let types = rel_words[i];
        let typedesclen = raw_words[i + 1];
        let etypes = rel_words[i + 2];
        let itaboffset = raw_words[i + 3];
        let itabsize = raw_words[i + 4];

        if types > 0
            && (48..=512 * 1024 * 1024).contains(&typedesclen)
            && etypes >= types.saturating_add(typedesclen)
            && etypes <= types.saturating_add(1024 * 1024 * 1024)
            && itaboffset >= typedesclen
            && types.saturating_add(itaboffset).saturating_add(itabsize) <= etypes
            && img.va_to_offset(types).is_some()
        {
            for map_size in [136u64, 128, 112, 88] {
                if verify_stream_walk(img, types, typedesclen, map_size) {
                    let itab_start = types + itaboffset;
                    return Ok(RttiRegion::Go127Stream {
                        types_base: types,
                        etypes,
                        typedesclen,
                        itab_start,
                        itab_end: itab_start + itabsize,
                        map_size,
                    });
                }
            }
        }
    }

    // 2. Check Go <=1.26 layout: (types, etypes) + later typelinks []int32 + itablinks []*itab
    for i in 20..48 {
        let types = rel_words[i];
        let etypes = rel_words[i + 1];
        if types == 0
            || etypes <= types
            || (etypes - types) > 512 * 1024 * 1024
            || img.va_to_offset(types).is_none()
        {
            continue;
        }
        // Look ahead 3..12 words for typelinks []int32 followed by itablinks []*itab
        for j in (i + 3)..(i + 13).min(58) {
            let tl_ptr = rel_words[j];
            let tl_len = raw_words[j + 1];
            let tl_cap = raw_words[j + 2];
            let il_ptr = rel_words[j + 3];
            let il_len = raw_words[j + 4];
            let il_cap = raw_words[j + 5];

            if tl_ptr == 0
                || tl_len == 0
                || tl_len > tl_cap
                || tl_len > 2_000_000
                || il_len > il_cap
                || il_len > 1_000_000
            {
                continue;
            }
            let Some(tl_bytes) = img.slice_at_va(tl_ptr, (tl_len as usize).min(8) * 4) else {
                continue;
            };
            let check_n = (tl_len as usize).min(8);
            let mut valid = 0usize;
            for k in 0..check_n {
                let off = read_le_i32(tl_bytes, k * 4) as i64;
                let tva = (types as i64).wrapping_add(off) as u64;
                if tva >= types && tva + 48 <= etypes {
                    if let Some(tb) = img.slice_at_va(tva, 24) {
                        let kind = tb[23] & 0x1f;
                        if (1..=26).contains(&kind) {
                            valid += 1;
                        }
                    }
                }
            }
            if valid == check_n {
                return Ok(RttiRegion::LegacyTypelinks {
                    types_base: types,
                    etypes,
                    typelinks_ptr: tl_ptr,
                    typelinks_len: tl_len as usize,
                    itablinks_ptr: il_ptr,
                    itablinks_len: il_len as usize,
                });
            }
        }
    }

    bail!("unable to locate valid Go RTTI table in moduledata at 0x{md_va:x}")
}

fn descriptor_size(img: &BinaryImage, td: u64, map_size: u64) -> Option<u64> {
    let hdr = img.slice_at_va(td, 48)?;
    let tflag = hdr[20];
    let kind = hdr[23] & 0x1f;
    let (base, add): (u64, u64) = match kind {
        1..=16 | 24 | 26 => (48, 0),
        17 => (72, 0), // ArrayType
        18 => (64, 0), // ChanType
        19 => {
            let ext = img.slice_at_va(td + 48, 4)?;
            let inc = read_le_u16(ext, 0) as u64;
            let outc = (read_le_u16(ext, 2) & 0x7fff) as u64;
            (56, (inc + outc) * 8)
        }
        20 => {
            let mlen = img.read_u64_raw(td + 64)?;
            if mlen > 65535 {
                return None;
            }
            (80, mlen * 8)
        }
        21 => (map_size, 0),
        22 | 23 => (56, 0),
        25 => {
            let flen = img.read_u64_raw(td + 64)?;
            if flen > 65535 {
                return None;
            }
            (80, flen * 24)
        }
        _ => return None,
    };

    let mut total = base;
    if (tflag & TFLAG_UNCOMMON) != 0 {
        let ut = img.slice_at_va(td + base, 16)?;
        let mcount = read_le_u16(ut, 4) as u64;
        total += 16 + mcount * 16;
    }
    total += add;
    Some(total)
}

fn verify_stream_walk(img: &BinaryImage, types_base: u64, typedesclen: u64, map_size: u64) -> bool {
    let mut td = types_base + 8;
    let end = types_base + typedesclen;
    while td < end {
        td = (td + 7) & !7;
        let Some(sz) = descriptor_size(img, td, map_size) else {
            return false;
        };
        if sz == 0 {
            return false;
        }
        td += sz;
    }
    td == end
}

fn collect_stream_type_vas(
    img: &BinaryImage,
    types_base: u64,
    typedesclen: u64,
    map_size: u64,
) -> Result<Vec<u64>> {
    let mut out = Vec::new();
    let mut td = types_base + 8;
    let end = types_base + typedesclen;
    while td < end {
        td = (td + 7) & !7;
        let sz = descriptor_size(img, td, map_size)
            .ok_or_else(|| anyhow::anyhow!("corrupt type descriptor at 0x{td:x}"))?;
        out.push(td);
        td += sz;
    }
    Ok(out)
}

fn collect_stream_itab_vas(img: &BinaryImage, mut p: u64, end: u64) -> Vec<u64> {
    let mut out = Vec::new();
    while p + 32 <= end {
        let Some(inter_va) = img.read_u64_relocated(p) else { break };
        let fun0 = img.read_u64_relocated(p + 24).unwrap_or(0);
        let mlen = img.read_u64_raw(inter_va + 64).unwrap_or(0);
        if mlen > 65535 {
            break;
        }
        out.push(p);
        let step = if fun0 == 0 || mlen <= 1 {
            32
        } else {
            32 + (mlen - 1) * 8
        };
        p += step;
    }
    out
}

fn expand_reachable_type_vas(
    img: &BinaryImage,
    types_base: u64,
    etypes: u64,
    seed_types: &[u64],
    itab_vas: &[u64],
) -> Vec<u64> {
    let mut seen: HashSet<u64> = HashSet::with_capacity(seed_types.len() * 2);
    let mut queue: std::collections::VecDeque<u64> = std::collections::VecDeque::new();

    fn enqueue(
        va: u64,
        types_base: u64,
        etypes: u64,
        seen: &mut HashSet<u64>,
        queue: &mut std::collections::VecDeque<u64>,
    ) {
        if va >= types_base && va + 48 <= etypes && seen.insert(va) {
            queue.push_back(va);
        }
    }

    for &tva in seed_types {
        enqueue(tva, types_base, etypes, &mut seen, &mut queue);
    }
    for &iva in itab_vas {
        if let Some(inter) = img.read_u64_relocated(iva) {
            enqueue(inter, types_base, etypes, &mut seen, &mut queue);
        }
        if let Some(conc) = img.read_u64_relocated(iva + 8) {
            enqueue(conc, types_base, etypes, &mut seen, &mut queue);
        }
    }

    while let Some(tva) = queue.pop_front() {
        let Some(hdr) = img.slice_at_va(tva, 48) else { continue };
        let kind = hdr[23] & 0x1f;
        let ptr_to_this = read_le_i32(hdr, 44);
        if ptr_to_this > 0 {
            enqueue(
                types_base.wrapping_add(ptr_to_this as u64),
                types_base,
                etypes,
                &mut seen,
                &mut queue,
            );
        }
        match kind {
            17 | 21 => {
                if let Some(p1) = img.read_u64_relocated(tva + 48) {
                    enqueue(p1, types_base, etypes, &mut seen, &mut queue);
                }
                if let Some(p2) = img.read_u64_relocated(tva + 56) {
                    enqueue(p2, types_base, etypes, &mut seen, &mut queue);
                }
            }
            18 | 22 | 23 => {
                if let Some(ep) = img.read_u64_relocated(tva + 48) {
                    enqueue(ep, types_base, etypes, &mut seen, &mut queue);
                }
            }
            25 => {
                let f_ptr = img.read_u64_relocated(tva + 56).unwrap_or(0);
                let f_len = img.read_u64_raw(tva + 64).unwrap_or(0).min(1024);
                for fi in 0..f_len {
                    if let Some(ft) = img.read_u64_relocated(f_ptr + fi * 24 + 8) {
                        enqueue(ft, types_base, etypes, &mut seen, &mut queue);
                    }
                }
            }
            _ => {}
        }
    }

    let mut all: Vec<u64> = seen.into_iter().collect();
    all.sort_unstable();
    all
}

fn kind_name(k: u8) -> &'static str {
    match k {
        1 => "bool",
        2 => "int",
        3 => "int8",
        4 => "int16",
        5 => "int32",
        6 => "int64",
        7 => "uint",
        8 => "uint8",
        9 => "uint16",
        10 => "uint32",
        11 => "uint64",
        12 => "uintptr",
        13 => "float32",
        14 => "float64",
        15 => "complex64",
        16 => "complex128",
        17 => "array",
        18 => "chan",
        19 => "func",
        20 => "interface",
        21 => "map",
        22 => "ptr",
        23 => "slice",
        24 => "string",
        25 => "struct",
        26 => "unsafe.Pointer",
        _ => "invalid",
    }
}

fn base_size_for_kind(k: u8, map_size: u64) -> u64 {
    match k {
        17 => 72,
        18 => 64,
        19 => 56,
        20 => 80,
        21 => map_size,
        22 | 23 => 56,
        25 => 80,
        _ => 48,
    }
}

/// Decode `abi.Name` at `name_va`: returns `(name, tag, is_embedded)`.
fn decode_abi_name_at(img: &BinaryImage, name_va: u64) -> Option<(String, String, bool)> {
    if name_va == 0 {
        return None;
    }
    let buf = img.slice_from_va(name_va)?;
    if buf.len() < 2 {
        return None;
    }
    let bits = buf[0];
    let has_tag = (bits & (1 << 1)) != 0;
    let is_embedded = (bits & (1 << 3)) != 0;
    let (nlen, pos) = decode_uvarint(buf, 1)?;
    let nlen = nlen as usize;
    if nlen > 16384 || pos + nlen > buf.len() {
        return None;
    }
    let name = String::from_utf8_lossy(&buf[pos..pos + nlen]).into_owned();
    let mut tag = String::new();
    if has_tag && pos + nlen < buf.len() {
        if let Some((tlen, tpos)) = decode_uvarint(buf, pos + nlen) {
            let tlen = tlen as usize;
            if tlen <= 16384 && tpos + tlen <= buf.len() {
                tag = String::from_utf8_lossy(&buf[tpos..tpos + tlen]).into_owned();
            }
        }
    }
    Some((name, tag, is_embedded))
}

fn resolve_name_off(img: &BinaryImage, types_base: u64, name_off: i32) -> Option<String> {
    if name_off <= 0 {
        return None;
    }
    let va = (types_base as i64).wrapping_add(name_off as i64) as u64;
    decode_abi_name_at(img, va).map(|(n, _, _)| n)
}

fn read_type_name(img: &BinaryImage, types_base: u64, tva: u64) -> Option<String> {
    let hdr = img.slice_at_va(tva, 48)?;
    let tflag = hdr[20];
    let kind = hdr[23] & 0x1f;
    if !(1..=26).contains(&kind) {
        return None;
    }
    let str_off = read_le_i32(hdr, 40);
    let mut name = resolve_name_off(img, types_base, str_off).unwrap_or_else(|| kind_name(kind).to_string());
    if (tflag & TFLAG_EXTRA_STAR) != 0 && name.starts_with('*') {
        name.remove(0);
    }
    Some(name)
}

fn lookup_or_read_type_name(
    img: &BinaryImage,
    types_base: u64,
    tva: u64,
    cache: &mut HashMap<u64, String>,
) -> String {
    if let Some(n) = cache.get(&tva) {
        return n.clone();
    }
    if let Some(n) = read_type_name(img, types_base, tva) {
        cache.insert(tva, n.clone());
        return n;
    }
    format!("type_0x{tva:x}")
}

fn decode_type_info(
    img: &BinaryImage,
    types_base: u64,
    text_start: u64,
    tva: u64,
    legacy_field_offset: bool,
    cache: &mut HashMap<u64, String>,
) -> Option<GoTypeInfo> {
    let hdr = img.slice_at_va(tva, 48)?;
    let size = read_le_u64(hdr, 0);
    let tflag = hdr[20];
    let kind_id = hdr[23] & 0x1f;
    if !(1..=26).contains(&kind_id) {
        return None;
    }
    let name = lookup_or_read_type_name(img, types_base, tva, cache);
    let mut pkg_path = String::new();
    let mut fields = Vec::new();
    let mut methods = Vec::new();
    let mut elem_type = None;

    match kind_id {
        25 => {
            // StructType
            if let Some(p_va) = img.read_u64_relocated(tva + 48) {
                if let Some((p, _, _)) = decode_abi_name_at(img, p_va) {
                    pkg_path = p;
                }
            }
            let f_ptr = img.read_u64_relocated(tva + 56).unwrap_or(0);
            let f_len = img.read_u64_raw(tva + 64).unwrap_or(0).min(4096);
            for fi in 0..f_len {
                let fva = f_ptr + fi * 24;
                let n_ptr = img.read_u64_relocated(fva).unwrap_or(0);
                let ft_ptr = img.read_u64_relocated(fva + 8).unwrap_or(0);
                let raw_off = img.read_u64_raw(fva + 16).unwrap_or(0);
                let (fname, ftag, emb_bit) =
                    decode_abi_name_at(img, n_ptr).unwrap_or_else(|| (format!("field_{fi}"), String::new(), false));
                let (offset, embedded) = if legacy_field_offset {
                    (raw_off >> 1, (raw_off & 1) != 0 || emb_bit)
                } else {
                    (raw_off, emb_bit)
                };
                let ftype = if ft_ptr != 0 {
                    lookup_or_read_type_name(img, types_base, ft_ptr, cache)
                } else {
                    "uintptr".to_string()
                };
                fields.push(GoStructField {
                    name: fname,
                    type_name: ftype,
                    offset,
                    embedded,
                    tag: ftag,
                });
            }
        }
        20 => {
            // InterfaceType
            if let Some(p_va) = img.read_u64_relocated(tva + 48) {
                if let Some((p, _, _)) = decode_abi_name_at(img, p_va) {
                    pkg_path = p;
                }
            }
            let m_ptr = img.read_u64_relocated(tva + 56).unwrap_or(0);
            let m_len = img.read_u64_raw(tva + 64).unwrap_or(0).min(2048);
            if let Some(mbytes) = img.slice_at_va(m_ptr, (m_len as usize) * 8) {
                for mi in 0..(m_len as usize) {
                    let noff = read_le_i32(mbytes, mi * 8);
                    let ityp_off = read_le_i32(mbytes, mi * 8 + 4);
                    let mname = resolve_name_off(img, types_base, noff)
                        .unwrap_or_else(|| format!("method_{mi}"));
                    let c_prototype = decode_method_c_prototype(img, types_base, ityp_off);
                    methods.push(GoMethod {
                        name: mname,
                        ifn_va: None,
                        tfn_va: None,
                        c_prototype,
                    });
                }
            }
        }
        17 | 18 | 22 | 23 => {
            if let Some(ep) = img.read_u64_relocated(tva + 48) {
                if ep != 0 {
                    elem_type = Some(lookup_or_read_type_name(img, types_base, ep, cache));
                }
            }
        }
        _ => {}
    }

    if (tflag & TFLAG_UNCOMMON) != 0 && kind_id != 21 {
        let ut_va = tva + base_size_for_kind(kind_id, 136);
        if let Some(ut) = img.slice_at_va(ut_va, 16) {
            let pkg_off = read_le_i32(ut, 0);
            let mcount = read_le_u16(ut, 4) as usize;
            let moff = read_le_u32(ut, 8) as u64;
            if pkg_path.is_empty() {
                if let Some(p) = resolve_name_off(img, types_base, pkg_off) {
                    pkg_path = p;
                }
            }
            if mcount > 0 && mcount <= 4096 {
                let m_arr_va = ut_va + moff;
                if let Some(mb) = img.slice_at_va(m_arr_va, mcount * 16) {
                    for mi in 0..mcount {
                        let base = mi * 16;
                        let noff = read_le_i32(mb, base);
                        let mtyp_off = read_le_i32(mb, base + 4);
                        let ifn = read_le_i32(mb, base + 8);
                        let tfn = read_le_i32(mb, base + 12);
                        let mname = resolve_name_off(img, types_base, noff)
                            .unwrap_or_else(|| format!("method_{mi}"));
                        let c_prototype = decode_method_c_prototype(img, types_base, mtyp_off);
                        methods.push(GoMethod {
                            name: mname,
                            ifn_va: (ifn > 0).then(|| text_start + ifn as u64),
                            tfn_va: (tfn > 0).then(|| text_start + tfn as u64),
                            c_prototype,
                        });
                    }
                }
            }
        }
    }

    Some(GoTypeInfo {
        va: tva,
        name,
        kind: kind_name(kind_id).to_string(),
        size,
        pkg_path,
        fields,
        methods,
        elem_type,
    })
}

fn decode_method_c_prototype(
    img: &BinaryImage,
    types_base: u64,
    mtyp_off: i32,
) -> Option<String> {
    if mtyp_off <= 0 {
        return None;
    }
    let mtyp_va = (types_base as i64).wrapping_add(mtyp_off as i64) as u64;
    let ft_hdr = img.slice_at_va(mtyp_va, 52)?;
    let ft_tflag = ft_hdr[20];
    let ft_kind = ft_hdr[23] & 0x1f;
    if ft_kind != 19 {
        return None;
    }
    let in_count = read_le_u16(ft_hdr, 48) as usize;
    let out_raw = read_le_u16(ft_hdr, 50);
    let out_count = (out_raw & 0x7fff) as usize;
    if in_count > 64 || out_count > 32 {
        return None;
    }
    let args_va = mtyp_va + 56 + if (ft_tflag & TFLAG_UNCOMMON) != 0 { 16 } else { 0 };

    let mut params: Vec<String> = Vec::with_capacity(1 + in_count * 2);
    params.push("void *recv".to_string());

    for i in 0..in_count {
        let ptype_va = img.read_u64_relocated(args_va + (i as u64) * 8)?;
        let phdr = img.slice_at_va(ptype_va, 48)?;
        let psize = read_le_u64(phdr, 0);
        let pkind = phdr[23] & 0x1f;
        match pkind {
            1 | 8 => params.push(format!("unsigned char p{i}")),
            3 => params.push(format!("signed char p{i}")),
            9 => params.push(format!("unsigned short p{i}")),
            4 => params.push(format!("short p{i}")),
            10 => params.push(format!("unsigned int p{i}")),
            5 => params.push(format!("int p{i}")),
            13 => params.push(format!("float p{i}")),
            14 => params.push(format!("double p{i}")),
            15 => {
                params.push(format!("float p{i}_re"));
                params.push(format!("float p{i}_im"));
            }
            16 => {
                params.push(format!("double p{i}_re"));
                params.push(format!("double p{i}_im"));
            }
            2 | 6 => params.push(format!("long long p{i}")),
            7 | 11 | 12 => params.push(format!("unsigned long long p{i}")),
            24 => {
                params.push(format!("char *p{i}_ptr"));
                params.push(format!("unsigned long long p{i}_len"));
            }
            23 => {
                params.push(format!("void *p{i}_data"));
                params.push(format!("unsigned long long p{i}_len"));
                params.push(format!("unsigned long long p{i}_cap"));
            }
            20 => {
                params.push(format!("void *p{i}_tab"));
                params.push(format!("void *p{i}_data"));
            }
            18 | 19 | 21 | 22 | 26 => params.push(format!("void *p{i}")),
            25 => {
                if psize > 0 {
                    let words = psize.div_ceil(8) as usize;
                    if (1..=3).contains(&words) {
                        for w in 0..words {
                            params.push(format!("unsigned long long p{i}_w{w}"));
                        }
                    } else {
                        params.push(format!("void *p{i}"));
                    }
                }
            }
            _ => {
                if psize > 0 {
                    if psize <= 8 {
                        params.push(format!("unsigned long long p{i}"));
                    } else {
                        params.push(format!("void *p{i}"));
                    }
                }
            }
        }
    }

    let ret_c: String = if out_count == 0 {
        "void".to_string()
    } else if out_count == 1 {
        let rtype_va = img.read_u64_relocated(args_va + (in_count as u64) * 8)?;
        let rhdr = img.slice_at_va(rtype_va, 48)?;
        let rsize = read_le_u64(rhdr, 0);
        let rkind = rhdr[23] & 0x1f;
        match rkind {
            1 | 8 => "unsigned char".to_string(),
            3 => "signed char".to_string(),
            9 => "unsigned short".to_string(),
            4 => "short".to_string(),
            10 => "unsigned int".to_string(),
            5 => "int".to_string(),
            13 => "float".to_string(),
            14 => "double".to_string(),
            2 | 6 => "long long".to_string(),
            7 | 11 | 12 => "unsigned long long".to_string(),
            24 => "GoString".to_string(),
            23 => "GoSlice".to_string(),
            20 => "GoIface".to_string(),
            18 | 19 | 21 | 22 | 26 => "void *".to_string(),
            _ => {
                if rsize == 0 {
                    "void".to_string()
                } else {
                    let words = rsize.div_ceil(8) as usize;
                    if words == 1 {
                        "unsigned long long".to_string()
                    } else if (2..=8).contains(&words) {
                        format!("GoRet{words}")
                    } else {
                        "void *".to_string()
                    }
                }
            }
        }
    } else {
        let mut total_words = 0usize;
        for oi in 0..out_count {
            let rtype_va = img.read_u64_relocated(args_va + ((in_count + oi) as u64) * 8)?;
            let rhdr = img.slice_at_va(rtype_va, 48)?;
            let rsize = read_le_u64(rhdr, 0);
            let rkind = rhdr[23] & 0x1f;
            let words = match rkind {
                24 | 20 | 16 => 2,
                23 => 3,
                25 | 17 => {
                    if rsize == 0 {
                        0
                    } else {
                        rsize.div_ceil(8) as usize
                    }
                }
                1..=15 | 18 | 19 | 21 | 22 | 26 => 1,
                _ => usize::from(rsize > 0),
            };
            total_words += words;
        }
        match total_words {
            0 => "void".to_string(),
            1 => "unsigned long long".to_string(),
            2..=8 => format!("GoRet{total_words}"),
            _ => "GoRet8".to_string(),
        }
    };

    Some(format!("{ret_c} __fn({})", params.join(", ")))
}

fn decode_itab_info(
    img: &BinaryImage,
    types_base: u64,
    iva: u64,
    cache: &mut HashMap<u64, String>,
) -> Option<GoItabInfo> {
    let inter_va = img.read_u64_relocated(iva)?;
    let conc_va = img.read_u64_relocated(iva + 8)?;
    if inter_va == 0 || conc_va == 0 {
        return None;
    }
    let interface_name = lookup_or_read_type_name(img, types_base, inter_va, cache);
    let concrete_name = lookup_or_read_type_name(img, types_base, conc_va, cache);
    let mlen = img.read_u64_raw(inter_va + 64).unwrap_or(0).min(1024);
    let mut methods = Vec::new();
    for mi in 0..mlen {
        if let Some(fva) = img.read_u64_relocated(iva + 24 + mi * 8) {
            if fva != 0 {
                methods.push(fva);
            }
        }
    }
    Some(GoItabInfo {
        va: iva,
        interface_name,
        concrete_name,
        methods,
    })
}

/// Extract static non-NUL-terminated `(ptr, len)` string literals either scoped to specific
/// functions (register `LEA + MOV len` loads AND referenced `(ptr, len)` headers) or binary-wide.
pub fn extract_strings(
    img: &BinaryImage,
    _idx: &FunctionIndex,
    scope: Option<&[FunctionEntry]>,
    min_len: usize,
    max_results: usize,
) -> Vec<GoStringLiteral> {
    let min_len = min_len.max(1);
    let max_len = 4096usize;
    let mut out = Vec::new();
    let mut seen: HashSet<(u64, usize)> = HashSet::new();

    if let Some(funcs) = scope {
        for fn_entry in funcs {
            let len = (fn_entry.size() as usize).min(262_144);
            let Some(code) = img.slice_at_va(fn_entry.start_va, len) else {
                continue;
            };
            extract_strings_from_code(
                img,
                fn_entry.start_va,
                code,
                min_len,
                max_len,
                max_results,
                &mut seen,
                &mut out,
            );
            if max_results > 0 && out.len() >= max_results {
                break;
            }
        }
        return out;
    }

    // Whole-binary scan of non-code regions for 8-byte aligned `(ptr, len)` string headers
    for dr in img.data_ranges() {
        if dr.size < 16 {
            continue;
        }
        let Some(bytes) = img.range_bytes(dr) else {
            continue;
        };
        let mut off = 0usize;
        while off + 16 <= bytes.len() {
            let slen = read_le_u64(bytes, off + 8) as usize;
            if slen >= min_len && slen <= max_len {
                let hdr_va = dr.vaddr + off as u64;
                if let Some(sptr) = img.read_u64_relocated(hdr_va) {
                    try_push_string(img, sptr, slen, Some(hdr_va), &mut seen, &mut out);
                    if max_results > 0 && out.len() >= max_results {
                        return out;
                    }
                }
            }
            off += 8;
        }
    }
    out
}

fn x86_next_go_abi_reg(reg: u8) -> Option<u8> {
    // Go x86-64 ABIInternal integer arg sequence: RAX(0), RBX(3), RCX(1), RDI(7), RSI(6), R8(8), R9(9), R10(10), R11(11)
    match reg {
        0 => Some(3),
        3 => Some(1),
        1 => Some(7),
        7 => Some(6),
        6 => Some(8),
        8 => Some(9),
        9 => Some(10),
        10 => Some(11),
        _ => None,
    }
}

fn extract_strings_from_code(
    img: &BinaryImage,
    base_va: u64,
    code: &[u8],
    min_len: usize,
    max_len: usize,
    max_results: usize,
    seen: &mut HashSet<(u64, usize)>,
    out: &mut Vec<GoStringLiteral>,
) {
    if img.arch == Arch::X86_64 {
        let mut leas: Vec<(usize, u8, u64, u64)> = Vec::new(); // (byte_idx, dst_reg, site_va, target_va)
        let mut imms: Vec<(usize, u8, usize)> = Vec::new(); // (byte_idx, dst_reg, len)

        for i in 0..code.len().saturating_sub(4) {
            if (code[i] == 0x48 || code[i] == 0x4c)
                && i + 7 <= code.len()
                && (code[i + 1] == 0x8d || code[i + 1] == 0x8b)
                && (code[i + 2] & 0xc7) == 0x05
            {
                let rex_r = if code[i] == 0x4c { 8u8 } else { 0u8 };
                let dst_reg = rex_r + ((code[i + 2] >> 3) & 0x7);
                let disp = read_le_i32(code, i + 3) as i64;
                let site_va = base_va + i as u64;
                let target_va = (site_va + 7).wrapping_add(disp as u64);
                if !img.is_exec_va(target_va) {
                    let slen = img.read_u64_raw(target_va + 8).unwrap_or(0) as usize;
                    if slen >= min_len && slen <= max_len {
                        if let Some(sptr) = img.read_u64_relocated(target_va) {
                            try_push_string(img, sptr, slen, Some(site_va), seen, out);
                        }
                    }
                    if code[i + 1] == 0x8d {
                        leas.push((i, dst_reg, site_va, target_va));
                    }
                }
            }

            let imm_reg_val: Option<(u8, usize)> =
                if (0xb8..=0xbf).contains(&code[i]) && i + 5 <= code.len() {
                    let prev_rex_b = i > 0 && code[i - 1] == 0x41;
                    if !prev_rex_b {
                        Some((code[i] - 0xb8, read_le_u32(code, i + 1) as usize))
                    } else {
                        None
                    }
                } else if code[i] == 0x41 && i + 6 <= code.len() && (0xb8..=0xbf).contains(&code[i + 1]) {
                    Some((8 + (code[i + 1] - 0xb8), read_le_u32(code, i + 2) as usize))
                } else if (code[i] == 0x48 || code[i] == 0x49)
                    && i + 7 <= code.len()
                    && code[i + 1] == 0xc7
                    && (0xc0..=0xc7).contains(&code[i + 2])
                {
                    let rb = if code[i] == 0x49 { 8 } else { 0 };
                    Some((rb + (code[i + 2] - 0xc0), read_le_u32(code, i + 3) as usize))
                } else {
                    None
                };

            if let Some((reg, imm)) = imm_reg_val {
                if imm >= min_len && imm <= max_len {
                    imms.push((i, reg, imm));
                }
            }
        }

        // Match LEA ptr_reg with MOV len_reg preferring Go ABIInternal or SysV `&str` register pairs
        for &(lea_i, ptr_reg, site_va, target_va) in &leas {
            let expected_len_reg = x86_next_go_abi_reg(ptr_reg);
            let mut cands: Vec<(bool, usize, usize)> = imms
                .iter()
                .filter_map(|&(imm_i, len_reg, imm)| {
                    let dist = lea_i.abs_diff(imm_i);
                    if dist <= 28 && (len_reg != ptr_reg || imm_i < lea_i) {
                        let sysv_pair = matches!(
                            (ptr_reg, len_reg),
                            (7, 6) | (6, 2) | (2, 1) | (1, 8) | (8, 9) | (0, 2)
                        );
                        let abi_pair = expected_len_reg == Some(len_reg) || sysv_pair;
                        Some((!abi_pair, dist, imm))
                    } else {
                        None
                    }
                })
                .collect();
            cands.sort_unstable();
            for (_not_abi, _dist, imm) in cands {
                if try_push_string(img, target_va, imm, Some(site_va), seen, out) {
                    break;
                }
            }
            if max_results > 0 && out.len() >= max_results {
                return;
            }
        }
    } else if img.arch == Arch::Aarch64 {
        let mut adrp_regs: [u64; 32] = [0; 32];
        let mut addrs: Vec<(usize, u8, u64, u64)> = Vec::new();
        let mut imms: Vec<(usize, u8, usize)> = Vec::new();
        for idx in (0..code.len().saturating_sub(3)).step_by(4) {
            let insn = read_le_u32(code, idx);
            let pc = base_va + idx as u64;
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
                let rd = (insn & 0x1f) as usize;
                let rn = ((insn >> 5) & 0x1f) as usize;
                let imm12 = ((insn >> 10) & 0xfff) as u64;
                let shift = if ((insn >> 22) & 1) != 0 { 12 } else { 0 };
                if adrp_regs[rn] != 0 {
                    let target = adrp_regs[rn].wrapping_add(imm12 << shift);
                    adrp_regs[rd] = target;
                    if !img.is_exec_va(target) {
                        addrs.push((idx, rd as u8, pc, target));
                    }
                }
            } else if (insn & 0xffe0_0000) == 0xd280_0000 || (insn & 0xffe0_0000) == 0x5280_0000 {
                let rd = (insn & 0x1f) as u8;
                let imm = (((insn >> 5) & 0xffff) as usize)
                    << ((((insn >> 21) & 0x3) as usize) * 16);
                if imm >= min_len && imm <= max_len {
                    imms.push((idx, rd, imm));
                }
            }
        }
        for &(a_idx, ptr_reg, site_va, target_va) in &addrs {
            let mut cands: Vec<(bool, usize, usize)> = imms
                .iter()
                .filter_map(|&(imm_idx, len_reg, imm)| {
                    let dist = a_idx.abs_diff(imm_idx);
                    if dist <= 28 && len_reg != ptr_reg {
                        let abi_pair = len_reg == ptr_reg + 1;
                        Some((!abi_pair, dist, imm))
                    } else {
                        None
                    }
                })
                .collect();
            cands.sort_unstable();
            for (_not_abi, _dist, imm) in cands {
                if try_push_string(img, target_va, imm, Some(site_va), seen, out) {
                    break;
                }
            }
            if max_results > 0 && out.len() >= max_results {
                return;
            }
        }
    }
}

pub(crate) fn is_valid_printable_string_at(img: &BinaryImage, va: u64, len: usize) -> bool {
    if img.is_exec_va(va) {
        return false;
    }
    let Some(bytes) = img.slice_at_va(va, len) else {
        return false;
    };
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut printable = 0usize;
    let mut total = 0usize;
    for ch in s.chars() {
        total += 1;
        if ch == '\0' {
            return false;
        }
        if !ch.is_control() || matches!(ch, '\n' | '\r' | '\t') {
            printable += 1;
        }
    }
    total > 0 && printable * 100 / total >= 95
}

fn try_push_string(
    img: &BinaryImage,
    va: u64,
    len: usize,
    ref_from_va: Option<u64>,
    seen: &mut HashSet<(u64, usize)>,
    out: &mut Vec<GoStringLiteral>,
) -> bool {
    if seen.contains(&(va, len)) || !is_valid_printable_string_at(img, va, len) {
        return false;
    }
    let Some(bytes) = img.slice_at_va(va, len) else {
        return false;
    };
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    seen.insert((va, len));
    out.push(GoStringLiteral {
        va,
        len,
        value: s.to_string(),
        ref_from_va,
    });
    true
}

/// Render selected Go struct definitions into valid C struct declarations for Ghidra's CParser.
pub fn render_c_structs(types: &[GoTypeInfo]) -> String {
    let mut out = String::from(
        "typedef struct { char *ptr; unsigned long long len; } GoString;\n\
         typedef struct { void *data; unsigned long long len; unsigned long long cap; } GoSlice;\n\
         typedef struct { void *tab; void *data; } GoIface;\n\
         typedef struct { unsigned long long r0; unsigned long long r1; } GoRet2;\n\
         typedef struct { unsigned long long r0; unsigned long long r1; unsigned long long r2; } GoRet3;\n\
         typedef struct { unsigned long long r0; unsigned long long r1; unsigned long long r2; unsigned long long r3; } GoRet4;\n\
         typedef struct { unsigned long long r0; unsigned long long r1; unsigned long long r2; unsigned long long r3; unsigned long long r4; } GoRet5;\n\
         typedef struct { unsigned long long r0; unsigned long long r1; unsigned long long r2; unsigned long long r3; unsigned long long r4; unsigned long long r5; } GoRet6;\n\
         typedef struct { unsigned long long r0; unsigned long long r1; unsigned long long r2; unsigned long long r3; unsigned long long r4; unsigned long long r5; unsigned long long r6; } GoRet7;\n\
         typedef struct { unsigned long long r0; unsigned long long r1; unsigned long long r2; unsigned long long r3; unsigned long long r4; unsigned long long r5; unsigned long long r6; unsigned long long r7; } GoRet8;\n\n",
    );
    let mut emitted: HashSet<String> = HashSet::new();
    for t in types {
        if t.kind != "struct" || t.size == 0 || t.size > 65536 || t.fields.is_empty() {
            continue;
        }
        // Skip anonymous inline `struct { ... }` descriptors
        if t.name.starts_with("struct {") || t.name.contains('[') {
            continue;
        }
        let cname = c_ident(&t.name);
        if cname.is_empty() || !emitted.insert(cname.clone()) {
            continue;
        }
        out.push_str(&format!("struct {cname} {{\n"));
        let mut cursor = 0u64;
        let mut pad_idx = 0usize;
        let mut used_fields: HashSet<String> = HashSet::new();

        for (fi, f) in t.fields.iter().enumerate() {
            if f.offset < cursor {
                continue;
            }
            if f.offset > cursor {
                let gap = f.offset - cursor;
                out.push_str(&format!("    unsigned char _pad_{pad_idx}[{gap}];\n"));
                pad_idx += 1;
                cursor = f.offset;
            }
            let next_off = t
                .fields
                .get(fi + 1)
                .map(|nf| nf.offset)
                .unwrap_or(t.size)
                .max(cursor);
            let avail = next_off - cursor;
            if avail == 0 {
                continue;
            }
            let mut fname = c_ident(&f.name);
            if fname.is_empty() || fname == "_" {
                fname = format!("field_{fi}");
            }
            if !used_fields.insert(fname.clone()) {
                fname = format!("{fname}_{fi}");
                used_fields.insert(fname.clone());
            }
            let (cdecl, csz) = map_go_field_to_c(&f.type_name, avail);
            out.push_str(&format!("    {cdecl} {fname};\n"));
            cursor += csz;
        }
        if cursor < t.size {
            let tail = t.size - cursor;
            out.push_str(&format!("    unsigned char _pad_tail[{tail}];\n"));
        }
        out.push_str("};\n\n");
    }
    out
}

pub(crate) fn c_ident(raw: &str) -> String {
    let mut s = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            s.push(ch);
        } else {
            s.push('_');
        }
    }
    if s.starts_with(|c: char| c.is_ascii_digit()) {
        s.insert(0, '_');
    }
    if matches!(
        s.as_str(),
        "int"
            | "char"
            | "void"
            | "long"
            | "short"
            | "float"
            | "double"
            | "signed"
            | "unsigned"
            | "struct"
            | "union"
            | "enum"
            | "typedef"
            | "extern"
            | "volatile"
            | "inline"
            | "restrict"
            | "auto"
            | "bool"
            | "true"
            | "false"
            | "sizeof"
            | "default"
            | "switch"
            | "case"
            | "return"
            | "register"
            | "const"
            | "static"
            | "goto"
            | "break"
            | "continue"
            | "do"
            | "while"
            | "for"
            | "if"
            | "else"
            | "asm"
            | "__asm"
            | "__cdecl"
            | "__stdcall"
            | "__fastcall"
    ) {
        s.push('_');
    }
    s
}

fn map_go_field_to_c(go_type: &str, avail: u64) -> (String, u64) {
    match go_type {
        "bool" | "uint8" | "byte" if avail >= 1 => ("unsigned char".into(), 1),
        "int8" if avail >= 1 => ("signed char".into(), 1),
        "uint16" if avail >= 2 => ("unsigned short".into(), 2),
        "int16" if avail >= 2 => ("short".into(), 2),
        "uint32" if avail >= 4 => ("unsigned int".into(), 4),
        "int32" | "rune" if avail >= 4 => ("int".into(), 4),
        "float32" if avail >= 4 => ("float".into(), 4),
        "float64" if avail >= 8 => ("double".into(), 8),
        "int" | "int64" if avail >= 8 => ("long long".into(), 8),
        "uint" | "uint64" | "uintptr" if avail >= 8 => ("unsigned long long".into(), 8),
        "string" if avail >= 16 => ("GoString".into(), 16),
        "error" | "any" | "interface {}" if avail >= 16 => ("GoIface".into(), 16),
        t if t.starts_with('*') || t.starts_with("func(") || t.starts_with("map[") || t.starts_with("chan ") || t.starts_with("<-chan ") || t.starts_with("chan<- ") => {
            if avail >= 8 {
                ("void *".into(), 8)
            } else {
                ("unsigned char".into(), 1)
            }
        }
        t if t.starts_with("[]") && avail >= 24 => ("GoSlice".into(), 24),
        _ => {
            if avail == 8 {
                ("unsigned long long".into(), 8)
            } else if avail == 16 {
                ("GoIface".into(), 16)
            } else {
                (format!("unsigned char"), 1)
            }
        }
    }
}
