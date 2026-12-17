use crate::image::{BinaryImage, read_le_i32, read_le_u32};
use crate::{Arch, DiffEntry, DiffReport, FunctionEntry, FunctionIndex};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub fn diff_binaries(
    old_img: &BinaryImage,
    old_idx: &FunctionIndex,
    new_img: &BinaryImage,
    new_idx: &FunctionIndex,
) -> DiffReport {
    let old_hashes: Vec<[u8; 32]> = old_idx
        .functions
        .par_iter()
        .map(|f| normalized_fingerprint(old_img, old_idx, f))
        .collect();
    let new_hashes: Vec<[u8; 32]> = new_idx
        .functions
        .par_iter()
        .map(|f| normalized_fingerprint(new_img, new_idx, f))
        .collect();

    let mut old_by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, f) in old_idx.functions.iter().enumerate() {
        old_by_name.entry(f.name.as_str()).or_default().push(i);
    }
    let mut new_by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, f) in new_idx.functions.iter().enumerate() {
        new_by_name.entry(f.name.as_str()).or_default().push(i);
    }

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    let mut unchanged_count = 0usize;

    for (&name, old_list) in &old_by_name {
        if let Some(new_list) = new_by_name.get(name) {
            let pairs = old_list.len().min(new_list.len());
            for k in 0..pairs {
                let oi = old_list[k];
                let ni = new_list[k];
                let ofn = &old_idx.functions[oi];
                let nfn = &new_idx.functions[ni];
                if old_hashes[oi] == new_hashes[ni] {
                    unchanged_count += 1;
                } else {
                    modified.push(DiffEntry {
                        name: name.to_string(),
                        old_va: Some(ofn.start_va),
                        new_va: Some(nfn.start_va),
                        old_size: Some(ofn.size()),
                        new_size: Some(nfn.size()),
                    });
                }
            }
            for &oi in &old_list[pairs..] {
                let ofn = &old_idx.functions[oi];
                removed.push(DiffEntry {
                    name: name.to_string(),
                    old_va: Some(ofn.start_va),
                    new_va: None,
                    old_size: Some(ofn.size()),
                    new_size: None,
                });
            }
            for &ni in &new_list[pairs..] {
                let nfn = &new_idx.functions[ni];
                added.push(DiffEntry {
                    name: name.to_string(),
                    old_va: None,
                    new_va: Some(nfn.start_va),
                    old_size: None,
                    new_size: Some(nfn.size()),
                });
            }
        } else {
            for &oi in old_list {
                let ofn = &old_idx.functions[oi];
                removed.push(DiffEntry {
                    name: name.to_string(),
                    old_va: Some(ofn.start_va),
                    new_va: None,
                    old_size: Some(ofn.size()),
                    new_size: None,
                });
            }
        }
    }

    for (&name, new_list) in &new_by_name {
        if !old_by_name.contains_key(name) {
            for &ni in new_list {
                let nfn = &new_idx.functions[ni];
                added.push(DiffEntry {
                    name: name.to_string(),
                    old_va: None,
                    new_va: Some(nfn.start_va),
                    old_size: None,
                    new_size: Some(nfn.size()),
                });
            }
        }
    }

    DiffReport {
        added,
        removed,
        modified,
        unchanged_count,
    }
}

fn fnv1a_u32(s: &str) -> u32 {
    let mut h = 0x811c_9dc5u32;
    for &b in s.as_bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn lookup_containing<'a>(idx: &'a FunctionIndex, va: u64) -> Option<&'a FunctionEntry> {
    match idx.functions.binary_search_by_key(&va, |f| f.start_va) {
        Ok(i) => Some(&idx.functions[i]),
        Err(0) => None,
        Err(pos) => {
            let prev = &idx.functions[pos - 1];
            (va >= prev.start_va && va < prev.end_va).then_some(prev)
        }
    }
}

fn is_pure_rodata(img: &BinaryImage, va: u64) -> bool {
    if !img.sections.is_empty() {
        return img
            .sections
            .iter()
            .any(|s| !s.executable && !s.writable && va >= s.vaddr && va < s.vaddr + (s.size as u64));
    }
    img.segments
        .iter()
        .any(|s| !s.writable && va >= s.vaddr && va < s.vaddr + (s.filesz as u64))
}

pub fn normalized_fingerprint(img: &BinaryImage, idx: &FunctionIndex, f: &FunctionEntry) -> [u8; 32] {
    let Some(raw_code) = img.slice_at_va(f.start_va, f.size() as usize) else {
        return [0u8; 32];
    };

    let mut buf = raw_code.to_vec();
    if img.arch == Arch::X86_64 {
        // Strip trailing 0xCC (INT3) inter-function alignment padding
        while buf.last() == Some(&0xcc) {
            buf.pop();
        }
        let n = buf.len();
        let mut i = 0usize;
        let mut rodata_side_hash = Sha256::new();

        while i + 5 <= n {
            let op = buf[i];
            if op == 0xe8 || op == 0xe9 {
                let disp = read_le_i32(&buf, i + 1) as i64;
                let dest = (f.start_va + i as u64 + 5).wrapping_add(disp as u64);
                if dest < f.start_va || dest >= f.end_va {
                    let sym_tag = lookup_containing(idx, dest)
                        .map(| target| fnv1a_u32(&target.name))
                        .unwrap_or(0);
                    buf[i + 1..i + 5].copy_from_slice(&sym_tag.to_le_bytes());
                    i += 5;
                    continue;
                }
            }

            // Optional REX prefix (0x40..=0x4f) followed by RIP-relative ModR/M (mod=00, rm=101)
            let has_rex = (0x40..=0x4f).contains(&op);
            let op_pos = if has_rex { i + 1 } else { i };
            if op_pos + 6 <= n {
                let opc = buf[op_pos];
                let modrm = buf[op_pos + 1];
                let is_rip_modrm = (modrm & 0xc7) == 0x05
                    && matches!(
                        opc,
                        0x8b | 0x89 | 0x8d | 0x8a | 0x88 | 0x3b | 0x39 | 0x03 | 0x2b | 0x33
                            | 0xff | 0xc6 | 0xc7 | 0x0f
                    );
                if is_rip_modrm && opc != 0x0f {
                    let imm_extra = match opc {
                        0xc6 => 1usize,
                        0xc7 => 4usize,
                        _ => 0usize,
                    };
                    if op_pos + 6 + imm_extra <= n {
                        let disp = read_le_i32(&buf, op_pos + 2) as i64;
                        let next_ip = f.start_va + (op_pos + 6 + imm_extra) as u64;
                        let dest = next_ip.wrapping_add(disp as u64);
                        if dest < f.start_va || dest >= f.end_va {
                            let tag = if let Some(target) = lookup_containing(idx, dest) {
                                fnv1a_u32(&target.name)
                            } else {
                                if opc == 0x8d && is_pure_rodata(img, dest) {
                                    if let Some(sample) = img.slice_at_va(dest, 8) {
                                        rodata_side_hash.update(sample);
                                    }
                                }
                                0
                            };
                            buf[op_pos + 2..op_pos + 6].copy_from_slice(&tag.to_le_bytes());
                            i = op_pos + 6 + imm_extra;
                            continue;
                        }
                    }
                }
            }
            i += 1;
        }

        let mut h = Sha256::new();
        h.update(&buf);
        h.update(rodata_side_hash.finalize());
        return h.finalize().into();
    } else if img.arch == Arch::Aarch64 {
        for i in (0..buf.len().saturating_sub(3)).step_by(4) {
            let insn = read_le_u32(&buf, i);
            let site = f.start_va + i as u64;
            let top6 = insn >> 26;
            if top6 == 0b100101 || top6 == 0b000101 {
                let mut imm26 = (insn & 0x03ff_ffff) as i64;
                if (imm26 & (1 << 25)) != 0 {
                    imm26 -= 1 << 26;
                }
                let dest = site.wrapping_add((imm26 << 2) as u64);
                if dest < f.start_va || dest >= f.end_va {
                    let sym_tag = lookup_containing(idx, dest)
                        .map(|t| fnv1a_u32(&t.name) & 0x03ff_ffff)
                        .unwrap_or(0);
                    let masked = (insn & 0xfc00_0000) | sym_tag;
                    buf[i..i + 4].copy_from_slice(&masked.to_le_bytes());
                }
            } else if (insn & 0x9f00_0000) == 0x9000_0000 {
                // ADRP: zero out immlo + immhi page delta
                let masked = insn & 0x9f00_001f;
                buf[i..i + 4].copy_from_slice(&masked.to_le_bytes());
            } else if (insn & 0xff80_0000) == 0x9100_0000 {
                // ADD immediate (often paired with ADRP): mask imm12 when Rd == Rn
                let rd = insn & 0x1f;
                let rn = (insn >> 5) & 0x1f;
                if rd == rn {
                    let masked = insn & 0xffc0_03ff;
                    buf[i..i + 4].copy_from_slice(&masked.to_le_bytes());
                }
            }
        }
    }

    let mut h = Sha256::new();
    h.update(&buf);
    h.finalize().into()
}
