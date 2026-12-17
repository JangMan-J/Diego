use crate::{Arch, BinaryFormat};
use anyhow::{Context, Result, anyhow, bail};
use memmap2::Mmap;
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs::File;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct MappedSegment {
    pub vaddr: u64,
    pub offset: usize,
    pub filesz: usize,
    pub memsz: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataRange {
    pub vaddr: u64,
    pub offset: usize,
    pub size: usize,
    pub writable: bool,
}

pub struct RelocatedWords<'a> {
    img: &'a BinaryImage,
    base_va: u64,
    bytes: &'a [u8],
    patched: Option<(Vec<u64>, Vec<bool>)>,
}

impl<'a> RelocatedWords<'a> {
    #[inline]
    pub fn len(&self) -> usize {
        self.bytes.len() / 8
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn va(&self, k: usize) -> u64 {
        self.base_va + (k as u64) * 8
    }

    #[inline]
    pub fn word(&self, k: usize) -> u64 {
        match &self.patched {
            Some((words, _)) => words[k],
            None => read_le_u64(self.bytes, 8 * k),
        }
    }

    #[inline]
    pub fn is_ptr(&self, k: usize) -> bool {
        match &self.patched {
            Some((_, rel)) => rel[k],
            None => !self.img.is_pie && self.img.va_to_offset(self.word(k)).is_some(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SectionInfo {
    pub name: String,
    pub vaddr: u64,
    pub offset: usize,
    pub size: usize,
    pub writable: bool,
    pub executable: bool,
}

#[derive(Debug, Clone)]
struct ElfRelaTable {
    offset: usize,
    count: usize,
    rel_prefix_count: usize,
    rel_prefix_sorted: bool,
    rel_type: u32,
}

pub struct BinaryImage {
    pub path: PathBuf,
    pub format: BinaryFormat,
    pub arch: Arch,
    pub is_pie: bool,
    pub min_load_vaddr: u64,
    mmap: Mmap,
    slice_offset: usize,
    slice_len: usize,
    pub segments: Vec<MappedSegment>,
    pub sections: Vec<SectionInfo>,
    sections_by_name: HashMap<String, usize>,
    elf_relas: Vec<ElfRelaTable>,
    pub symbols: HashMap<u64, String>,
    exec_spans: Vec<(u64, u64)>,
    non_exec_spans: Vec<(u64, u64)>,
    rodata_spans: Vec<(u64, u64)>,
    data_ranges_buf: Vec<DataRange>,
}

impl BinaryImage {
    pub fn open(path: &Path, arch_hint: Option<Arch>) -> Result<Self> {
        let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let file = File::open(&abs).with_context(|| format!("open {}", abs.display()))?;
        let mmap = unsafe { Mmap::map(&file) }.with_context(|| format!("mmap {}", abs.display()))?;
        if mmap.len() < 64 {
            bail!("{}: file too small ({} bytes)", abs.display(), mmap.len());
        }

        let (slice_offset, slice_len) = select_container_slice(&mmap, arch_hint)?;
        let bytes = &mmap[slice_offset..slice_offset + slice_len];

        if bytes.starts_with(b"\x7fELF") {
            Self::parse_elf(abs, mmap, slice_offset, slice_len)
        } else if bytes.len() >= 4
            && matches!(
                u32::from_le_bytes(bytes[..4].try_into().unwrap()),
                0xfeedfacf
            )
        {
            Self::parse_macho64(abs, mmap, slice_offset, slice_len)
        } else if bytes.starts_with(b"MZ") {
            Self::parse_pe64(abs, mmap, slice_offset, slice_len)
        } else {
            bail!("{}: unsupported executable format (expected ELF64, Mach-O 64, or PE64)", abs.display())
        }
    }

    #[inline]
    pub fn data(&self) -> &[u8] {
        &self.mmap[self.slice_offset..self.slice_offset + self.slice_len]
    }

    #[inline]
    pub fn is_exec_va(&self, va: u64) -> bool {
        span_contains(&self.exec_spans, va, 1)
    }

    #[inline]
    pub fn is_data_va(&self, va: u64, min_bytes: usize) -> bool {
        span_contains(&self.non_exec_spans, va, min_bytes.max(1) as u64)
    }

    #[inline]
    pub fn is_rodata_va(&self, va: u64) -> bool {
        span_contains(&self.rodata_spans, va, 1)
    }

    pub fn data_ranges(&self) -> &[DataRange] {
        &self.data_ranges_buf
    }

    pub fn range_bytes<'a>(&'a self, range: &DataRange) -> Option<&'a [u8]> {
        if range.size == 0 {
            return None;
        }
        let d = self.data();
        let end = range.offset.checked_add(range.size)?;
        (end <= d.len()).then(|| &d[range.offset..end])
    }

    pub fn relocated_words<'a>(&'a self, range: &DataRange) -> Option<RelocatedWords<'a>> {
        let raw = self.range_bytes(range)?;
        let pad = ((8 - (range.vaddr & 7)) & 7) as usize;
        if raw.len() < pad + 8 {
            return None;
        }
        let base_va = range.vaddr + pad as u64;
        let n = (raw.len() - pad) / 8;
        let bytes = &raw[pad..pad + 8 * n];
        let patched = match self.format {
            BinaryFormat::Elf64 => {
                let relocs = self.relocations_in_range(base_va, base_va + 8 * n as u64);
                if relocs.is_empty() {
                    None
                } else {
                    let mut words: Vec<u64> =
                        (0..n).into_par_iter().map(|k| read_le_u64(bytes, 8 * k)).collect();
                    let mut relocated = vec![false; n];
                    for (slot, val) in relocs {
                        let off = slot - base_va;
                        if off % 8 == 0 && ((off / 8) as usize) < n {
                            words[(off / 8) as usize] = val;
                            relocated[(off / 8) as usize] = true;
                        }
                    }
                    Some((words, relocated))
                }
            }
            BinaryFormat::MachO64 if self.is_pie => {
                let words: Vec<u64> = (0..n)
                    .into_par_iter()
                    .map(|k| self.read_u64_relocated(base_va + 8 * k as u64).unwrap_or(0))
                    .collect();
                let relocated = (0..n)
                    .into_par_iter()
                    .map(|k| read_le_u64(bytes, 8 * k) != words[k])
                    .collect();
                Some((words, relocated))
            }
            _ => None,
        };
        Some(RelocatedWords {
            img: self,
            base_va,
            bytes,
            patched,
        })
    }

    pub fn section(&self, name: &str) -> Option<&SectionInfo> {
        self.sections_by_name
            .get(name)
            .map(|&idx| &self.sections[idx])
    }

    pub fn section_bytes<'a>(&'a self, sec: &SectionInfo) -> Option<&'a [u8]> {
        if sec.size == 0 {
            return None;
        }
        let d = self.data();
        let end = sec.offset.checked_add(sec.size)?;
        if end <= d.len() {
            Some(&d[sec.offset..end])
        } else {
            None
        }
    }

    pub fn va_to_offset(&self, va: u64) -> Option<usize> {
        for seg in &self.segments {
            if va >= seg.vaddr && va < seg.vaddr + (seg.filesz as u64) {
                return Some(seg.offset + (va - seg.vaddr) as usize);
            }
        }
        None
    }

    pub fn offset_to_va(&self, off: usize) -> Option<u64> {
        for seg in &self.segments {
            if off >= seg.offset && off < seg.offset + seg.filesz {
                return Some(seg.vaddr + (off - seg.offset) as u64);
            }
        }
        None
    }

    pub fn slice_at_va(&self, va: u64, len: usize) -> Option<&[u8]> {
        let off = self.va_to_offset(va)?;
        let d = self.data();
        if off.checked_add(len)? <= d.len() {
            Some(&d[off..off + len])
        } else {
            None
        }
    }

    pub fn slice_from_va(&self, va: u64) -> Option<&[u8]> {
        for seg in &self.segments {
            if va >= seg.vaddr && va < seg.vaddr + (seg.filesz as u64) {
                let delta = (va - seg.vaddr) as usize;
                let off = seg.offset + delta;
                let rem = seg.filesz - delta;
                let d = self.data();
                if off + rem <= d.len() {
                    return Some(&d[off..off + rem]);
                }
            }
        }
        None
    }

    pub fn read_u32(&self, va: u64) -> Option<u32> {
        let b = self.slice_at_va(va, 4)?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    }

    pub fn read_i32(&self, va: u64) -> Option<i32> {
        let b = self.slice_at_va(va, 4)?;
        Some(i32::from_le_bytes(b.try_into().ok()?))
    }

    pub fn read_u64_raw(&self, va: u64) -> Option<u64> {
        let b = self.slice_at_va(va, 8)?;
        Some(u64::from_le_bytes(b.try_into().ok()?))
    }

    pub fn elf_relocation_at(&self, va: u64) -> Option<u64> {
        let d = self.data();
        for tab in &self.elf_relas {
            if tab.rel_prefix_sorted && tab.rel_prefix_count > 0 {
                let mut lo = 0usize;
                let mut hi = tab.rel_prefix_count;
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    let ro = read_le_u64(d, tab.offset + mid * 24);
                    if ro < va {
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }
                if lo < tab.rel_prefix_count {
                    let entry = tab.offset + lo * 24;
                    let ro = read_le_u64(d, entry);
                    if ro == va {
                        let ri = read_le_u64(d, entry + 8);
                        if (ri as u32) == tab.rel_type {
                            let ra = read_le_i64(d, entry + 16);
                            return Some(ra as u64);
                        }
                    }
                }
                for idx in tab.rel_prefix_count..tab.count {
                    let entry = tab.offset + idx * 24;
                    if read_le_u64(d, entry) == va && (read_le_u64(d, entry + 8) as u32) == tab.rel_type {
                        return Some(read_le_i64(d, entry + 16) as u64);
                    }
                }
            } else {
                for idx in 0..tab.count {
                    let entry = tab.offset + idx * 24;
                    if read_le_u64(d, entry) == va && (read_le_u64(d, entry + 8) as u32) == tab.rel_type {
                        return Some(read_le_i64(d, entry + 16) as u64);
                    }
                }
            }
        }
        None
    }

    pub fn relocations_in_range(&self, start_va: u64, end_va: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let d = self.data();
        for tab in &self.elf_relas {
            if tab.rel_prefix_sorted && tab.rel_prefix_count > 0 {
                let mut lo = 0usize;
                let mut hi = tab.rel_prefix_count;
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    let ro = read_le_u64(d, tab.offset + mid * 24);
                    if ro < start_va {
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }
                for idx in lo..tab.rel_prefix_count {
                    let entry = tab.offset + idx * 24;
                    let ro = read_le_u64(d, entry);
                    if ro >= end_va {
                        break;
                    }
                    if (read_le_u64(d, entry + 8) as u32) == tab.rel_type {
                        out.push((ro, read_le_i64(d, entry + 16) as u64));
                    }
                }
                for idx in tab.rel_prefix_count..tab.count {
                    let entry = tab.offset + idx * 24;
                    let ro = read_le_u64(d, entry);
                    if ro >= start_va && ro < end_va && (read_le_u64(d, entry + 8) as u32) == tab.rel_type {
                        out.push((ro, read_le_i64(d, entry + 16) as u64));
                    }
                }
            } else {
                for idx in 0..tab.count {
                    let entry = tab.offset + idx * 24;
                    let ro = read_le_u64(d, entry);
                    if ro >= start_va && ro < end_va && (read_le_u64(d, entry + 8) as u32) == tab.rel_type {
                        out.push((ro, read_le_i64(d, entry + 16) as u64));
                    }
                }
            }
        }
        out
    }

    /// Read a 64-bit value or pointer at `va`, transparently resolving ELF R_*_RELATIVE
    /// relocations and Mach-O arm64/x86_64 dyld chained pointer rebases.
    pub fn read_u64_relocated(&self, va: u64) -> Option<u64> {
        if self.format == BinaryFormat::Elf64 {
            if let Some(rel) = self.elf_relocation_at(va) {
                return Some(rel);
            }
        }
        let raw = self.read_u64_raw(va)?;
        if self.format == BinaryFormat::MachO64 && raw != 0 && self.va_to_offset(raw).is_none() {
            // Check DYLD_CHAINED_PTR_64_OFFSET (bind == 0, low 36 bits = offset from min_load_vaddr)
            if (raw >> 63) == 0 {
                let off36 = raw & 0x0000_000f_ffff_ffff;
                let cand1 = self.min_load_vaddr.wrapping_add(off36);
                if off36 > 0 && self.va_to_offset(cand1).is_some() {
                    return Some(cand1);
                }
                // Check DYLD_CHAINED_PTR_64 (low 51 bits = target VA)
                let cand2 = raw & 0x0007_ffff_ffff_ffff;
                if cand2 >= self.min_load_vaddr && self.va_to_offset(cand2).is_some() {
                    return Some(cand2);
                }
            }
        }
        Some(raw)
    }

    fn parse_elf(path: PathBuf, mmap: Mmap, slice_offset: usize, slice_len: usize) -> Result<Self> {
        let d = &mmap[slice_offset..slice_offset + slice_len];
        if d[4] != 2 || d[5] != 1 {
            bail!("{}: only 64-bit little-endian ELF is supported", path.display());
        }
        let e_type = read_le_u16(d, 16);
        let e_machine = read_le_u16(d, 18);
        let arch = match e_machine {
            62 => Arch::X86_64,
            183 => Arch::Aarch64,
            other => bail!("{}: unsupported ELF e_machine={other}", path.display()),
        };
        let rel_type = if arch == Arch::Aarch64 { 1027u32 } else { 8u32 };

        let e_phoff = read_le_u64(d, 32) as usize;
        let e_shoff = read_le_u64(d, 40) as usize;
        let e_phentsize = read_le_u16(d, 54) as usize;
        let e_phnum = read_le_u16(d, 56) as usize;
        let e_shentsize = read_le_u16(d, 58) as usize;
        let e_shnum = read_le_u16(d, 60) as usize;
        let e_shstrndx = read_le_u16(d, 62) as usize;

        let mut segments = Vec::new();
        for i in 0..e_phnum {
            let off = e_phoff + i * e_phentsize;
            if off + 56 > d.len() {
                break;
            }
            let p_type = read_le_u32(d, off);
            if p_type != 1 {
                continue;
            }
            let p_flags = read_le_u32(d, off + 4);
            let p_offset = read_le_u64(d, off + 8) as usize;
            let p_vaddr = read_le_u64(d, off + 16);
            let p_filesz = read_le_u64(d, off + 32) as usize;
            let p_memsz = read_le_u64(d, off + 40);
            if p_filesz > 0 && p_offset + p_filesz <= d.len() {
                segments.push(MappedSegment {
                    vaddr: p_vaddr,
                    offset: p_offset,
                    filesz: p_filesz,
                    memsz: p_memsz,
                    executable: (p_flags & 1) != 0,
                    writable: (p_flags & 2) != 0,
                    readable: (p_flags & 4) != 0,
                });
            }
        }
        segments.sort_by_key(|s| s.vaddr);
        let min_load_vaddr = segments.first().map(|s| s.vaddr).unwrap_or(0);

        let mut sections = Vec::new();
        let mut sections_by_name = HashMap::new();
        let mut elf_relas = Vec::new();
        let mut symbols = HashMap::new();

        if e_shoff > 0 && e_shnum > 0 && e_shoff + e_shnum * e_shentsize <= d.len() {
            let (shstr_off, shstr_sz) = if e_shstrndx < e_shnum {
                let s = e_shoff + e_shstrndx * e_shentsize;
                (read_le_u64(d, s + 24) as usize, read_le_u64(d, s + 32) as usize)
            } else {
                (0, 0)
            };
            let shstr = if shstr_off + shstr_sz <= d.len() {
                &d[shstr_off..shstr_off + shstr_sz]
            } else {
                &[][..]
            };

            let mut raw_sections = Vec::with_capacity(e_shnum);
            for i in 0..e_shnum {
                let s = e_shoff + i * e_shentsize;
                let sh_name = read_le_u32(d, s) as usize;
                let sh_type = read_le_u32(d, s + 4);
                let sh_flags = read_le_u64(d, s + 8);
                let sh_addr = read_le_u64(d, s + 16);
                let sh_offset = read_le_u64(d, s + 24) as usize;
                let sh_size = read_le_u64(d, s + 32) as usize;
                let sh_link = read_le_u32(d, s + 40) as usize;
                raw_sections.push((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link));

                let name = read_cstr(shstr, sh_name);
                let idx = sections.len();
                if !name.is_empty() {
                    sections_by_name.entry(name.clone()).or_insert(idx);
                }
                sections.push(SectionInfo {
                    name,
                    vaddr: sh_addr,
                    offset: sh_offset,
                    size: if sh_type == 8 { 0 } else { sh_size },
                    writable: (sh_flags & 1) != 0,
                    executable: (sh_flags & 4) != 0,
                });

                if sh_type == 4 && sh_size >= 24 && sh_offset + sh_size <= d.len() {
                    let count = sh_size / 24;
                    let mut lo = 0usize;
                    let mut hi = count;
                    while lo < hi {
                        let mid = lo + (hi - lo) / 2;
                        let ri = read_le_u64(d, sh_offset + mid * 24 + 8);
                        if (ri as u32) == rel_type {
                            lo = mid + 1;
                        } else {
                            hi = mid;
                        }
                    }
                    let rel_prefix_count = lo;
                    let mut sorted = rel_prefix_count > 0;
                    let step = (rel_prefix_count / 64).max(1);
                    let mut prev = 0u64;
                    let mut idx_chk = 0usize;
                    while idx_chk < rel_prefix_count {
                        let ro = read_le_u64(d, sh_offset + idx_chk * 24);
                        if idx_chk > 0 && ro < prev {
                            sorted = false;
                            break;
                        }
                        prev = ro;
                        idx_chk += step;
                    }
                    elf_relas.push(ElfRelaTable {
                        offset: sh_offset,
                        count,
                        rel_prefix_count,
                        rel_prefix_sorted: sorted,
                        rel_type,
                    });
                }
            }

            // Collect function symbols from SHT_SYMTAB (2) and SHT_DYNSYM (11)
            for &(_sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, sh_link) in &raw_sections {
                if (sh_type == 2 || sh_type == 11)
                    && sh_size >= 24
                    && sh_offset + sh_size <= d.len()
                    && sh_link < raw_sections.len()
                {
                    let (_, _, _, _, str_off, str_sz, _) = raw_sections[sh_link];
                    if str_off + str_sz > d.len() {
                        continue;
                    }
                    let strtab = &d[str_off..str_off + str_sz];
                    let nsyms = sh_size / 24;
                    for si in 0..nsyms {
                        let e = sh_offset + si * 24;
                        let st_name = read_le_u32(d, e) as usize;
                        let st_info = d[e + 4];
                        let st_shndx = read_le_u16(d, e + 6);
                        let st_value = read_le_u64(d, e + 8);
                        if st_shndx != 0 && st_value != 0 && (st_info & 0xf) == 2 {
                            let sname = read_cstr(strtab, st_name);
                            if !sname.is_empty() {
                                symbols.entry(st_value).or_insert(sname);
                            }
                        }
                    }
                }
            }
        }

        let (exec_spans, non_exec_spans, rodata_spans, data_ranges_buf) =
            build_region_indices(d.len(), &segments, &sections);

        Ok(Self {
            path,
            format: BinaryFormat::Elf64,
            arch,
            is_pie: e_type == 3,
            min_load_vaddr,
            mmap,
            slice_offset,
            slice_len,
            segments,
            sections,
            sections_by_name,
            elf_relas,
            symbols,
            exec_spans,
            non_exec_spans,
            rodata_spans,
            data_ranges_buf,
        })
    }

    fn parse_macho64(path: PathBuf, mmap: Mmap, slice_offset: usize, slice_len: usize) -> Result<Self> {
        let d = &mmap[slice_offset..slice_offset + slice_len];
        let cputype = read_le_u32(d, 4);
        let arch = match cputype {
            0x0100_0007 => Arch::X86_64,
            0x0100_000c => Arch::Aarch64,
            other => bail!("{}: unsupported Mach-O cputype=0x{other:x}", path.display()),
        };
        let ncmds = read_le_u32(d, 16) as usize;
        let flags = read_le_u32(d, 24);
        let is_pie = (flags & 0x0020_0000) != 0;

        let mut segments = Vec::new();
        let mut sections = Vec::new();
        let mut sections_by_name = HashMap::new();
        let mut symbols = HashMap::new();

        let mut cmd_off = 32usize;
        for _ in 0..ncmds {
            if cmd_off + 8 > d.len() {
                break;
            }
            let cmd = read_le_u32(d, cmd_off);
            let cmdsize = read_le_u32(d, cmd_off + 4) as usize;
            if cmdsize < 8 || cmd_off + cmdsize > d.len() {
                break;
            }

            if cmd == 0x19 && cmdsize >= 72 {
                // LC_SEGMENT_64
                let segname = read_fixed_str(&d[cmd_off + 8..cmd_off + 24]);
                let vmaddr = read_le_u64(d, cmd_off + 24);
                let vmsize = read_le_u64(d, cmd_off + 32);
                let fileoff = read_le_u64(d, cmd_off + 40) as usize;
                let filesize = read_le_u64(d, cmd_off + 48) as usize;
                let initprot = read_le_u32(d, cmd_off + 60);
                let nsects = read_le_u32(d, cmd_off + 64) as usize;

                if segname != "__PAGEZERO" && filesize > 0 && fileoff + filesize <= d.len() {
                    segments.push(MappedSegment {
                        vaddr: vmaddr,
                        offset: fileoff,
                        filesz: filesize,
                        memsz: vmsize,
                        readable: (initprot & 1) != 0,
                        writable: (initprot & 2) != 0,
                        executable: (initprot & 4) != 0,
                    });
                }

                for si in 0..nsects {
                    let s_off = cmd_off + 72 + si * 80;
                    if s_off + 80 > cmd_off + cmdsize {
                        break;
                    }
                    let sectname = read_fixed_str(&d[s_off..s_off + 16]);
                    let s_segname = read_fixed_str(&d[s_off + 16..s_off + 32]);
                    let addr = read_le_u64(d, s_off + 32);
                    let size = read_le_u64(d, s_off + 40) as usize;
                    let offset = read_le_u32(d, s_off + 48) as usize;
                    let s_flags = read_le_u32(d, s_off + 64);

                    let idx = sections.len();
                    sections_by_name.entry(sectname.clone()).or_insert(idx);
                    sections_by_name
                        .entry(format!("{s_segname},{sectname}"))
                        .or_insert(idx);
                    if let Some(stripped) = sectname.strip_prefix("__") {
                        sections_by_name.entry(format!(".{stripped}")).or_insert(idx);
                    }
                    let is_zerofill = matches!(s_flags & 0xff, 0x1 | 0xc);
                    sections.push(SectionInfo {
                        name: sectname,
                        vaddr: addr,
                        offset,
                        size: if is_zerofill { 0 } else { size },
                        writable: (initprot & 2) != 0,
                        executable: (s_flags & 0x8000_0400) != 0,
                    });
                }
            } else if cmd == 0x2 && cmdsize >= 24 {
                // LC_SYMTAB
                let symoff = read_le_u32(d, cmd_off + 8) as usize;
                let nsyms = read_le_u32(d, cmd_off + 12) as usize;
                let stroff = read_le_u32(d, cmd_off + 16) as usize;
                let strsize = read_le_u32(d, cmd_off + 20) as usize;
                if symoff + nsyms * 16 <= d.len() && stroff + strsize <= d.len() {
                    let strtab = &d[stroff..stroff + strsize];
                    for si in 0..nsyms {
                        let e = symoff + si * 16;
                        let n_strx = read_le_u32(d, e) as usize;
                        let n_type = d[e + 4];
                        let n_value = read_le_u64(d, e + 8);
                        if (n_type & 0x0e) == 0x0e && n_value != 0 {
                            let sname = read_cstr(strtab, n_strx);
                            let clean = sname.strip_prefix('_').unwrap_or(&sname).to_string();
                            if !clean.is_empty() {
                                symbols.entry(n_value).or_insert(clean);
                            }
                        }
                    }
                }
            }
            cmd_off += cmdsize;
        }

        segments.sort_by_key(|s| s.vaddr);
        let min_load_vaddr = segments.first().map(|s| s.vaddr).unwrap_or(0x1_0000_0000);
        let (exec_spans, non_exec_spans, rodata_spans, data_ranges_buf) =
            build_region_indices(d.len(), &segments, &sections);

        Ok(Self {
            path,
            format: BinaryFormat::MachO64,
            arch,
            is_pie,
            min_load_vaddr,
            mmap,
            slice_offset,
            slice_len,
            segments,
            sections,
            sections_by_name,
            elf_relas: Vec::new(),
            symbols,
            exec_spans,
            non_exec_spans,
            rodata_spans,
            data_ranges_buf,
        })
    }

    fn parse_pe64(path: PathBuf, mmap: Mmap, slice_offset: usize, slice_len: usize) -> Result<Self> {
        let d = &mmap[slice_offset..slice_offset + slice_len];
        let pe_off = read_le_u32(d, 0x3c) as usize;
        if pe_off + 24 > d.len() || &d[pe_off..pe_off + 4] != b"PE\0\0" {
            bail!("{}: invalid PE signature", path.display());
        }
        let machine = read_le_u16(d, pe_off + 4);
        let arch = match machine {
            0x8664 => Arch::X86_64,
            0xaa64 => Arch::Aarch64,
            other => bail!("{}: unsupported PE machine=0x{other:x}", path.display()),
        };
        let num_sections = read_le_u16(d, pe_off + 6) as usize;
        let opt_hdr_size = read_le_u16(d, pe_off + 20) as usize;
        let opt_off = pe_off + 24;
        if opt_off + opt_hdr_size > d.len() || opt_hdr_size < 112 {
            bail!("{}: truncated PE optional header", path.display());
        }
        let opt_magic = read_le_u16(d, opt_off);
        if opt_magic != 0x20b {
            bail!("{}: expected PE32+ (64-bit), got magic=0x{opt_magic:x}", path.display());
        }
        let image_base = read_le_u64(d, opt_off + 24);
        let dll_chars = read_le_u16(d, opt_off + 70);
        let is_pie = (dll_chars & 0x0040) != 0;

        let sec_table_off = opt_off + opt_hdr_size;
        let mut segments = Vec::new();
        let mut sections = Vec::new();
        let mut sections_by_name = HashMap::new();

        for i in 0..num_sections {
            let s = sec_table_off + i * 40;
            if s + 40 > d.len() {
                break;
            }
            let name = read_pe_sec_name(d, &d[s..s + 8], pe_off);
            let virt_size = read_le_u32(d, s + 8) as u64;
            let virt_addr = read_le_u32(d, s + 12) as u64;
            let raw_size = read_le_u32(d, s + 16) as usize;
            let raw_ptr = read_le_u32(d, s + 20) as usize;
            let chars = read_le_u32(d, s + 36);

            let vaddr = image_base + virt_addr;
            let filesz = raw_size.min(d.len().saturating_sub(raw_ptr));
            let memsz = virt_size.max(filesz as u64);
            let executable = (chars & 0x2000_0000) != 0;
            let readable = (chars & 0x4000_0000) != 0;
            let writable = (chars & 0x8000_0000) != 0;

            if filesz > 0 {
                segments.push(MappedSegment {
                    vaddr,
                    offset: raw_ptr,
                    filesz,
                    memsz,
                    readable,
                    writable,
                    executable,
                });
            }
            let idx = sections.len();
            if !name.is_empty() {
                sections_by_name.entry(name.clone()).or_insert(idx);
            }
            sections.push(SectionInfo {
                name,
                vaddr,
                offset: raw_ptr,
                size: filesz,
                writable,
                executable,
            });
        }
        segments.sort_by_key(|s| s.vaddr);
        let (exec_spans, non_exec_spans, rodata_spans, data_ranges_buf) =
            build_region_indices(d.len(), &segments, &sections);

        Ok(Self {
            path,
            format: BinaryFormat::Pe64,
            arch,
            is_pie,
            min_load_vaddr: image_base,
            mmap,
            slice_offset,
            slice_len,
            segments,
            sections,
            sections_by_name,
            elf_relas: Vec::new(),
            symbols: HashMap::new(),
            exec_spans,
            non_exec_spans,
            rodata_spans,
            data_ranges_buf,
        })
    }
}

#[inline]
fn span_contains(spans: &[(u64, u64)], va: u64, len: u64) -> bool {
    let Some(end) = va.checked_add(len) else {
        return false;
    };
    let p = spans.partition_point(|&(s, _)| s <= va);
    p > 0 && end <= spans[p - 1].1
}

fn coalesce_spans(mut raw: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    raw.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(raw.len());
    for (s, e) in raw {
        if e <= s {
            continue;
        }
        if let Some(last) = out.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        out.push((s, e));
    }
    out
}

fn seg_offset_for_va(segments: &[MappedSegment], va: u64, size: usize) -> Option<usize> {
    for seg in segments {
        if va >= seg.vaddr && va.saturating_add(size as u64) <= seg.vaddr + seg.filesz as u64 {
            return Some(seg.offset + (va - seg.vaddr) as usize);
        }
    }
    None
}

fn is_excluded_metadata_section(name: &str) -> bool {
    matches!(
        name,
        ".eh_frame"
            | "__eh_frame"
            | ".eh_frame_hdr"
            | "__unwind_info"
            | ".gcc_except_table"
            | "__gcc_except_tab"
            | ".rela.dyn"
            | ".rela.plt"
            | ".rel.dyn"
            | ".rel.plt"
            | ".dynsym"
            | ".dynstr"
            | ".symtab"
            | ".strtab"
            | ".gnu.hash"
            | ".hash"
            | ".gnu.version"
            | ".gnu.version_r"
    )
}

#[allow(clippy::type_complexity)]
fn build_region_indices(
    d_len: usize,
    segments: &[MappedSegment],
    sections: &[SectionInfo],
) -> (
    Vec<(u64, u64)>,
    Vec<(u64, u64)>,
    Vec<(u64, u64)>,
    Vec<DataRange>,
) {
    let mut exec_raw = Vec::new();
    let mut non_exec_raw = Vec::new();
    let mut rodata_raw = Vec::new();
    let mut data_ranges = Vec::new();

    let has_mapped_sections = sections
        .iter()
        .any(|s| s.vaddr != 0 && s.size > 0 && seg_offset_for_va(segments, s.vaddr, s.size).is_some());

    if has_mapped_sections {
        for sec in sections {
            if sec.vaddr == 0 || sec.size == 0 {
                continue;
            }
            let Some(off) = seg_offset_for_va(segments, sec.vaddr, sec.size)
                .or_else(|| (sec.offset.saturating_add(sec.size) <= d_len).then_some(sec.offset))
            else {
                continue;
            };
            let span = (sec.vaddr, sec.vaddr + sec.size as u64);
            if sec.executable {
                exec_raw.push(span);
            } else {
                non_exec_raw.push(span);
                if !sec.writable {
                    rodata_raw.push(span);
                }
                if !is_excluded_metadata_section(&sec.name) {
                    data_ranges.push(DataRange {
                        vaddr: sec.vaddr,
                        offset: off,
                        size: sec.size,
                        writable: sec.writable,
                    });
                }
            }
        }
    } else {
        let has_non_exec_seg = segments.iter().any(|s| !s.executable && s.filesz > 0);
        for seg in segments {
            if seg.filesz == 0 || seg.offset.saturating_add(seg.filesz) > d_len {
                continue;
            }
            let span = (seg.vaddr, seg.vaddr + seg.filesz as u64);
            if seg.executable {
                exec_raw.push(span);
                if !has_non_exec_seg {
                    data_ranges.push(DataRange {
                        vaddr: seg.vaddr,
                        offset: seg.offset,
                        size: seg.filesz,
                        writable: seg.writable,
                    });
                }
            } else {
                non_exec_raw.push(span);
                if !seg.writable {
                    rodata_raw.push(span);
                }
                data_ranges.push(DataRange {
                    vaddr: seg.vaddr,
                    offset: seg.offset,
                    size: seg.filesz,
                    writable: seg.writable,
                });
            }
        }
    }

    data_ranges.sort_by_key(|r| r.vaddr);
    (
        coalesce_spans(exec_raw),
        coalesce_spans(non_exec_raw),
        coalesce_spans(rodata_raw),
        data_ranges,
    )
}

fn select_container_slice(mmap: &[u8], arch_hint: Option<Arch>) -> Result<(usize, usize)> {
    let magic_be = u32::from_be_bytes(mmap[..4].try_into().unwrap());
    if magic_be != 0xcafebabe && magic_be != 0xcafebabf {
        return Ok((0, mmap.len()));
    }
    let nfat = u32::from_be_bytes(mmap[4..8].try_into().unwrap()) as usize;
    let is_fat64 = magic_be == 0xcafebabf;
    let stride = if is_fat64 { 32 } else { 20 };
    let mut candidates = Vec::new();
    for i in 0..nfat {
        let off = 8 + i * stride;
        if off + stride > mmap.len() {
            break;
        }
        let cputype = u32::from_be_bytes(mmap[off..off + 4].try_into().unwrap());
        let arch = match cputype {
            0x0100_0007 => Some(Arch::X86_64),
            0x0100_000c => Some(Arch::Aarch64),
            _ => None,
        };
        let (slice_off, slice_sz) = if is_fat64 {
            (
                u64::from_be_bytes(mmap[off + 8..off + 16].try_into().unwrap()) as usize,
                u64::from_be_bytes(mmap[off + 16..off + 24].try_into().unwrap()) as usize,
            )
        } else {
            (
                u32::from_be_bytes(mmap[off + 8..off + 12].try_into().unwrap()) as usize,
                u32::from_be_bytes(mmap[off + 12..off + 16].try_into().unwrap()) as usize,
            )
        };
        if let Some(a) = arch {
            if slice_off + slice_sz <= mmap.len() {
                candidates.push((a, slice_off, slice_sz));
            }
        }
    }
    if let Some(want) = arch_hint {
        if let Some(&(_, o, s)) = candidates.iter().find(|&&(a, _, _)| a == want) {
            return Ok((o, s));
        }
    }
    candidates
        .first()
        .map(|&(_, o, s)| (o, s))
        .ok_or_else(|| anyhow!("Universal Mach-O contains no 64-bit x86_64 or arm64 slice"))
}

fn read_pe_sec_name(full: &[u8], raw8: &[u8], pe_off: usize) -> String {
    let base = read_fixed_str(raw8);
    if let Some(num_str) = base.strip_prefix('/') {
        if let Ok(str_off) = num_str.parse::<usize>() {
            let sym_ptr = read_le_u32(full, pe_off + 12) as usize;
            let nsyms = read_le_u32(full, pe_off + 16) as usize;
            if sym_ptr > 0 {
                let strtab_start = sym_ptr + nsyms * 18;
                if strtab_start + str_off < full.len() {
                    return read_cstr(&full[strtab_start..], str_off);
                }
            }
        }
    }
    base
}

#[inline]
pub(crate) fn read_le_u16(d: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(d[off..off + 2].try_into().unwrap())
}

#[inline]
pub(crate) fn read_le_u32(d: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(d[off..off + 4].try_into().unwrap())
}

#[inline]
pub(crate) fn read_le_i32(d: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(d[off..off + 4].try_into().unwrap())
}

#[inline]
pub(crate) fn read_le_u64(d: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(d[off..off + 8].try_into().unwrap())
}

#[inline]
pub(crate) fn read_le_i64(d: &[u8], off: usize) -> i64 {
    i64::from_le_bytes(d[off..off + 8].try_into().unwrap())
}

pub(crate) fn read_cstr(buf: &[u8], off: usize) -> String {
    if off >= buf.len() {
        return String::new();
    }
    let slice = &buf[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

pub(crate) fn read_fixed_str(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}
