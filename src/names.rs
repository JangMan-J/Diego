//! Name evidence for stripped native functions beyond symbols and Rust source anchors:
//! Itanium C++ RTTI vtables, Rust trait-object vtables, string-keyed registration tables,
//! and call-graph propagation to thunks and exclusive callees.

use crate::image::{BinaryImage, read_le_u64};
use crate::{BinaryFormat, FunctionEntry, FunctionIndex, NameOrigin};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VtableKind {
    CppRtti,
    RustTrait,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VtableSlot {
    pub index: usize,
    pub offset: u64,
    pub role: String,
    pub target_va: u64,
    pub target_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VtableInfo {
    pub kind: VtableKind,
    pub va: u64,
    pub name: String,
    pub size_bytes: Option<u64>,
    pub align_bytes: Option<u64>,
    pub slots: Vec<VtableSlot>,
}

pub fn extract_vtables(img: &BinaryImage, idx: &FunctionIndex) -> Vec<VtableInfo> {
    if !idx.vtables.is_empty() {
        return idx.vtables.clone();
    }
    let starts: Vec<u64> = idx.functions.iter().map(|f| f.start_va).collect();
    let dn = collect_data_names(img, &starts);
    finalize_vtables(&dn, &idx.functions)
}

/// `referrers` slot value for a function referenced from more than one place (or from data).
pub(crate) const MULTI_REFERRER: u32 = u32::MAX;

/// Record that function `caller` references function `callee` (call, tail jump, or address load).
/// Slots hold 0 (no referrer), `caller + 1` (exactly one referrer), or [`MULTI_REFERRER`].
#[inline]
pub(crate) fn note_referrer(slots: &[AtomicU32], callee: usize, caller: usize) {
    if callee == caller {
        return;
    }
    let me = caller as u32 + 1;
    let slot = &slots[callee];
    let cur = slot.load(Ordering::Relaxed);
    if cur == me || cur == MULTI_REFERRER {
        return;
    }
    if cur == 0 {
        match slot.compare_exchange(0, me, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(v) if v == me => return,
            Err(_) => {}
        }
    }
    slot.store(MULTI_REFERRER, Ordering::Relaxed);
}

/// Function names derived from data structures that point at function entries.
#[derive(Default)]
pub(crate) struct DataNames {
    /// Function start VA -> (origin, sanitized hint).
    pub hints: HashMap<u64, (NameOrigin, String)>,
    /// Function start VAs whose address is stored in data (vtables, tables, `.got`, callbacks).
    pub data_referenced: HashSet<u64>,
    /// `(address_point_va, class_name, slot_fn_vas)`
    pub raw_cpp_vtables: Vec<(u64, String, Vec<u64>)>,
    /// `(vtable_va, drop_fn_va, size_bytes, align_bytes, method_fn_vas)`
    pub raw_rust_vtables: Vec<(u64, u64, u64, u64, Vec<u64>)>,
}

/// One non-executable range viewed as 8-aligned pointer-sized words. Ranges with relocations
/// (position-independent ELF, Mach-O chained fixups) are copied and patched; others are read
/// in place from the mapping.
struct WordRange<'a> {
    img: &'a BinaryImage,
    base_va: u64,
    bytes: &'a [u8],
    patched: Option<(Vec<u64>, Vec<bool>)>,
}

impl WordRange<'_> {
    #[inline]
    fn va(&self, k: usize) -> u64 {
        self.base_va + (k as u64) * 8
    }

    #[inline]
    fn len(&self) -> usize {
        self.bytes.len() / 8
    }

    #[inline]
    fn w(&self, k: usize) -> u64 {
        match &self.patched {
            Some((words, _)) => words[k],
            None => read_le_u64(self.bytes, 8 * k),
        }
    }

    /// Whether the word holds an address: relocated in a position-independent image, or
    /// pointing into a mapped segment in a fixed-address image.
    #[inline]
    fn is_ptr(&self, k: usize) -> bool {
        match &self.patched {
            Some((_, relocated)) => relocated[k],
            None => !self.img.is_pie && self.img.va_to_offset(self.w(k)).is_some(),
        }
    }
}

fn word_ranges(img: &BinaryImage) -> Vec<WordRange<'_>> {
    crate::xref::non_exec_ranges(img)
        .into_iter()
        .filter_map(|(va, bytes)| {
            let pad = ((8 - (va & 7)) & 7) as usize;
            if bytes.len() < pad + 8 {
                return None;
            }
            let base_va = va + pad as u64;
            let n = (bytes.len() - pad) / 8;
            let bytes = &bytes[pad..pad + 8 * n];
            let patched = match img.format {
                BinaryFormat::Elf64 => {
                    let relocs = img.relocations_in_range(base_va, base_va + 8 * n as u64);
                    if relocs.is_empty() {
                        None
                    } else {
                        let mut words: Vec<u64> =
                            (0..n).into_par_iter().map(|k| read_le_u64(bytes, 8 * k)).collect();
                        let mut relocated = vec![false; n];
                        for (slot, val) in relocs {
                            let off = slot - base_va;
                            if off % 8 == 0 {
                                words[(off / 8) as usize] = val;
                                relocated[(off / 8) as usize] = true;
                            }
                        }
                        Some((words, relocated))
                    }
                }
                BinaryFormat::MachO64 if img.is_pie => {
                    let words: Vec<u64> = (0..n)
                        .into_par_iter()
                        .map(|k| img.read_u64_relocated(base_va + 8 * k as u64).unwrap_or(0))
                        .collect();
                    let relocated = (0..n)
                        .into_par_iter()
                        .map(|k| read_le_u64(bytes, 8 * k) != words[k])
                        .collect();
                    Some((words, relocated))
                }
                _ => None,
            };
            Some(WordRange { img, base_va, bytes, patched })
        })
        .collect()
}

/// Collect vtable- and table-derived names for the functions starting at `starts` (sorted).
pub(crate) fn collect_data_names(img: &BinaryImage, starts: &[u64]) -> DataNames {
    if starts.is_empty() {
        return DataNames::default();
    }
    let lo = starts[0];
    let hi = *starts.last().unwrap();
    let is_fn = |v: u64| v >= lo && v <= hi && starts.binary_search(&v).is_ok();
    let ranges = word_ranges(img);
    let non_exec = |va: u64| {
        if !img.sections.is_empty() {
            img.sections.iter().any(|s| {
                !s.executable && s.vaddr != 0 && va >= s.vaddr && va < s.vaddr + s.size as u64
            })
        } else {
            img.segments
                .iter()
                .any(|s| !s.executable && va >= s.vaddr && va < s.vaddr + s.filesz as u64)
        }
    };

    // Fixed-size word blocks so large sections (`.rodata`) spread across threads. Structures may
    // start inside a block and run past its end.
    const BLOCK: usize = 1 << 15;
    let blocks: Vec<(usize, usize, usize)> = ranges
        .iter()
        .enumerate()
        .flat_map(|(r, wr)| {
            (0..wr.len())
                .step_by(BLOCK)
                .map(move |s| (r, s, (s + BLOCK).min(wr.len())))
        })
        .collect();

    // Function-pointer slots: (range index, word index).
    let fn_slots: Vec<(usize, usize)> = blocks
        .par_iter()
        .flat_map_iter(|&(r, s, e)| {
            let wr = &ranges[r];
            (s..e).filter(move |&k| is_fn(wr.w(k))).map(move |k| (r, k))
        })
        .collect();
    let data_referenced: HashSet<u64> = fn_slots
        .iter()
        .map(|&(r, k)| ranges[r].w(k))
        .collect();

    // 1. Itanium typeinfo objects `{ vptr, const char* mangled_name }` for classes.
    let typeinfo: HashMap<u64, (u64, String)> = blocks
        .par_iter()
        .flat_map_iter(|&(r, s, e)| {
            let wr = &ranges[r];
            let mut out = Vec::new();
            for k in s..e.min(wr.len().saturating_sub(1)) {
                let name_ptr = wr.w(k + 1);
                let vptr = wr.w(k);
                if name_ptr == 0
                    || !wr.is_ptr(k + 1)
                    || !(vptr <= 64 || (wr.is_ptr(k) && non_exec(vptr)))
                    || !non_exec(name_ptr)
                {
                    continue;
                }
                let Some(nb) = img.slice_at_va(name_ptr, 1) else { continue };
                if !(nb[0] == b'N' || nb[0].is_ascii_digit() || nb[0] == b'S') {
                    continue;
                }
                let Some(name) = read_c_string(img, name_ptr, 512) else { continue };
                if let Some(class) = itanium_class_name(name) {
                    out.push((wr.va(k), (name_ptr, class)));
                }
            }
            out
        })
        .collect();
    let typeinfo_name_ptrs: HashSet<u64> = typeinfo.values().map(|(p, _)| *p).collect();

    // 2. C++ vtables: `{ offset_to_top, &typeinfo, fn... }` with the address point at the first fn.
    // (address point, class, slots, range index, first word, end word)
    let cpp_vtables: Vec<(u64, String, Vec<u64>, usize, usize, usize)> = if typeinfo.is_empty() {
        Vec::new()
    } else {
        blocks
            .par_iter()
            .flat_map_iter(|&(r, s, e)| {
                let wr = &ranges[r];
                let mut out = Vec::new();
                for k in s.max(1)..e.min(wr.len().saturating_sub(1)) {
                    let Some((_, class)) = typeinfo.get(&wr.w(k)) else { continue };
                    let ott = wr.w(k - 1) as i64;
                    if !wr.is_ptr(k) || wr.is_ptr(k - 1) || !(-(1i64 << 24)..=0).contains(&ott) {
                        continue;
                    }
                    let slots: Vec<u64> = (k + 1..wr.len())
                        .map(|j| wr.w(j))
                        .take_while(|&w| is_fn(w))
                        .collect();
                    if !slots.is_empty() {
                        let end = k + 1 + slots.len();
                        out.push((wr.va(k + 1), class.clone(), slots, r, k - 1, end));
                    }
                }
                out
            })
            .collect()
    };
    let mut cpp_covered: Vec<Vec<(usize, usize)>> = vec![Vec::new(); ranges.len()];
    for v in &cpp_vtables {
        cpp_covered[v.3].push((v.4, v.5));
    }
    for c in &mut cpp_covered {
        c.sort_unstable();
    }
    let covers = |cl: &[(usize, usize)], k: usize| {
        let p = cl.partition_point(|&(s, _)| s <= k);
        p > 0 && k < cl[p - 1].1
    };

    // 3. Rust trait-object vtables: `{ drop_in_place | null, size, align, method... }`.
    // A header cannot start inside a method run: method words are pointers, sizes are not.
    // (vtable va, drop, size, align, methods, range index, first word, end word)
    let rust_vtables: Vec<(u64, u64, u64, u64, Vec<u64>, usize, usize, usize)> = blocks
        .par_iter()
        .flat_map_iter(|&(r, s, e)| {
            let wr = &ranges[r];
            let n = wr.len();
            let header_at = |k: usize| {
                k + 3 < n && {
                    let (drop, size, align) = (wr.w(k), wr.w(k + 1), wr.w(k + 2));
                    (drop == 0 || is_fn(drop))
                        && !wr.is_ptr(k + 1)
                        && !wr.is_ptr(k + 2)
                        && size < (1 << 24)
                        && align.is_power_of_two()
                        && align <= 4096
                        && size % align == 0
                }
            };
            let mut out = Vec::new();
            let mut k = s;
            while k < e && k + 3 < n {
                let drop = wr.w(k);
                if header_at(k) && !covers(&cpp_covered[r], k) {
                    let size = wr.w(k + 1);
                    let align = wr.w(k + 2);
                    // Methods run until a non-function word or the header of an adjacent vtable.
                    let mut methods: Vec<u64> = Vec::new();
                    let mut m = k + 3;
                    while m < n && is_fn(wr.w(m)) && !(m > k + 3 && header_at(m)) {
                        methods.push(wr.w(m));
                        m += 1;
                    }
                    if !methods.is_empty() && (drop != 0 || methods.len() >= 2) {
                        let next = k + 3 + methods.len();
                        out.push((wr.va(k), drop, size, align, methods, r, k, next));
                        k = next;
                        continue;
                    }
                }
                k += 1;
            }
            out
        })
        .collect();

    // 4. String-keyed registration tables: fixed-stride rows pairing a key string with a function.
    // Words claimed by a vtable cannot be table rows.
    let mut claimed: Vec<Vec<(usize, usize)>> = vec![Vec::new(); ranges.len()];
    for v in &cpp_vtables {
        claimed[v.3].push((v.4, v.5));
    }
    for v in &rust_vtables {
        claimed[v.5].push((v.6, v.7));
    }
    for c in &mut claimed {
        c.sort_unstable();
    }
    let table_keys: Vec<(u64, String)> = fn_slots
        .par_iter()
        .filter_map(|&(r, k)| {
            let row_ok = |j: usize| !covers(&claimed[r], j);
            if !row_ok(k) {
                return None;
            }
            best_table_key(img, &ranges[r], k, &is_fn, &row_ok, &non_exec, &typeinfo_name_ptrs)
                .map(|key| (ranges[r].w(k), key))
        })
        .collect();

    let mut hints: HashMap<u64, (NameOrigin, String)> = HashMap::new();

    // Rust vtables (lowest precedence among data names): first vtable by VA wins.
    let mut rust_sorted = rust_vtables;
    rust_sorted.sort_unstable_by_key(|v| v.0);
    for (vt_va, drop, _sz, _al, methods, ..) in &rust_sorted {
        if *drop != 0 {
            hints
                .entry(*drop)
                .or_insert((NameOrigin::RustVtable, format!("drop_in_place_vt_{vt_va:x}")));
        }
        for (m, f) in methods.iter().enumerate() {
            hints
                .entry(*f)
                .or_insert((NameOrigin::RustVtable, format!("vt_{vt_va:x}_m{m}")));
        }
    }

    // String tables override Rust vtable roles; lexicographically smallest key wins per function.
    let mut by_fn: HashMap<u64, String> = HashMap::new();
    for (f, key) in table_keys {
        by_fn
            .entry(f)
            .and_modify(|cur| {
                if key < *cur {
                    *cur = key.clone();
                }
            })
            .or_insert(key);
    }
    for (f, key) in by_fn {
        hints.insert(f, (NameOrigin::StringTable, sanitize_ident(&key)));
    }

    // C++ vtables override both: a slot shared by several vtables goes to the smallest
    // (base-most) vtable, ties broken by lowest address.
    let mut cpp_sorted = cpp_vtables;
    cpp_sorted.sort_unstable_by_key(|v| (v.2.len(), v.0));
    let mut cpp_named: HashSet<u64> = HashSet::new();
    for (_, class, slots, ..) in &cpp_sorted {
        for (i, f) in slots.iter().enumerate() {
            if cpp_named.insert(*f) {
                hints.insert(
                    *f,
                    (NameOrigin::CppVtable, format!("{}_vfn{i}", sanitize_ident(class))),
                );
            }
        }
    }

    let raw_cpp_vtables = cpp_sorted
        .into_iter()
        .map(|(va, class, slots, ..)| (va, class, slots))
        .collect();
    let raw_rust_vtables = rust_sorted
        .into_iter()
        .map(|(va, drop, sz, al, methods, ..)| (va, drop, sz, al, methods))
        .collect();

    DataNames {
        hints,
        data_referenced,
        raw_cpp_vtables,
        raw_rust_vtables,
    }
}

pub(crate) fn finalize_vtables(dn: &DataNames, functions: &[FunctionEntry]) -> Vec<VtableInfo> {
    let by_va: HashMap<u64, &str> = functions
        .iter()
        .map(|f| (f.start_va, f.name.as_str()))
        .collect();

    let mut out = Vec::with_capacity(dn.raw_cpp_vtables.len() + dn.raw_rust_vtables.len());

    let mut cpp_list: Vec<_> = dn
        .raw_cpp_vtables
        .iter()
        .map(|(va, class, slots)| {
            let vslots = slots
                .iter()
                .enumerate()
                .map(|(i, &fva)| VtableSlot {
                    index: i,
                    offset: (i as u64) * 8,
                    role: format!("vfn{i}"),
                    target_va: fva,
                    target_name: by_va
                        .get(&fva)
                        .map(|&s| s.to_string())
                        .unwrap_or_else(|| format!("0x{fva:x}")),
                })
                .collect();
            VtableInfo {
                kind: VtableKind::CppRtti,
                va: *va,
                name: class.clone(),
                size_bytes: None,
                align_bytes: None,
                slots: vslots,
            }
        })
        .collect();
    cpp_list.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.va.cmp(&b.va)));
    out.extend(cpp_list);

    for &(va, drop, sz, al, ref methods) in &dn.raw_rust_vtables {
        let mut vslots = Vec::with_capacity(methods.len() + usize::from(drop != 0));
        if drop != 0 {
            vslots.push(VtableSlot {
                index: 0,
                offset: 0,
                role: "drop_in_place".to_string(),
                target_va: drop,
                target_name: by_va
                    .get(&drop)
                    .map(|&s| s.to_string())
                    .unwrap_or_else(|| format!("0x{drop:x}")),
            });
        }
        for (m, &fva) in methods.iter().enumerate() {
            vslots.push(VtableSlot {
                index: m,
                offset: 24 + (m as u64) * 8,
                role: format!("method{m}"),
                target_va: fva,
                target_name: by_va
                    .get(&fva)
                    .map(|&s| s.to_string())
                    .unwrap_or_else(|| format!("0x{fva:x}")),
            });
        }
        out.push(VtableInfo {
            kind: VtableKind::RustTrait,
            va,
            name: format!("rust_vtable_0x{va:x}"),
            size_bytes: Some(sz),
            align_bytes: Some(al),
            slots: vslots,
        });
    }

    out
}

fn read_c_string(img: &BinaryImage, va: u64, max: usize) -> Option<&str> {
    let bytes = img.slice_from_va(va)?;
    let bytes = &bytes[..bytes.len().min(max)];
    let nul = bytes.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&bytes[..nul]).ok()
}

fn is_key(s: &[u8]) -> bool {
    (2..=128).contains(&s.len())
        && s.iter().all(|c| c.is_ascii_graphic())
        && s.iter().any(|c| c.is_ascii_alphabetic())
}

/// For a function pointer at `words[k]`, find the key string of the fixed-stride table row it
/// belongs to. Tries row strides of 16..=64 bytes and every key offset inside the row, for both
/// `(ptr, len)` and NUL-terminated keys, and keeps the shape spanning the most rows (at least
/// three rows, three distinct keys, two distinct functions). Counting rows on both sides of the
/// slot disambiguates "key before function" from "key of the neighboring row"; on a tie the key
/// placed before the function wins.
fn best_table_key(
    img: &BinaryImage,
    wr: &WordRange,
    k: usize,
    is_fn: &impl Fn(u64) -> bool,
    row_ok: &impl Fn(usize) -> bool,
    non_exec: &impl Fn(u64) -> bool,
    exclude: &HashSet<u64>,
) -> Option<String> {
    let n = wr.len();
    let key_at = |fn_k: usize, d: isize, fat: bool| -> Option<(u64, &str)> {
        let ki = fn_k as isize + d;
        if ki < 0 || ki as usize + 1 >= n {
            return None;
        }
        let ki = ki as usize;
        let ptr = wr.w(ki);
        if ptr == 0 || !wr.is_ptr(ki) || !non_exec(ptr) || exclude.contains(&ptr) {
            return None;
        }
        if fat {
            let len = wr.w(ki + 1);
            if !(1..=128).contains(&len) || wr.is_ptr(ki + 1) {
                return None;
            }
            let b = img.slice_at_va(ptr, len as usize)?;
            if !is_key(b) {
                return None;
            }
            Some((ptr, std::str::from_utf8(b).ok()?))
        } else {
            let s = read_c_string(img, ptr, 129)?;
            if !is_key(s.as_bytes()) {
                return None;
            }
            Some((ptr, s))
        }
    };

    // (rows, smaller stride, key before fn, smaller |d|, fat) -> key.
    type Score = (usize, std::cmp::Reverse<usize>, bool, std::cmp::Reverse<usize>, bool);
    let mut best: Option<(Score, String)> = None;
    let fn_row = |j: usize| j < n && is_fn(wr.w(j)) && row_ok(j);
    for sw in 2usize..=8 {
        let has_neighbor = fn_row(k + sw) || (k >= sw && fn_row(k - sw));
        if !has_neighbor {
            continue;
        }
        for d in -(sw as isize - 1)..=(sw as isize - 1) {
            if d == 0 {
                continue;
            }
            for fat in [true, false] {
                if fat && d == -1 {
                    // `(ptr, len)` ending in the function slot is impossible.
                    continue;
                }
                let Some((_, key0)) = key_at(k, d, fat) else { continue };
                let mut rows = 1usize;
                let mut keys: HashSet<&str> = HashSet::from([key0]);
                let mut fns: HashSet<u64> = HashSet::from([wr.w(k)]);
                let mut j = k + sw;
                while rows < 4096 && fn_row(j) {
                    let Some((_, kk)) = key_at(j, d, fat) else { break };
                    keys.insert(kk);
                    fns.insert(wr.w(j));
                    rows += 1;
                    j += sw;
                }
                let mut j = k;
                while rows < 8192 && j >= sw && fn_row(j - sw) {
                    j -= sw;
                    let Some((_, kk)) = key_at(j, d, fat) else { break };
                    keys.insert(kk);
                    fns.insert(wr.w(j));
                    rows += 1;
                }
                if rows < 3 || keys.len() < 3 || fns.len() < 2 {
                    continue;
                }
                let score = (rows, std::cmp::Reverse(sw), d < 0, std::cmp::Reverse(d.unsigned_abs()), fat);
                if best.as_ref().map(|(s, _)| score > *s).unwrap_or(true) {
                    best = Some((score, key0.to_string()));
                }
            }
        }
    }
    best.map(|(_, k)| k)
}

/// Decode the class path of an Itanium typeinfo name (`N6icu_7710FormatterE` -> `icu_77::Formatter`,
/// `7Derived` -> `Derived`, `St9exception` -> `std::exception`). Template arguments are dropped.
pub(crate) fn itanium_class_name(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut parts: Vec<String> = Vec::new();
    let mut i = 0usize;
    if b.first() == Some(&b'N') {
        i = 1;
        while i < b.len() && matches!(b[i], b'r' | b'V' | b'K') {
            i += 1;
        }
        loop {
            match *b.get(i)? {
                b'E' => {
                    i += 1;
                    break;
                }
                c if c.is_ascii_digit() => {
                    let (name, ni) = source_name(b, i)?;
                    parts.push(name);
                    i = ni;
                }
                b'S' if b.get(i + 1) == Some(&b't') && parts.is_empty() => {
                    parts.push("std".into());
                    i += 2;
                }
                b'I' if !parts.is_empty() => i = skip_template_args(b, i)?,
                _ => return None,
            }
        }
    } else {
        if b.starts_with(b"St") {
            parts.push("std".into());
            i = 2;
        }
        let (name, ni) = source_name(b, i)?;
        parts.push(name);
        i = ni;
        if b.get(i) == Some(&b'I') {
            i = skip_template_args(b, i)?;
        }
    }
    if i != b.len() || parts.iter().all(|p| p == "std" || p == "anon") {
        return None;
    }
    Some(parts.join("::"))
}

fn source_name(b: &[u8], i: usize) -> Option<(String, usize)> {
    let digits = b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 || digits > 4 || b[i] == b'0' {
        return None;
    }
    let n: usize = std::str::from_utf8(&b[i..i + digits]).ok()?.parse().ok()?;
    let start = i + digits;
    let id = b.get(start..start + n)?;
    if id[0].is_ascii_digit() || !id.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'$') {
        return None;
    }
    let id = std::str::from_utf8(id).ok()?;
    let name = if id.starts_with("_GLOBAL__N") { "anon" } else { id };
    Some((name.to_string(), start + n))
}

/// Skip an Itanium `I ... E` template-argument list starting at `b[i] == b'I'`.
fn skip_template_args(b: &[u8], mut i: usize) -> Option<usize> {
    let mut depth = 0usize;
    while i < b.len() {
        match b[i] {
            c if c.is_ascii_digit() => {
                let (_, ni) = source_name(b, i)?;
                i = ni;
            }
            b'S' => {
                i += 1;
                if matches!(b.get(i), Some(b't' | b'a' | b'b' | b's' | b'i' | b'o' | b'd')) {
                    i += 1;
                } else {
                    i += b[i..].iter().position(|&c| c == b'_')? + 1;
                }
            }
            b'T' => i += b[i..].iter().position(|&c| c == b'_')? + 1,
            b'L' => i += b[i..].iter().position(|&c| c == b'E')? + 1,
            b'I' | b'N' | b'X' => {
                depth += 1;
                i += 1;
            }
            b'E' => {
                depth = depth.checked_sub(1)?;
                i += 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => i += 1,
        }
    }
    None
}

pub(crate) fn sanitize_ident(s: &str) -> String {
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
    if out.is_empty() { "fn".to_string() } else { out }
}

/// Root hint of a named function, used as the prefix for names propagated from it.
fn root_hint(f: &FunctionEntry) -> Option<String> {
    match f.origin {
        NameOrigin::None => None,
        NameOrigin::Symbol => Some(sanitize_ident(&f.name)),
        _ => f.name.split_once("__").map(|(_, hint)| hint.to_string()),
    }
}

/// Name still-unnamed functions after the function they are tied to by the call graph, repeated
/// to a fixed point: a thunk (a lone jump) takes its target's hint plus `__thunk`, and a function
/// with exactly one referencing function takes that referrer's hint plus `__callee`. Hints are
/// not stacked: a chain of exclusive callees all carry the hint of the evidence-named root.
pub(crate) fn propagate_names(
    functions: &mut [FunctionEntry],
    referrers: &[AtomicU32],
    thunk_targets: &[u32],
) {
    const UNNAMED: u32 = u32::MAX;
    // Index of the evidence-named function whose hint each function carries.
    let mut root_of: Vec<u32> = functions
        .iter()
        .enumerate()
        .map(|(i, f)| if f.origin == NameOrigin::None { UNNAMED } else { i as u32 })
        .collect();
    let mut kind_of: Vec<(usize, &'static str)> = Vec::new();
    // Unnamed functions tied to exactly one other function; each round names those whose
    // partner gained a name in an earlier round.
    let mut pending: Vec<usize> = (0..functions.len())
        .into_par_iter()
        .filter(|&i| {
            let slot = referrers[i].load(Ordering::Relaxed);
            root_of[i] == UNNAMED
                && (thunk_targets[i] != u32::MAX || (slot != 0 && slot != MULTI_REFERRER))
        })
        .collect();
    for _ in 0..256 {
        let newly: Vec<(usize, u32, &'static str)> = pending
            .par_iter()
            .filter_map(|&i| {
                let t = thunk_targets[i];
                if t != u32::MAX && root_of[t as usize] != UNNAMED {
                    return Some((i, root_of[t as usize], "thunk"));
                }
                let slot = referrers[i].load(Ordering::Relaxed);
                if slot != 0 && slot != MULTI_REFERRER && root_of[(slot - 1) as usize] != UNNAMED {
                    return Some((i, root_of[(slot - 1) as usize], "callee"));
                }
                None
            })
            .collect();
        if newly.is_empty() {
            break;
        }
        for (i, root, kind) in newly {
            root_of[i] = root;
            kind_of.push((i, kind));
        }
        pending.retain(|&i| root_of[i] == UNNAMED);
    }
    let named: Vec<(usize, String)> = kind_of
        .par_iter()
        .filter_map(|&(i, kind)| {
            let hint = root_hint(&functions[root_of[i] as usize])?;
            Some((i, format!("fn_0x{:x}__{hint}__{kind}", functions[i].start_va)))
        })
        .collect();
    for (i, name) in named {
        functions[i].name = name;
        functions[i].origin = NameOrigin::Propagated;
    }
}

#[cfg(test)]
mod tests {
    use super::itanium_class_name;

    #[test]
    fn itanium_typeinfo_names() {
        assert_eq!(itanium_class_name("7Derived").as_deref(), Some("Derived"));
        assert_eq!(itanium_class_name("N6icu_779FormatterE").as_deref(), Some("icu_77::Formatter"));
        assert_eq!(itanium_class_name("St9exception").as_deref(), Some("std::exception"));
        assert_eq!(itanium_class_name("NSt4__Cr8ios_baseE").as_deref(), Some("std::__Cr::ios_base"));
        assert_eq!(
            itanium_class_name("N12_GLOBAL__N_14ImplE").as_deref(),
            Some("anon::Impl")
        );
        assert_eq!(
            itanium_class_name("N2v88internal6VectorIiLi3EEE").as_deref(),
            Some("v8::internal::Vector")
        );
        assert_eq!(itanium_class_name("4Base5Other"), None);
        assert_eq!(itanium_class_name("hello world"), None);
        assert_eq!(itanium_class_name("N3fooE junk"), None);
        assert_eq!(itanium_class_name(""), None);
    }
}
