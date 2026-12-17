use crate::{BinaryFormat, BinaryImage, FunctionIndex, IndexKind};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolchainInfo {
    pub languages: Vec<String>,
    pub compilers: Vec<String>,
    pub linker: Option<String>,
    pub runtimes: Vec<String>,
}

const XOR_KEY: u8 = 0x5a;

const FLAG_RUST_GDB: u32 = 1 << 0;
const FLAG_RUST_SYM: u32 = 1 << 1;
const FLAG_RUSTC_PATH: u32 = 1 << 2;
const FLAG_CPP: u32 = 1 << 3;
const FLAG_LIBCXX: u32 = 1 << 4;
const FLAG_LIBSTDCXX: u32 = 1 << 5;
const FLAG_V8: u32 = 1 << 6;
const FLAG_MIMALLOC: u32 = 1 << 7;
const FLAG_JEMALLOC: u32 = 1 << 8;
const FLAG_TCMALLOC: u32 = 1 << 9;
const FLAG_MUSL: u32 = 1 << 10;
const FLAG_GLIBC: u32 = 1 << 11;
const FLAG_CGO: u32 = 1 << 12;

/// Compile-time XOR encoder so `diego`'s own `.rodata` never contains raw target signatures
/// when `diego info` inspects a `diego` binary itself.
const fn xor_encode<const N: usize>(src: &[u8; N]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = src[i] ^ XOR_KEY;
        i += 1;
    }
    out
}

const ENC_RUST_GDB: [u8; 32] = xor_encode(b"gdb_load_rust_pretty_printers.py");
const ENC_RUST_EH: [u8; 19] = xor_encode(b"rust_eh_personality");
const ENC_RUST_UNWIND: [u8; 17] = xor_encode(b"rust_begin_unwind");
const ENC_RUST_ALLOC: [u8; 12] = xor_encode(b"__rust_alloc");
const ENC_RUSTC_SLASH: [u8; 7] = xor_encode(b"/rustc/");
const ENC_GXX_PERS: [u8; 20] = xor_encode(b"__gxx_personality_v0");
const ENC_CXA_PURE: [u8; 18] = xor_encode(b"__cxa_pure_virtual");
const ENC_CXA_THROW: [u8; 11] = xor_encode(b"__cxa_throw");
const ENC_ST9_EXC: [u8; 12] = xor_encode(b"St9exception");
const ENC_NST3_1: [u8; 7] = xor_encode(b"NSt3__1");
const ENC_NST7_CXX11: [u8; 11] = xor_encode(b"NSt7__cxx11");
const ENC_GLIBCXX: [u8; 8] = xor_encode(b"GLIBCXX_");
const ENC_MSVC_RTTI: [u8; 15] = xor_encode(b".?AVtype_info@@");
const ENC_V8_INT: [u8; 14] = xor_encode(b"v8::internal::");
const ENC_MIMALLOC_ENV: [u8; 15] = xor_encode(b"MIMALLOC_PURGE_");
const ENC_MIMALLOC_OPT: [u8; 11] = xor_encode(b"mimalloc_%s");
const ENC_JEMALLOC_TAG: [u8; 11] = xor_encode(b"<jemalloc>:");
const ENC_JEMALLOC_SYM: [u8; 9] = xor_encode(b"_rjem_je_");
const ENC_TCMALLOC_ENV: [u8; 9] = xor_encode(b"TCMALLOC_");
const ENC_TCMALLOC_NS: [u8; 10] = xor_encode(b"tcmalloc::");
const ENC_MUSL_LOC: [u8; 13] = xor_encode(b"MUSL_LOCPATH\0");
const ENC_MUSL_LIBC: [u8; 11] = xor_encode(b"musl libc (");
const ENC_GLIBC_VER: [u8; 8] = xor_encode(b"GLIBC_2.");
const ENC_CGO_INIT: [u8; 10] = xor_encode(b"x_cgo_init");
const ENC_RNV: [u8; 4] = xor_encode(b"_RNv");
const ENC_ZNST: [u8; 5] = xor_encode(b"_ZNSt");
const ENC_ZNKST: [u8; 6] = xor_encode(b"_ZNKSt");
const ENC_ZTI: [u8; 4] = xor_encode(b"_ZTI");
const ENC_ZTV: [u8; 4] = xor_encode(b"_ZTV");
const ENC_CXA_PRE: [u8; 6] = xor_encode(b"__cxa_");
const ENC_X_CGO: [u8; 6] = xor_encode(b"x_cgo_");
const ENC_CROSSCALL2: [u8; 10] = xor_encode(b"crosscall2");

fn xor_decode(enc: &[u8]) -> String {
    let bytes: Vec<u8> = enc.iter().map(|&b| b ^ XOR_KEY).collect();
    String::from_utf8(bytes).expect("valid ascii")
}

struct NeedleTable {
    needles: Vec<(Vec<u8>, u32)>,
    first_mask: [u32; 256],
    max_len: usize,
}

fn needle_table() -> &'static NeedleTable {
    static TABLE: OnceLock<NeedleTable> = OnceLock::new();
    TABLE.get_or_init(|| {
        let raw: &[(&[u8], u32)] = &[
            (&ENC_RUST_GDB, FLAG_RUST_GDB),
            (&ENC_RUST_EH, FLAG_RUST_SYM),
            (&ENC_RUST_UNWIND, FLAG_RUST_SYM),
            (&ENC_RUST_ALLOC, FLAG_RUST_SYM),
            (&ENC_RUSTC_SLASH, FLAG_RUSTC_PATH),
            (&ENC_GXX_PERS, FLAG_CPP),
            (&ENC_CXA_PURE, FLAG_CPP),
            (&ENC_CXA_THROW, FLAG_CPP),
            (&ENC_ST9_EXC, FLAG_CPP),
            (&ENC_NST3_1, FLAG_CPP | FLAG_LIBCXX),
            (&ENC_NST7_CXX11, FLAG_CPP | FLAG_LIBSTDCXX),
            (&ENC_GLIBCXX, FLAG_CPP | FLAG_LIBSTDCXX),
            (&ENC_MSVC_RTTI, FLAG_CPP),
            (&ENC_V8_INT, FLAG_CPP | FLAG_V8),
            (&ENC_MIMALLOC_ENV, FLAG_MIMALLOC),
            (&ENC_MIMALLOC_OPT, FLAG_MIMALLOC),
            (&ENC_JEMALLOC_TAG, FLAG_JEMALLOC),
            (&ENC_JEMALLOC_SYM, FLAG_JEMALLOC),
            (&ENC_TCMALLOC_ENV, FLAG_TCMALLOC),
            (&ENC_TCMALLOC_NS, FLAG_TCMALLOC),
            (&ENC_MUSL_LOC, FLAG_MUSL),
            (&ENC_MUSL_LIBC, FLAG_MUSL),
            (&ENC_GLIBC_VER, FLAG_GLIBC),
            (&ENC_CGO_INIT, FLAG_CGO),
        ];

        let mut needles = Vec::with_capacity(raw.len());
        let mut first_mask = [0u32; 256];
        let mut max_len = 0usize;

        for (idx, &(enc, flag)) in raw.iter().enumerate() {
            let dec: Vec<u8> = enc.iter().map(|&b| b ^ XOR_KEY).collect();
            first_mask[dec[0] as usize] |= 1u32 << idx;
            max_len = max_len.max(dec.len());
            needles.push((dec, flag));
        }

        NeedleTable {
            needles,
            first_mask,
            max_len,
        }
    })
}

pub fn detect_toolchain(img: &BinaryImage, idx: Option<&FunctionIndex>) -> ToolchainInfo {
    let mut languages = Vec::new();
    let mut compilers = Vec::new();
    let mut linker: Option<String> = None;
    let mut runtimes = Vec::new();

    // 1. Parse `.comment` compiler & linker strings when retained
    let mut comment_has_rustc = false;
    let mut comment_has_c_compiler = false;
    if let Some(sec) = img.section(".comment") {
        if let Some(bytes) = img.section_bytes(sec) {
            for raw_part in bytes.split(|&b| b == 0) {
                let s = String::from_utf8_lossy(raw_part).trim().to_string();
                if s.is_empty() {
                    continue;
                }
                if let Some(rest) = s.strip_prefix("Linker: ") {
                    if linker.is_none() {
                        linker = Some(rest.trim().to_string());
                    }
                } else if s.starts_with("mold ")
                    || s.starts_with("LLD ")
                    || s.starts_with("GNU ld")
                    || s.starts_with("GNU gold")
                {
                    if linker.is_none() {
                        linker = Some(s);
                    }
                } else if s.starts_with("rustc ") {
                    comment_has_rustc = true;
                    push_unique(&mut compilers, s);
                } else if s.contains("clang version ") || s.starts_with("GCC:") {
                    comment_has_c_compiler = true;
                    push_unique(&mut compilers, s);
                }
            }
        }
    }

    // 2. Check `.interp` for dynamic libc loader
    let mut interp_str = String::new();
    if let Some(sec) = img.section(".interp") {
        if let Some(bytes) = img.section_bytes(sec) {
            interp_str = String::from_utf8_lossy(bytes)
                .trim_end_matches('\0')
                .trim()
                .to_string();
        }
    }

    // 3. Fast parallel single-pass scan across non-executable sections (or segments)
    let (flags, rustc_commit) = scan_binary_markers(img);

    // 4. Go detection
    let is_go = idx.map(|i| i.kind == IndexKind::GoPclntab).unwrap_or(false)
        || [
            ".gopclntab",
            "__gopclntab",
            ".go.buildinfo",
            "__go_buildinfo",
            ".go.module",
        ]
        .iter()
        .any(|name| img.section(name).is_some());

    if is_go {
        push_unique(&mut languages, "go".into());
        if let Some(ver) = idx.and_then(|i| i.go_version.as_deref()) {
            push_unique(&mut compilers, ver.to_string());
        } else {
            push_unique(&mut compilers, "gc (go)".into());
        }
    }

    // 5. Rust detection & toolchain version recovery
    let fallback_files;
    let recovered_files: &[String] = if let Some(i) = idx {
        &i.recovered_files
    } else {
        fallback_files = crate::ehframe::scan_rust_panic_locations(img).1;
        &fallback_files
    };

    let sym_rnv = xor_decode(&ENC_RNV);
    let sym_rust_eh = xor_decode(&ENC_RUST_EH);
    let sym_rust_unwind = xor_decode(&ENC_RUST_UNWIND);
    let sym_rust_alloc = xor_decode(&ENC_RUST_ALLOC);
    let has_sym_rust = img.symbols.values().any(|s| {
        s.starts_with(&sym_rnv)
            || s == &sym_rust_eh
            || s == &sym_rust_unwind
            || s == &sym_rust_alloc
    });

    let is_rust = comment_has_rustc
        || !recovered_files.is_empty()
        || img.section(".dep-v0").is_some()
        || (flags & (FLAG_RUST_GDB | FLAG_RUST_SYM | FLAG_RUSTC_PATH)) != 0
        || has_sym_rust;

    if is_rust {
        push_unique(&mut languages, "rust".into());
        if !comment_has_rustc {
            if let Some(ver) = extract_rustc_version_from_paths(recovered_files) {
                push_unique(&mut compilers, format!("rustc {ver}"));
            } else if let Some(hash) = rustc_commit {
                push_unique(&mut compilers, format!("rustc ({hash})"));
            } else {
                push_unique(&mut compilers, "rustc".into());
            }
        }
    }

    // 6. C++ detection (exclude Rust legacy `_ZN<len><crate>...17h<hex>E` mangling;
    // Itanium `_ZNSt` / `_ZNKSt` is the C++-only `::std::` substitution without length digits)
    let has_lcxx_sec = img.section("__lcxx_override").is_some();
    let sym_znst = xor_decode(&ENC_ZNST);
    let sym_znkst = xor_decode(&ENC_ZNKST);
    let sym_zti = xor_decode(&ENC_ZTI);
    let sym_ztv = xor_decode(&ENC_ZTV);
    let sym_cxa = xor_decode(&ENC_CXA_PRE);
    let sym_gxx_pers = xor_decode(&ENC_GXX_PERS);
    let has_sym_cpp = img.symbols.values().any(|s| {
        s.starts_with(&sym_znst)
            || s.starts_with(&sym_znkst)
            || s.starts_with(&sym_zti)
            || s.starts_with(&sym_ztv)
            || s.starts_with(&sym_cxa)
            || s == &sym_gxx_pers
    });
    let is_cpp = has_lcxx_sec || (flags & FLAG_CPP) != 0 || has_sym_cpp;
    if is_cpp {
        push_unique(&mut languages, "c++".into());
    }

    // 7. C / cgo detection
    let sym_xcgo = xor_decode(&ENC_X_CGO);
    let sym_crosscall2 = xor_decode(&ENC_CROSSCALL2);
    let has_cgo = is_go
        && ((flags & FLAG_CGO) != 0
            || img
                .symbols
                .values()
                .any(|s| s.starts_with(&sym_xcgo) || s == &sym_crosscall2));
    if has_cgo {
        push_unique(&mut runtimes, "cgo".into());
        if !is_cpp {
            push_unique(&mut languages, "c".into());
        }
    } else if languages.is_empty()
        && (comment_has_c_compiler
            || (flags & (FLAG_GLIBC | FLAG_MUSL)) != 0
            || !interp_str.is_empty())
    {
        push_unique(&mut languages, "c".into());
    }

    // 8. Standard libraries, embeddable engines, allocators, and libc
    if has_lcxx_sec || (flags & FLAG_LIBCXX) != 0 {
        push_unique(&mut runtimes, "libc++".into());
    }
    if (flags & FLAG_LIBSTDCXX) != 0 {
        push_unique(&mut runtimes, "libstdc++".into());
    }
    if (flags & FLAG_V8) != 0 {
        push_unique(&mut runtimes, "v8".into());
    }
    if (flags & FLAG_MIMALLOC) != 0 {
        push_unique(&mut runtimes, "mimalloc".into());
    }
    if (flags & FLAG_JEMALLOC) != 0 {
        push_unique(&mut runtimes, "jemalloc".into());
    }
    if (flags & FLAG_TCMALLOC) != 0 || img.section("google_malloc").is_some() {
        push_unique(&mut runtimes, "tcmalloc".into());
    }
    if (flags & FLAG_MUSL) != 0 || interp_str.contains("ld-musl-") {
        push_unique(&mut runtimes, "musl".into());
    }
    if (flags & FLAG_GLIBC) != 0 || interp_str.contains("ld-linux") {
        push_unique(&mut runtimes, "glibc".into());
    }

    // 9. Linker inference when `.comment` was stripped or omitted
    if linker.is_none() {
        if is_go && !has_cgo && interp_str.is_empty() {
            linker = Some("go cmd/link".into());
        } else if img.format == BinaryFormat::Elf64 && !img.is_pie {
            if img.min_load_vaddr == 0x20_0000 {
                linker = Some("lld/mold (0x200000 ET_EXEC base)".into());
            } else if img.min_load_vaddr == 0x40_0000 {
                linker = Some("bfd/gold (0x400000 ET_EXEC base)".into());
            }
        }
    }

    ToolchainInfo {
        languages,
        compilers,
        linker,
        runtimes,
    }
}

fn scan_binary_markers(img: &BinaryImage) -> (u32, Option<String>) {
    let table = needle_table();
    let mut slices: Vec<&[u8]> = Vec::new();

    if !img.sections.is_empty() {
        for sec in &img.sections {
            if sec.executable || sec.size == 0 {
                continue;
            }
            if matches!(
                sec.name.as_str(),
                ".eh_frame"
                    | "__eh_frame"
                    | ".eh_frame_hdr"
                    | ".rela.dyn"
                    | ".rela.plt"
                    | ".symtab"
                    | ".dynsym"
            ) {
                continue;
            }
            if let Some(bytes) = img.section_bytes(sec) {
                slices.push(bytes);
            }
        }
    }
    if slices.is_empty() {
        let d = img.data();
        let has_non_exec = img.segments.iter().any(|s| !s.executable && s.filesz > 0);
        for seg in &img.segments {
            if has_non_exec && seg.executable {
                continue;
            }
            if seg.offset + seg.filesz <= d.len() {
                slices.push(&d[seg.offset..seg.offset + seg.filesz]);
            }
        }
    }

    const CHUNK: usize = 512 * 1024;
    let overlap = table.max_len + 48;
    let mut windows: Vec<&[u8]> = Vec::new();
    for s in slices {
        if s.len() <= CHUNK {
            windows.push(s);
        } else {
            let mut pos = 0usize;
            while pos < s.len() {
                let end = (pos + CHUNK + overlap).min(s.len());
                windows.push(&s[pos..end]);
                pos += CHUNK;
            }
        }
    }

    windows
        .into_par_iter()
        .map(|buf| {
            let mut local_flags = 0u32;
            let mut local_hash: Option<String> = None;
            for i in 0..buf.len() {
                let mut mask = table.first_mask[buf[i] as usize];
                if mask == 0 {
                    continue;
                }
                while mask != 0 {
                    let ni = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    let (ref needle, flag) = table.needles[ni];
                    if (local_flags & flag) == flag && flag != FLAG_RUSTC_PATH {
                        continue;
                    }
                    if i + needle.len() <= buf.len() && &buf[i..i + needle.len()] == needle.as_slice()
                    {
                        local_flags |= flag;
                        if flag == FLAG_RUSTC_PATH && local_hash.is_none() {
                            let rest = &buf[i + needle.len()..];
                            if rest.len() >= 40
                                && rest[..40].iter().all(|b| b.is_ascii_hexdigit())
                            {
                                local_hash =
                                    Some(String::from_utf8_lossy(&rest[..12]).into_owned());
                            }
                        }
                    }
                }
            }
            (local_flags, local_hash)
        })
        .reduce(
            || (0u32, None),
            |(f1, h1), (f2, h2)| (f1 | f2, h1.or(h2)),
        )
}

fn extract_rustc_version_from_paths(paths: &[String]) -> Option<String> {
    for p in paths {
        for marker in ["rust-toolchain/", "/rust-", "/rustc-"] {
            if let Some(pos) = p.find(marker) {
                let after = &p[pos + marker.len()..];
                let seg = after.split('/').next().unwrap_or("");
                let clean = seg.trim_end_matches("-src");
                if is_semver_like(clean) {
                    return Some(clean.to_string());
                }
            }
        }
        if let Some(pos) = p.find("/rustc/") {
            let after = &p[pos + 7..];
            let seg = after.split('/').next().unwrap_or("");
            if seg.len() == 40 && seg.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(format!("({})", &seg[..12]));
            }
        }
    }
    None
}

fn is_semver_like(s: &str) -> bool {
    let base = s.split('-').next().unwrap_or("");
    let mut parts = base.split('.');
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !a.is_empty()
        && !b.is_empty()
        && !c.is_empty()
        && a.bytes().all(|ch| ch.is_ascii_digit())
        && b.bytes().all(|ch| ch.is_ascii_digit())
        && c.bytes().all(|ch| ch.is_ascii_digit())
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}
