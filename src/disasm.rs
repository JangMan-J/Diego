use crate::image::{BinaryImage, read_le_u32};
use crate::names::{VtableKind, extract_vtables};
use crate::rtti::extract_strings;
use crate::{Arch, FunctionEntry, FunctionIndex, GoStringLiteral};
use anyhow::{Result, bail};
use clap::ValueEnum;
use iced_x86::{Decoder, DecoderOptions, Formatter, GasFormatter, Instruction, IntelFormatter, OpKind};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum DisasmSyntax {
    #[default]
    Intel,
    Att,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisasmLine {
    pub va: u64,
    pub bytes_hex: String,
    pub text: String,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisasmFunction {
    pub name: String,
    pub start_va: u64,
    pub end_va: u64,
    pub source: String,
    pub lines: Vec<DisasmLine>,
}

pub fn disassemble_function(
    img: &BinaryImage,
    idx: &FunctionIndex,
    func: &FunctionEntry,
    syntax: DisasmSyntax,
    max_insns: usize,
) -> Result<DisasmFunction> {
    let size = func.size() as usize;
    let Some(code) = img.slice_at_va(func.start_va, size) else {
        bail!(
            "unable to slice code bytes for {} at 0x{:x}..0x{:x}",
            func.name,
            func.start_va,
            func.end_va
        );
    };

    let scoped_lits = extract_strings(img, idx, Some(std::slice::from_ref(func)), 2, 512);
    let mut lit_by_site: HashMap<u64, &GoStringLiteral> = HashMap::new();
    let mut lit_by_va: HashMap<u64, &GoStringLiteral> = HashMap::new();
    for lit in &scoped_lits {
        if let Some(site) = lit.ref_from_va {
            lit_by_site.entry(site).or_insert(lit);
        }
        lit_by_va.entry(lit.va).or_insert(lit);
    }

    let fallback_vtables;
    let vtables: &[_] = if !idx.vtables.is_empty() {
        &idx.vtables
    } else {
        fallback_vtables = extract_vtables(img, idx);
        &fallback_vtables
    };
    let mut vtable_labels: HashMap<u64, String> = HashMap::with_capacity(vtables.len());
    for vt in vtables {
        let label = match vt.kind {
            VtableKind::CppRtti => format!("vtable {}", vt.name),
            VtableKind::RustTrait => format!("vtable {}", vt.name),
        };
        vtable_labels.entry(vt.va).or_insert_with(|| label.clone());
        if vt.kind == VtableKind::CppRtti {
            vtable_labels
                .entry(vt.va.wrapping_sub(16))
                .or_insert_with(|| format!("_ZTV {}", vt.name));
        }
    }

    let ctx = AnnotCtx {
        img,
        idx,
        func,
        lit_by_site,
        lit_by_va,
        vtable_labels,
    };

    let lines = match img.arch {
        Arch::X86_64 => disasm_x86_64(code, &ctx, syntax, max_insns),
        Arch::Aarch64 => disasm_aarch64(code, &ctx, max_insns),
    };

    Ok(DisasmFunction {
        name: func.name.clone(),
        start_va: func.start_va,
        end_va: func.end_va,
        source: func.source.clone(),
        lines,
    })
}

struct AnnotCtx<'a> {
    img: &'a BinaryImage,
    idx: &'a FunctionIndex,
    func: &'a FunctionEntry,
    lit_by_site: HashMap<u64, &'a GoStringLiteral>,
    lit_by_va: HashMap<u64, &'a GoStringLiteral>,
    vtable_labels: HashMap<u64, String>,
}

impl<'a> AnnotCtx<'a> {
    fn describe_code_target(&self, target_va: u64) -> Option<String> {
        if target_va >= self.func.start_va && target_va < self.func.end_va {
            return None;
        }
        let hit = self.idx.function_at(target_va)?;
        if hit.start_va == target_va {
            Some(format!("-> {}", hit.name))
        } else {
            Some(format!("-> {}+0x{:x}", hit.name, target_va - hit.start_va))
        }
    }

    fn describe_addr(&self, site_va: u64, addr: u64, allow_deref: bool) -> Option<String> {
        if let Some(lit) = self.lit_by_site.get(&site_va).or_else(|| self.lit_by_va.get(&addr)) {
            return Some(format_str_comment(&lit.value, lit.len));
        }
        if let Some(vt) = self.vtable_labels.get(&addr) {
            return Some(vt.clone());
        }
        if let Some(f) = self.idx.function_at(addr) {
            if f.start_va == addr {
                return Some(format!("&{}", f.name));
            }
        }
        if !self.is_non_exec(addr) {
            return None;
        }
        if allow_deref {
            if let Some(ptr) = self.img.read_u64_relocated(addr) {
                if let Some(vt) = self.vtable_labels.get(&ptr) {
                    return Some(format!("got -> {vt} (0x{ptr:x})"));
                }
                if let Some(f) = self.idx.function_at(ptr) {
                    if f.start_va == ptr {
                        return Some(format!("got -> {} (0x{ptr:x})", f.name));
                    }
                }
                // Check `(ptr, len)` string header at `addr`
                if let Some(slen) = self.img.read_u64_raw(addr + 8) {
                    if (2..=256).contains(&slen) && !self.is_exec(ptr) {
                        if let Some(sb) = self.img.slice_at_va(ptr, slen as usize) {
                            if let Ok(s) = std::str::from_utf8(sb) {
                                if is_mostly_printable(s) {
                                    return Some(format_str_comment(s, slen as usize));
                                }
                            }
                        }
                    }
                }
            }
        }
        // Fallback NUL-terminated printable string at `addr`
        if let Some(rem) = self.img.slice_from_va(addr) {
            let cap = rem.len().min(129);
            if let Some(nul) = rem[..cap].iter().position(|&b| b == 0) {
                if nul >= 3 {
                    if let Ok(s) = std::str::from_utf8(&rem[..nul]) {
                        if is_mostly_printable(s) {
                            return Some(format_str_comment(s, nul));
                        }
                    }
                }
            }
        }
        None
    }

    fn is_exec(&self, va: u64) -> bool {
        self.img
            .segments
            .iter()
            .any(|s| s.executable && va >= s.vaddr && va < s.vaddr + s.filesz as u64)
    }

    fn is_non_exec(&self, va: u64) -> bool {
        if !self.img.sections.is_empty() {
            self.img.sections.iter().any(|s| {
                !s.executable && s.vaddr != 0 && va >= s.vaddr && va < s.vaddr + s.size as u64
            })
        } else {
            self.img
                .segments
                .iter()
                .any(|s| !s.executable && va >= s.vaddr && va < s.vaddr + s.filesz as u64)
        }
    }
}

fn disasm_x86_64(
    code: &[u8],
    ctx: &AnnotCtx<'_>,
    syntax: DisasmSyntax,
    max_insns: usize,
) -> Vec<DisasmLine> {
    let mut decoder = Decoder::with_ip(64, code, ctx.func.start_va, DecoderOptions::NONE);
    let mut intel_fmt = IntelFormatter::new();
    let mut gas_fmt = GasFormatter::new();
    let mut insn = Instruction::default();
    let mut out = Vec::new();

    while decoder.can_decode() {
        if max_insns > 0 && out.len() >= max_insns {
            break;
        }
        decoder.decode_out(&mut insn);
        let ip = insn.ip();
        let off = (ip - ctx.func.start_va) as usize;
        let end = (off + insn.len()).min(code.len());
        let bytes_hex = hex_encode(&code[off..end]);

        let mut text = String::new();
        match syntax {
            DisasmSyntax::Intel => intel_fmt.format(&insn, &mut text),
            DisasmSyntax::Att => gas_fmt.format(&insn, &mut text),
        }

        let mut notes: Vec<String> = Vec::new();

        if matches!(
            insn.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        ) {
            if let Some(c) = ctx.describe_code_target(insn.near_branch_target()) {
                notes.push(c);
            }
        }

        if insn.is_ip_rel_memory_operand() {
            let mem_va = insn.ip_rel_memory_address();
            if let Some(c) = ctx.describe_addr(ip, mem_va, true) {
                notes.push(c);
            } else {
                notes.push(format!("0x{mem_va:x}"));
            }
        } else if let Some(lit) = ctx.lit_by_site.get(&ip) {
            notes.push(format_str_comment(&lit.value, lit.len));
        }

        for op_i in 0..insn.op_count() {
            match insn.op_kind(op_i) {
                OpKind::Immediate64 => {
                    let imm = insn.immediate64();
                    if !ctx.img.is_pie {
                        if let Some(c) = ctx.describe_addr(ip, imm, true) {
                            notes.push(c);
                            continue;
                        }
                    }
                    if let Some(ascii) = ascii_from_le_bytes(&imm.to_le_bytes()) {
                        notes.push(format!("ascii {ascii:?}"));
                    }
                }
                OpKind::Immediate32 | OpKind::Immediate32to64 => {
                    let imm32 = insn.immediate32();
                    let cand_va = if insn.op_kind(op_i) == OpKind::Immediate32to64 {
                        (imm32 as i32 as i64) as u64
                    } else {
                        imm32 as u64
                    };
                    if !ctx.img.is_pie && cand_va >= ctx.img.min_load_vaddr {
                        if let Some(c) = ctx.describe_addr(ip, cand_va, true) {
                            notes.push(c);
                            continue;
                        }
                    }
                    if let Some(ascii) = ascii_from_le_bytes(&imm32.to_le_bytes()) {
                        notes.push(format!("ascii {ascii:?}"));
                    }
                }
                _ => {}
            }
        }

        let comment = if notes.is_empty() {
            None
        } else {
            Some(notes.join("; "))
        };

        out.push(DisasmLine {
            va: ip,
            bytes_hex,
            text,
            comment,
        });
    }

    out
}

fn disasm_aarch64(code: &[u8], ctx: &AnnotCtx<'_>, max_insns: usize) -> Vec<DisasmLine> {
    let mut out = Vec::new();
    let mut adrp_regs = [0u64; 32];
    let mut movk_regs = [0u64; 32];

    for i in (0..code.len().saturating_sub(3)).step_by(4) {
        if max_insns > 0 && out.len() >= max_insns {
            break;
        }
        let insn = read_le_u32(code, i);
        let pc = ctx.func.start_va + i as u64;
        let bytes_hex = hex_encode(&code[i..i + 4]);
        let mut notes: Vec<String> = Vec::new();

        let top6 = insn >> 26;
        let text = if insn == 0xd65f_03c0 {
            "ret".to_string()
        } else if insn == 0xd503_201f {
            "nop".to_string()
        } else if top6 == 0b100101 || top6 == 0b000101 {
            let mnem = if top6 == 0b100101 { "bl" } else { "b" };
            let mut imm26 = (insn & 0x03ff_ffff) as i64;
            if (imm26 & (1 << 25)) != 0 {
                imm26 -= 1 << 26;
            }
            let dest = pc.wrapping_add((imm26 << 2) as u64);
            if let Some(c) = ctx.describe_code_target(dest) {
                notes.push(c);
            }
            format!("{mnem} 0x{dest:x}")
        } else if (insn & 0xff00_0010) == 0x5400_0000 {
            let mut imm19 = ((insn >> 5) & 0x7ffff) as i64;
            if (imm19 & (1 << 18)) != 0 {
                imm19 -= 1 << 19;
            }
            let dest = pc.wrapping_add((imm19 << 2) as u64);
            let cond = arm64_cond_name(insn & 0xf);
            format!("b.{cond} 0x{dest:x}")
        } else if (insn & 0xffff_fc1f) == 0xd63f_0000 || (insn & 0xffff_fc1f) == 0xd61f_0000 {
            let mnem = if (insn & 0x0020_0000) != 0 { "blr" } else { "br" };
            let rn = (insn >> 5) & 0x1f;
            format!("{mnem} x{rn}")
        } else if (insn & 0x9f00_0000) == 0x9000_0000 {
            let rd = (insn & 0x1f) as usize;
            let immlo = ((insn >> 29) & 0x3) as i64;
            let immhi = (((insn >> 5) & 0x7ffff) as i64) << 2;
            let mut imm = immhi | immlo;
            if (imm & (1 << 20)) != 0 {
                imm -= 1 << 21;
            }
            let page = (pc & !0xfff).wrapping_add((imm << 12) as u64);
            adrp_regs[rd] = page;
            format!("adrp x{rd}, 0x{page:x}")
        } else if (insn & 0xff80_0000) == 0x9100_0000 {
            let rd = (insn & 0x1f) as usize;
            let rn = ((insn >> 5) & 0x1f) as usize;
            let imm12 = ((insn >> 10) & 0xfff) as u64;
            let shift = if ((insn >> 22) & 1) != 0 { 12 } else { 0 };
            let val = imm12 << shift;
            if adrp_regs[rn] != 0 && rn != 31 {
                let target = adrp_regs[rn].wrapping_add(val);
                if let Some(c) = ctx.describe_addr(pc, target, true) {
                    notes.push(c);
                } else {
                    notes.push(format!("0x{target:x}"));
                }
            }
            adrp_regs[rd] = 0;
            format!("add x{rd}, x{rn}, #0x{val:x}")
        } else if (insn & 0xffc0_0000) == 0xf940_0000 {
            let rt = (insn & 0x1f) as usize;
            let rn = ((insn >> 5) & 0x1f) as usize;
            let off = (((insn >> 10) & 0xfff) as u64) << 3;
            if adrp_regs[rn] != 0 && rn != 31 {
                let target = adrp_regs[rn].wrapping_add(off);
                if let Some(c) = ctx.describe_addr(pc, target, true) {
                    notes.push(c);
                } else {
                    notes.push(format!("0x{target:x}"));
                }
            }
            adrp_regs[rt] = 0;
            format!("ldr x{rt}, [x{rn}, #0x{off:x}]")
        } else if (insn & 0x7f80_0000) == 0x5280_0000 {
            let rd = (insn & 0x1f) as usize;
            let hw = ((insn >> 21) & 0x3) * 16;
            let imm16 = ((insn >> 5) & 0xffff) as u64;
            movk_regs[rd] = imm16 << hw;
            let rch = if (insn >> 31) != 0 { 'x' } else { 'w' };
            format!("movz {rch}{rd}, #0x{imm16:x}, lsl #{hw}")
        } else if (insn & 0x7f80_0000) == 0x7280_0000 {
            let rd = (insn & 0x1f) as usize;
            let hw = ((insn >> 21) & 0x3) * 16;
            let imm16 = ((insn >> 5) & 0xffff) as u64;
            movk_regs[rd] = (movk_regs[rd] & !(0xffffu64 << hw)) | (imm16 << hw);
            if let Some(ascii) = ascii_from_le_bytes(&movk_regs[rd].to_le_bytes()) {
                notes.push(format!("ascii {ascii:?}"));
            } else if let Some(ascii4) = ascii_from_le_bytes(&(movk_regs[rd] as u32).to_le_bytes())
            {
                notes.push(format!("ascii {ascii4:?}"));
            }
            let rch = if (insn >> 31) != 0 { 'x' } else { 'w' };
            format!("movk {rch}{rd}, #0x{imm16:x}, lsl #{hw}")
        } else {
            format!(".inst 0x{insn:08x}")
        };

        if notes.is_empty() {
            if let Some(lit) = ctx.lit_by_site.get(&pc) {
                notes.push(format_str_comment(&lit.value, lit.len));
            }
        }

        let comment = if notes.is_empty() {
            None
        } else {
            Some(notes.join("; "))
        };
        out.push(DisasmLine {
            va: pc,
            bytes_hex,
            text,
            comment,
        });
    }

    out
}

fn arm64_cond_name(c: u32) -> &'static str {
    match c {
        0 => "eq",
        1 => "ne",
        2 => "cs",
        3 => "cc",
        4 => "mi",
        5 => "pl",
        6 => "vs",
        7 => "vc",
        8 => "hi",
        9 => "ls",
        10 => "ge",
        11 => "lt",
        12 => "gt",
        13 => "le",
        _ => "al",
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn ascii_from_le_bytes(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 4 || !bytes.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        return None;
    }
    let alnum = bytes.iter().filter(|b| b.is_ascii_alphanumeric()).count();
    if alnum * 2 < bytes.len() {
        return None;
    }
    std::str::from_utf8(bytes).ok().map(|s| s.to_string())
}

fn is_mostly_printable(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r') || b >= 0x80)
}

fn format_str_comment(s: &str, total_len: usize) -> String {
    let preview: String = s.chars().take(64).collect();
    if s.chars().count() > 64 {
        format!("{preview:?}... ({total_len}B)")
    } else {
        format!("{preview:?} ({total_len}B)")
    }
}
