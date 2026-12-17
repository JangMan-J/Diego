use crate::Arch;
use crate::image::{BinaryImage, read_le_u32};
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeRefKind {
    DirectCall,
    TailJump,
    GotCall,
    GotJump,
    AddrLoad,
    MemLoad,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeRef {
    pub site_va: u64,
    pub target_va: u64,
    pub via_va: Option<u64>,
    pub deref_va: Option<u64>,
    pub kind: CodeRefKind,
}

/// Walk decoded instructions in `code` (mapped at `base_va`) along true instruction boundaries
/// and invoke `visit` for each outgoing call, tail jump, `.got` indirection, PC-relative load,
/// or fixed-address pointer immediate.
pub fn visit_code_refs(
    img: &BinaryImage,
    base_va: u64,
    code: &[u8],
    visit: impl FnMut(CodeRef),
) {
    match img.arch {
        Arch::X86_64 => visit_x86_64(img, base_va, code, visit),
        Arch::Aarch64 => visit_aarch64(img, base_va, code, visit),
    }
}

/// If `code` (mapped at `[start_va, start_va + code.len())`) is a short jump thunk forwarding
/// unconditionally to another address, return that target virtual address.
pub fn detect_thunk_target(img: &BinaryImage, start_va: u64, code: &[u8]) -> Option<u64> {
    match img.arch {
        Arch::X86_64 => detect_x86_64_thunk(img, start_va, code),
        Arch::Aarch64 => detect_aarch64_thunk(img, start_va, code),
    }
}

#[inline]
fn is_near_branch(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    )
}

fn visit_x86_64(
    img: &BinaryImage,
    base_va: u64,
    code: &[u8],
    mut visit: impl FnMut(CodeRef),
) {
    let mut decoder = Decoder::with_ip(64, code, base_va, DecoderOptions::NONE);
    let mut insn = Instruction::default();

    while decoder.can_decode() {
        decoder.decode_out(&mut insn);
        let ip = insn.ip();

        match insn.mnemonic() {
            Mnemonic::Call => {
                if is_near_branch(insn.op0_kind()) {
                    visit(CodeRef {
                        site_va: ip,
                        target_va: insn.near_branch_target(),
                        via_va: None,
                        deref_va: None,
                        kind: CodeRefKind::DirectCall,
                    });
                } else if insn.is_ip_rel_memory_operand() {
                    let got_va = insn.ip_rel_memory_address();
                    if img.is_data_va(got_va, 8) {
                        if let Some(dest) = img.read_u64_relocated(got_va) {
                            visit(CodeRef {
                                site_va: ip,
                                target_va: dest,
                                via_va: Some(got_va),
                                deref_va: None,
                                kind: CodeRefKind::GotCall,
                            });
                        } else {
                            visit(CodeRef {
                                site_va: ip,
                                target_va: got_va,
                                via_va: None,
                                deref_va: None,
                                kind: CodeRefKind::MemLoad,
                            });
                        }
                    }
                }
            }
            Mnemonic::Jmp => {
                if is_near_branch(insn.op0_kind()) {
                    visit(CodeRef {
                        site_va: ip,
                        target_va: insn.near_branch_target(),
                        via_va: None,
                        deref_va: None,
                        kind: CodeRefKind::TailJump,
                    });
                } else if insn.is_ip_rel_memory_operand() {
                    let got_va = insn.ip_rel_memory_address();
                    if img.is_data_va(got_va, 8) {
                        if let Some(dest) = img.read_u64_relocated(got_va) {
                            visit(CodeRef {
                                site_va: ip,
                                target_va: dest,
                                via_va: Some(got_va),
                                deref_va: None,
                                kind: CodeRefKind::GotJump,
                            });
                        } else {
                            visit(CodeRef {
                                site_va: ip,
                                target_va: got_va,
                                via_va: None,
                                deref_va: None,
                                kind: CodeRefKind::MemLoad,
                            });
                        }
                    }
                }
            }
            _ => {
                if insn.is_ip_rel_memory_operand() {
                    let mem_va = insn.ip_rel_memory_address();
                    if insn.mnemonic() == Mnemonic::Lea {
                        visit(CodeRef {
                            site_va: ip,
                            target_va: mem_va,
                            via_va: None,
                            deref_va: None,
                            kind: CodeRefKind::AddrLoad,
                        });
                    } else {
                        let deref_va = if img.is_data_va(mem_va, 8) {
                            img.read_u64_relocated(mem_va)
                        } else {
                            None
                        };
                        visit(CodeRef {
                            site_va: ip,
                            target_va: mem_va,
                            via_va: None,
                            deref_va,
                            kind: CodeRefKind::MemLoad,
                        });
                    }
                } else if !img.is_pie && insn.mnemonic() == Mnemonic::Mov {
                    for op_i in 0..insn.op_count() {
                        let cand = match insn.op_kind(op_i) {
                            OpKind::Immediate32 => Some(insn.immediate32() as u64),
                            OpKind::Immediate32to64 => Some(insn.immediate32to64() as u64),
                            OpKind::Immediate64 => Some(insn.immediate64()),
                            _ => None,
                        };
                        if let Some(v) = cand {
                            if v > 0
                                && v >= img.min_load_vaddr
                                && (img.is_data_va(v, 1) || img.is_exec_va(v))
                            {
                                visit(CodeRef {
                                    site_va: ip,
                                    target_va: v,
                                    via_va: None,
                                    deref_va: None,
                                    kind: CodeRefKind::AddrLoad,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
}

fn detect_x86_64_thunk(img: &BinaryImage, start_va: u64, code: &[u8]) -> Option<u64> {
    if code.is_empty() || code.len() > 24 {
        return None;
    }
    let mut decoder = Decoder::with_ip(64, code, start_va, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    if !decoder.can_decode() {
        return None;
    }
    decoder.decode_out(&mut insn);
    if matches!(insn.mnemonic(), Mnemonic::Endbr64 | Mnemonic::Endbr32) {
        if !decoder.can_decode() {
            return None;
        }
        decoder.decode_out(&mut insn);
    }
    if insn.mnemonic() != Mnemonic::Jmp {
        return None;
    }
    let dest = if is_near_branch(insn.op0_kind()) {
        Some(insn.near_branch_target())
    } else if insn.is_ip_rel_memory_operand() {
        let got_va = insn.ip_rel_memory_address();
        if img.is_data_va(got_va, 8) {
            img.read_u64_relocated(got_va)
        } else {
            None
        }
    } else {
        None
    };
    dest.filter(|&d| d != start_va)
}

#[inline]
fn decode_imm26_branch(pc: u64, insn: u32) -> u64 {
    let mut imm26 = (insn & 0x03ff_ffff) as i64;
    if (imm26 & (1 << 25)) != 0 {
        imm26 -= 1 << 26;
    }
    pc.wrapping_add((imm26 << 2) as u64)
}

#[inline]
fn decode_adr_signed21(insn: u32) -> i64 {
    let immlo = ((insn >> 29) & 0x3) as i64;
    let immhi = (((insn >> 5) & 0x7ffff) as i64) << 2;
    let mut imm = immhi | immlo;
    if (imm & (1 << 20)) != 0 {
        imm -= 1 << 21;
    }
    imm
}

fn visit_aarch64(
    img: &BinaryImage,
    base_va: u64,
    code: &[u8],
    mut visit: impl FnMut(CodeRef),
) {
    let mut adrp_regs = [0u64; 32];
    for i in (0..code.len().saturating_sub(3)).step_by(4) {
        let insn = read_le_u32(code, i);
        let pc = base_va + i as u64;
        let top6 = insn >> 26;

        if top6 == 0b100101 {
            visit(CodeRef {
                site_va: pc,
                target_va: decode_imm26_branch(pc, insn),
                via_va: None,
                deref_va: None,
                kind: CodeRefKind::DirectCall,
            });
        } else if top6 == 0b000101 {
            visit(CodeRef {
                site_va: pc,
                target_va: decode_imm26_branch(pc, insn),
                via_va: None,
                deref_va: None,
                kind: CodeRefKind::TailJump,
            });
        } else if (insn & 0x9f00_0000) == 0x9000_0000 {
            let rd = (insn & 0x1f) as usize;
            if rd < 31 {
                let imm = decode_adr_signed21(insn);
                adrp_regs[rd] = (pc & !0xfff).wrapping_add((imm << 12) as u64);
            }
        } else if (insn & 0x9f00_0000) == 0x1000_0000 {
            let rd = (insn & 0x1f) as usize;
            if rd < 31 {
                adrp_regs[rd] = 0;
            }
            let imm = decode_adr_signed21(insn);
            visit(CodeRef {
                site_va: pc,
                target_va: pc.wrapping_add(imm as u64),
                via_va: None,
                deref_va: None,
                kind: CodeRefKind::AddrLoad,
            });
        } else if (insn & 0xff80_0000) == 0x9100_0000 {
            let rd = (insn & 0x1f) as usize;
            let rn = ((insn >> 5) & 0x1f) as usize;
            let imm12 = ((insn >> 10) & 0xfff) as u64;
            let shift = if ((insn >> 22) & 1) != 0 { 12 } else { 0 };
            if rn < 31 && adrp_regs[rn] != 0 {
                let target = adrp_regs[rn].wrapping_add(imm12 << shift);
                if rd < 31 {
                    adrp_regs[rd] = target;
                }
                visit(CodeRef {
                    site_va: pc,
                    target_va: target,
                    via_va: None,
                    deref_va: None,
                    kind: CodeRefKind::AddrLoad,
                });
            } else if rd < 31 {
                adrp_regs[rd] = 0;
            }
        } else if (insn & 0xffc0_0000) == 0xf940_0000 {
            let rd = (insn & 0x1f) as usize;
            let rn = ((insn >> 5) & 0x1f) as usize;
            let imm12 = ((insn >> 10) & 0xfff) as u64;
            let base = if rn < 31 { adrp_regs[rn] } else { 0 };
            if rd < 31 {
                adrp_regs[rd] = 0;
            }
            if base != 0 {
                let mem_va = base.wrapping_add(imm12 << 3);
                let deref_va = if img.is_data_va(mem_va, 8) {
                    img.read_u64_relocated(mem_va)
                } else {
                    None
                };
                visit(CodeRef {
                    site_va: pc,
                    target_va: mem_va,
                    via_va: None,
                    deref_va,
                    kind: CodeRefKind::MemLoad,
                });
            }
        }
    }
}

fn detect_aarch64_thunk(img: &BinaryImage, start_va: u64, code: &[u8]) -> Option<u64> {
    if code.len() < 4 || code.len() > 16 {
        return None;
    }
    let w0 = read_le_u32(code, 0);
    // Optional leading HINT / BTI instruction (`0xd503_201f` mask)
    let off = if (w0 & 0xffff_f01f) == 0xd503_201f { 4 } else { 0 };
    if off + 4 > code.len() {
        return None;
    }
    let insn = read_le_u32(code, off);
    let pc = start_va + off as u64;
    if (insn >> 26) == 0b000101 {
        let dest = decode_imm26_branch(pc, insn);
        return (dest != start_va).then_some(dest);
    }
    // PLT/GOT thunk: `ADRP Xn, page; LDR Xm, [Xn, #off]; BR Xm`
    if off + 12 <= code.len() && (insn & 0x9f00_0000) == 0x9000_0000 {
        let rd0 = insn & 0x1f;
        let w1 = read_le_u32(code, off + 4);
        let w2 = read_le_u32(code, off + 8);
        if rd0 < 31
            && (w1 & 0xffc0_0000) == 0xf940_0000
            && ((w1 >> 5) & 0x1f) == rd0
            && (w2 & 0xffff_fc1f) == 0xd61f_0000
            && ((w2 >> 5) & 0x1f) == (w1 & 0x1f)
        {
            let page = (pc & !0xfff).wrapping_add((decode_adr_signed21(insn) << 12) as u64);
            let imm12 = ((w1 >> 10) & 0xfff) as u64;
            let got_va = page.wrapping_add(imm12 << 3);
            if img.is_data_va(got_va, 8) {
                return img.read_u64_relocated(got_va).filter(|&d| d != start_va);
            }
        }
    }
    None
}
