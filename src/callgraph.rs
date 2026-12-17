use crate::image::{BinaryImage, read_le_i32, read_le_u32};
use crate::{Arch, CallEdge, CallGraph, EdgeKind, FunctionIndex};
use rayon::prelude::*;

impl CallGraph {
    pub fn build(img: &BinaryImage, idx: &FunctionIndex) -> Self {
        let starts: Vec<u64> = idx.functions.iter().map(|f| f.start_va).collect();

        let lookup_entry = |va: u64| -> Option<usize> {
            starts.binary_search(&va).ok()
        };

        let mut edges: Vec<CallEdge> = idx
            .functions
            .par_iter()
            .enumerate()
            .flat_map_iter(|(caller_idx, f)| {
                let mut local = Vec::new();
                let len = f.size() as usize;
                let Some(code) = img.slice_at_va(f.start_va, len) else {
                    return local;
                };
                if img.arch == Arch::X86_64 {
                    scan_x86_64_edges(img, f.start_va, caller_idx, code, &lookup_entry, &mut local);
                } else if img.arch == Arch::Aarch64 {
                    scan_aarch64_edges(img, f.start_va, caller_idx, code, &lookup_entry, &mut local);
                }
                local
            })
            .collect();

        edges.sort_unstable_by_key(|e| (e.caller_idx, e.site_va, e.callee_idx));
        edges.dedup_by_key(|e| (e.caller_idx, e.site_va, e.callee_idx));

        let n = idx.functions.len();
        let mut out_adj = vec![Vec::new(); n];
        let mut in_adj = vec![Vec::new(); n];
        for (ei, e) in edges.iter().enumerate() {
            out_adj[e.caller_idx].push(ei);
            in_adj[e.callee_idx].push(ei);
        }

        Self {
            edges,
            out_adj,
            in_adj,
        }
    }

    pub fn callees_of(&self, func_idx: usize) -> Vec<&CallEdge> {
        self.out_adj
            .get(func_idx)
            .map(|ixs| ixs.iter().map(|&i| &self.edges[i]).collect())
            .unwrap_or_default()
    }

    pub fn callers_of(&self, func_idx: usize) -> Vec<&CallEdge> {
        self.in_adj
            .get(func_idx)
            .map(|ixs| ixs.iter().map(|&i| &self.edges[i]).collect())
            .unwrap_or_default()
    }
}

fn scan_x86_64_edges(
    img: &BinaryImage,
    base_va: u64,
    caller_idx: usize,
    code: &[u8],
    lookup_entry: &impl Fn(u64) -> Option<usize>,
    out: &mut Vec<CallEdge>,
) {
    let n = code.len();
    for i in 0..n.saturating_sub(4) {
        let op = code[i];
        if (op == 0xe8 || op == 0xe9) && i + 5 <= n {
            let disp = read_le_i32(code, i + 1) as i64;
            let site = base_va + i as u64;
            let dest = (site + 5).wrapping_add(disp as u64);
            if let Some(callee_idx) = lookup_entry(dest) {
                if op == 0xe8 || callee_idx != caller_idx {
                    out.push(CallEdge {
                        caller_idx,
                        callee_idx,
                        site_va: site,
                        kind: if op == 0xe8 {
                            EdgeKind::DirectCall
                        } else {
                            EdgeKind::TailJump
                        },
                    });
                }
            }
        } else if op == 0xff && i + 6 <= n && (code[i + 1] == 0x15 || code[i + 1] == 0x25) {
            // `call *[rip + disp32]` / `jmp *[rip + disp32]` via .got
            let disp = read_le_i32(code, i + 2) as i64;
            let site = base_va + i as u64;
            let got_va = (site + 6).wrapping_add(disp as u64);
            if let Some(dest) = img.read_u64_relocated(got_va) {
                if let Some(callee_idx) = lookup_entry(dest) {
                    if code[i + 1] == 0x15 || callee_idx != caller_idx {
                        out.push(CallEdge {
                            caller_idx,
                            callee_idx,
                            site_va: site,
                            kind: if code[i + 1] == 0x15 {
                                EdgeKind::DirectCall
                            } else {
                                EdgeKind::TailJump
                            },
                        });
                    }
                }
            }
        } else if (op == 0x48 || op == 0x4c)
            && i + 7 <= n
            && (code[i + 1] == 0x8d || code[i + 1] == 0x8b)
            && (code[i + 2] & 0xc7) == 0x05
        {
            let disp = read_le_i32(code, i + 3) as i64;
            let site = base_va + i as u64;
            let raw_target = (site + 7).wrapping_add(disp as u64);
            let dest_opt = if code[i + 1] == 0x8d {
                Some(raw_target)
            } else {
                img.read_u64_relocated(raw_target)
            };
            if let Some(dest) = dest_opt {
                if let Some(callee_idx) = lookup_entry(dest) {
                    if callee_idx != caller_idx {
                        out.push(CallEdge {
                            caller_idx,
                            callee_idx,
                            site_va: site,
                            kind: EdgeKind::CodeRef,
                        });
                    }
                }
            }
        }
    }
}

fn scan_aarch64_edges(
    img: &BinaryImage,
    base_va: u64,
    caller_idx: usize,
    code: &[u8],
    lookup_entry: &impl Fn(u64) -> Option<usize>,
    out: &mut Vec<CallEdge>,
) {
    let mut adrp_regs: [u64; 32] = [0; 32];
    for i in (0..code.len().saturating_sub(3)).step_by(4) {
        let insn = read_le_u32(code, i);
        let site = base_va + i as u64;
        let top6 = insn >> 26;
        if top6 == 0b100101 || top6 == 0b000101 {
            // BL or B
            let mut imm26 = (insn & 0x03ff_ffff) as i64;
            if (imm26 & (1 << 25)) != 0 {
                imm26 -= 1 << 26;
            }
            let dest = site.wrapping_add((imm26 << 2) as u64);
            if let Some(callee_idx) = lookup_entry(dest) {
                if top6 == 0b100101 || callee_idx != caller_idx {
                    out.push(CallEdge {
                        caller_idx,
                        callee_idx,
                        site_va: site,
                        kind: if top6 == 0b100101 {
                            EdgeKind::DirectCall
                        } else {
                            EdgeKind::TailJump
                        },
                    });
                }
            }
        } else if (insn & 0x9f00_0000) == 0x9000_0000 {
            let rd = (insn & 0x1f) as usize;
            let immlo = ((insn >> 29) & 0x3) as i64;
            let immhi = (((insn >> 5) & 0x7ffff) as i64) << 2;
            let mut imm = immhi | immlo;
            if (imm & (1 << 20)) != 0 {
                imm -= 1 << 21;
            }
            adrp_regs[rd] = (site & !0xfff).wrapping_add((imm << 12) as u64);
        } else if (insn & 0xff80_0000) == 0x9100_0000 {
            let rn = ((insn >> 5) & 0x1f) as usize;
            let imm12 = ((insn >> 10) & 0xfff) as u64;
            let shift = if ((insn >> 22) & 1) != 0 { 12 } else { 0 };
            if adrp_regs[rn] != 0 {
                let dest = adrp_regs[rn].wrapping_add(imm12 << shift);
                if let Some(callee_idx) = lookup_entry(dest) {
                    if callee_idx != caller_idx {
                        out.push(CallEdge {
                            caller_idx,
                            callee_idx,
                            site_va: site,
                            kind: EdgeKind::CodeRef,
                        });
                    }
                }
            }
        } else if (insn & 0xffc0_0000) == 0xf940_0000 {
            // LDR Xd, [Xn, #imm12*8] (GOT load)
            let rn = ((insn >> 5) & 0x1f) as usize;
            let imm12 = ((insn >> 10) & 0xfff) as u64;
            if adrp_regs[rn] != 0 {
                let got_va = adrp_regs[rn].wrapping_add(imm12 << 3);
                if let Some(dest) = img.read_u64_relocated(got_va) {
                    if let Some(callee_idx) = lookup_entry(dest) {
                        if callee_idx != caller_idx {
                            out.push(CallEdge {
                                caller_idx,
                                callee_idx,
                                site_va: site,
                                kind: EdgeKind::CodeRef,
                            });
                        }
                    }
                }
            }
        }
    }
}
