use crate::image::BinaryImage;
use crate::isa::{CodeRefKind, visit_code_refs};
use crate::{CallEdge, CallGraph, EdgeKind, FunctionIndex};
use rayon::prelude::*;

impl CallGraph {
    pub fn build(img: &BinaryImage, idx: &FunctionIndex) -> Self {
        let starts: Vec<u64> = idx.functions.iter().map(|f| f.start_va).collect();

        let lookup_entry = |va: u64| -> Option<usize> { starts.binary_search(&va).ok() };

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
                visit_code_refs(img, f.start_va, code, |cr| {
                    let (dest, kind) = match cr.kind {
                        CodeRefKind::DirectCall | CodeRefKind::GotCall => {
                            (cr.target_va, EdgeKind::DirectCall)
                        }
                        CodeRefKind::TailJump | CodeRefKind::GotJump => {
                            (cr.target_va, EdgeKind::TailJump)
                        }
                        CodeRefKind::AddrLoad => (cr.target_va, EdgeKind::CodeRef),
                        CodeRefKind::MemLoad => {
                            let Some(d) = cr.deref_va else { return };
                            (d, EdgeKind::CodeRef)
                        }
                    };
                    if let Some(callee_idx) = lookup_entry(dest) {
                        if kind == EdgeKind::DirectCall || callee_idx != caller_idx {
                            local.push(CallEdge {
                                caller_idx,
                                callee_idx,
                                site_va: cr.site_va,
                                kind,
                            });
                        }
                    }
                });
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
