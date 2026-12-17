use crate::BinaryImage;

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
    _img: &BinaryImage,
    _base_va: u64,
    _code: &[u8],
    _visit: impl FnMut(CodeRef),
) {
}

/// If `code` (mapped at `[start_va, start_va + code.len())`) is a short jump thunk forwarding
/// unconditionally to another address, return that target virtual address.
pub fn detect_thunk_target(_img: &BinaryImage, _start_va: u64, _code: &[u8]) -> Option<u64> {
    None
}
