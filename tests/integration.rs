use diego::{
    Arch, BinaryFormat, BinaryImage, CallGraph, CodeRef, CodeRefKind, DisasmSyntax, FunctionIndex,
    IndexKind, IndexMode, NameOrigin, VtableKind, XrefKind, XrefQuery, build_ghidra_enrichment,
    detect_dispatch, detect_thunk_target, diff_binaries, disassemble_function, extract_rtti,
    extract_strings, extract_vtables, find_xrefs, visit_code_refs,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

struct GoFixtures {
    _dir: PathBuf,
    elf_v1: PathBuf,
    elf_v2: PathBuf,
    macho_arm64: PathBuf,
    pe_x64: PathBuf,
    rust_stripped: PathBuf,
    rust_unstripped: PathBuf,
    rust_hermetic_large: PathBuf,
    cpp_stripped: PathBuf,
}

fn fixtures() -> &'static GoFixtures {
    static FIXTURES: OnceLock<GoFixtures> = OnceLock::new();
    FIXTURES.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("diego-it-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("v1")).expect("mkdir v1");
        fs::create_dir_all(dir.join("v2")).expect("mkdir v2");

        let go_mod = "module example.com/sample\n\ngo 1.25\n";
        let src_v1 = r#"package main

import (
	"fmt"
	"os"
)

type Formatter interface {
	FormatLabel(prefix string) string
}

type EndpointConfig struct {
	HostPort string `json:"host_port"`
	MaxConns int    `json:"max_conns"`
	TLS      bool   `json:"tls"`
}

//go:noinline
func (c *EndpointConfig) FormatLabel(prefix string) string {
	return prefix + "::" + c.HostPort + "::PROTO_BANNER_ALPHA_9941"
}

//go:noinline
func UnchangedHelper(x int) int {
	acc := x * 17
	for i := 0; i < 5; i++ {
		acc ^= (acc << 3) + i + 0x5151
	}
	return acc
}

//go:noinline
func InvokeFormatter(f Formatter, prefix string) string {
	return f.FormatLabel(prefix)
}

//go:noinline
func TargetRoutine(cfg *EndpointConfig, n int) string {
	v := UnchangedHelper(n)
	if v == -999999 {
		return "UNREACHABLE_SENTINEL_LITERAL_7782"
	}
	return InvokeFormatter(cfg, "ENDPOINT_TAG_V1_8831")
}

//go:noinline
func RemovedInV2(a int) int {
	return a + 424242
}

func main() {
	cfg := &EndpointConfig{HostPort: "127.0.0.1:8443", MaxConns: len(os.Args), TLS: true}
	fmt.Println(TargetRoutine(cfg, len(os.Args)))
	fmt.Println(RemovedInV2(3))
}
"#;

        let src_v2 = r#"package main

import (
	"fmt"
	"os"
)

type Formatter interface {
	FormatLabel(prefix string) string
}

type EndpointConfig struct {
	HostPort string `json:"host_port"`
	MaxConns int    `json:"max_conns"`
	TLS      bool   `json:"tls"`
}

// Padding function before UnchangedHelper so UnchangedHelper's VA shifts in v2!
//go:noinline
func AddedInV2ShiftPadding(seed int) int {
	total := seed + 0x1337
	for i := 0; i < 11; i++ {
		total = (total * 33) ^ (i * 97)
	}
	return total
}

//go:noinline
func (c *EndpointConfig) FormatLabel(prefix string) string {
	return prefix + "::" + c.HostPort + "::PROTO_BANNER_ALPHA_9941"
}

//go:noinline
func UnchangedHelper(x int) int {
	acc := x * 17
	for i := 0; i < 5; i++ {
		acc ^= (acc << 3) + i + 0x5151
	}
	return acc
}

//go:noinline
func InvokeFormatter(f Formatter, prefix string) string {
	return f.FormatLabel(prefix)
}

// Modified body in v2!
//go:noinline
func TargetRoutine(cfg *EndpointConfig, n int) string {
	v := UnchangedHelper(n + 99)
	if v == -123456 {
		return "UNREACHABLE_SENTINEL_LITERAL_V2"
	}
	return InvokeFormatter(cfg, "ENDPOINT_TAG_V2_MODIFIED")
}

func main() {
	cfg := &EndpointConfig{HostPort: "127.0.0.1:8443", MaxConns: len(os.Args), TLS: true}
	fmt.Println(AddedInV2ShiftPadding(len(os.Args)))
	fmt.Println(TargetRoutine(cfg, len(os.Args)))
}
"#;

        fs::write(dir.join("v1/go.mod"), go_mod).unwrap();
        fs::write(dir.join("v1/main.go"), src_v1).unwrap();
        fs::write(dir.join("v2/go.mod"), go_mod).unwrap();
        fs::write(dir.join("v2/main.go"), src_v2).unwrap();

        let elf_v1 = dir.join("sample_linux_amd64_v1");
        let elf_v2 = dir.join("sample_linux_amd64_v2");
        let macho_arm64 = dir.join("sample_darwin_arm64");
        let pe_x64 = dir.join("sample_windows_amd64.exe");

        build_go(&dir.join("v1"), "linux", "amd64", &elf_v1);
        build_go(&dir.join("v2"), "linux", "amd64", &elf_v2);
        build_go(&dir.join("v1"), "darwin", "arm64", &macho_arm64);
        build_go(&dir.join("v1"), "windows", "amd64", &pe_x64);

        let rust_src = dir.join("sample_rust.rs");
        let rust_stripped = dir.join("sample_rust_stripped");
        let rust_unstripped = dir.join("sample_rust_unstripped");
        fs::write(
            &rust_src,
            r#"
#[inline(never)]
fn handle_alpha(x: usize) -> usize {
    x.wrapping_add(101)
}

#[inline(never)]
fn handle_beta(x: usize) -> usize {
    x.wrapping_mul(17).wrapping_add(202)
}

#[inline(never)]
fn handle_gamma(x: usize) -> usize {
    x.wrapping_sub(303)
}

#[inline(never)]
fn handle_delta(x: usize) -> usize {
    (x ^ 0x55aa).wrapping_add(404)
}

#[used]
static DISPATCH_TABLE: &[(&str, fn(usize) -> usize)] = &[
    ("cmd/alpha", handle_alpha),
    ("cmd/beta", handle_beta),
    ("cmd/gamma", handle_gamma),
    ("cmd/delta", handle_delta),
];

#[inline(never)]
fn direct_route_check(tag: &str, x: usize) -> usize {
    let route_key: &'static str = std::hint::black_box("route/handshake_token_771");
    if std::hint::black_box(tag) == route_key {
        return x.wrapping_add(999);
    }
    for &(name, handler) in std::hint::black_box(DISPATCH_TABLE) {
        if name == tag {
            return handler(x);
        }
    }
    x
}

#[inline(never)]
fn exclusive_leaf(x: usize) -> usize {
    (x.rotate_left(7) ^ 0x9e37_79b9).wrapping_mul(13)
}

#[inline(never)]
fn inner_worker(x: usize) -> usize {
    if x == 0xdead_beef {
        panic!("RUST_PANIC_MARKER_4491");
    }
    exclusive_leaf(x).wrapping_mul(31).wrapping_add(7)
}

trait Stage {
    fn run_stage(&self, x: usize) -> usize;
    fn finalize_stage(&self, x: usize) -> usize;
}

struct PipelineStage {
    bias: usize,
}

impl Stage for PipelineStage {
    #[inline(never)]
    fn run_stage(&self, x: usize) -> usize {
        x.wrapping_add(self.bias ^ 0x1234)
    }

    #[inline(never)]
    fn finalize_stage(&self, x: usize) -> usize {
        x.wrapping_mul(self.bias | 3)
    }
}

#[inline(never)]
fn run_dyn_stage(stage: &dyn Stage, x: usize) -> usize {
    stage.run_stage(x) ^ stage.finalize_stage(x)
}

#[inline(never)]
fn check_folded_magic(raw: &[u8]) -> usize {
    if raw.len() == 8 {
        let word = u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        if word == u64::from_le_bytes(*b"FOLD8KEY") {
            return 0x777;
        }
    }
    0
}

#[inline(never)]
fn outer_driver(n: usize) -> usize {
    inner_worker(n) ^ inner_worker(n + 1)
}

fn main() {
    let arg0 = std::env::args().next().unwrap_or_default();
    let n = std::env::args().len();
    let st = PipelineStage { bias: n + 5 };
    let dyn_ref: &dyn Stage = std::hint::black_box(&st);
    let r = outer_driver(n)
        ^ direct_route_check(&arg0, n)
        ^ run_dyn_stage(dyn_ref, n)
        ^ check_folded_magic(std::hint::black_box(arg0.as_bytes()));
    std::process::exit((r & 0x7f) as i32);
}
"#,
        )
        .unwrap();

        let st = Command::new("rustc")
            .args([
                "-C",
                "opt-level=1",
                "-C",
                "strip=symbols",
                "-C",
                "force-unwind-tables=yes",
                rust_src.to_str().unwrap(),
                "-o",
                rust_stripped.to_str().unwrap(),
            ])
            .status()
            .expect("invoke rustc stripped");
        assert!(st.success(), "rustc stripped build failed");

        let st_unstripped = Command::new("rustc")
            .args([
                "-C",
                "opt-level=1",
                "-C",
                "force-unwind-tables=yes",
                rust_src.to_str().unwrap(),
                "-o",
                rust_unstripped.to_str().unwrap(),
            ])
            .status()
            .expect("invoke rustc unstripped");
        assert!(st_unstripped.success(), "rustc unstripped build failed");

        let pad_bin = dir.join("pad34m.bin");
        fs::write(&pad_bin, vec![0x5au8; 34 * 1024 * 1024]).expect("write 34 MiB pad");
        let rust_hermetic_src = dir.join("hermetic_rust.rs");
        let rust_hermetic_large = dir.join("sample_rust_hermetic_large");
        fs::write(
            &rust_hermetic_src,
            r#"
#[used]
#[unsafe(link_section = ".rodata")]
static LARGE_RODATA_PAD: [u8; 34 * 1024 * 1024] = *include_bytes!("pad34m.bin");

#[inline(never)]
fn late_rodata_worker(x: usize) -> usize {
    let sentinel = std::hint::black_box(LARGE_RODATA_PAD[x % LARGE_RODATA_PAD.len()]) as usize;
    if x == 0xfeed_face {
        panic!("HERMETIC_LARGE_RODATA_MARKER_9001");
    }
    x.wrapping_mul(131).wrapping_add(sentinel)
}

fn main() {
    let n = std::env::args().len();
    std::process::exit((late_rodata_worker(n) & 0x7f) as i32);
}
"#,
        )
        .unwrap();

        let remap_arg = format!("{}={}", dir.display(), "monorepo/service");
        let st_hermetic = Command::new("rustc")
            .args([
                "-C",
                "opt-level=1",
                "-C",
                "codegen-units=1",
                "-C",
                "relocation-model=static",
                "-C",
                "strip=symbols",
                "-C",
                "force-unwind-tables=yes",
                "--remap-path-prefix",
                &remap_arg,
                rust_hermetic_src.to_str().unwrap(),
                "-o",
                rust_hermetic_large.to_str().unwrap(),
            ])
            .status()
            .expect("invoke rustc hermetic");
        assert!(st_hermetic.success(), "rustc hermetic large build failed");

        let _ = Command::new("objcopy")
            .args([
                "--remove-section=.comment",
                rust_hermetic_large.to_str().unwrap(),
            ])
            .status();

        let cpp_src = dir.join("sample_cpp.cpp");
        let cpp_stripped = dir.join("sample_cpp_stripped");
        fs::write(
            &cpp_src,
            r#"
namespace codec {
class FrameDecoder {
public:
    virtual ~FrameDecoder() = default;
    virtual int decode_header(int x) = 0;
    virtual int decode_payload(int x) = 0;
};

class BinaryFrameDecoder : public FrameDecoder {
    int seed_;
public:
    explicit BinaryFrameDecoder(int s) : seed_(s) {}
    __attribute__((noinline)) int decode_header(int x) override {
        return (x * 37) ^ seed_;
    }
    __attribute__((noinline)) int decode_payload(int x) override {
        return (x + 91) ^ (seed_ << 2);
    }
};
}

__attribute__((noinline)) int invoke_decoder(codec::FrameDecoder* d, int x) {
    return d->decode_header(x) + d->decode_payload(x);
}

int main(int argc, char**) {
    codec::BinaryFrameDecoder dec(argc + 11);
    return invoke_decoder(&dec, argc) & 0x7f;
}
"#,
        )
        .unwrap();

        let st_cpp = Command::new("g++")
            .args([
                "-O1",
                "-s",
                "-fasynchronous-unwind-tables",
                cpp_src.to_str().unwrap(),
                "-o",
                cpp_stripped.to_str().unwrap(),
            ])
            .status()
            .expect("invoke g++");
        assert!(st_cpp.success(), "g++ stripped build failed");

        GoFixtures {
            _dir: dir,
            elf_v1,
            elf_v2,
            macho_arm64,
            pe_x64,
            rust_stripped,
            rust_unstripped,
            rust_hermetic_large,
            cpp_stripped,
        }
    })
}

fn build_go(workdir: &Path, goos: &str, goarch: &str, out: &Path) {
    let st = Command::new("go")
        .current_dir(workdir)
        .env("CGO_ENABLED", "0")
        .env("GOOS", goos)
        .env("GOARCH", goarch)
        .args(["build", "-buildvcs=false", "-ldflags=-s -w", "-o", out.to_str().unwrap(), "."])
        .status()
        .expect("invoke go build");
    assert!(st.success(), "go build {goos}/{goarch} failed");
}

#[test]
fn cross_format_pclntab_recovery() {
    let fx = fixtures();

    for (path, expected_fmt, expected_arch) in [
        (&fx.elf_v1, BinaryFormat::Elf64, Arch::X86_64),
        (&fx.macho_arm64, BinaryFormat::MachO64, Arch::Aarch64),
        (&fx.pe_x64, BinaryFormat::Pe64, Arch::X86_64),
    ] {
        let img = BinaryImage::open(path, None).expect("open image");
        assert_eq!(img.format, expected_fmt);
        assert_eq!(img.arch, expected_arch);

        let idx = FunctionIndex::load(&img, IndexMode::Go).expect("load pclntab");
        assert_eq!(idx.kind, IndexKind::GoPclntab);
        assert!(idx.functions.len() > 500, "expected stdlib + main funcs");

        let target = idx
            .functions
            .iter()
            .find(|f| f.name == "main.TargetRoutine")
            .expect("find main.TargetRoutine");
        assert!(target.size() >= 32);
        assert!(
            target.source.ends_with("main.go:32") || target.source.contains("main.go:"),
            "expected main.go source line, got {}",
            target.source
        );
    }
}

#[test]
fn go_rtti_and_strings_recovery() {
    let fx = fixtures();
    let img = BinaryImage::open(&fx.elf_v1, None).unwrap();
    let idx = FunctionIndex::load(&img, IndexMode::Go).unwrap();

    let rtti = extract_rtti(&img, &idx).expect("extract_rtti");
    let cfg_struct = rtti
        .types
        .iter()
        .find(|t| t.kind == "struct" && t.name.ends_with("EndpointConfig"))
        .expect("EndpointConfig struct in RTTI");
    let field_names: Vec<&str> = cfg_struct.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(field_names, vec!["HostPort", "MaxConns", "TLS"]);
    assert!(cfg_struct.fields[0].tag.contains("host_port"));

    let has_itab = rtti.itabs.iter().any(|it| {
        it.interface_name.contains("Formatter") && it.concrete_name.contains("EndpointConfig")
    });
    assert!(has_itab, "expected itab binding *EndpointConfig -> Formatter");

    let target_fn = idx
        .functions
        .iter()
        .find(|f| f.name == "main.TargetRoutine")
        .cloned()
        .unwrap();
    let scoped_strings = extract_strings(&img, &idx, Some(&[target_fn]), 6, 100);
    assert!(
        scoped_strings
            .iter()
            .any(|s| s.value == "ENDPOINT_TAG_V1_8831"),
        "expected inline register-loaded string literal in TargetRoutine, got {:?}",
        scoped_strings
    );
}

#[test]
fn callgraph_callers_and_callees() {
    let fx = fixtures();
    for path in [&fx.elf_v1, &fx.macho_arm64] {
        let img = BinaryImage::open(path, None).unwrap();
        let idx = FunctionIndex::load(&img, IndexMode::Go).unwrap();
        let cg = CallGraph::build(&img, &idx);

        let target_i = idx
            .functions
            .iter()
            .position(|f| f.name == "main.TargetRoutine")
            .unwrap();
        let helper_i = idx
            .functions
            .iter()
            .position(|f| f.name == "main.UnchangedHelper")
            .unwrap();

        let callees: Vec<&str> = cg
            .callees_of(target_i)
            .into_iter()
            .map(|e| idx.functions[e.callee_idx].name.as_str())
            .collect();
        assert!(
            callees.contains(&"main.UnchangedHelper"),
            "expected TargetRoutine -> UnchangedHelper in {:?}, got {:?}",
            path,
            callees
        );

        let callers: Vec<&str> = cg
            .callers_of(helper_i)
            .into_iter()
            .map(|e| idx.functions[e.caller_idx].name.as_str())
            .collect();
        assert!(callers.contains(&"main.TargetRoutine"));
    }
}

#[test]
fn release_diff_ignores_layout_shift() {
    let fx = fixtures();
    let img1 = BinaryImage::open(&fx.elf_v1, None).unwrap();
    let idx1 = FunctionIndex::load(&img1, IndexMode::Go).unwrap();
    let img2 = BinaryImage::open(&fx.elf_v2, None).unwrap();
    let idx2 = FunctionIndex::load(&img2, IndexMode::Go).unwrap();

    // Confirm UnchangedHelper actually shifted virtual address between v1 and v2
    let h1 = idx1.functions.iter().find(|f| f.name == "main.UnchangedHelper").unwrap();
    let h2 = idx2.functions.iter().find(|f| f.name == "main.UnchangedHelper").unwrap();
    assert_ne!(h1.start_va, h2.start_va, "UnchangedHelper VA should shift in v2");

    let report = diff_binaries(&img1, &idx1, &img2, &idx2);
    assert!(report.added.iter().any(|e| e.name == "main.AddedInV2ShiftPadding"));
    assert!(report.removed.iter().any(|e| e.name == "main.RemovedInV2"));
    assert!(report.modified.iter().any(|e| e.name == "main.TargetRoutine"));
    assert!(
        !report.modified.iter().any(|e| e.name == "main.UnchangedHelper"),
        "UnchangedHelper only shifted VA and should not be flagged modified"
    );
    assert!(
        !report.modified.iter().any(|e| e.name == "main.(*EndpointConfig).FormatLabel"),
        "FormatLabel only shifted VA and should not be flagged modified"
    );
}

#[test]
fn stripped_rust_ehframe_recovery() {
    let fx = fixtures();
    let img = BinaryImage::open(&fx.rust_stripped, None).unwrap();
    let idx = FunctionIndex::load(&img, IndexMode::Auto).expect("auto fallback to eh_frame");
    assert_eq!(idx.kind, IndexKind::EhFrame);
    assert!(
        idx.functions.len() >= 20,
        "expected FDE function entries from stripped Rust binary, got {}",
        idx.functions.len()
    );
    assert!(
        idx.functions
            .iter()
            .any(|f| f.source.contains("sample_rust.rs")),
        "expected Rust panic Location source attribution on inner_worker FDE"
    );
}

#[test]
fn hermetic_rust_toolchain_and_large_rodata_recovery() {
    let fx = fixtures();

    // 1. Stripped non-PIE Rust binary with >34 MiB .rodata, remapped source paths, and no .comment
    let img = BinaryImage::open(&fx.rust_hermetic_large, None).unwrap();
    assert!(
        img.section(".comment").is_none(),
        "expected .comment section removed on hermetic Rust fixture"
    );
    let idx = FunctionIndex::load(&img, IndexMode::Auto).expect("load hermetic large Rust binary");
    assert_eq!(idx.kind, IndexKind::EhFrame);

    assert!(
        idx.functions
            .iter()
            .any(|f| f.source.contains("monorepo/service/hermetic_rust.rs")),
        "expected panic Location recovery past 32 MiB .rodata boundary (file_count={})",
        idx.file_count
    );
    assert!(
        idx.file_count >= 15,
        "expected full stdlib + crate .rs file recovery across >34 MiB .rodata, got {}",
        idx.file_count
    );
    assert!(
        idx.toolchain.languages.iter().any(|l| l == "rust"),
        "expected 'rust' in toolchain.languages on stripped hermetic binary, got {:?}",
        idx.toolchain
    );
    assert!(
        idx.toolchain.compilers.iter().any(|c| c.starts_with("rustc")),
        "expected 'rustc' in toolchain.compilers on stripped hermetic binary, got {:?}",
        idx.toolchain
    );
    assert!(
        idx.toolchain.linker.is_some(),
        "expected static ELF64 ET_EXEC linker signature on non-PIE binary, got {:?}",
        idx.toolchain
    );
    for unexpected in ["go", "c++"] {
        assert!(
            !idx.toolchain.languages.iter().any(|l| l == unexpected),
            "unexpected language {unexpected:?} on pure Rust fixture: {:?}",
            idx.toolchain
        );
    }

    // 2. Self-binary check (unstripped `.symtab` with legacy `_ZN` Rust symbols):
    // neither legacy `_ZN` Rust mangling nor the XOR-encoded signature table may false-match C++/runtimes
    let self_exe = std::env::current_exe().expect("current_exe");
    let self_img = BinaryImage::open(&self_exe, None).expect("open test binary");
    assert!(
        !self_img.symbols.is_empty(),
        "expected unstripped test binary symbols to exercise legacy _ZN Rust symbol check"
    );
    let self_tc = diego::detect_toolchain(&self_img, None);
    assert_eq!(
        self_tc.languages,
        vec!["rust".to_string()],
        "expected pure ['rust'] on unstripped Rust test binary, got {:?}",
        self_tc
    );
    for false_runtime in ["v8", "mimalloc", "jemalloc", "tcmalloc", "libc++", "libstdc++", "cgo"] {
        assert!(
            !self_tc.runtimes.iter().any(|r| r == false_runtime),
            "self-signature leak for {false_runtime:?} in {:?}",
            self_tc
        );
    }

    // 3. Go toolchain detection across ELF64, Mach-O 64, and PE64
    for path in [&fx.elf_v1, &fx.macho_arm64, &fx.pe_x64] {
        let img = BinaryImage::open(path, None).unwrap();
        let idx = FunctionIndex::load(&img, IndexMode::Auto).unwrap();
        assert!(
            idx.toolchain.languages.iter().any(|l| l == "go"),
            "expected 'go' in toolchain.languages for {:?}, got {:?}",
            path,
            idx.toolchain
        );
        assert!(
            idx.toolchain.compilers.iter().any(|c| c.starts_with("go1.")),
            "expected go compiler version in toolchain.compilers for {:?}, got {:?}",
            path,
            idx.toolchain
        );
    }
}

#[test]
fn string_xref_and_function_at_recovery() {
    let fx = fixtures();

    // 1. Go inline string literal -> function xref + function_at lookup
    let go_img = BinaryImage::open(&fx.elf_v1, None).unwrap();
    let go_idx = FunctionIndex::load(&go_img, IndexMode::Go).unwrap();
    let go_hits = find_xrefs(&go_img, &go_idx, &XrefQuery::literal("ENDPOINT_TAG_V1_8831"))
        .expect("go find_xrefs");
    assert!(
        go_hits.iter().any(|h| h.func_name == "main.TargetRoutine"),
        "expected xref from ENDPOINT_TAG_V1_8831 to main.TargetRoutine, got {:?}",
        go_hits
    );
    let hit = go_hits
        .iter()
        .find(|h| h.func_name == "main.TargetRoutine")
        .unwrap();
    let resolved = go_idx
        .function_at(hit.site_va)
        .expect("function_at on xref site_va");
    assert_eq!(resolved.name, "main.TargetRoutine");

    // 2. Stripped Rust direct string xref + indirect table string xref + function_at
    let rs_img = BinaryImage::open(&fx.rust_stripped, None).unwrap();
    let rs_idx = FunctionIndex::load(&rs_img, IndexMode::EhFrame).unwrap();

    let direct_hits = find_xrefs(
        &rs_img,
        &rs_idx,
        &XrefQuery::literal("route/handshake_token_771"),
    )
    .expect("rust direct find_xrefs");
    assert!(
        !direct_hits.is_empty(),
        "expected direct string xref to stripped Rust function for route/handshake_token_771"
    );
    let containing = rs_idx
        .function_at(direct_hits[0].site_va)
        .expect("function_at on stripped Rust xref site_va");
    assert_eq!(containing.start_va, direct_hits[0].func_start_va);

    let indirect_hits = find_xrefs(&rs_img, &rs_idx, &XrefQuery::literal("cmd/beta"))
        .expect("rust indirect find_xrefs");
    assert!(
        !indirect_hits.is_empty(),
        "expected indirect data-table string xref for cmd/beta"
    );
}

#[test]
fn rust_symbol_demangling_recovery() {
    let fx = fixtures();
    let img = BinaryImage::open(&fx.rust_unstripped, None).unwrap();
    let idx = FunctionIndex::load(&img, IndexMode::EhFrame).unwrap();

    assert!(
        idx.functions
            .iter()
            .any(|f| f.name.contains("sample_rust::direct_route_check")),
        "expected demangled sample_rust::direct_route_check in unstripped Rust binary"
    );
    assert!(
        !idx.functions
            .iter()
            .any(|f| f.name.starts_with("_ZN") && f.name.contains("direct_route_check")),
        "expected Rust mangled symbol prefix removed after demangling"
    );
}

#[test]
fn static_dispatch_table_detection() {
    let fx = fixtures();
    let img = BinaryImage::open(&fx.rust_stripped, None).unwrap();
    let idx = FunctionIndex::load(&img, IndexMode::EhFrame).unwrap();

    let groups = detect_dispatch(&img, &idx, Some("^cmd/"), 3, false, 20).expect("detect_dispatch");
    assert!(
        !groups.is_empty(),
        "expected static string->handler dispatch table for cmd/* entries"
    );
    let keys: Vec<&str> = groups[0].entries.iter().map(|e| e.key.as_str()).collect();
    for expected in ["cmd/alpha", "cmd/beta", "cmd/gamma", "cmd/delta"] {
        assert!(
            keys.contains(&expected),
            "expected {expected} in recovered dispatch group, got {keys:?}"
        );
    }
    assert!(
        groups[0].entries.iter().all(|e| e.handler_va.is_some()),
        "expected resolved handler function VA for each dispatch table entry: {:?}",
        groups[0].entries
    );
}

#[test]
fn stripped_vtable_table_and_propagated_naming() {
    let fx = fixtures();

    // 1. Stripped C++ binary: Itanium RTTI vtable names (`codec::BinaryFrameDecoder`)
    let cpp_img = BinaryImage::open(&fx.cpp_stripped, None).unwrap();
    let cpp_idx = FunctionIndex::load(&cpp_img, IndexMode::EhFrame).unwrap();
    assert!(
        cpp_idx.functions.iter().any(|f| {
            f.origin == NameOrigin::CppVtable
                && f.name.contains("codec_BinaryFrameDecoder_vfn")
        }),
        "expected C++ RTTI vtable method naming on stripped C++ binary, got {:?}",
        cpp_idx
            .functions
            .iter()
            .map(|f| (&f.name, f.origin))
            .collect::<Vec<_>>()
    );

    // 2. Stripped Rust binary: string-table handler names, Rust trait-object vtable names,
    // and single-referrer exclusive callee propagation
    let rs_img = BinaryImage::open(&fx.rust_stripped, None).unwrap();
    let rs_idx = FunctionIndex::load(&rs_img, IndexMode::EhFrame).unwrap();

    for expected_table_hint in ["cmd_alpha", "cmd_beta", "cmd_gamma", "cmd_delta"] {
        assert!(
            rs_idx.functions.iter().any(|f| {
                f.origin == NameOrigin::StringTable && f.name.ends_with(expected_table_hint)
            }),
            "expected StringTable-named handler ending with {expected_table_hint}"
        );
    }

    assert!(
        rs_idx
            .functions
            .iter()
            .any(|f| f.origin == NameOrigin::RustVtable && f.name.contains("__vt_")),
        "expected Rust trait-object vtable method naming on stripped Rust binary"
    );

    assert!(
        rs_idx.functions.iter().any(|f| {
            f.origin == NameOrigin::Propagated && f.name.ends_with("__sample_rust__callee")
        }),
        "expected single-caller propagation (`__sample_rust__callee`) on exclusive_leaf"
    );
}

#[test]
fn vtable_inspection_and_ghidra_got_vtable_enrichment() {
    let fx = fixtures();

    // 1. C++ RTTI vtable extraction + Ghidra vtable label seeding
    let cpp_img = BinaryImage::open(&fx.cpp_stripped, None).unwrap();
    let cpp_idx = FunctionIndex::load(&cpp_img, IndexMode::EhFrame).unwrap();
    let cpp_vtables = extract_vtables(&cpp_img, &cpp_idx);
    let bin_vt = cpp_vtables
        .iter()
        .find(|v| v.kind == VtableKind::CppRtti && v.name == "codec::BinaryFrameDecoder")
        .expect("expected codec::BinaryFrameDecoder CppRtti vtable");
    assert!(
        bin_vt.slots.len() >= 2,
        "expected virtual method slots on BinaryFrameDecoder, got {:?}",
        bin_vt.slots
    );

    let cpp_enrichment = build_ghidra_enrichment(&cpp_img, &cpp_idx, &cpp_idx.functions, true);
    assert!(
        cpp_enrichment
            .labels
            .iter()
            .any(|(_, name)| name.contains("vtable.codec_BinaryFrameDecoder")),
        "expected Ghidra vtable label for BinaryFrameDecoder, got {:?}",
        cpp_enrichment.labels
    );

    // 2. Rust trait-object vtable extraction (with concrete layout size & align) + Ghidra enrichment
    let rs_img = BinaryImage::open(&fx.rust_stripped, None).unwrap();
    let rs_idx = FunctionIndex::load(&rs_img, IndexMode::EhFrame).unwrap();
    let rs_vtables = extract_vtables(&rs_img, &rs_idx);
    assert!(
        rs_vtables
            .iter()
            .any(|v| v.kind == VtableKind::RustTrait && v.size_bytes.is_some() && v.slots.len() >= 2),
        "expected RustTrait vtable with concrete size/align and >=2 slots, got {:?}",
        rs_vtables
    );
    let rs_enrichment = build_ghidra_enrichment(&rs_img, &rs_idx, &rs_idx.functions, true);
    assert!(
        rs_enrichment
            .labels
            .iter()
            .any(|(_, name)| name.starts_with("vtable.") || name.starts_with("got.")),
        "expected vtable.* or got.* labels in native Rust Ghidra enrichment, got {:?}",
        rs_enrichment.labels
    );
}

#[test]
fn immediate_folded_short_string_xref() {
    let fx = fixtures();
    let rs_img = BinaryImage::open(&fx.rust_stripped, None).unwrap();
    let rs_idx = FunctionIndex::load(&rs_img, IndexMode::EhFrame).unwrap();

    let hits = find_xrefs(&rs_img, &rs_idx, &XrefQuery::literal("FOLD8KEY"))
        .expect("find_xrefs FOLD8KEY");
    assert!(
        hits.iter().any(|h| h.kind == XrefKind::ImmediateCode),
        "expected ImmediateCode xref for compiler-inlined 8-byte string FOLD8KEY, got {:?}",
        hits
    );
}

#[test]
fn annotated_native_disassembly() {
    let fx = fixtures();

    // 1. Go x86_64 function disassembly with callee + inline string annotations
    let go_img = BinaryImage::open(&fx.elf_v1, None).unwrap();
    let go_idx = FunctionIndex::load(&go_img, IndexMode::Go).unwrap();
    let target = go_idx
        .functions
        .iter()
        .find(|f| f.name == "main.TargetRoutine")
        .unwrap();
    let dis = disassemble_function(&go_img, &go_idx, target, DisasmSyntax::Intel, 500)
        .expect("disassemble Go TargetRoutine");
    assert!(
        dis.lines.len() >= 10,
        "expected decoded x86_64 instructions for TargetRoutine"
    );
    assert!(
        dis.lines.iter().any(|l| {
            l.comment
                .as_deref()
                .map(|c| c.contains("main.UnchangedHelper"))
                .unwrap_or(false)
        }),
        "expected callee annotation for main.UnchangedHelper in disasm, got {:?}",
        dis.lines
    );
    assert!(
        dis.lines.iter().any(|l| {
            l.comment
                .as_deref()
                .map(|c| c.contains("ENDPOINT_TAG_V1_8831"))
                .unwrap_or(false)
        }),
        "expected inline string literal annotation in disasm, got {:?}",
        dis.lines
    );

    // 2. Stripped Rust function disassembly with folded ASCII immediate annotation
    let rs_img = BinaryImage::open(&fx.rust_stripped, None).unwrap();
    let rs_idx = FunctionIndex::load(&rs_img, IndexMode::EhFrame).unwrap();
    let un_img = BinaryImage::open(&fx.rust_unstripped, None).unwrap();
    let un_idx = FunctionIndex::load(&un_img, IndexMode::EhFrame).unwrap();
    let folded_fn = un_idx
        .functions
        .iter()
        .find(|f| f.name.contains("check_folded_magic"))
        .expect("find check_folded_magic");
    let folded_dis = disassemble_function(&un_img, &un_idx, folded_fn, DisasmSyntax::Intel, 200)
        .expect("disassemble check_folded_magic");
    assert!(
        folded_dis.lines.iter().any(|l| {
            l.comment
                .as_deref()
                .map(|c| c.contains("FOLD8KEY"))
                .unwrap_or(false)
        }),
        "expected folded ASCII immediate comment 'FOLD8KEY' in disasm, got {:?}",
        folded_dis.lines
    );
    // Also verify arm64 Mach-O Go function disassembly works without panicking
    let arm_img = BinaryImage::open(&fx.macho_arm64, None).unwrap();
    let arm_idx = FunctionIndex::load(&arm_img, IndexMode::Go).unwrap();
    let arm_target = arm_idx
        .functions
        .iter()
        .find(|f| f.name == "main.TargetRoutine")
        .unwrap();
    let arm_dis = disassemble_function(&arm_img, &arm_idx, arm_target, DisasmSyntax::Intel, 200)
        .expect("disassemble arm64 TargetRoutine");
    assert!(
        arm_dis.lines.len() >= 8 && arm_dis.lines.iter().any(|l| {
            l.comment
                .as_deref()
                .map(|c| c.contains("main.UnchangedHelper"))
                .unwrap_or(false)
        }),
        "expected arm64 disassembly with callee comment"
    );
    let _ = rs_idx;
}

#[test]
fn binary_image_region_and_relocated_word_invariants() {
    let fx = fixtures();
    let tmp = std::env::temp_dir().join(format!("diego-img-slice-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // 1. Merged `R E` PT_LOAD segments (`lld --no-rosegment` layout): every PT_LOAD has PF_X set,
    // while section headers distinguish `.text` (SHF_EXECINSTR) from `.rodata` / `.data.rel.ro`.
    let mut merged_bytes = fs::read(&fx.cpp_stripped).unwrap();
    let e_phoff = u64::from_le_bytes(merged_bytes[32..40].try_into().unwrap()) as usize;
    let e_phentsize = u16::from_le_bytes(merged_bytes[54..56].try_into().unwrap()) as usize;
    let e_phnum = u16::from_le_bytes(merged_bytes[56..58].try_into().unwrap()) as usize;
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        let p_type = u32::from_le_bytes(merged_bytes[off..off + 4].try_into().unwrap());
        if p_type == 1 {
            let p_flags = u32::from_le_bytes(merged_bytes[off + 4..off + 8].try_into().unwrap());
            merged_bytes[off + 4..off + 8].copy_from_slice(&(p_flags | 1).to_le_bytes());
        }
    }
    let merged_path = tmp.join("cpp_merged_rx.elf");
    fs::write(&merged_path, &merged_bytes).unwrap();

    let merged_img = BinaryImage::open(&merged_path, None).unwrap();
    assert!(
        merged_img.segments.iter().all(|s| s.executable),
        "expected all PT_LOAD segments marked executable in merged fixture"
    );
    let text_sec = merged_img.section(".text").unwrap();
    let rodata_sec = merged_img.section(".rodata").unwrap();
    assert!(merged_img.is_exec_va(text_sec.vaddr));
    assert!(!merged_img.is_data_va(text_sec.vaddr, 8));
    assert!(!merged_img.is_exec_va(rodata_sec.vaddr));
    assert!(merged_img.is_data_va(rodata_sec.vaddr, 4));
    assert!(merged_img.is_rodata_va(rodata_sec.vaddr));
    assert!(!merged_img.data_ranges().is_empty());

    // C++ vtable & RelocatedWords recovery works even when all PT_LOADs are PF_X
    let mut saw_relocated_ptr = false;
    for dr in merged_img.data_ranges() {
        if let Some(rw) = merged_img.relocated_words(dr) {
            for k in 0..rw.len() {
                if rw.is_ptr(k) {
                    let expected = merged_img.read_u64_relocated(rw.va(k)).unwrap();
                    assert_eq!(rw.word(k), expected);
                    saw_relocated_ptr = true;
                }
            }
        }
    }
    assert!(saw_relocated_ptr, "expected relocated pointers via RelocatedWords");

    let merged_idx = FunctionIndex::load(&merged_img, IndexMode::EhFrame).unwrap();
    assert!(
        merged_idx
            .functions
            .iter()
            .any(|f| f.origin == NameOrigin::CppVtable && f.name.contains("BinaryFrameDecoder")),
        "expected CppVtable naming to succeed on merged R-X PT_LOAD image"
    );

    // 2. Section-stripped ELF (`e_shoff = 0, e_shnum = 0`): falls back to PT_LOAD permissions
    let ref_go_img = BinaryImage::open(&fx.elf_v1, None).unwrap();
    let go_text_va = ref_go_img.section(".text").unwrap().vaddr;
    let go_rodata_va = ref_go_img.section(".rodata").unwrap().vaddr;

    let mut stripped_sh_bytes = fs::read(&fx.elf_v1).unwrap();
    stripped_sh_bytes[40..48].fill(0);
    stripped_sh_bytes[60..64].fill(0);
    let stripped_sh_path = tmp.join("go_no_shdrs.elf");
    fs::write(&stripped_sh_path, &stripped_sh_bytes).unwrap();

    let shless_img = BinaryImage::open(&stripped_sh_path, None).unwrap();
    assert!(shless_img.sections.is_empty());
    assert!(
        shless_img.is_exec_va(go_text_va),
        "expected section-stripped .text VA to classify as executable"
    );
    assert!(!shless_img.is_data_va(go_text_va, 8));
    assert!(shless_img.is_data_va(go_rodata_va, 8));
    assert!(!shless_img.is_exec_va(go_rodata_va));

    let shless_idx = FunctionIndex::load(&shless_img, IndexMode::Go).unwrap();
    let target_fn = shless_idx
        .functions
        .iter()
        .find(|f| f.name == "main.TargetRoutine")
        .cloned()
        .unwrap();
    let lits = extract_strings(&shless_img, &shless_idx, Some(&[target_fn]), 6, 100);
    assert!(
        lits.iter().any(|s| s.value == "ENDPOINT_TAG_V1_8831"),
        "expected string extraction on section-stripped Go ELF"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn isa_code_ref_walker_and_instruction_boundary_accuracy() {
    let fx = fixtures();

    // 1. x86_64: instruction-boundary decoding ignores fake opcodes embedded inside immediates
    // and classifies DirectCall, GotCall, AddrLoad, MemLoad (with deref_va), and TailJump.
    let cpp_img = BinaryImage::open(&fx.cpp_stripped, None).unwrap();
    let cpp_idx = FunctionIndex::load(&cpp_img, IndexMode::EhFrame).unwrap();
    let fn_target = cpp_idx.functions[0].start_va;
    let rodata_va = cpp_img.section(".rodata").unwrap().vaddr;

    let (got_slot_va, got_dest) = cpp_img
        .data_ranges()
        .iter()
        .find_map(|dr| {
            let rw = cpp_img.relocated_words(dr)?;
            (0..rw.len()).find_map(|k| rw.is_ptr(k).then(|| (rw.va(k), rw.word(k))))
        })
        .expect("find relocated pointer slot in cpp_stripped");

    let base_va = 0x10_0000u64;
    let mut x86_code: Vec<u8> = Vec::new();

    // 0x10_0000 (10 bytes): `movabs rax, imm64` whose immediate embeds `0xe8 <disp32 to fn_target>`
    let fake_call_site = base_va + 2;
    let fake_disp = (fn_target as i64 - (fake_call_site as i64 + 5)) as i32;
    x86_code.extend_from_slice(&[0x48, 0xb8, 0xe8]);
    x86_code.extend_from_slice(&fake_disp.to_le_bytes());
    x86_code.extend_from_slice(&[0x90, 0x90, 0x90]);
    assert_eq!(x86_code.len(), 10);

    // 0x10_000a (5 bytes): `call rel32` -> fn_target
    let call_site = base_va + x86_code.len() as u64;
    let call_disp = (fn_target as i64 - (call_site as i64 + 5)) as i32;
    x86_code.push(0xe8);
    x86_code.extend_from_slice(&call_disp.to_le_bytes());

    // 0x10_000f (6 bytes): `call qword ptr [rip + disp32]` -> got_slot_va (derefs to got_dest)
    let got_call_site = base_va + x86_code.len() as u64;
    let got_call_disp = (got_slot_va as i64 - (got_call_site as i64 + 6)) as i32;
    x86_code.extend_from_slice(&[0xff, 0x15]);
    x86_code.extend_from_slice(&got_call_disp.to_le_bytes());

    // 0x10_0015 (7 bytes): `lea r12, [rip + disp32]` -> rodata_va
    let lea_site = base_va + x86_code.len() as u64;
    let lea_disp = (rodata_va as i64 - (lea_site as i64 + 7)) as i32;
    x86_code.extend_from_slice(&[0x4c, 0x8d, 0x25]);
    x86_code.extend_from_slice(&lea_disp.to_le_bytes());

    // 0x10_001c (7 bytes): `mov rax, qword ptr [rip + disp32]` -> got_slot_va
    let mov_site = base_va + x86_code.len() as u64;
    let mov_disp = (got_slot_va as i64 - (mov_site as i64 + 7)) as i32;
    x86_code.extend_from_slice(&[0x48, 0x8b, 0x05]);
    x86_code.extend_from_slice(&mov_disp.to_le_bytes());

    // 0x10_0023 (7 bytes): `cmp byte ptr [rip + disp32], 0` -> rodata_va
    let cmp_site = base_va + x86_code.len() as u64;
    let cmp_disp = (rodata_va as i64 - (cmp_site as i64 + 7)) as i32;
    x86_code.extend_from_slice(&[0x80, 0x3d]);
    x86_code.extend_from_slice(&cmp_disp.to_le_bytes());
    x86_code.push(0x00);

    // 0x10_002a (5 bytes): `jmp rel32` -> fn_target
    let jmp_site = base_va + x86_code.len() as u64;
    let jmp_disp = (fn_target as i64 - (jmp_site as i64 + 5)) as i32;
    x86_code.push(0xe9);
    x86_code.extend_from_slice(&jmp_disp.to_le_bytes());

    let mut refs: Vec<CodeRef> = Vec::new();
    visit_code_refs(&cpp_img, base_va, &x86_code, |cr| refs.push(cr));

    assert!(
        !refs.iter().any(|r| r.site_va == fake_call_site),
        "embedded 0xe8 inside movabs immediate falsely decoded as a call: {refs:?}"
    );
    assert_eq!(
        refs,
        vec![
            CodeRef {
                site_va: call_site,
                target_va: fn_target,
                via_va: None,
                deref_va: None,
                kind: CodeRefKind::DirectCall,
            },
            CodeRef {
                site_va: got_call_site,
                target_va: got_dest,
                via_va: Some(got_slot_va),
                deref_va: None,
                kind: CodeRefKind::GotCall,
            },
            CodeRef {
                site_va: lea_site,
                target_va: rodata_va,
                via_va: None,
                deref_va: None,
                kind: CodeRefKind::AddrLoad,
            },
            CodeRef {
                site_va: mov_site,
                target_va: got_slot_va,
                via_va: None,
                deref_va: Some(got_dest),
                kind: CodeRefKind::MemLoad,
            },
            CodeRef {
                site_va: cmp_site,
                target_va: rodata_va,
                via_va: None,
                deref_va: cpp_img.read_u64_relocated(rodata_va),
                kind: CodeRefKind::MemLoad,
            },
            CodeRef {
                site_va: jmp_site,
                target_va: fn_target,
                via_va: None,
                deref_va: None,
                kind: CodeRefKind::TailJump,
            },
        ]
    );

    // x86_64 thunk detection (`endbr64; jmp rel32` and `endbr64; jmp [rip + disp32]`)
    let mut x86_thunk1 = vec![0xf3, 0x0f, 0x1e, 0xfa, 0xe9];
    let td1 = (fn_target as i64 - ((base_va + 9) as i64)) as i32;
    x86_thunk1.extend_from_slice(&td1.to_le_bytes());
    assert_eq!(detect_thunk_target(&cpp_img, base_va, &x86_thunk1), Some(fn_target));

    let mut x86_thunk2 = vec![0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25];
    let td2 = (got_slot_va as i64 - ((base_va + 10) as i64)) as i32;
    x86_thunk2.extend_from_slice(&td2.to_le_bytes());
    assert_eq!(detect_thunk_target(&cpp_img, base_va, &x86_thunk2), Some(got_dest));

    // 2. aarch64: BL, ADRP+ADD, ADRP+LDR (with clobber of base register preventing stale ADD), B, and BTI+B thunk
    let arm_img = BinaryImage::open(&fx.macho_arm64, None).unwrap();
    let arm_idx = FunctionIndex::load(&arm_img, IndexMode::Go).unwrap();
    let arm_fn_va = arm_idx
        .functions
        .iter()
        .find(|f| f.name == "main.UnchangedHelper")
        .unwrap()
        .start_va;
    let arm_ro_dr = arm_img
        .data_ranges()
        .iter()
        .copied()
        .find(|dr| dr.size >= 32)
        .expect("arm64 data range");
    let arm_ro_va = (arm_ro_dr.vaddr + 8) & !7;
    let arm_slot_va = (arm_ro_dr.vaddr + 16) & !7;
    let arm_slot_deref = arm_img.read_u64_relocated(arm_slot_va);

    let enc_bl = |pc: u64, dst: u64| -> u32 {
        let imm26 = (((dst as i64 - pc as i64) >> 2) as u32) & 0x03ff_ffff;
        0x9400_0000 | imm26
    };
    let enc_b = |pc: u64, dst: u64| -> u32 {
        let imm26 = (((dst as i64 - pc as i64) >> 2) as u32) & 0x03ff_ffff;
        0x1400_0000 | imm26
    };
    let enc_adrp = |pc: u64, rd: u32, dst: u64| -> u32 {
        let page_delta = ((dst as i64 & !0xfff) - (pc as i64 & !0xfff)) >> 12;
        let immlo = ((page_delta as u32) & 0x3) << 29;
        let immhi = (((page_delta as u32) >> 2) & 0x7ffff) << 5;
        0x9000_0000 | immlo | immhi | (rd & 0x1f)
    };
    let enc_add = |rd: u32, rn: u32, imm12: u32| -> u32 {
        0x9100_0000 | ((imm12 & 0xfff) << 10) | ((rn & 0x1f) << 5) | (rd & 0x1f)
    };
    let enc_ldr64 = |rd: u32, rn: u32, byte_off: u32| -> u32 {
        0xf940_0000 | (((byte_off >> 3) & 0xfff) << 10) | ((rn & 0x1f) << 5) | (rd & 0x1f)
    };

    let arm_base = arm_fn_va & !0xfff;
    let words: [u32; 7] = [
        enc_bl(arm_base, arm_fn_va),
        enc_adrp(arm_base + 4, 8, arm_ro_va),
        enc_add(9, 8, (arm_ro_va & 0xfff) as u32),
        enc_adrp(arm_base + 12, 10, arm_slot_va),
        enc_ldr64(10, 10, (arm_slot_va & 0xfff) as u32), // clobbers x10!
        enc_add(10, 10, 4), // arithmetic on loaded value in x10, NOT an address load
        enc_b(arm_base + 24, arm_fn_va),
    ];
    let mut arm_code = Vec::with_capacity(words.len() * 4);
    for w in words {
        arm_code.extend_from_slice(&w.to_le_bytes());
    }

    let mut arm_refs = Vec::new();
    visit_code_refs(&arm_img, arm_base, &arm_code, |cr| arm_refs.push(cr));
    assert_eq!(
        arm_refs,
        vec![
            CodeRef {
                site_va: arm_base,
                target_va: arm_fn_va,
                via_va: None,
                deref_va: None,
                kind: CodeRefKind::DirectCall,
            },
            CodeRef {
                site_va: arm_base + 8,
                target_va: arm_ro_va,
                via_va: None,
                deref_va: None,
                kind: CodeRefKind::AddrLoad,
            },
            CodeRef {
                site_va: arm_base + 16,
                target_va: arm_slot_va,
                via_va: None,
                deref_va: arm_slot_deref,
                kind: CodeRefKind::MemLoad,
            },
            CodeRef {
                site_va: arm_base + 24,
                target_va: arm_fn_va,
                via_va: None,
                deref_va: None,
                kind: CodeRefKind::TailJump,
            },
        ]
    );

    let mut arm_thunk = Vec::new();
    arm_thunk.extend_from_slice(&0xd503_245fu32.to_le_bytes()); // BTI c
    arm_thunk.extend_from_slice(&enc_b(arm_base + 4, arm_fn_va).to_le_bytes());
    assert_eq!(
        detect_thunk_target(&arm_img, arm_base, &arm_thunk),
        Some(arm_fn_va)
    );
}
