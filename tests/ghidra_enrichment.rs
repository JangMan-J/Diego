use diego::ghidra::{GhidraJobOptions, run_ghidra_job};
use diego::{
    BinaryImage, FunctionIndex, GhidraRefKind, IndexMode, build_ghidra_enrichment_with_depth,
    ghidra_import_spec_for_image,
};
use std::fs;
use std::path::Path;
use std::process::Command;

#[test]
fn ghidra_khop_enrichment_cspec_prototypes_and_headless_refs() {
    let dir = std::env::temp_dir().join(format!("diego-ghidra-enr-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. Build stripped Go fixture with 2-hop call chain, method RTTI, (ptr, len) string header, and bounds-check panic
    fs::write(dir.join("go.mod"), "module example.com/ghidraenr\n\ngo 1.25\n").unwrap();
    fs::write(
        dir.join("main.go"),
        r#"package main

import (
	"errors"
	"os"
)

type Formatter interface {
	FormatRecord(prefix string, code int) (string, error)
}

type FrameFormatter struct {
	Namespace string
	Version   int
}

//go:noinline
func (f *FrameFormatter) FormatRecord(prefix string, code int) (string, error) {
	if code < 0 {
		return "", errors.New("NEGATIVE_RECORD_CODE_991")
	}
	return prefix + ":" + f.Namespace, nil
}

var staticBannerTable = [2]string{
	"STATIC_HEADER_ALPHA_4410",
	"STATIC_HEADER_BETA_4411",
}

//go:noinline
func LeafTransform(items []string, idx int) string {
	return items[idx] + ":" + staticBannerTable[idx&1]
}

//go:noinline
func MidDispatcher(fmt Formatter, items []string, idx int) (string, error) {
	leaf := LeafTransform(items, idx)
	return fmt.FormatRecord(leaf, idx)
}

//go:noinline
func EntryHandler(items []string, idx int) string {
	var f Formatter = &FrameFormatter{Namespace: "CORE_CHANNEL_77", Version: 3}
	out, err := MidDispatcher(f, items, idx)
	if err != nil {
		return err.Error()
	}
	return out
}

func main() {
	res := EntryHandler(os.Args, 0)
	if len(res) == 999999 {
		os.Exit(3)
	}
}
"#,
    )
    .unwrap();

    let go_elf = dir.join("sample_go_elf");
    let st_go = Command::new("go")
        .current_dir(&dir)
        .env("CGO_ENABLED", "0")
        .args([
            "build",
            "-buildvcs=false",
            "-ldflags=-s -w",
            "-o",
            go_elf.to_str().unwrap(),
            ".",
        ])
        .status()
        .unwrap();
    assert!(st_go.success());

    let go_pe = dir.join("sample_go.exe");
    let st_pe = Command::new("go")
        .current_dir(&dir)
        .env("CGO_ENABLED", "0")
        .env("GOOS", "windows")
        .env("GOARCH", "amd64")
        .args([
            "build",
            "-buildvcs=false",
            "-ldflags=-s -w",
            "-o",
            go_pe.to_str().unwrap(),
            ".",
        ])
        .status()
        .unwrap();
    assert!(st_pe.success());

    let go_macho = dir.join("sample_go_darwin_arm64");
    let st_mo = Command::new("go")
        .current_dir(&dir)
        .env("CGO_ENABLED", "0")
        .env("GOOS", "darwin")
        .env("GOARCH", "arm64")
        .args([
            "build",
            "-buildvcs=false",
            "-ldflags=-s -w",
            "-o",
            go_macho.to_str().unwrap(),
            ".",
        ])
        .status()
        .unwrap();
    assert!(st_mo.success());

    // Stripped native C++ ELF for non-Go cspec check
    let cpp_src = dir.join("native.cpp");
    let cpp_elf = dir.join("native_elf");
    fs::write(
        &cpp_src,
        "int helper(int x) { return x * 3 + 1; }\nint main(int argc, char**) { return helper(argc); }\n",
    )
    .unwrap();
    let st_cpp = Command::new("g++")
        .args([
            "-O1",
            "-s",
            "-fasynchronous-unwind-tables",
            cpp_src.to_str().unwrap(),
            "-o",
            cpp_elf.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(st_cpp.success());

    // 2. Verify (BinaryFormat, Arch) Ghidra processor & cspec selection (avoiding x86.ldefs default "windows" leak on ELF/Mach-O)
    let cpp_img = BinaryImage::open(&cpp_elf, None).unwrap();
    let cpp_idx = FunctionIndex::load(&cpp_img, IndexMode::EhFrame).unwrap();
    assert_eq!(
        ghidra_import_spec_for_image(&cpp_img, &cpp_idx),
        ("x86:LE:64:default", Some("gcc"))
    );

    let pe_img = BinaryImage::open(&go_pe, None).unwrap();
    let pe_go_idx = FunctionIndex::load(&pe_img, IndexMode::Go).unwrap();
    assert_eq!(
        ghidra_import_spec_for_image(&pe_img, &pe_go_idx),
        ("x86:LE:64:default", Some("golang"))
    );

    let mo_img = BinaryImage::open(&go_macho, None).unwrap();
    let mo_go_idx = FunctionIndex::load(&mo_img, IndexMode::Go).unwrap();
    assert_eq!(
        ghidra_import_spec_for_image(&mo_img, &mo_go_idx),
        ("AARCH64:LE:64:AppleSilicon", Some("golang"))
    );

    // 3. Verify k-hop neighborhood expansion, ReferenceManager refs, string headers, and RTTI method C prototypes
    let img = BinaryImage::open(&go_elf, None).unwrap();
    let idx = FunctionIndex::load(&img, IndexMode::Auto).unwrap();
    let entry_fn = idx
        .functions
        .iter()
        .find(|f| f.name == "main.EntryHandler")
        .cloned()
        .expect("find main.EntryHandler");
    let mid_fn = idx
        .functions
        .iter()
        .find(|f| f.name == "main.MidDispatcher")
        .cloned()
        .expect("find main.MidDispatcher");
    let leaf_fn = idx
        .functions
        .iter()
        .find(|f| f.name == "main.LeafTransform")
        .cloned()
        .expect("find main.LeafTransform");
    let method_fn = idx
        .functions
        .iter()
        .find(|f| f.name.contains("FrameFormatter") && f.name.ends_with("FormatRecord"))
        .cloned()
        .expect("find (*FrameFormatter).FormatRecord");

    let enr_d0 = build_ghidra_enrichment_with_depth(&img, &idx, std::slice::from_ref(&entry_fn), 0, true);
    assert_eq!(enr_d0.neighborhood.len(), 1);
    assert_eq!(enr_d0.neighborhood[0].start_va, entry_fn.start_va);

    let enr_d1 = build_ghidra_enrichment_with_depth(&img, &idx, std::slice::from_ref(&entry_fn), 1, true);
    assert!(
        enr_d1.neighborhood.iter().any(|f| f.start_va == mid_fn.start_va),
        "depth=1 neighborhood should expand to 1-hop callee main.MidDispatcher"
    );

    let enr_d2 = build_ghidra_enrichment_with_depth(
        &img,
        &idx,
        &[entry_fn.clone(), method_fn.clone()],
        2,
        true,
    );
    assert!(
        enr_d2.neighborhood.iter().any(|f| f.start_va == leaf_fn.start_va),
        "depth=2 neighborhood should expand to 2-hop callee main.LeafTransform"
    );

    // Pre-decoded ReferenceManager edges include direct call EntryHandler -> MidDispatcher and data refs
    assert!(
        enr_d2
            .refs
            .iter()
            .any(|r| r.kind == GhidraRefKind::Call && r.to_va == mid_fn.start_va),
        "expected Call GhidraRefSpec targeting main.MidDispatcher"
    );
    assert!(
        enr_d2.refs.iter().any(|r| r.kind == GhidraRefKind::Data),
        "expected Data GhidraRefSpec edges for ReferenceManager"
    );
    assert!(
        !enr_d2.string_headers.is_empty(),
        "expected referenced 16-byte (ptr, len) string header addresses in enrichment"
    );
    assert!(
        enr_d2.prototypes.iter().any(|(va, proto)| {
            *va == method_fn.start_va && proto.contains("char *") && proto.contains("long long")
        }),
        "expected word-flattened Go RTTI method C prototype for FormatRecord, got {:?}",
        enr_d2.prototypes
    );

    // 4. Real headless Ghidra integration check when analyzeHeadless is available locally
    let home = std::env::var("HOME").unwrap_or_default();
    let default_headless = format!("{home}/.local/opt/ghidra_12.2_PUBLIC/support/analyzeHeadless");
    let ghidra_present = std::env::var("GHIDRA_INSTALL_DIR")
        .map(|d| Path::new(&d).join("support/analyzeHeadless").is_file())
        .unwrap_or_else(|_| Path::new(&default_headless).is_file());

    if ghidra_present {
        let opts = GhidraJobOptions {
            project: None,
            project_name_override: None,
            ephemeral: true,
            with_rtti: true,
            depth: 1,
            all_stubs: false,
            all_labels: false,
            heap_gb: 4,
            workers: 2,
            timeout_sec: 45,
            seat: "diego-test".into(),
            use_flock: false,
        };
        let report = run_ghidra_job(
            &img,
            &idx,
            &[entry_fn.clone(), method_fn.clone()],
            std::slice::from_ref(&entry_fn),
            &opts,
        )
        .expect("run headless Ghidra job");

        assert!(
            report["refs_applied"].as_u64().unwrap_or(0) > 0,
            "expected DiegoHeadless to populate Ghidra ReferenceManager refs: {report}"
        );
        let c_code = report["functions"][0]["c"]
            .as_str()
            .expect("decompiled C output for main.EntryHandler");
        assert!(
            c_code.contains("MidDispatcher"),
            "expected decompiled C for EntryHandler to resolve MidDispatcher call: {c_code}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
