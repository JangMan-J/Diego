use diego::{
    Arch, BinaryFormat, BinaryImage, CallGraph, CallingAbi, FunctionIndex, IndexKind, IndexMode,
    NameOrigin,
};
use std::fs;
use std::process::Command;

#[test]
fn hybrid_go_cgo_cpp_index_abi_and_noreturn_invariants() {
    let dir = std::env::temp_dir().join(format!("diego-hybrid-abi-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. Compile C++ static library with virtual methods + Itanium RTTI + .eh_frame
    fs::write(
        dir.join("bridge.h"),
        "#ifdef __cplusplus\nextern \"C\" {\n#endif\nint run_native_codec(int x);\n#ifdef __cplusplus\n}\n#endif\n",
    )
    .unwrap();

    fs::write(
        dir.join("bridge.cpp"),
        r#"
#include "bridge.h"
#include <cstdlib>

namespace native_codec {
class PacketCodec {
public:
    virtual ~PacketCodec() = default;
    virtual int transform_header(int x) = 0;
    virtual int transform_body(int x) = 0;
};

class XorPacketCodec : public PacketCodec {
    int key_;
public:
    explicit XorPacketCodec(int k) : key_(k) {}
    __attribute__((noinline)) int transform_header(int x) override {
        if (x < -999999) {
            std::abort();
        }
        return (x ^ key_) + 17;
    }
    __attribute__((noinline)) int transform_body(int x) override {
        return (x * 13) ^ (key_ << 1);
    }
};
}

__attribute__((noinline)) static int apply_codec(native_codec::PacketCodec* c, int x) {
    return c->transform_header(x) + c->transform_body(x);
}

extern "C" __attribute__((noinline)) int run_native_codec(int x) {
    native_codec::XorPacketCodec codec(x + 31);
    return apply_codec(&codec, x);
}
"#,
    )
    .unwrap();

    let st_obj = Command::new("g++")
        .current_dir(&dir)
        .args([
            "-O1",
            "-fPIC",
            "-fasynchronous-unwind-tables",
            "-c",
            "bridge.cpp",
            "-o",
            "bridge.o",
        ])
        .status()
        .expect("compile bridge.cpp");
    assert!(st_obj.success(), "g++ -c bridge.cpp failed");

    let st_ar = Command::new("ar")
        .current_dir(&dir)
        .args(["rcs", "libbridge.a", "bridge.o"])
        .status()
        .expect("ar libbridge.a");
    assert!(st_ar.success(), "ar rcs libbridge.a failed");

    // 2. Compile Cgo Go binary linking libbridge.a, then strip all ELF symbol tables
    fs::write(dir.join("go.mod"), "module example.com/hybrid\n\ngo 1.25\n").unwrap();
    fs::write(
        dir.join("main.go"),
        r#"package main

/*
#cgo CFLAGS: -I.
#cgo LDFLAGS: -L. -lbridge -lstdc++
#include "bridge.h"
*/
import "C"
import "os"

//go:noinline
func InvokeNative(items []int, idx int) int {
	val := items[idx] // emits bounds-check branch to runtime.goPanicIndex
	if val == -777777 {
		panic("sentinel failure")
	}
	return int(C.run_native_codec(C.int(val)))
}

func main() {
	data := []int{10, 20, 30, len(os.Args)}
	res := InvokeNative(data, len(os.Args)%3)
	if res == 123456789 {
		os.Exit(2)
	}
}
"#,
    )
    .unwrap();

    let hybrid_bin = dir.join("hybrid_cgo");
    let st_go = Command::new("go")
        .current_dir(&dir)
        .env("CGO_ENABLED", "1")
        .args([
            "build",
            "-buildvcs=false",
            "-ldflags=-s -w",
            "-o",
            hybrid_bin.to_str().unwrap(),
            ".",
        ])
        .status()
        .expect("go build cgo");
    assert!(st_go.success(), "cgo build failed");

    let st_strip = Command::new("strip")
        .args(["--strip-all", hybrid_bin.to_str().unwrap()])
        .status()
        .expect("strip hybrid_cgo");
    assert!(st_strip.success(), "strip --strip-all failed");

    // 3. Verify unified IndexMode::Auto index merges Go pclntab + non-overlapping .eh_frame C++ functions + vtables
    let img = BinaryImage::open(&hybrid_bin, None).unwrap();
    let idx = FunctionIndex::load(&img, IndexMode::Auto).unwrap();
    assert_eq!(idx.kind, IndexKind::GoPclntab);

    // Non-overlapping sorted invariant required for O(log N) binary_search in function_at & CallGraph
    assert!(
        idx.functions.windows(2).all(|w| w[0].end_va <= w[1].start_va),
        "expected strictly non-overlapping sorted function spans after hybrid merge"
    );

    // Go normal function -> GoAbiInternal, no_return == false
    let invoke_fn = idx
        .functions
        .iter()
        .find(|f| f.name == "main.InvokeNative")
        .expect("find main.InvokeNative");
    assert_eq!(invoke_fn.abi, CallingAbi::GoAbiInternal);
    assert!(!invoke_fn.no_return);

    // Go assembly function (`FuncFlagASM` / `.abi0`) -> GoAbi0
    let abi0_fn = idx
        .functions
        .iter()
        .find(|f| f.name == "runtime.asmcgocall" || f.name == "runtime.morestack" || f.name.ends_with(".abi0"))
        .expect("find Go assembly wrapper (runtime.asmcgocall / morestack)");
    assert_eq!(abi0_fn.abi, CallingAbi::GoAbi0);

    // Go runtime panic/throw functions -> no_return == true
    let gopanic_fn = idx
        .functions
        .iter()
        .find(|f| f.name == "runtime.gopanic" || f.name == "runtime.goPanicIndex")
        .expect("find runtime.gopanic / goPanicIndex");
    assert!(
        gopanic_fn.no_return,
        "expected Go panic entrypoint {} marked no_return",
        gopanic_fn.name
    );

    // Merged .eh_frame C++ vtable methods -> SysV ABI + CppVtable origin + vtable catalog populated
    let cpp_vfn = idx
        .functions
        .iter()
        .find(|f| f.origin == NameOrigin::CppVtable && f.name.contains("XorPacketCodec"))
        .expect("expected merged .eh_frame C++ vtable method XorPacketCodec in IndexMode::Auto");
    assert_eq!(cpp_vfn.abi, CallingAbi::SysV);
    assert!(
        idx.vtables.iter().any(|vt| vt.name.contains("XorPacketCodec")),
        "expected merged C++ vtables in hybrid FunctionIndex"
    );

    let cg = CallGraph::build(&img, &idx);
    assert!(!cg.edges.is_empty());

    // 4. Cross-platform CallingAbi mapping on PE64 Windows and Mach-O 64 Apple Silicon
    let pure_dir = dir.join("pure");
    fs::create_dir_all(&pure_dir).unwrap();
    fs::write(pure_dir.join("go.mod"), "module example.com/pure\n\ngo 1.25\n").unwrap();
    fs::write(
        pure_dir.join("main.go"),
        "package main\nimport \"os\"\nfunc main() { if len(os.Args) > 9 { panic(\"x\") } }\n",
    )
    .unwrap();

    let pe_bin = pure_dir.join("pure.exe");
    let st_pe = Command::new("go")
        .current_dir(&pure_dir)
        .env("CGO_ENABLED", "0")
        .env("GOOS", "windows")
        .env("GOARCH", "amd64")
        .args(["build", "-buildvcs=false", "-ldflags=-s -w", "-o", pe_bin.to_str().unwrap(), "."])
        .status()
        .unwrap();
    assert!(st_pe.success());

    let macho_bin = pure_dir.join("pure_darwin_arm64");
    let st_macho = Command::new("go")
        .current_dir(&pure_dir)
        .env("CGO_ENABLED", "0")
        .env("GOOS", "darwin")
        .env("GOARCH", "arm64")
        .args(["build", "-buildvcs=false", "-ldflags=-s -w", "-o", macho_bin.to_str().unwrap(), "."])
        .status()
        .unwrap();
    assert!(st_macho.success());

    let pe_img = BinaryImage::open(&pe_bin, None).unwrap();
    assert_eq!(pe_img.format, BinaryFormat::Pe64);
    assert_eq!(CallingAbi::platform_default(pe_img.format, pe_img.arch), CallingAbi::Win64);
    let pe_idx = FunctionIndex::load(&pe_img, IndexMode::Auto).unwrap();
    assert_eq!(
        pe_idx.functions.iter().find(|f| f.name == "main.main").unwrap().abi,
        CallingAbi::GoAbiInternal
    );

    let mo_img = BinaryImage::open(&macho_bin, None).unwrap();
    assert_eq!(mo_img.format, BinaryFormat::MachO64);
    assert_eq!(mo_img.arch, Arch::Aarch64);
    assert_eq!(
        CallingAbi::platform_default(mo_img.format, mo_img.arch),
        CallingAbi::AppleAarch64
    );
    let mo_idx = FunctionIndex::load(&mo_img, IndexMode::Auto).unwrap();
    assert_eq!(
        mo_idx.functions.iter().find(|f| f.name == "main.main").unwrap().abi,
        CallingAbi::GoAbiInternal
    );

    let _ = fs::remove_dir_all(&dir);
}
