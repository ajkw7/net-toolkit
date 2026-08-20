use std::env;

fn main() {
    println!("cargo:rerun-if-changed=../ebpf/ssh_monitor.bpf.c");
    println!("cargo:rerun-if-changed=../ebpf/include/ssh_guard_shared.h");
    println!("cargo:rerun-if-changed=../ebpf/vmlinux.h");

    // XDP/eBPF only exists on Linux; lib.rs mirrors this split.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }

    linux::build();
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        env,
        path::{Path, PathBuf},
    };

    use libbpf_cargo::SkeletonBuilder;

    pub fn build() {
        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));

        let skel = out_dir.join("ssh_monitor.skel.rs");

        let mut args = vec![
            "-I../ebpf".to_string(),
            "-I../ebpf/include".to_string(),
            "-O2".to_string(),
            "-g".to_string(),
            "-target".to_string(),
            "bpf".to_string(),
        ];
        if let Some(dir) = multiarch_include_dir() {
            args.push(format!("-I{dir}"));
        }

        SkeletonBuilder::new()
            .source(Path::new("../ebpf/ssh_monitor.bpf.c"))
            .clang_args(args)
            .build_and_generate(&skel)
            .expect("failed to build ssh_monitor skeleton");
    }

    /// Debian/Ubuntu-style multiarch header directory for the build host's
    /// architecture, if it exists. A hardcoded `x86_64-linux-gnu` path only
    /// helped x86_64 hosts and silently pointed at the wrong (nonexistent)
    /// directory on aarch64/arm; existence-checking here means an unknown
    /// or non-multiarch host (Fedora, Arch, ...) just omits the flag
    /// instead of passing a guaranteed-wrong one.
    fn multiarch_include_dir() -> Option<String> {
        let arch = env::var("CARGO_CFG_TARGET_ARCH").ok()?;
        let triple = match arch.as_str() {
            "x86_64" => "x86_64-linux-gnu",
            "aarch64" => "aarch64-linux-gnu",
            "arm" => "arm-linux-gnueabihf",
            "x86" => "i386-linux-gnu",
            _ => return None,
        };
        let dir = format!("/usr/include/{triple}");
        Path::new(&dir).is_dir().then_some(dir)
    }
}

// Build scripts compile for the host, not the target — so on a non-Linux
// host, `libbpf_cargo` (a Linux-only build-dependency) must not be
// referenced by this module at all, not just unreachable at runtime.
#[cfg(not(target_os = "linux"))]
mod linux {
    pub fn build() {
        unreachable!("gated by the CARGO_CFG_TARGET_OS check in main()")
    }
}
