use std::env;

fn main() {
    println!("cargo::rerun-if-changed=ebpf/src/main.rs");
    println!("cargo::rerun-if-changed=ebpf/Cargo.toml");
    println!("cargo::rerun-if-changed=ebpf/rust-toolchain.toml");
    println!("cargo::rerun-if-changed=ebpf-common/src/lib.rs");
    println!("cargo::rerun-if-changed=ebpf-common/Cargo.toml");

    // XDP/eBPF only exists on Linux; src/bpf.rs mirrors this split.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }

    linux::build();
}

#[cfg(target_os = "linux")]
mod linux {
    use aya_build::{Package, Toolchain, build_ebpf};

    pub fn build() {
        // aya-build runs `cargo build --package` in the current directory and
        // uses `root_dir` only for change tracking. The eBPF crate is its own
        // workspace (it can't be built for the host), so go there first.
        std::env::set_current_dir("ebpf").expect("failed to enter the ebpf crate");

        // aya-build picks the toolchain itself, so pass it the pinned one.
        let toolchain_file = std::fs::read_to_string("rust-toolchain.toml")
            .expect("failed to read ebpf/rust-toolchain.toml");
        let toolchain = toolchain_file
            .lines()
            .find_map(|line| line.strip_prefix("channel = "))
            .expect("ebpf/rust-toolchain.toml has no channel")
            .trim()
            .trim_matches('"');

        let ebpf_pkg = Package {
            name: "net_ssh_guard_ebpf",
            root_dir: "ebpf",
            ..Default::default()
        };
        build_ebpf([ebpf_pkg], Toolchain::Custom(toolchain))
            .expect("failed to build net_ssh_guard_ebpf with aya-build");
    }
}

#[cfg(not(target_os = "linux"))]
mod linux {
    pub fn build() {
        unreachable!("gated by the CARGO_CFG_TARGET_OS check in main()")
    }
}
