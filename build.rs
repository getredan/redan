fn main() {
    println!("cargo:rustc-link-lib=krun");

    // Help users who don't have a libkrun that works with redan. 1.18 added
    // `krun_add_virtiofs3`, and 2.0 removed most of the functions in `ffi.rs`.
    // Skip the warning in CI (stubs provide link-time symbols;
    // real libkrun is only needed at runtime).
    if std::env::var_os("CI").is_some() {
        return;
    }
    if std::process::Command::new("pkg-config")
        .args(["--exists", "libkrun >= 1.18", "libkrun < 2"])
        .status()
        .is_ok_and(|s| !s.success())
    {
        println!(
            "cargo:warning=redan needs libkrun 1.18 or a later 1.x release. Install it: \
             Arch: pacman -S libkrun | Fedora: dnf install libkrun-devel"
        );
    }
}
