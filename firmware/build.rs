fn main() {
    println!("cargo:rerun-if-changed=link.ld");
    if std::env::var("TARGET").unwrap() == "armv6-none-eabi" {
        println!(
            "cargo:rustc-link-arg=-T{}/link.ld",
            env!("CARGO_MANIFEST_DIR")
        );
    }
}
