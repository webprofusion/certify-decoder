fn main() {
    // Windows MSVC defaults the main thread stack to 1 MiB (vs 8 MiB on macOS/Linux).
    // Raise it to 8 MiB so deep debug UI trees & GPU/text shaping frames never overflow.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg=/STACK:8388608");
    }
}
