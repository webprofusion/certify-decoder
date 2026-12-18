fn main() {
    println!("cargo:rerun-if-changed=assets/certify-decoder.ico");

    // Windows MSVC defaults the main thread stack to 1 MiB (vs 8 MiB on macOS/Linux).
    // Raise it to 8 MiB so deep debug UI trees & GPU/text shaping frames never overflow.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg=/STACK:8388608");
    }

    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/certify-decoder.ico");
        res.set("ProductName", "Certify Decoder");
        res.set(
            "FileDescription",
            "Certify Decoder — Native PEM, CRT, DER, PFX & PKI Certificate Inspector",
        );
        res.set("CompanyName", "Webprofusion Pty Ltd");
        res.set("LegalCopyright", "Copyright (c) Webprofusion Pty Ltd");
        res.set("OriginalFilename", "certify-decoder.exe");
        res.compile().expect("failed to compile Windows resource file");
    }
}
