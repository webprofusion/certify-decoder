fn main() {
    println!("cargo:rerun-if-changed=assets/certify-decoder.ico");
    println!("cargo:rerun-if-env-changed=CERTIFY_APP_VERSION");

    let app_version = std::env::var("CERTIFY_APP_VERSION")
        .ok()
        .map(|v| v.trim().trim_start_matches('v').to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".into()));
    println!("cargo:rustc-env=CERTIFY_APP_VERSION={app_version}");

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
        res.set("FileVersion", &app_version);
        res.set("ProductVersion", &app_version);
        res.compile().expect("failed to compile Windows resource file");
    }
}
