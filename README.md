# Certify Decoder

A native GPU-rendered Rust desktop application for decoding, auditing, and inspecting **PEM, CRT, CER, DER, KEY, CSR, CRL, PKCS#7/CMS, PKCS#12/PFX, and OpenSSH** files, built with [Rune](https://github.com/anomalyco/rune).

![Certify Decoder](docs/screenshot.png)

## Features

- **Side-by-Side Resizable Split View**
  - **Left Pane**: Interactive PEM Block Navigator showing every block's health status, type badge, summary, and line range, above a live-editable, syntax-colored monospace PEM source editor with full-bleed active-block gutter highlighting and caret-to-block synchronization.
  - **Right Pane**: Pinned Hero Summary Card (role, algorithm, validity timeline progress bar, issuer verification link, matched key-pair links, quick copy/export buttons) with four inspector tabs:
    - **Overview**: Security audit diagnostics, Subject Alternative Names (SANs), Subject & Issuer Distinguished Names, Validity & Metadata, Public Key & HPKP SPKI Pin, Key Usage & EKU badges, expandable X.509v3 Extensions (including RFC 6962 Certificate Transparency SCTs, AIA, CRLDP, Policies, Name Constraints, TLS Must-Staple, SKI/AKI), Fingerprints (SHA-256/SHA-1/SHA-512/MD5/TBS), masked Private Key material with explicit Reveal & 30-second auto-clearing `copy_secret`, CRL revoked certificate tables, and PKCS#7/CMS embedded certificate extraction.
    - **Chain & Keys**: Visual trust chain hierarchy (Leaf → Intermediate → Root) with real pure-Rust cryptographic signature verification (RSA PKCS#1 v1.5, ECDSA P-256/P-384, Ed25519), AKI↔SKI linkage checks, SPKI SHA-256 Certificate ↔ Private Key ↔ CSR matching, and one-click **Reorder Leaf → Root**.
    - **ASN.1 Tree**: Expandable/collapsible DER TLV tree with color-coded tag pills, byte offsets, header/content lengths, 150+ PKI OID lookups, automatic encapsulated DER expansion inside `OCTET STRING`/`BIT STRING`, and a node detail bar.
    - **Hex & Raw**: Canonical 16-byte-per-row Hex + ASCII dump with Copy Hex, Copy Base64, and Save `.der`.
- **Full PKCS#12 / PFX Support (`.pfx`, `.p12`)**: Auto-unlocks passwordless PFX files or prompts with a secure password dialog for encrypted keystores; supports modern PBES2 (PBKDF2-HMAC-SHA1/256/384/512 + AES-128/192/256-CBC) and legacy PKCS#12 PBES1 (3DES-CBC, RC2-40/128-CBC, RC4), BER indefinite-length encoding, MAC verification (HMAC-SHA1/256/384/512 + PBMAC1), SafeBag extraction (certificates, private keys, CRLs, `friendlyName`, `localKeyID`, Microsoft CSP attributes), and one-click toggle between extracted PEM and raw container views.
- **Automatic Binary DER Detection**: Open or drag-and-drop raw `.der`/`.crt`/`.cer`/`.p7b`/`.pfx`/`.p12` files — auto-probed and converted into canonical PEM alongside full decoding.
- **Public TLS / Private PKI Validation Mode**: Switch between Public WebPKI (dated CA/Browser Forum TLS BR §6.3.2 validity thresholds: 398d / 200d / 100d / 47d) and Private / Internal PKI diagnostics.
- **Dark & Light Themes** + Keyboard Shortcuts (`Ctrl+O` Open File, `Ctrl+1..4` Inspector Tabs).
- **Optional In-App GitHub Update Check**: Automatically checks GitHub Releases in the background on startup by default, with a one-click toggle in the version dialog (and `--no-update-check` / `CERTIFY_NO_UPDATE_CHECK=1` offline override).
- **Zero-C Pure Rust**: No OpenSSL or native C toolchain required.

## Running

```powershell
# Launch the desktop app (opens with a built-in full TLS chain + matching key + CSR sample)
cargo run

# Open a specific PEM, CRT, DER, KEY, CSR, or CRL file directly
cargo run -- path\to\certificate.pem

# Run unit and headless UI tests
cargo test

# Render headless 2x PNG screenshots of built-in scenes (default, light, chain, asn1, hex, key, audit, crl)
cargo run -- --snap preview.png --size 1420x880 --scale 2
cargo run -- --snap preview-chain.png --scene chain --size 1420x880 --scale 2
```

## Installers & Packaging

### Windows (Inno Setup 6)

Builds the release binary and Windows x64 installer (registering **Certify Decoder** in Windows **Open with**, **Default Apps**, and optional default double-click associations for `.pem`, `.crt`, `.cer`, `.der`, `.pfx`, `.p12`, `.csr`, `.crl`, `.p7b`, `.p7c`, `.key`, and `.pub`):

```powershell
# Builds target\release\certify-decoder.exe and target\installer\CertifyDecoderSetup-0.2.1-x64.exe
powershell -ExecutionPolicy Bypass -File .\installer\build-installer.ps1
```

### macOS (Universal `.pkg` — Apple Silicon + Intel)

Combines `aarch64-apple-darwin` and `x86_64-apple-darwin` into a Universal `.app` bundle with Finder document-type associations and wraps it into an installer `.pkg`:

```bash
./installer/macos/build-pkg.sh
```

### Linux x64 (`.deb` and `.tar.gz`)

```bash
./installer/linux/build-linux.sh
```

### Automated Multi-Platform Release (GitHub Actions)

Run the **Release Build** workflow manually from the GitHub Actions tab (`workflow_dispatch`) and optionally supply a version code (or leave it blank to use the version in `Cargo.toml` on `main`). It builds and tests **Windows x64** (`.exe` installer + portable `.zip`), **macOS Universal** (`.pkg`), and **Linux x64** (`.deb` + `.tar.gz`), generates `SHA256SUMS.txt`, tags `main`, and publishes the GitHub Release.

## License

MIT License — see [LICENSE](LICENSE) for details.
