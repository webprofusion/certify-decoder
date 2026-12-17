# Certify Decoder

A native GPU-rendered Rust desktop application for decoding, auditing, and inspecting **PEM, CRT, CER, DER, KEY, CSR, CRL, PKCS#7/CMS, PKCS#12/PFX, and OpenSSH** files, built with [Rune](https://github.com/anomalyco/rune).

## Features

- **Side-by-Side Resizable Split View**
  - **Left Pane**: Interactive PEM Block Navigator showing every block's health status, type badge, summary, and line range, above a live-editable, syntax-colored monospace PEM source editor with full-bleed active-block gutter highlighting and caret-to-block synchronization.
  - **Right Pane**: Pinned Hero Summary Card (role, algorithm, validity timeline progress bar, issuer verification link, matched key-pair links, quick copy/export buttons) with four inspector tabs:
    - **Overview**: Security audit diagnostics, Subject Alternative Names (SANs), Subject & Issuer Distinguished Names, Validity & Metadata, Public Key & HPKP SPKI Pin, Key Usage & EKU badges, expandable X.509v3 Extensions (including RFC 6962 Certificate Transparency SCTs, AIA, CRLDP, Policies, Name Constraints, TLS Must-Staple, SKI/AKI), Fingerprints (SHA-256/SHA-1/SHA-512/MD5/TBS), masked Private Key material with explicit Reveal & 30-second auto-clearing `copy_secret`, CRL revoked certificate tables, and PKCS#7/CMS embedded certificate extraction.
    - **Chain & Keys**: Visual trust chain hierarchy (Leaf → Intermediate → Root) with real pure-Rust cryptographic signature verification (RSA PKCS#1 v1.5, ECDSA P-256/P-384, Ed25519), AKI↔SKI linkage checks, SPKI SHA-256 Certificate ↔ Private Key ↔ CSR matching, and one-click **Reorder Leaf → Root**.
    - **ASN.1 Tree**: Expandable/collapsible DER TLV tree with color-coded tag pills, byte offsets, header/content lengths, 150+ PKI OID lookups, automatic encapsulated DER expansion inside `OCTET STRING`/`BIT STRING`, and a node detail bar.
    - **Hex & Raw**: Canonical 16-byte-per-row Hex + ASCII dump with Copy Hex, Copy Base64, and Save `.der`.
- **Automatic Binary DER Detection**: Open or drag-and-drop raw `.der`/`.crt`/`.cer`/`.p7b`/`.pfx` files — auto-probed and converted into canonical PEM alongside full decoding.
- **Dark & Light Themes** + Keyboard Shortcuts (`Ctrl+O` Open File, `Ctrl+1..4` Inspector Tabs).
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

## License

MIT License — see [LICENSE](LICENSE) for details.
