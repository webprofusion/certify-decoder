//! Deep cryptographic key & parameter decoder:
//! - PKCS#8 Private Key (`PRIVATE KEY`)
//! - PKCS#8 Encrypted Private Key (`ENCRYPTED PRIVATE KEY`)
//! - PKCS#1 RSA Private & Public Keys (`RSA PRIVATE KEY`, `RSA PUBLIC KEY`)
//! - SEC1 EC Private Keys (`EC PRIVATE KEY`)
//! - X.509 SubjectPublicKeyInfo (`PUBLIC KEY`)
//! - Legacy RFC 1421 encrypted PEM keys (`Proc-Type: 4,ENCRYPTED`, `DEK-Info`)
//! - OpenSSH Private Keys (`OPENSSH PRIVATE KEY`)
//! - DH / EC / DSA Parameters
//!
//! Derives canonical SPKI SHA-256 hashes from private keys (RSA, EC P-256/P-384, Ed25519)
//! so the chain analyzer can verify Certificate ↔ Private Key ↔ CSR pairs automatically!

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use der::Encode;
use ed25519_dalek::SigningKey;
use p256::pkcs8::DecodePrivateKey as _;
use pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::RsaPrivateKey;
use rsa::pkcs8::EncodePublicKey;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use serde::Serialize;
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, SubjectPublicKeyInfo};

use super::asn1::{Asn1Node, format_hex_compact, parse_asn1_tree};
use super::oid;
use super::x509_cert::{DiagSeverity, Diagnostic, Fingerprints, compute_fingerprints, decode_spki};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum KeyCategory {
    PrivateKey,
    EncryptedPrivateKey,
    PublicKey,
    Parameters,
}

impl KeyCategory {
    pub fn label(self) -> &'static str {
        match self {
            KeyCategory::PrivateKey => "Private Key",
            KeyCategory::EncryptedPrivateKey => "Encrypted Private Key",
            KeyCategory::PublicKey => "Public Key",
            KeyCategory::Parameters => "Crypto Parameters",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedKey {
    pub category: KeyCategory,
    pub format: String,
    pub algorithm: String,
    pub short_label: String,
    pub key_size_bits: Option<usize>,
    pub curve: Option<String>,
    pub is_encrypted: bool,
    pub encryption_summary: Option<String>,
    /// Canonical SPKI SHA-256 hex (derived from public key or private key when unencrypted)
    /// used to match keys against X.509 certificates and CSRs.
    pub spki_sha256_hex: Option<String>,
    pub spki_pin_sha256: Option<String>,
    pub fingerprints: Fingerprints,
    /// Non-secret metadata (format, algorithm, curve, modulus size, encryption KDF/cipher, public exponent/point).
    pub public_details: Vec<(String, String)>,
    /// Sensitive private key scalars/primes (masked by default in UI).
    pub secret_details: Vec<(String, String)>,
    pub diagnostics: Vec<Diagnostic>,
}

pub fn decode_key_block(
    label: &str,
    der: &[u8],
    headers: &[(String, String)],
) -> Result<DecodedKey, String> {
    let fingerprints = compute_fingerprints(der);

    // Check legacy RFC 1421 encrypted PEM headers (Proc-Type: 4,ENCRYPTED / DEK-Info)
    let proc_type = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Proc-Type"))
        .map(|(_, v)| v.as_str());
    let dek_info = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("DEK-Info"))
        .map(|(_, v)| v.as_str());

    if proc_type.is_some_and(|p| p.to_ascii_uppercase().contains("ENCRYPTED")) || dek_info.is_some() {
        return Ok(decode_legacy_encrypted_key(label, der, proc_type, dek_info, fingerprints));
    }

    match label {
        "ENCRYPTED PRIVATE KEY" => decode_encrypted_pkcs8(der, fingerprints),
        "PRIVATE KEY" => decode_pkcs8_private(der, fingerprints),
        "RSA PRIVATE KEY" => decode_pkcs1_rsa_private(der, fingerprints),
        "EC PRIVATE KEY" => decode_sec1_ec_private(der, fingerprints),
        "PUBLIC KEY" => decode_spki_public(der, fingerprints),
        "RSA PUBLIC KEY" => decode_pkcs1_rsa_public(der, fingerprints),
        "OPENSSH PRIVATE KEY" => decode_openssh_private(der, fingerprints),
        "DH PARAMETERS" | "X9.42 DH PARAMETERS" | "DSA PARAMETERS" => {
            decode_dh_or_dsa_params(label, der, fingerprints)
        }
        "EC PARAMETERS" => decode_ec_params(der, fingerprints),
        "DSA PRIVATE KEY" => decode_dsa_private(der, fingerprints),
        _ => Err(format!("Unsupported key PEM label `{label}`")),
    }
}

fn decode_legacy_encrypted_key(
    label: &str,
    der: &[u8],
    proc_type: Option<&str>,
    dek_info: Option<&str>,
    fingerprints: Fingerprints,
) -> DecodedKey {
    let mut public_details = Vec::new();
    public_details.push(("Format".into(), format!("Legacy RFC 1421 Encrypted {label}")));
    if let Some(pt) = proc_type {
        public_details.push(("Proc-Type".into(), pt.to_owned()));
    }
    let mut enc_summary = "Legacy PEM Encryption".to_owned();
    if let Some(dek) = dek_info {
        if let Some((cipher, iv)) = dek.split_once(',') {
            enc_summary = cipher.trim().to_owned();
            public_details.push(("Cipher".into(), cipher.trim().to_owned()));
            public_details.push(("IV (Hex)".into(), iv.trim().to_owned()));
        } else {
            enc_summary = dek.to_owned();
            public_details.push(("DEK-Info".into(), dek.to_owned()));
        }
    }
    public_details.push(("Ciphertext Length".into(), format!("{} bytes", der.len())));

    let diagnostics = vec![
        Diagnostic {
            severity: DiagSeverity::Warning,
            title: "Legacy PEM Encryption (RFC 1421)".into(),
            detail: "Uses OpenSSL EVP_BytesToKey (MD5, 1 iteration). Convert to PKCS#8 PBES2 (`openssl pkcs8 -topk8`) for strong passphrase protection.".into(),
        },
        Diagnostic {
            severity: DiagSeverity::Info,
            title: "Key Payload Encrypted".into(),
            detail: "Public key matching and inner parameter inspection require decrypting the key.".into(),
        },
    ];

    DecodedKey {
        category: KeyCategory::EncryptedPrivateKey,
        format: "RFC 1421 Encrypted PEM".into(),
        algorithm: label.replace(" PRIVATE KEY", ""),
        short_label: format!("Encrypted ({enc_summary})"),
        key_size_bits: None,
        curve: None,
        is_encrypted: true,
        encryption_summary: Some(enc_summary),
        spki_sha256_hex: None,
        spki_pin_sha256: None,
        fingerprints,
        public_details,
        secret_details: Vec::new(),
        diagnostics,
    }
}

fn decode_encrypted_pkcs8(der: &[u8], fingerprints: Fingerprints) -> Result<DecodedKey, String> {
    let tree = parse_asn1_tree(der);
    let root = tree.first().ok_or("Invalid ASN.1 in EncryptedPrivateKeyInfo")?;
    let mut public_details = vec![("Format".into(), "PKCS#8 EncryptedPrivateKeyInfo (RFC 5958)".into())];

    let mut enc_scheme = "PKCS#8 Encrypted".to_owned();
    let mut kdf_name: Option<String> = None;
    let mut cipher_name: Option<String> = None;

    if let Some(alg_seq) = root.children.first() {
        if let Some(oid_node) = alg_seq.children.first()
            && let Some(oid_s) = &oid_node.value_preview
        {
            enc_scheme = oid::short_name(oid_s);
            public_details.push(("Encryption Scheme".into(), format!("{} ({oid_s})", oid::display_name(oid_s))));
        }
        if let Some(params) = alg_seq.children.get(1) {
            extract_pbes2_params(params, &mut public_details, &mut kdf_name, &mut cipher_name);
        }
    }
    if let Some(enc_data) = root.children.get(1) {
        public_details.push(("Encrypted Payload".into(), format!("{} bytes", enc_data.content_len)));
    }

    let summary = match (&kdf_name, &cipher_name) {
        (Some(k), Some(c)) => format!("{k} + {c}"),
        (None, Some(c)) => format!("{enc_scheme} ({c})"),
        _ => enc_scheme.clone(),
    };

    let mut diagnostics = vec![Diagnostic {
        severity: DiagSeverity::Pass,
        title: "Passphrase-Protected PKCS#8 Key".into(),
        detail: format!("Encrypted with {summary}."),
    }];
    if enc_scheme.contains("3DES") || enc_scheme.contains("RC2") || cipher_name.as_deref().is_some_and(|c| c.contains("3DES")) {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Warning,
            title: "Legacy Cipher in PKCS#8".into(),
            detail: "Consider re-encrypting with PBES2 + AES-256-CBC/GCM and PBKDF2-SHA256 or scrypt.".into(),
        });
    }

    Ok(DecodedKey {
        category: KeyCategory::EncryptedPrivateKey,
        format: "PKCS#8 Encrypted".into(),
        algorithm: "Encrypted Private Key".into(),
        short_label: summary.clone(),
        key_size_bits: None,
        curve: None,
        is_encrypted: true,
        encryption_summary: Some(summary),
        spki_sha256_hex: None,
        spki_pin_sha256: None,
        fingerprints,
        public_details,
        secret_details: Vec::new(),
        diagnostics,
    })
}

fn extract_pbes2_params(
    node: &Asn1Node,
    out: &mut Vec<(String, String)>,
    kdf_name: &mut Option<String>,
    cipher_name: &mut Option<String>,
) {
    // PBES2-params ::= SEQUENCE { keyDerivationFunc AlgorithmIdentifier, encryptionScheme AlgorithmIdentifier }
    if let Some(kdf_seq) = node.children.first()
        && let Some(kdf_oid) = kdf_seq.children.first().and_then(|n| n.value_preview.as_deref())
    {
        let short = oid::short_name(kdf_oid);
        *kdf_name = Some(short.clone());
        out.push(("KDF Algorithm".into(), format!("{} ({kdf_oid})", oid::display_name(kdf_oid))));
        if let Some(kp) = kdf_seq.children.get(1) {
            if kdf_oid == "1.2.840.113549.1.5.12" {
                // PBKDF2-params: salt, iterationCount, [keyLength], [prf]
                if let Some(salt) = kp.children.first() {
                    out.push(("KDF Salt".into(), format!("{} ({} bytes)", salt.content_hex, salt.content_len)));
                }
                if let Some(iters) = kp.children.get(1).and_then(|n| n.value_preview.as_deref()) {
                    out.push(("PBKDF2 Iterations".into(), iters.to_owned()));
                }
                for child in kp.children.iter().skip(2) {
                    if child.tag_name == "SEQUENCE"
                        && let Some(prf_oid) = child.children.first().and_then(|n| n.value_preview.as_deref())
                    {
                        out.push(("PBKDF2 PRF".into(), oid::display_name(prf_oid)));
                    }
                }
            } else if kdf_oid == "1.3.6.1.4.1.11591.4.11" {
                // scrypt-params: salt, costN, blockSizeR, parallelP
                if let Some(salt) = kp.children.first() {
                    out.push(("scrypt Salt".into(), format!("{} ({} bytes)", salt.content_hex, salt.content_len)));
                }
                if let Some(n) = kp.children.get(1).and_then(|n| n.value_preview.as_deref()) {
                    out.push(("scrypt Cost (N)".into(), n.to_owned()));
                }
                if let Some(r) = kp.children.get(2).and_then(|n| n.value_preview.as_deref()) {
                    out.push(("scrypt Block Size (r)".into(), r.to_owned()));
                }
                if let Some(p) = kp.children.get(3).and_then(|n| n.value_preview.as_deref()) {
                    out.push(("scrypt Parallelism (p)".into(), p.to_owned()));
                }
            }
        }
    }

    if let Some(enc_seq) = node.children.get(1)
        && let Some(c_oid) = enc_seq.children.first().and_then(|n| n.value_preview.as_deref())
    {
        let short = oid::short_name(c_oid);
        *cipher_name = Some(short.clone());
        out.push(("Cipher".into(), format!("{} ({c_oid})", oid::display_name(c_oid))));
        if let Some(iv) = enc_seq.children.get(1) {
            out.push(("Cipher IV".into(), format!("{} ({} bytes)", iv.content_hex, iv.content_len)));
        }
    }
}

fn decode_pkcs8_private(der: &[u8], fingerprints: Fingerprints) -> Result<DecodedKey, String> {
    let pki = pkcs8::PrivateKeyInfo::try_from(der)
        .map_err(|e| format!("PKCS#8 PrivateKeyInfo parse error: {e}"))?;

    let alg_oid = pki.algorithm.oid.to_string();
    let alg_name = oid::display_name(&alg_oid);
    let mut public_details = vec![
        ("Format".into(), "PKCS#8 PrivateKeyInfo (RFC 5958)".into()),
        ("Algorithm".into(), format!("{alg_name} ({alg_oid})")),
    ];
    let mut secret_details = Vec::new();
    let mut key_size_bits = None;
    let mut curve = None;
    let mut spki_der: Option<Vec<u8>> = None;
    let mut short_label = oid::short_name(&alg_oid);
    let mut diagnostics = vec![Diagnostic {
        severity: DiagSeverity::Warning,
        title: "Unencrypted Private Key".into(),
        detail: "This private key is stored in plaintext without passphrase encryption. Keep it strictly confidential.".into(),
    }];

    match alg_oid.as_str() {
        "1.2.840.113549.1.1.1" => {
            if let Ok(rsa_key) = RsaPrivateKey::from_pkcs1_der(pki.private_key) {
                let bits = rsa_key.size() * 8;
                key_size_bits = Some(bits);
                short_label = format!("RSA-{bits} Private");
                public_details.push(("Modulus Size".into(), format!("{bits} bits")));
                public_details.push(("Public Exponent (e)".into(), rsa_key.e().to_string()));
                let n_bytes = rsa_key.n().to_bytes_be();
                public_details.push(("Modulus (n)".into(), format_hex_compact(&n_bytes, 32)));
                let d_bytes = rsa_key.d().to_bytes_be();
                secret_details.push(("Private Exponent (d)".into(), format_hex_compact(&d_bytes, 48)));
                for (idx, prime) in rsa_key.primes().iter().enumerate() {
                    let pb = prime.to_bytes_be();
                    secret_details.push((format!("Prime {} ({} bits)", idx + 1, pb.len() * 8), format_hex_compact(&pb, 32)));
                }
                if let Ok(doc) = rsa_key.to_public_key().to_public_key_der() {
                    spki_der = Some(doc.as_bytes().to_vec());
                }
                if bits < 2048 {
                    diagnostics.push(Diagnostic {
                        severity: DiagSeverity::Error,
                        title: format!("Weak RSA Key ({bits} bits)"),
                        detail: "RSA keys smaller than 2048 bits are insecure.".into(),
                    });
                }
            }
        }
        "1.2.840.10045.2.1" => {
            let curve_oid = pki
                .algorithm
                .parameters_oid()
                .ok()
                .map(|o| o.to_string());
            if let Some(co) = &curve_oid {
                let cname = oid::display_name(co);
                let cshort = oid::short_name(co);
                curve = Some(cname.clone());
                short_label = format!("EC {cshort} Private");
                public_details.push(("Named Curve".into(), format!("{cname} ({co})")));
                key_size_bits = curve_bits(co);
            }
            if let Ok(sec1_key) = sec1::EcPrivateKey::try_from(pki.private_key) {
                secret_details.push((
                    format!("Private Scalar ({} bytes)", sec1_key.private_key.len()),
                    format_hex_compact(sec1_key.private_key, 48),
                ));
                if let Some(pk) = sec1_key.public_key {
                    public_details.push(("Embedded Public Point".into(), format_hex_compact(pk, 36)));
                }
            }
            // Derive SPKI using p256 / p384
            if curve_oid.as_deref() == Some("1.2.840.10045.3.1.7")
                && let Ok(sk) = p256::SecretKey::from_pkcs8_der(der)
                && let Ok(doc) = sk.public_key().to_public_key_der()
            {
                spki_der = Some(doc.as_bytes().to_vec());
            } else if curve_oid.as_deref() == Some("1.3.132.0.34")
                && let Ok(sk) = p384::SecretKey::from_pkcs8_der(der)
                && let Ok(doc) = sk.public_key().to_public_key_der()
            {
                spki_der = Some(doc.as_bytes().to_vec());
            }
        }
        "1.3.101.112" => {
            key_size_bits = Some(256);
            curve = Some("Ed25519 (Curve25519)".into());
            short_label = "Ed25519 Private".into();
            if let Ok(sk) = SigningKey::from_pkcs8_der(der) {
                let vk = sk.verifying_key();
                public_details.push(("Public Key (32 bytes)".into(), format_hex_compact(vk.as_bytes(), 32)));
                secret_details.push(("Private Seed (32 bytes)".into(), format_hex_compact(&sk.to_bytes(), 32)));
                if let Ok(doc) = ed25519_dalek::pkcs8::EncodePublicKey::to_public_key_der(&vk) {
                    spki_der = Some(doc.as_bytes().to_vec());
                }
            }
        }
        "1.3.101.113" => {
            key_size_bits = Some(448);
            curve = Some("Ed448".into());
            short_label = "Ed448 Private".into();
            secret_details.push(("Private Key Material".into(), format_hex_compact(pki.private_key, 57)));
        }
        "1.3.101.110" => {
            key_size_bits = Some(256);
            curve = Some("X25519".into());
            short_label = "X25519 Private".into();
            secret_details.push(("Private Key Material".into(), format_hex_compact(pki.private_key, 32)));
        }
        _ => {
            secret_details.push(("Private Key Octets".into(), format_hex_compact(pki.private_key, 48)));
        }
    }

    let (spki_sha256_hex, spki_pin_sha256) = compute_spki_hashes(spki_der.as_deref());
    if let Some(pin) = &spki_pin_sha256 {
        public_details.push(("Derived SPKI Pin".into(), pin.clone()));
    }

    Ok(DecodedKey {
        category: KeyCategory::PrivateKey,
        format: "PKCS#8 Private Key".into(),
        algorithm: alg_name,
        short_label,
        key_size_bits,
        curve,
        is_encrypted: false,
        encryption_summary: None,
        spki_sha256_hex,
        spki_pin_sha256,
        fingerprints,
        public_details,
        secret_details,
        diagnostics,
    })
}

fn decode_pkcs1_rsa_private(der: &[u8], fingerprints: Fingerprints) -> Result<DecodedKey, String> {
    let rsa_key = RsaPrivateKey::from_pkcs1_der(der)
        .map_err(|e| format!("PKCS#1 RSA Private Key parse error: {e}"))?;
    let bits = rsa_key.size() * 8;
    let n_bytes = rsa_key.n().to_bytes_be();
    let d_bytes = rsa_key.d().to_bytes_be();

    let mut public_details = vec![
        ("Format".into(), "PKCS#1 RSA Private Key (RFC 8017)".into()),
        ("Modulus Size".into(), format!("{bits} bits")),
        ("Public Exponent (e)".into(), rsa_key.e().to_string()),
        ("Modulus (n)".into(), format_hex_compact(&n_bytes, 32)),
    ];
    let mut secret_details = vec![("Private Exponent (d)".into(), format_hex_compact(&d_bytes, 48))];
    for (idx, prime) in rsa_key.primes().iter().enumerate() {
        let pb = prime.to_bytes_be();
        secret_details.push((format!("Prime {} ({} bits)", idx + 1, pb.len() * 8), format_hex_compact(&pb, 32)));
    }

    let spki_der = rsa_key.to_public_key().to_public_key_der().ok().map(|d| d.as_bytes().to_vec());
    let (spki_sha256_hex, spki_pin_sha256) = compute_spki_hashes(spki_der.as_deref());
    if let Some(pin) = &spki_pin_sha256 {
        public_details.push(("Derived SPKI Pin".into(), pin.clone()));
    }

    let mut diagnostics = vec![Diagnostic {
        severity: DiagSeverity::Warning,
        title: "Unencrypted PKCS#1 Private Key".into(),
        detail: "Private key is unencrypted. Protect file permissions or encrypt with PKCS#8 PBES2.".into(),
    }];
    if bits < 2048 {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Error,
            title: format!("Weak RSA Key ({bits} bits)"),
            detail: "RSA keys smaller than 2048 bits do not meet modern security standards.".into(),
        });
    }

    Ok(DecodedKey {
        category: KeyCategory::PrivateKey,
        format: "PKCS#1 RSA".into(),
        algorithm: "RSA".into(),
        short_label: format!("RSA-{bits} Private"),
        key_size_bits: Some(bits),
        curve: None,
        is_encrypted: false,
        encryption_summary: None,
        spki_sha256_hex,
        spki_pin_sha256,
        fingerprints,
        public_details,
        secret_details,
        diagnostics,
    })
}

fn decode_sec1_ec_private(der: &[u8], fingerprints: Fingerprints) -> Result<DecodedKey, String> {
    let sec1_key = sec1::EcPrivateKey::try_from(der)
        .map_err(|e| format!("SEC1 EC Private Key parse error: {e}"))?;

    let curve_oid = sec1_key
        .parameters
        .as_ref()
        .and_then(|p| p.named_curve())
        .map(|o| o.to_string());

    let cshort = curve_oid.as_deref().map(oid::short_name).unwrap_or_else(|| "EC".into());
    let cname = curve_oid.as_deref().map(oid::display_name).unwrap_or_else(|| "Elliptic Curve".into());
    let bits = curve_oid.as_deref().and_then(curve_bits).or_else(|| Some(sec1_key.private_key.len() * 8));

    let mut public_details = vec![
        ("Format".into(), "SEC1 EC Private Key (RFC 5915)".into()),
        ("Curve".into(), cname.clone()),
    ];
    if let Some(co) = &curve_oid {
        public_details.push(("Curve OID".into(), co.clone()));
    }
    if let Some(pk) = sec1_key.public_key {
        public_details.push(("Public Point (Q)".into(), format_hex_compact(pk, 36)));
    }

    let secret_details = vec![(
        format!("Private Scalar ({} bytes)", sec1_key.private_key.len()),
        format_hex_compact(sec1_key.private_key, 48),
    )];

    let mut spki_der: Option<Vec<u8>> = None;
    if curve_oid.as_deref() == Some("1.2.840.10045.3.1.7")
        && let Ok(sk) = p256::SecretKey::from_sec1_der(der)
        && let Ok(doc) = sk.public_key().to_public_key_der()
    {
        spki_der = Some(doc.as_bytes().to_vec());
    } else if curve_oid.as_deref() == Some("1.3.132.0.34")
        && let Ok(sk) = p384::SecretKey::from_sec1_der(der)
        && let Ok(doc) = sk.public_key().to_public_key_der()
    {
        spki_der = Some(doc.as_bytes().to_vec());
    }
    let (spki_sha256_hex, spki_pin_sha256) = compute_spki_hashes(spki_der.as_deref());
    if let Some(pin) = &spki_pin_sha256 {
        public_details.push(("Derived SPKI Pin".into(), pin.clone()));
    }

    let diagnostics = vec![Diagnostic {
        severity: DiagSeverity::Warning,
        title: "Unencrypted SEC1 EC Private Key".into(),
        detail: "Private key is unencrypted. Keep strictly confidential.".into(),
    }];

    Ok(DecodedKey {
        category: KeyCategory::PrivateKey,
        format: "SEC1 EC Private Key".into(),
        algorithm: "Elliptic Curve".into(),
        short_label: format!("EC {cshort} Private"),
        key_size_bits: bits,
        curve: Some(cname),
        is_encrypted: false,
        encryption_summary: None,
        spki_sha256_hex,
        spki_pin_sha256,
        fingerprints,
        public_details,
        secret_details,
        diagnostics,
    })
}

fn decode_spki_public(der: &[u8], fingerprints: Fingerprints) -> Result<DecodedKey, String> {
    let (_, spki) = SubjectPublicKeyInfo::from_der(der)
        .map_err(|e| format!("SubjectPublicKeyInfo parse error: {e}"))?;
    let summary = decode_spki(&spki);
    let mut public_details = vec![
        ("Format".into(), "X.509 SubjectPublicKeyInfo (RFC 5280)".into()),
        ("Algorithm".into(), format!("{} ({})", summary.algorithm, summary.algorithm_oid)),
    ];
    public_details.extend(summary.details);
    public_details.push(("SPKI Pin".into(), summary.spki_pin_sha256.clone()));

    Ok(DecodedKey {
        category: KeyCategory::PublicKey,
        format: "SPKI Public Key".into(),
        algorithm: summary.algorithm,
        short_label: format!("{} Public", summary.short_label),
        key_size_bits: summary.key_size_bits,
        curve: summary.curve,
        is_encrypted: false,
        encryption_summary: None,
        spki_sha256_hex: Some(summary.spki_sha256_hex),
        spki_pin_sha256: Some(summary.spki_pin_sha256),
        fingerprints,
        public_details,
        secret_details: Vec::new(),
        diagnostics: vec![Diagnostic {
            severity: DiagSeverity::Pass,
            title: "Public Key Material".into(),
            detail: "Safe to share; contains no private key parameters.".into(),
        }],
    })
}

fn decode_pkcs1_rsa_public(der: &[u8], fingerprints: Fingerprints) -> Result<DecodedKey, String> {
    let pk = rsa::RsaPublicKey::from_pkcs1_der(der)
        .map_err(|e| format!("PKCS#1 RSA Public Key parse error: {e}"))?;
    let bits = pk.size() * 8;
    let spki_der = pk.to_public_key_der().ok().map(|d| d.as_bytes().to_vec());
    let (spki_sha256_hex, spki_pin_sha256) = compute_spki_hashes(spki_der.as_deref());

    let mut public_details = vec![
        ("Format".into(), "PKCS#1 RSA Public Key".into()),
        ("Modulus Size".into(), format!("{bits} bits")),
        ("Public Exponent (e)".into(), pk.e().to_string()),
        ("Modulus (n)".into(), format_hex_compact(&pk.n().to_bytes_be(), 32)),
    ];
    if let Some(pin) = &spki_pin_sha256 {
        public_details.push(("SPKI Pin".into(), pin.clone()));
    }

    Ok(DecodedKey {
        category: KeyCategory::PublicKey,
        format: "PKCS#1 RSA Public".into(),
        algorithm: "RSA".into(),
        short_label: format!("RSA-{bits} Public"),
        key_size_bits: Some(bits),
        curve: None,
        is_encrypted: false,
        encryption_summary: None,
        spki_sha256_hex,
        spki_pin_sha256,
        fingerprints,
        public_details,
        secret_details: Vec::new(),
        diagnostics: Vec::new(),
    })
}

fn decode_openssh_private(der: &[u8], fingerprints: Fingerprints) -> Result<DecodedKey, String> {
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    if !der.starts_with(MAGIC) {
        return Err("Missing `openssh-key-v1\\0` magic header".into());
    }
    let mut pos = MAGIC.len();
    let read_str = |buf: &[u8], p: &mut usize| -> Option<Vec<u8>> {
        if *p + 4 > buf.len() { return None; }
        let len = u32::from_be_bytes([buf[*p], buf[*p + 1], buf[*p + 2], buf[*p + 3]]) as usize;
        *p += 4;
        if *p + len > buf.len() { return None; }
        let slice = buf[*p..*p + len].to_vec();
        *p += len;
        Some(slice)
    };

    let cipher = String::from_utf8_lossy(&read_str(der, &mut pos).ok_or("Truncated cipher")?).into_owned();
    let kdf = String::from_utf8_lossy(&read_str(der, &mut pos).ok_or("Truncated kdf")?).into_owned();
    let kdf_opts = read_str(der, &mut pos).ok_or("Truncated kdf options")?;
    if pos + 4 > der.len() {
        return Err("Truncated key count".into());
    }
    let num_keys = u32::from_be_bytes([der[pos], der[pos + 1], der[pos + 2], der[pos + 3]]);
    pos += 4;

    let is_encrypted = cipher != "none";
    let mut public_details = vec![
        ("Format".into(), "OpenSSH Private Key (openssh-key-v1)".into()),
        ("Cipher".into(), cipher.clone()),
        ("KDF".into(), kdf.clone()),
        ("Key Count".into(), num_keys.to_string()),
    ];
    if kdf == "bcrypt" && kdf_opts.len() >= 8 {
        let mut kp = 0;
        if let Some(salt) = read_str(&kdf_opts, &mut kp) {
            public_details.push(("bcrypt Salt".into(), format_hex_compact(&salt, 32)));
        }
        if kp + 4 <= kdf_opts.len() {
            let rounds = u32::from_be_bytes([kdf_opts[kp], kdf_opts[kp + 1], kdf_opts[kp + 2], kdf_opts[kp + 3]]);
            public_details.push(("bcrypt Rounds".into(), rounds.to_string()));
        }
    }

    let mut key_type = "OpenSSH".to_owned();
    if let Some(pub_blob) = read_str(der, &mut pos) {
        let mut pp = 0;
        if let Some(kt) = read_str(&pub_blob, &mut pp) {
            key_type = String::from_utf8_lossy(&kt).into_owned();
            public_details.push(("Key Type".into(), key_type.clone()));
        }
        let ssh_fp = format!("SHA256:{}", STANDARD.encode(Sha256::digest(&pub_blob)).trim_end_matches('='));
        public_details.push(("SSH Fingerprint".into(), ssh_fp));
    }

    let diag = if is_encrypted {
        Diagnostic {
            severity: DiagSeverity::Pass,
            title: format!("Encrypted OpenSSH Key ({cipher})"),
            detail: format!("Protected with {kdf} KDF and {cipher} cipher."),
        }
    } else {
        Diagnostic {
            severity: DiagSeverity::Warning,
            title: "Unencrypted OpenSSH Private Key".into(),
            detail: "Stored with cipher=none (no passphrase).".into(),
        }
    };

    Ok(DecodedKey {
        category: if is_encrypted { KeyCategory::EncryptedPrivateKey } else { KeyCategory::PrivateKey },
        format: "OpenSSH Key v1".into(),
        algorithm: key_type.clone(),
        short_label: if is_encrypted { format!("{key_type} (Encrypted)") } else { key_type },
        key_size_bits: None,
        curve: None,
        is_encrypted,
        encryption_summary: if is_encrypted { Some(format!("{kdf} + {cipher}")) } else { None },
        spki_sha256_hex: None,
        spki_pin_sha256: None,
        fingerprints,
        public_details,
        secret_details: Vec::new(),
        diagnostics: vec![diag],
    })
}

fn decode_dh_or_dsa_params(label: &str, der: &[u8], fingerprints: Fingerprints) -> Result<DecodedKey, String> {
    let tree = parse_asn1_tree(der);
    let root = tree.first().ok_or("Invalid ASN.1 parameters")?;
    let mut public_details = vec![("Format".into(), label.to_owned())];
    let mut bits = None;
    if let Some(p) = root.children.first() {
        let p_bits = p.content_len.saturating_sub(1) * 8;
        bits = Some(p_bits);
        public_details.push(("Prime (p) Size".into(), format!("{p_bits} bits")));
        public_details.push(("Prime (p)".into(), p.content_hex.clone()));
    }
    if let Some(g) = root.children.get(1) {
        public_details.push(("Generator (g)".into(), g.value_preview.clone().unwrap_or_else(|| g.content_hex.clone())));
    }
    let mut diagnostics = Vec::new();
    if let Some(b) = bits
        && b < 2048
    {
        diagnostics.push(Diagnostic {
            severity: DiagSeverity::Warning,
            title: format!("Weak Parameter Size ({b} bits)"),
            detail: "Diffie-Hellman / DSA groups under 2048 bits are susceptible to Logjam-style attacks.".into(),
        });
    }
    Ok(DecodedKey {
        category: KeyCategory::Parameters,
        format: label.to_owned(),
        algorithm: label.to_owned(),
        short_label: match bits {
            Some(b) => format!("{label} ({b}-bit)"),
            None => label.to_owned(),
        },
        key_size_bits: bits,
        curve: None,
        is_encrypted: false,
        encryption_summary: None,
        spki_sha256_hex: None,
        spki_pin_sha256: None,
        fingerprints,
        public_details,
        secret_details: Vec::new(),
        diagnostics,
    })
}

fn decode_ec_params(der: &[u8], fingerprints: Fingerprints) -> Result<DecodedKey, String> {
    let tree = parse_asn1_tree(der);
    let node = tree.first().ok_or("Invalid EC PARAMETERS DER")?;
    let oid_s = node.value_preview.clone().unwrap_or_default();
    let cname = oid::display_name(&oid_s);
    let bits = curve_bits(&oid_s);
    Ok(DecodedKey {
        category: KeyCategory::Parameters,
        format: "EC Parameters".into(),
        algorithm: "Elliptic Curve".into(),
        short_label: format!("EC Params ({})", oid::short_name(&oid_s)),
        key_size_bits: bits,
        curve: Some(cname.clone()),
        is_encrypted: false,
        encryption_summary: None,
        spki_sha256_hex: None,
        spki_pin_sha256: None,
        fingerprints,
        public_details: vec![
            ("Named Curve".into(), cname),
            ("Curve OID".into(), oid_s),
        ],
        secret_details: Vec::new(),
        diagnostics: Vec::new(),
    })
}

fn decode_dsa_private(der: &[u8], fingerprints: Fingerprints) -> Result<DecodedKey, String> {
    let tree = parse_asn1_tree(der);
    let root = tree.first().ok_or("Invalid DSA PRIVATE KEY DER")?;
    let p_bits = root.children.get(1).map(|p| p.content_len.saturating_sub(1) * 8);
    let mut public_details = vec![("Format".into(), "OpenSSL DSA Private Key".into())];
    if let Some(b) = p_bits {
        public_details.push(("Prime Size".into(), format!("{b} bits")));
    }
    let mut secret_details = Vec::new();
    if let Some(x) = root.children.get(5) {
        secret_details.push(("Private Key (x)".into(), x.content_hex.clone()));
    }
    Ok(DecodedKey {
        category: KeyCategory::PrivateKey,
        format: "DSA Private Key".into(),
        algorithm: "DSA".into(),
        short_label: format!("DSA-{} Private", p_bits.unwrap_or(0)),
        key_size_bits: p_bits,
        curve: None,
        is_encrypted: false,
        encryption_summary: None,
        spki_sha256_hex: None,
        spki_pin_sha256: None,
        fingerprints,
        public_details,
        secret_details,
        diagnostics: vec![Diagnostic {
            severity: DiagSeverity::Warning,
            title: "Deprecated Algorithm (DSA)".into(),
            detail: "DSA is deprecated in favor of ECDSA or Ed25519.".into(),
        }],
    })
}

fn curve_bits(oid: &str) -> Option<usize> {
    match oid {
        "1.2.840.10045.3.1.7" | "1.3.132.0.10" | "1.3.36.3.3.2.8.1.1.7" => Some(256),
        "1.3.132.0.34" | "1.3.36.3.3.2.8.1.1.11" => Some(384),
        "1.3.132.0.35" => Some(521),
        "1.3.132.0.33" => Some(224),
        "1.3.36.3.3.2.8.1.1.13" => Some(512),
        _ => None,
    }
}

fn compute_spki_hashes(spki_der: Option<&[u8]>) -> (Option<String>, Option<String>) {
    match spki_der {
        Some(bytes) => {
            let h = Sha256::digest(bytes);
            (
                Some(format_hex_compact(&h, 64)),
                Some(format!("pin-sha256=\"{}\"", STANDARD.encode(h))),
            )
        }
        None => (None, None),
    }
}

/// Helper to build a PKCS#8 SPKI DER from an RSA public key using the `der` crate.
#[allow(dead_code)]
fn _ensure_der_encode_used() {
    let _ = der::asn1::Null.to_der();
}
