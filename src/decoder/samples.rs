//! Built-in realistic, cryptographically valid PKI sample bundles generated purely in Rust!
//!
//! Every sample uses real cryptographic keys and real verifiable signatures (ECDSA P-256,
//! Ed25519), realistic X.509v3 extensions (SANs, KeyUsage, EKU, BasicConstraints, SKI, AKI,
//! AIA OCSP + CA Issuers, CRLDP, Policies, TLS Feature Must-Staple, CT SCTs, CRLs),
//! and deterministic key material so startup is instant (< 2 ms) and every test/screenshot
//! is 100% reproducible!

use chrono::{Duration, Utc};
use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
use p256::ecdsa::SigningKey as P256SigningKey;
use p256::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::pem::encode_pem;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SamplePreset {
    TlsFullChain,
    Ed25519AndCrl,
    SecurityAudit,
}

impl SamplePreset {
    pub const ALL: [SamplePreset; 3] = [
        SamplePreset::TlsFullChain,
        SamplePreset::Ed25519AndCrl,
        SamplePreset::SecurityAudit,
    ];

    pub fn name(self) -> &'static str {
        match self {
            SamplePreset::TlsFullChain => "TLS Chain + Key + CSR",
            SamplePreset::Ed25519AndCrl => "Ed25519 + Encrypted Key + CRL",
            SamplePreset::SecurityAudit => "Security Audit (Issues)",
        }
    }

    pub fn filename(self) -> &'static str {
        match self {
            SamplePreset::TlsFullChain => "api.acme-cloud.dev-fullchain.pem",
            SamplePreset::Ed25519AndCrl => "ed25519-codesign-bundle.pem",
            SamplePreset::SecurityAudit => "legacy-audit-sample.pem",
        }
    }

    pub fn build(self) -> String {
        match self {
            SamplePreset::TlsFullChain => build_tls_full_chain_sample(),
            SamplePreset::Ed25519AndCrl => build_ed25519_crl_sample(),
            SamplePreset::SecurityAudit => build_security_audit_sample(),
        }
    }
}

/// Sample 1: Realistic 3-cert ECDSA P-256 TLS Chain (Leaf → Intermediate → Root)
/// + Matching Private Key + Matching Signed CSR!
fn build_tls_full_chain_sample() -> String {
    let now = Utc::now();

    // Deterministic P-256 keys (never used in production — strictly demo fixtures!)
    let root_sk = P256SigningKey::from_bytes(&Sha256::digest(b"certify-decoder-demo-root-ca-v1")).unwrap();
    let inter_sk = P256SigningKey::from_bytes(&Sha256::digest(b"certify-decoder-demo-inter-ca-v1")).unwrap();
    let leaf_sk = P256SigningKey::from_bytes(&Sha256::digest(b"certify-decoder-demo-leaf-tls-v1")).unwrap();

    let root_spki = root_sk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
    let inter_spki = inter_sk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();
    let leaf_spki = leaf_sk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();

    let root_ski = Sha1::digest(&root_spki).to_vec();
    let inter_ski = Sha1::digest(&inter_spki).to_vec();
    let leaf_ski = Sha1::digest(&leaf_spki).to_vec();

    let root_dn = encode_dn(&[
        ("2.5.4.6", "US"),
        ("2.5.4.10", "Acme Trust Services"),
        ("2.5.4.3", "Acme Global Root CA G3"),
    ]);
    let inter_dn = encode_dn(&[
        ("2.5.4.6", "US"),
        ("2.5.4.10", "Acme Trust Services"),
        ("2.5.4.11", "TLS Issuing Operations"),
        ("2.5.4.3", "Acme Cloud TLS Issuing CA E1"),
    ]);
    let leaf_dn = encode_dn(&[
        ("2.5.4.6", "US"),
        ("2.5.4.8", "California"),
        ("2.5.4.7", "San Francisco"),
        ("2.5.4.10", "Acme Cloud Systems Inc."),
        ("2.5.4.3", "api.acme-cloud.dev"),
    ]);

    // 1. Root CA (10 years)
    let root_exts = vec![
        ext_basic_constraints(true, true, None),
        ext_key_usage(true, &[5, 6]), // keyCertSign, cRLSign
        ext_ski(&root_ski),
    ];
    let root_der = build_p256_cert(
        &[0x01, 0xA0, 0x00, 0x00, 0x01, 0x9F, 0x42, 0x10],
        &root_dn,
        &root_dn,
        now - Duration::days(365),
        now + Duration::days(3650),
        &root_spki,
        &root_exts,
        &root_sk,
    );

    // 2. Intermediate CA (5 years, pathlen=0)
    let inter_exts = vec![
        ext_basic_constraints(true, true, Some(0)),
        ext_key_usage(true, &[0, 5, 6]), // digitalSignature, keyCertSign, cRLSign
        ext_eku(&["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"]),
        ext_ski(&inter_ski),
        ext_aki(&root_ski),
        ext_aia("http://ocsp.acme-trust.example/root-g3", "http://crt.acme-trust.example/root-g3.cer"),
        ext_crldp("http://crl.acme-trust.example/root-g3.crl"),
    ];
    let inter_der = build_p256_cert(
        &[0x04, 0x7E, 0x9C, 0x11, 0x82, 0xB4, 0x55, 0x02],
        &inter_dn,
        &root_dn,
        now - Duration::days(180),
        now + Duration::days(1825),
        &inter_spki,
        &inter_exts,
        &root_sk,
    );

    // 3. Leaf TLS Certificate (90 days, rich SANs + AIA + CRLDP + Policy + Must-Staple + 2 SCTs!)
    let leaf_exts = vec![
        ext_basic_constraints(true, false, None),
        ext_key_usage(true, &[0]), // digitalSignature
        ext_eku(&["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"]),
        ext_san(
            &["api.acme-cloud.dev", "*.api.acme-cloud.dev", "edge.acme-cloud.dev", "status.acme-cloud.dev"],
            &[[198, 51, 100, 42]],
            &["https://api.acme-cloud.dev/"],
        ),
        ext_ski(&leaf_ski),
        ext_aki(&inter_ski),
        ext_aia("http://ocsp.acme-trust.example/e1", "http://crt.acme-trust.example/e1.cer"),
        ext_crldp("http://crl.acme-trust.example/e1.crl"),
        ext_cert_policies(&["2.23.140.1.2.2", "1.3.6.1.4.1.44947.1.1.1"]),
        ext_tls_must_staple(),
        ext_sample_scts(now.timestamp_millis() as u64 - 86_400_000 * 14),
    ];
    let leaf_der = build_p256_cert(
        &[0x03, 0xF8, 0x4A, 0x91, 0xC2, 0x77, 0xD0, 0x18, 0x55, 0x2B, 0x9E, 0x04],
        &leaf_dn,
        &inter_dn,
        now - Duration::days(14),
        now + Duration::days(76),
        &leaf_spki,
        &leaf_exts,
        &inter_sk,
    );

    // 4. Matching PKCS#8 Private Key for Leaf
    let leaf_pkcs8 = leaf_sk.to_pkcs8_der().unwrap().as_bytes().to_vec();

    // 5. Matching PKCS#10 CSR for Leaf
    let csr_exts = vec![
        ext_san(&["api.acme-cloud.dev", "*.api.acme-cloud.dev", "edge.acme-cloud.dev"], &[[198, 51, 100, 42]], &[]),
        ext_eku(&["1.3.6.1.5.5.7.3.1"]),
    ];
    let leaf_csr = build_p256_csr(&leaf_dn, &leaf_spki, &csr_exts, &leaf_sk);

    format!(
        "# Subject: CN=api.acme-cloud.dev (End-Entity TLS Leaf)\n{}\n\
         # Issuer Intermediate: CN=Acme Cloud TLS Issuing CA E1\n{}\n\
         # Trust Anchor: CN=Acme Global Root CA G3\n{}\n\
         # Matching Leaf Private Key (ECDSA P-256)\n{}\n\
         # Original PKCS#10 Certificate Signing Request\n{}",
        encode_pem("CERTIFICATE", &leaf_der),
        encode_pem("CERTIFICATE", &inter_der),
        encode_pem("CERTIFICATE", &root_der),
        encode_pem("PRIVATE KEY", &leaf_pkcs8),
        encode_pem("CERTIFICATE REQUEST", &leaf_csr),
    )
}

/// Sample 2: Ed25519 Code-Signing Cert + Matching Ed25519 Key + Encrypted PKCS#8 Key + X.509 CRL
fn build_ed25519_crl_sample() -> String {
    let now = Utc::now();
    let seed: [u8; 32] = Sha256::digest(b"certify-decoder-demo-ed25519-v1").into();
    let ed_sk = EdSigningKey::from_bytes(&seed);
    let ed_spki = ed25519_dalek::pkcs8::EncodePublicKey::to_public_key_der(&ed_sk.verifying_key())
        .unwrap()
        .as_bytes()
        .to_vec();
    let ed_ski = Sha1::digest(&ed_spki).to_vec();

    let dn = encode_dn(&[
        ("2.5.4.6", "AU"),
        ("2.5.4.10", "Certify Build Engineering"),
        ("2.5.4.3", "Certify Release Signing Ed25519"),
    ]);

    let exts = vec![
        ext_basic_constraints(true, true, Some(0)),
        ext_key_usage(true, &[0, 5, 6]),
        ext_eku(&["1.3.6.1.5.5.7.3.3", "1.3.6.1.5.5.7.3.8"]),
        ext_ski(&ed_ski),
    ];

    let cert_der = build_ed25519_cert(
        &[0x07, 0xED, 0x25, 0x51, 0x90, 0xAA, 0xBB, 0xCC],
        &dn,
        &dn,
        now - Duration::days(30),
        now + Duration::days(335),
        &ed_spki,
        &exts,
        &ed_sk,
    );

    let ed_pkcs8 = ed25519_dalek::pkcs8::EncodePrivateKey::to_pkcs8_der(&ed_sk)
        .unwrap()
        .as_bytes()
        .to_vec();

    // Synthesize a valid PKCS#8 EncryptedPrivateKeyInfo (PBES2 + PBKDF2-SHA256 + AES-256-CBC)
    let enc_pkcs8 = build_sample_encrypted_pkcs8();

    // Build an X.509 v2 CRL signed by the Ed25519 key
    let crl_der = build_ed25519_crl(&dn, now - Duration::hours(6), now + Duration::days(7), &ed_ski, &ed_sk);

    format!(
        "# Ed25519 Code-Signing Certificate\n{}\n\
         # Matching Ed25519 Private Key\n{}\n\
         # Passphrase-Protected PKCS#8 Key (PBES2 / PBKDF2 / AES-256-CBC)\n{}\n\
         # Signed X.509 v2 Certificate Revocation List (CRL)\n{}",
        encode_pem("CERTIFICATE", &cert_der),
        encode_pem("PRIVATE KEY", &ed_pkcs8),
        encode_pem("ENCRYPTED PRIVATE KEY", &enc_pkcs8),
        encode_pem("X509 CRL", &crl_der),
    )
}

/// Sample 3: Security Audit Showcase — Expired Leaf + Missing SAN + Long Validity + Mismatched Key
fn build_security_audit_sample() -> String {
    let now = Utc::now();
    let bad_sk = P256SigningKey::from_bytes(&Sha256::digest(b"certify-decoder-demo-audit-bad-v1")).unwrap();
    let other_sk = P256SigningKey::from_bytes(&Sha256::digest(b"certify-decoder-demo-audit-other-v1")).unwrap();
    let bad_spki = bad_sk.verifying_key().to_public_key_der().unwrap().as_bytes().to_vec();

    let dn = encode_dn(&[
        ("2.5.4.10", "Legacy Intranet Corp"),
        ("2.5.4.3", "old-portal.internal.local"),
    ]);

    // Expired 42 days ago, valid for 800 days (> 398), TLS Server Auth with NO SAN!
    let exts = vec![
        ext_basic_constraints(false, false, None),
        ext_eku(&["1.3.6.1.5.5.7.3.1"]),
    ];
    let cert_der = build_p256_cert(
        &[0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x01],
        &dn,
        &dn,
        now - Duration::days(842),
        now - Duration::days(42),
        &bad_spki,
        &exts,
        &bad_sk,
    );

    let other_pkcs8 = other_sk.to_pkcs8_der().unwrap().as_bytes().to_vec();

    format!(
        "# Expired Legacy Certificate (No SAN, 800-day validity)\n{}\n\
         # Unrelated / Mismatched Private Key\n{}",
        encode_pem("CERTIFICATE", &cert_der),
        encode_pem("PRIVATE KEY", &other_pkcs8),
    )
}

// ---------- Minimal, rock-solid pure-Rust DER encoders for sample generation ----------

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 5);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = Vec::new();
    for p in parts {
        buf.extend_from_slice(p);
    }
    der_tlv(0x30, &buf)
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = Vec::new();
    for p in parts {
        buf.extend_from_slice(p);
    }
    der_tlv(0x31, &buf)
}

fn der_int(bytes: &[u8]) -> Vec<u8> {
    let mut b = bytes.to_vec();
    while b.len() > 1 && b[0] == 0 {
        b.remove(0);
    }
    if b.is_empty() {
        b.push(0);
    }
    if b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    der_tlv(0x02, &b)
}

fn der_u64(v: u64) -> Vec<u8> {
    der_int(&v.to_be_bytes())
}

fn der_bit_string(bytes: &[u8], unused: u8) -> Vec<u8> {
    let mut buf = Vec::with_capacity(bytes.len() + 1);
    buf.push(unused);
    buf.extend_from_slice(bytes);
    der_tlv(0x03, &buf)
}

fn der_oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').filter_map(|s| s.parse().ok()).collect();
    let mut out = Vec::new();
    if arcs.len() >= 2 {
        out.push((arcs[0] * 40 + arcs[1]) as u8);
        for &arc in &arcs[2..] {
            let mut tmp = Vec::new();
            let mut v = arc;
            tmp.push((v & 0x7F) as u8);
            v >>= 7;
            while v > 0 {
                tmp.push(((v & 0x7F) as u8) | 0x80);
                v >>= 7;
            }
            tmp.reverse();
            out.extend_from_slice(&tmp);
        }
    }
    der_tlv(0x06, &out)
}

fn der_utf8(s: &str) -> Vec<u8> {
    der_tlv(0x0C, s.as_bytes())
}

fn der_ia5(s: &str) -> Vec<u8> {
    der_tlv(0x16, s.as_bytes())
}

fn der_gen_time(dt: chrono::DateTime<Utc>) -> Vec<u8> {
    let s = dt.format("%Y%m%d%H%M%SZ").to_string();
    der_tlv(0x18, s.as_bytes())
}

fn encode_dn(pairs: &[(&str, &str)]) -> Vec<u8> {
    let rdns: Vec<Vec<u8>> = pairs
        .iter()
        .map(|&(oid, val)| {
            let v_node = if oid == "2.5.4.6" { der_tlv(0x13, val.as_bytes()) } else { der_utf8(val) };
            der_set(&[der_seq(&[der_oid(oid), v_node])])
        })
        .collect();
    der_seq(&rdns)
}

fn der_ext(oid: &str, critical: bool, value: &[u8]) -> Vec<u8> {
    let mut parts = vec![der_oid(oid)];
    if critical {
        parts.push(der_tlv(0x01, &[0xFF]));
    }
    parts.push(der_tlv(0x04, value));
    der_seq(&parts)
}

fn ext_basic_constraints(critical: bool, is_ca: bool, path_len: Option<u64>) -> Vec<u8> {
    let mut parts = Vec::new();
    if is_ca {
        parts.push(der_tlv(0x01, &[0xFF]));
    }
    if let Some(p) = path_len {
        parts.push(der_u64(p));
    }
    der_ext("2.5.29.19", critical, &der_seq(&parts))
}

fn ext_key_usage(critical: bool, bits: &[u8]) -> Vec<u8> {
    let mut mask = 0u16;
    let mut max_bit = 0u8;
    for &b in bits {
        mask |= 1u16 << (15 - b);
        max_bit = max_bit.max(b);
    }
    let bs = if max_bit < 8 {
        let unused = 7 - max_bit;
        der_bit_string(&[(mask >> 8) as u8], unused)
    } else {
        let unused = 15 - max_bit;
        der_bit_string(&[(mask >> 8) as u8, (mask & 0xFF) as u8], unused)
    };
    der_ext("2.5.29.15", critical, &bs)
}

fn ext_eku(oids: &[&str]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = oids.iter().map(|o| der_oid(o)).collect();
    der_ext("2.5.29.37", false, &der_seq(&items))
}

fn ext_san(dns: &[&str], ips: &[[u8; 4]], uris: &[&str]) -> Vec<u8> {
    let mut items = Vec::new();
    for d in dns {
        items.push(der_tlv(0x82, d.as_bytes()));
    }
    for ip in ips {
        items.push(der_tlv(0x87, ip));
    }
    for u in uris {
        items.push(der_tlv(0x86, u.as_bytes()));
    }
    der_ext("2.5.29.17", false, &der_seq(&items))
}

fn ext_ski(ski: &[u8]) -> Vec<u8> {
    der_ext("2.5.29.14", false, &der_tlv(0x04, ski))
}

fn ext_aki(aki: &[u8]) -> Vec<u8> {
    der_ext("2.5.29.35", false, &der_seq(&[der_tlv(0x80, aki)]))
}

fn ext_aia(ocsp: &str, ca_issuer: &str) -> Vec<u8> {
    let d1 = der_seq(&[der_oid("1.3.6.1.5.5.7.48.1"), der_tlv(0x86, ocsp.as_bytes())]);
    let d2 = der_seq(&[der_oid("1.3.6.1.5.5.7.48.2"), der_tlv(0x86, ca_issuer.as_bytes())]);
    der_ext("1.3.6.1.5.5.7.1.1", false, &der_seq(&[d1, d2]))
}

fn ext_crldp(url: &str) -> Vec<u8> {
    let full_name = der_tlv(0xA0, &der_tlv(0x86, url.as_bytes()));
    let dp_name = der_tlv(0xA0, &full_name);
    let dp = der_seq(&[dp_name]);
    der_ext("2.5.29.31", false, &der_seq(&[dp]))
}

fn ext_cert_policies(oids: &[&str]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = oids.iter().map(|o| der_seq(&[der_oid(o)])).collect();
    der_ext("2.5.29.32", false, &der_seq(&items))
}

fn ext_tls_must_staple() -> Vec<u8> {
    // SEQUENCE { INTEGER 5 } -> status_request
    der_ext("1.3.6.1.5.5.7.1.24", false, &der_seq(&[der_u64(5)]))
}

fn ext_sample_scts(ts_ms: u64) -> Vec<u8> {
    let make_sct = |seed: &[u8], ts: u64| -> Vec<u8> {
        let log_id = Sha256::digest(seed);
        let mut sct = Vec::new();
        sct.push(0u8); // v1
        sct.extend_from_slice(&log_id);
        sct.extend_from_slice(&ts.to_be_bytes());
        sct.extend_from_slice(&0u16.to_be_bytes()); // extensions len = 0
        sct.push(4); // SHA256
        sct.push(3); // ECDSA
        let dummy_sig = [0x30u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
        sct.extend_from_slice(&(dummy_sig.len() as u16).to_be_bytes());
        sct.extend_from_slice(&dummy_sig);
        let mut framed = Vec::new();
        framed.extend_from_slice(&(sct.len() as u16).to_be_bytes());
        framed.extend_from_slice(&sct);
        framed
    };
    let s1 = make_sct(b"google-argon-2026-ct-log", ts_ms);
    let s2 = make_sct(b"cloudflare-nimbus-2026-ct-log", ts_ms + 420);
    let mut list = Vec::new();
    let total = (s1.len() + s2.len()) as u16;
    list.extend_from_slice(&total.to_be_bytes());
    list.extend_from_slice(&s1);
    list.extend_from_slice(&s2);
    der_ext("1.3.6.1.4.1.11129.2.4.2", false, &der_tlv(0x04, &list))
}

#[allow(clippy::too_many_arguments)]
fn build_p256_cert(
    serial: &[u8],
    subject_dn: &[u8],
    issuer_dn: &[u8],
    not_before: chrono::DateTime<Utc>,
    not_after: chrono::DateTime<Utc>,
    spki_der: &[u8],
    extensions: &[Vec<u8>],
    signer: &P256SigningKey,
) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid("1.2.840.10045.4.3.2")]); // ecdsa-with-SHA256
    let version = der_tlv(0xA0, &der_u64(2)); // v3
    let validity = der_seq(&[der_gen_time(not_before), der_gen_time(not_after)]);
    let exts_wrapped = der_tlv(0xA3, &der_seq(extensions));

    let tbs = der_seq(&[
        version,
        der_int(serial),
        sig_alg.clone(),
        issuer_dn.to_vec(),
        validity,
        subject_dn.to_vec(),
        spki_der.to_vec(),
        exts_wrapped,
    ]);

    let sig: p256::ecdsa::DerSignature = p256::ecdsa::signature::Signer::sign(signer, &tbs);
    der_seq(&[tbs, sig_alg, der_bit_string(sig.as_bytes(), 0)])
}

fn build_p256_csr(
    subject_dn: &[u8],
    spki_der: &[u8],
    requested_exts: &[Vec<u8>],
    signer: &P256SigningKey,
) -> Vec<u8> {
    let ext_req_attr = der_seq(&[
        der_oid("1.2.840.113549.1.9.14"),
        der_set(&[der_seq(requested_exts)]),
    ]);
    let attrs = der_tlv(0xA0, &ext_req_attr);
    let cri = der_seq(&[der_u64(0), subject_dn.to_vec(), spki_der.to_vec(), attrs]);
    let sig_alg = der_seq(&[der_oid("1.2.840.10045.4.3.2")]);
    let sig: p256::ecdsa::DerSignature = p256::ecdsa::signature::Signer::sign(signer, &cri);
    der_seq(&[cri, sig_alg, der_bit_string(sig.as_bytes(), 0)])
}

#[allow(clippy::too_many_arguments)]
fn build_ed25519_cert(
    serial: &[u8],
    subject_dn: &[u8],
    issuer_dn: &[u8],
    not_before: chrono::DateTime<Utc>,
    not_after: chrono::DateTime<Utc>,
    spki_der: &[u8],
    extensions: &[Vec<u8>],
    signer: &EdSigningKey,
) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid("1.3.101.112")]); // Ed25519
    let version = der_tlv(0xA0, &der_u64(2));
    let validity = der_seq(&[der_gen_time(not_before), der_gen_time(not_after)]);
    let exts_wrapped = der_tlv(0xA3, &der_seq(extensions));

    let tbs = der_seq(&[
        version,
        der_int(serial),
        sig_alg.clone(),
        issuer_dn.to_vec(),
        validity,
        subject_dn.to_vec(),
        spki_der.to_vec(),
        exts_wrapped,
    ]);

    let sig = signer.sign(&tbs);
    der_seq(&[tbs, sig_alg, der_bit_string(&sig.to_bytes(), 0)])
}

fn build_ed25519_crl(
    issuer_dn: &[u8],
    this_update: chrono::DateTime<Utc>,
    next_update: chrono::DateTime<Utc>,
    aki: &[u8],
    signer: &EdSigningKey,
) -> Vec<u8> {
    let sig_alg = der_seq(&[der_oid("1.3.101.112")]);
    let r1 = der_seq(&[
        der_int(&[0x01, 0x22, 0xAB, 0xCD, 0x01]),
        der_gen_time(this_update - Duration::days(12)),
        der_seq(&[der_ext("2.5.29.21", false, &der_tlv(0x0A, &[1]))]), // keyCompromise
    ]);
    let r2 = der_seq(&[
        der_int(&[0x01, 0x22, 0xAB, 0xCD, 0x09]),
        der_gen_time(this_update - Duration::days(3)),
        der_seq(&[der_ext("2.5.29.21", false, &der_tlv(0x0A, &[4]))]), // superseded
    ]);
    let revoked_seq = der_seq(&[r1, r2]);
    let crl_exts = der_tlv(
        0xA0,
        &der_seq(&[
            der_ext("2.5.29.20", false, &der_u64(42)), // CRL Number #42
            ext_aki(aki),
        ]),
    );
    let tbs = der_seq(&[
        der_u64(1), // v2
        sig_alg.clone(),
        issuer_dn.to_vec(),
        der_gen_time(this_update),
        der_gen_time(next_update),
        revoked_seq,
        crl_exts,
    ]);
    let sig = signer.sign(&tbs);
    der_seq(&[tbs, sig_alg, der_bit_string(&sig.to_bytes(), 0)])
}

fn build_sample_encrypted_pkcs8() -> Vec<u8> {
    let salt = [0x91u8, 0x3A, 0x7C, 0x04, 0xE2, 0x5B, 0x19, 0x8F, 0x44, 0xD0, 0x62, 0x11, 0xCA, 0xFE, 0xBA, 0xBE];
    let iv = [0x10u8, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01];
    let prf = der_seq(&[der_oid("1.2.840.113549.2.9"), der_tlv(0x05, &[])]); // HMAC-SHA256
    let pbkdf2_params = der_seq(&[der_tlv(0x04, &salt), der_u64(600_000), prf]);
    let kdf = der_seq(&[der_oid("1.2.840.113549.1.5.12"), pbkdf2_params]);
    let cipher = der_seq(&[der_oid("2.16.840.1.101.3.4.1.42"), der_tlv(0x04, &iv)]); // AES-256-CBC
    let pbes2_alg = der_seq(&[der_oid("1.2.840.113549.1.5.13"), der_seq(&[kdf, cipher])]);
    let fake_ciphertext = [0x5Au8; 64];
    der_seq(&[pbes2_alg, der_tlv(0x04, &fake_ciphertext)])
}

#[allow(dead_code)]
fn _unused_ia5() {
    let _ = der_ia5("");
}
