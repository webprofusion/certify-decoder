//! Comprehensive PKI / X.509 / Cryptographic OID Registry.
//!
//! Maps dotted OID strings (e.g. `"2.5.29.17"`) to human-readable names,
//! short labels, and descriptions so every extension, RDN, algorithm, EKU,
//! policy, and ASN.1 tree node displays meaningful context.

/// Lookup result for an OID.
#[derive(Debug, Clone, Copy)]
pub struct OidInfo {
    pub short: &'static str,
    pub name: &'static str,
}

/// Look up an OID in our curated PKI registry.
pub fn lookup(oid: &str) -> Option<OidInfo> {
    let (short, name) = match oid {
        // ---- X.500 Attribute Types (RDNs) ----
        "2.5.4.3" => ("CN", "Common Name"),
        "2.5.4.4" => ("SN", "Surname"),
        "2.5.4.5" => ("serialNumber", "Serial Number"),
        "2.5.4.6" => ("C", "Country"),
        "2.5.4.7" => ("L", "Locality"),
        "2.5.4.8" => ("ST", "State / Province"),
        "2.5.4.9" => ("street", "Street Address"),
        "2.5.4.10" => ("O", "Organization"),
        "2.5.4.11" => ("OU", "Organizational Unit"),
        "2.5.4.12" => ("title", "Title"),
        "2.5.4.13" => ("description", "Description"),
        "2.5.4.15" => ("businessCategory", "Business Category"),
        "2.5.4.17" => ("postalCode", "Postal Code"),
        "2.5.4.41" => ("name", "Name"),
        "2.5.4.42" => ("GN", "Given Name"),
        "2.5.4.43" => ("initials", "Initials"),
        "2.5.4.46" => ("dnQualifier", "DN Qualifier"),
        "2.5.4.65" => ("pseudonym", "Pseudonym"),
        "2.5.4.97" => ("organizationIdentifier", "Organization Identifier"),
        "0.9.2342.19200300.100.1.1" => ("UID", "User ID"),
        "0.9.2342.19200300.100.1.25" => ("DC", "Domain Component"),
        "1.2.840.113549.1.9.1" => ("emailAddress", "Email Address"),
        "1.2.840.113549.1.9.2" => ("unstructuredName", "Unstructured Name"),
        "1.2.840.113549.1.9.7" => ("challengePassword", "Challenge Password"),
        "1.2.840.113549.1.9.14" => ("extensionRequest", "PKCS#9 Extension Request"),
        "1.3.6.1.4.1.311.60.2.1.1" => ("jurisdictionL", "Jurisdiction Locality (EV)"),
        "1.3.6.1.4.1.311.60.2.1.2" => ("jurisdictionST", "Jurisdiction State (EV)"),
        "1.3.6.1.4.1.311.60.2.1.3" => ("jurisdictionC", "Jurisdiction Country (EV)"),

        // ---- Public Key & Signature Algorithms ----
        "1.2.840.113549.1.1.1" => ("rsaEncryption", "RSA Public Key"),
        "1.2.840.113549.1.1.2" => ("md2WithRSA", "MD2 with RSA"),
        "1.2.840.113549.1.1.4" => ("md5WithRSA", "MD5 with RSA"),
        "1.2.840.113549.1.1.5" => ("sha1WithRSA", "SHA-1 with RSA"),
        "1.2.840.113549.1.1.7" => ("RSAES-OAEP", "RSA-OAEP"),
        "1.2.840.113549.1.1.8" => ("mgf1", "MGF1"),
        "1.2.840.113549.1.1.10" => ("RSASSA-PSS", "RSASSA-PSS"),
        "1.2.840.113549.1.1.11" => ("sha256WithRSA", "SHA-256 with RSA"),
        "1.2.840.113549.1.1.12" => ("sha384WithRSA", "SHA-384 with RSA"),
        "1.2.840.113549.1.1.13" => ("sha512WithRSA", "SHA-512 with RSA"),
        "1.2.840.113549.1.1.14" => ("sha224WithRSA", "SHA-224 with RSA"),
        "1.2.840.10045.2.1" => ("ecPublicKey", "Elliptic Curve Public Key"),
        "1.2.840.10045.4.1" => ("ecdsa-SHA1", "ECDSA with SHA-1"),
        "1.2.840.10045.4.3.1" => ("ecdsa-SHA224", "ECDSA with SHA-224"),
        "1.2.840.10045.4.3.2" => ("ecdsa-SHA256", "ECDSA with SHA-256"),
        "1.2.840.10045.4.3.3" => ("ecdsa-SHA384", "ECDSA with SHA-384"),
        "1.2.840.10045.4.3.4" => ("ecdsa-SHA512", "ECDSA with SHA-512"),
        "1.2.840.10040.4.1" => ("dsa", "DSA Public Key"),
        "1.2.840.10040.4.3" => ("dsa-SHA1", "DSA with SHA-1"),
        "2.16.840.1.101.3.4.3.2" => ("dsa-SHA256", "DSA with SHA-256"),
        "1.3.101.110" => ("X25519", "X25519 Key Agreement"),
        "1.3.101.111" => ("X448", "X448 Key Agreement"),
        "1.3.101.112" => ("Ed25519", "Ed25519 Signature"),
        "1.3.101.113" => ("Ed448", "Ed448 Signature"),
        "1.2.840.113549.1.3.1" => ("dhKeyAgreement", "Diffie-Hellman Key Agreement"),
        "1.2.840.10046.2.1" => ("dhpublicnumber", "X9.42 Diffie-Hellman"),
        // Post-Quantum (NIST FIPS 203/204/205)
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44", "ML-DSA-44 (Post-Quantum)"),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65", "ML-DSA-65 (Post-Quantum)"),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87", "ML-DSA-87 (Post-Quantum)"),
        "2.16.840.1.101.3.4.4.1" => ("ML-KEM-512", "ML-KEM-512 (Post-Quantum)"),
        "2.16.840.1.101.3.4.4.2" => ("ML-KEM-768", "ML-KEM-768 (Post-Quantum)"),
        "2.16.840.1.101.3.4.4.3" => ("ML-KEM-1024", "ML-KEM-1024 (Post-Quantum)"),

        // ---- Named Elliptic Curves ----
        "1.2.840.10045.3.1.7" => ("P-256", "NIST P-256 (prime256v1 / secp256r1)"),
        "1.3.132.0.34" => ("P-384", "NIST P-384 (secp384r1)"),
        "1.3.132.0.35" => ("P-521", "NIST P-521 (secp521r1)"),
        "1.3.132.0.10" => ("secp256k1", "SECG secp256k1 (Bitcoin/Ethereum)"),
        "1.3.132.0.33" => ("P-224", "NIST P-224 (secp224r1)"),
        "1.3.36.3.3.2.8.1.1.7" => ("brainpoolP256r1", "Brainpool P-256r1"),
        "1.3.36.3.3.2.8.1.1.11" => ("brainpoolP384r1", "Brainpool P-384r1"),
        "1.3.36.3.3.2.8.1.1.13" => ("brainpoolP512r1", "Brainpool P-512r1"),
        "1.2.156.10197.1.301" => ("SM2", "SM2 Elliptic Curve"),

        // ---- Hash Algorithms ----
        "1.2.840.113549.2.5" => ("MD5", "MD5"),
        "1.3.14.3.2.26" => ("SHA-1", "SHA-1"),
        "2.16.840.1.101.3.4.2.1" => ("SHA-256", "SHA-256"),
        "2.16.840.1.101.3.4.2.2" => ("SHA-384", "SHA-384"),
        "2.16.840.1.101.3.4.2.3" => ("SHA-512", "SHA-512"),
        "2.16.840.1.101.3.4.2.4" => ("SHA-224", "SHA-224"),
        "2.16.840.1.101.3.4.2.8" => ("SHA3-256", "SHA3-256"),
        "2.16.840.1.101.3.4.2.9" => ("SHA3-384", "SHA3-384"),
        "2.16.840.1.101.3.4.2.10" => ("SHA3-512", "SHA3-512"),
        "1.2.840.113549.2.7" => ("HMAC-SHA1", "HMAC with SHA-1"),
        "1.2.840.113549.2.9" => ("HMAC-SHA256", "HMAC with SHA-256"),
        "1.2.840.113549.2.10" => ("HMAC-SHA384", "HMAC with SHA-384"),
        "1.2.840.113549.2.11" => ("HMAC-SHA512", "HMAC with SHA-512"),

        // ---- X.509v3 Extensions ----
        "2.5.29.14" => ("SKI", "Subject Key Identifier"),
        "2.5.29.15" => ("KeyUsage", "Key Usage"),
        "2.5.29.16" => ("PrivateKeyUsage", "Private Key Usage Period"),
        "2.5.29.17" => ("SAN", "Subject Alternative Name"),
        "2.5.29.18" => ("IAN", "Issuer Alternative Name"),
        "2.5.29.19" => ("BasicConstraints", "Basic Constraints"),
        "2.5.29.20" => ("CRLNumber", "CRL Number"),
        "2.5.29.21" => ("CRLReason", "CRL Reason Code"),
        "2.5.29.24" => ("InvalidityDate", "Invalidity Date"),
        "2.5.29.27" => ("DeltaCRL", "Delta CRL Indicator"),
        "2.5.29.28" => ("IDP", "Issuing Distribution Point"),
        "2.5.29.30" => ("NameConstraints", "Name Constraints"),
        "2.5.29.31" => ("CRLDP", "CRL Distribution Points"),
        "2.5.29.32" => ("CertPolicies", "Certificate Policies"),
        "2.5.29.33" => ("PolicyMappings", "Policy Mappings"),
        "2.5.29.35" => ("AKI", "Authority Key Identifier"),
        "2.5.29.36" => ("PolicyConstraints", "Policy Constraints"),
        "2.5.29.37" => ("EKU", "Extended Key Usage"),
        "2.5.29.46" => ("FreshestCRL", "Freshest CRL"),
        "2.5.29.54" => ("InhibitAnyPolicy", "Inhibit Any-Policy"),
        "1.3.6.1.5.5.7.1.1" => ("AIA", "Authority Information Access"),
        "1.3.6.1.5.5.7.1.11" => ("SIA", "Subject Information Access"),
        "1.3.6.1.5.5.7.1.24" => ("TLSFeature", "TLS Feature (OCSP Must-Staple)"),
        "1.3.6.1.5.5.7.48.1" => ("OCSP", "OCSP Responder"),
        "1.3.6.1.5.5.7.48.2" => ("caIssuers", "CA Issuers"),
        "1.3.6.1.5.5.7.48.1.5" => ("OCSPNoCheck", "OCSP No Check"),
        "1.3.6.1.4.1.11129.2.4.2" => ("SCT", "CT Precertificate SCTs"),
        "1.3.6.1.4.1.11129.2.4.3" => ("CTPoison", "CT Precertificate Poison"),
        "2.16.840.1.113730.1.1" => ("nsCertType", "Netscape Cert Type"),
        "2.16.840.1.113730.1.13" => ("nsComment", "Netscape Comment"),
        "1.3.6.1.4.1.311.20.2" => ("msCertType", "Microsoft Certificate Template Name"),
        "1.3.6.1.4.1.311.21.7" => ("msCertTemplate", "Microsoft Certificate Template"),
        "1.3.6.1.4.1.311.21.10" => ("msAppPolicies", "Microsoft Application Policies"),

        // ---- Extended Key Usage (EKU) ----
        "2.5.29.37.0" => ("anyExtendedKeyUsage", "Any Extended Key Usage"),
        "1.3.6.1.5.5.7.3.1" => ("serverAuth", "TLS Web Server Authentication"),
        "1.3.6.1.5.5.7.3.2" => ("clientAuth", "TLS Web Client Authentication"),
        "1.3.6.1.5.5.7.3.3" => ("codeSigning", "Code Signing"),
        "1.3.6.1.5.5.7.3.4" => ("emailProtection", "E-mail Protection (S/MIME)"),
        "1.3.6.1.5.5.7.3.8" => ("timeStamping", "Time Stamping"),
        "1.3.6.1.5.5.7.3.9" => ("OCSPSigning", "OCSP Signing"),
        "1.3.6.1.5.5.7.3.36" => ("documentSigning", "Document Signing"),
        "1.3.6.1.4.1.311.10.3.3" => ("msSGC", "Microsoft Server Gated Crypto"),
        "1.3.6.1.4.1.311.10.3.4" => ("msEFS", "Microsoft Encrypting File System"),
        "1.3.6.1.4.1.311.20.2.2" => ("msSmartcardLogon", "Microsoft Smartcard Logon"),
        "1.3.6.1.5.5.7.3.17" => ("ipsecIKE", "IPsec IKE Intermediate"),
        "1.3.6.1.5.2.3.4" => ("pkinitClient", "Kerberos PKINIT Client"),
        "1.3.6.1.5.2.3.5" => ("pkinitKDC", "Kerberos KDC Authentication"),

        // ---- Certificate Policies & Qualifiers ----
        "2.5.29.32.0" => ("anyPolicy", "Any Policy"),
        "2.23.140.1.2.1" => ("DV", "CA/B Forum Domain Validated (DV)"),
        "2.23.140.1.2.2" => ("OV", "CA/B Forum Organization Validated (OV)"),
        "2.23.140.1.2.3" => ("IV", "CA/B Forum Individual Validated (IV)"),
        "2.23.140.1.1" => ("EV", "CA/B Forum Extended Validation (EV)"),
        "2.23.140.1.3" => ("EV-CS", "CA/B Forum EV Code Signing"),
        "2.23.140.1.4.1" => ("CS", "CA/B Forum Code Signing"),
        "1.3.6.1.4.1.44947.1.1.1" => ("ISRG-DV", "Let's Encrypt / ISRG Domain Validated"),
        "1.3.6.1.5.5.7.2.1" => ("CPS", "Certification Practice Statement URI"),
        "1.3.6.1.5.5.7.2.2" => ("UserNotice", "User Notice"),

        // ---- PKCS#5 / PKCS#7 / CMS / PKCS#12 / Encryption ----
        "1.2.840.113549.1.5.3" => ("pbeMD5-DES", "PBE with MD5 and DES-CBC"),
        "1.2.840.113549.1.5.6" => ("pbeMD5-RC2", "PBE with MD5 and RC2-CBC"),
        "1.2.840.113549.1.5.10" => ("pbeSHA1-DES", "PBE with SHA-1 and DES-CBC"),
        "1.2.840.113549.1.5.11" => ("pbeSHA1-RC2", "PBE with SHA-1 and RC2-CBC"),
        "1.2.840.113549.1.5.12" => ("PBKDF2", "PKCS#5 PBKDF2"),
        "1.2.840.113549.1.5.13" => ("PBES2", "PKCS#5 PBES2 Encryption"),
        "1.2.840.113549.1.5.14" => ("PBMAC1", "PKCS#5 PBMAC1"),
        "1.3.6.1.4.1.11591.4.11" => ("scrypt", "scrypt KDF"),
        "2.16.840.1.101.3.4.1.2" => ("AES-128-CBC", "AES-128-CBC"),
        "2.16.840.1.101.3.4.1.22" => ("AES-192-CBC", "AES-192-CBC"),
        "2.16.840.1.101.3.4.1.42" => ("AES-256-CBC", "AES-256-CBC"),
        "2.16.840.1.101.3.4.1.6" => ("AES-128-GCM", "AES-128-GCM"),
        "2.16.840.1.101.3.4.1.46" => ("AES-256-GCM", "AES-256-GCM"),
        "1.2.840.113549.3.2" => ("RC2-CBC", "RC2-CBC"),
        "1.2.840.113549.3.7" => ("3DES-CBC", "Triple-DES CBC"),
        "1.3.14.3.2.7" => ("DES-CBC", "DES-CBC"),
        "1.2.840.113549.1.12.1.1" => ("pbeSHA1-RC4-128", "PBE with SHA-1 and 128-bit RC4"),
        "1.2.840.113549.1.12.1.2" => ("pbeSHA1-RC4-40", "PBE with SHA-1 and 40-bit RC4"),
        "1.2.840.113549.1.12.1.3" => ("pbeSHA1-3DES", "PBE with SHA-1 and 3-Key 3DES"),
        "1.2.840.113549.1.12.1.4" => ("pbeSHA1-2Key-3DES", "PBE with SHA-1 and 2-Key 3DES"),
        "1.2.840.113549.1.12.1.5" => ("pbeSHA1-RC2-128", "PBE with SHA-1 and 128-bit RC2"),
        "1.2.840.113549.1.12.1.6" => ("pbeSHA1-RC2-40", "PBE with SHA-1 and 40-bit RC2"),
        "1.2.840.113549.1.7.1" => ("data", "PKCS#7 / CMS Data"),
        "1.2.840.113549.1.7.2" => ("signedData", "PKCS#7 / CMS SignedData"),
        "1.2.840.113549.1.7.3" => ("envelopedData", "PKCS#7 / CMS EnvelopedData"),
        "1.2.840.113549.1.7.5" => ("digestedData", "PKCS#7 / CMS DigestedData"),
        "1.2.840.113549.1.7.6" => ("encryptedData", "PKCS#7 / CMS EncryptedData"),
        "1.2.840.113549.1.12.10.1.1" => ("keyBag", "PKCS#12 Key Bag"),
        "1.2.840.113549.1.12.10.1.2" => ("pkcs8ShroudedKeyBag", "PKCS#12 Shrouded Key Bag"),
        "1.2.840.113549.1.12.10.1.3" => ("certBag", "PKCS#12 Certificate Bag"),
        "1.2.840.113549.1.12.10.1.4" => ("crlBag", "PKCS#12 CRL Bag"),
        "1.2.840.113549.1.12.10.1.5" => ("secretBag", "PKCS#12 Secret Bag"),
        "1.2.840.113549.1.12.10.1.6" => ("safeContentsBag", "PKCS#12 SafeContents Bag"),
        "1.2.840.113549.1.9.20" => ("friendlyName", "PKCS#9 Friendly Name"),
        "1.2.840.113549.1.9.21" => ("localKeyId", "PKCS#9 Local Key ID"),
        "1.2.840.113549.1.9.22.1" => ("x509Certificate", "PKCS#9 X.509 Certificate"),
        "1.2.840.113549.1.9.23.1" => ("x509Crl", "PKCS#9 X.509 CRL"),
        "1.3.6.1.4.1.311.17.1" => ("msCspName", "Microsoft CSP Name"),
        "1.3.6.1.4.1.311.17.2" => ("msLocalMachineKeyset", "Microsoft Local Machine Keyset"),
        "2.16.840.1.113894.746875.1.1" => ("oracleTrustedKeyUsage", "Trusted Key Usage"),

        // ---- OtherName SAN OIDs ----
        "1.3.6.1.4.1.311.20.2.3" => ("UPN", "Microsoft User Principal Name"),
        "1.3.6.1.5.5.7.8.7" => ("SRVName", "DNS SRV Name"),
        "1.3.6.1.5.5.7.8.5" => ("xmppAddr", "XMPP Address"),

        _ => return None,
    };
    Some(OidInfo { short, name })
}

/// Format an OID with a friendly name when known, otherwise just the dotted OID.
pub fn display_name(oid: &str) -> String {
    match lookup(oid) {
        Some(info) => info.name.to_owned(),
        None => oid.to_owned(),
    }
}

/// Format an OID's short label when known, otherwise the dotted OID.
pub fn short_name(oid: &str) -> String {
    match lookup(oid) {
        Some(info) => info.short.to_owned(),
        None => oid.to_owned(),
    }
}

/// Returns true if an algorithm OID uses a cryptographically broken/deprecated hash (MD2/MD5/SHA-1).
pub fn is_weak_signature_oid(oid: &str) -> bool {
    matches!(
        oid,
        "1.2.840.113549.1.1.2"
            | "1.2.840.113549.1.1.4"
            | "1.2.840.113549.1.1.5"
            | "1.2.840.10045.4.1"
            | "1.2.840.10040.4.3"
    )
}
