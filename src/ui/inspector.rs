//! Right pane: Hero Summary Card + View Mode Tabs + Deep Cryptographic Overview Inspector.

use rune::{Color, Cursor, El, FileDialogOptions, Key, KeyEvent, ScrollSpec, Tx, col, el, icon, row, spacer, text};
use rune_kit::{
    Badge, BadgeVariant, Button, ButtonVariant, Callout, ControlSize, Kit, ScrollBar,
    SegmentedControl, TextInput,
};

use crate::decoder::chain::SigVerifyStatus;
use crate::decoder::cms::DecodedCms;
use crate::decoder::keys::{DecodedKey, KeyCategory};
use crate::decoder::pfx::{DecodedPfx, PfxMacStatus};
use crate::decoder::x509_cert::{
    DecodedCert, DecodedExtension, DiagSeverity, Diagnostic, DistinguishedName, Fingerprints,
    PublicKeySummary, SanEntry, ValidityStatus,
};
use crate::decoder::x509_crl::DecodedCrl;
use crate::decoder::x509_csr::DecodedCsr;
use crate::decoder::{BlockHealth, BlockPayload, DecodedBlock};
use crate::state::{AppState, InspectorTab, write_file_secure};
use crate::ui::asn1_view::asn1_view;
use crate::ui::chain_view::chain_view;
use crate::ui::hex_view::hex_view;
use crate::ui::pem_pane::block_accent_color;
use crate::ui::{ThemeColors, icons, sized};

pub fn inspector_pane(s: &AppState, k: &Kit, tc: &ThemeColors) -> El {
    let Some(blk) = s.current_block() else {
        return empty_inspector(k, tc);
    };

    let hero = build_hero_summary(s, blk, k, tc);
    let tab_bar = build_tab_bar(s, k, tc);

    let body = match s.tab {
        InspectorTab::Overview => overview_view(s, blk, k, tc),
        InspectorTab::Chain => chain_view(s, k, tc),
        InspectorTab::Asn1 => asn1_view(s, blk, k, tc),
        InspectorTab::Hex => hex_view(s, blk, k, tc),
    };

    col()
        .key("inspector-pane")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .fill(k.c.page)
        .child(hero)
        .child(el().w_full().h(1.0).fill(k.c.border_muted))
        .child(tab_bar)
        .child(el().w_full().h(1.0).fill(k.c.border_muted))
        .child(body)
}

fn empty_inspector(k: &Kit, tc: &ThemeColors) -> El {
    col()
        .key("inspector-empty")
        .w_full()
        .h_full()
        .center()
        .gap(12.0)
        .padding(32.0)
        .fill(k.c.page)
        .child(
            row()
                .size(52.0, 52.0)
                .radius(14.0)
                .center()
                .fill(tc.cyan.alpha(0.14))
                .border(1.0, tc.cyan.alpha(0.35))
                .child(icon(&icons::SHIELD_CHECK, 26.0).color(tc.cyan)),
        )
        .child(
            text("Drop or Paste Any Certificate, Key, CSR, CRL, or DER File")
                .font(k.ty.body_medium)
                .color(k.c.text_base),
        )
        .child(
            text("Supports multi-block PEM bundles, raw binary DER/CRT/CER/P7B/PFX, PKCS#8 & PKCS#1 keys, OpenSSH keys, X.509v3 extensions, SCTs, and real signature verification.")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .max_w(440.0)
                .wrap(),
        )
}

fn build_hero_summary(s: &AppState, blk: &DecodedBlock, k: &Kit, tc: &ThemeColors) -> El {
    let accent = block_accent_color(blk, tc);
    let block_icon = match &blk.payload {
        BlockPayload::Certificate(_) => &icons::CERT_BADGE,
        BlockPayload::Csr(_) => &icons::FILE_CODE,
        BlockPayload::Crl(_) => &icons::SHIELD_ALERT,
        BlockPayload::Key(key) if key.is_encrypted => &icons::LOCK,
        BlockPayload::Key(_) => &icons::KEY,
        BlockPayload::Cms(_) => &icons::CHAIN_LINK,
        BlockPayload::Pfx(p) if !p.unlocked => &icons::LOCK,
        BlockPayload::Pfx(_) => &icons::SHIELD_CHECK,
        BlockPayload::SshPublicKey(_) => &icons::KEY,
        BlockPayload::Unknown(_) => &icons::BINARY_HEX,
        BlockPayload::Error(_) => &icons::SHIELD_ALERT,
    };

    let (status_label, status_color) = match &blk.payload {
        BlockPayload::Certificate(c) => match c.validity_status {
            ValidityStatus::Valid => (format!("Valid · {}", c.validity_summary), tc.emerald),
            ValidityStatus::ExpiringSoon => (format!("Expiring · {}", c.validity_summary), tc.amber),
            ValidityStatus::Expired => (c.validity_summary.clone(), tc.coral),
            ValidityStatus::NotYetValid => (c.validity_summary.clone(), tc.coral),
        },
        BlockPayload::Csr(c) => match c.signature_valid {
            Some(true) => ("Signature Valid ✓".into(), tc.emerald),
            Some(false) => ("Invalid Signature ✗".into(), tc.coral),
            None => ("CSR Decoded".into(), tc.sky),
        },
        BlockPayload::Crl(c) => (
            c.status_summary.clone(),
            if c.is_stale { tc.amber } else { tc.emerald },
        ),
        BlockPayload::Key(key) => match key.category {
            KeyCategory::EncryptedPrivateKey => ("Passphrase Protected".into(), tc.emerald),
            KeyCategory::PrivateKey => ("Unencrypted Secret Key".into(), tc.amber),
            KeyCategory::PublicKey => ("Public Key".into(), tc.sky),
            KeyCategory::Parameters => ("Domain Parameters".into(), k.c.text_muted),
        },
        BlockPayload::Cms(cms) => (format!("{} Embedded Certs", cms.embedded_certs.len()), tc.indigo),
        BlockPayload::Pfx(pfx) => {
            if pfx.unlocked {
                let col = match pfx.mac_status {
                    PfxMacStatus::Verified => tc.emerald,
                    _ => tc.amber,
                };
                (format!("{} · {}", pfx.summary_badge(), pfx.mac_status.label()), col)
            } else {
                (pfx.mac_status.label().into(), tc.amber)
            }
        }
        BlockPayload::SshPublicKey(_) => ("OpenSSH Public Key".into(), tc.sky),
        BlockPayload::Unknown(_) => (format!("{} bytes DER", blk.byte_len), tc.amber),
        BlockPayload::Error(_) => ("Parse Error".into(), tc.coral),
    };

    let algo_pill = match &blk.payload {
        BlockPayload::Certificate(c) => Some(format!("{} · {}", c.public_key.short_label, c.signature_algorithm)),
        BlockPayload::Csr(c) => Some(format!("{} · {}", c.public_key.short_label, c.signature_algorithm)),
        BlockPayload::Crl(c) => Some(c.signature_algorithm.clone()),
        BlockPayload::Key(key) => Some(key.short_label.clone()),
        _ => None,
    };

    let mut top_badges = row()
        .w_full()
        .center_y()
        .gap(6.0)
        .flex_wrap()
        .child(pill_badge(&format!("Block #{}", blk.index + 1), k.c.text_muted, k.c.layer_02, k))
        .child(pill_badge(blk.kind_badge(), accent, accent.alpha(if k.dark { 0.18 } else { 0.12 }), k))
        .child(pill_badge(&status_label, status_color, status_color.alpha(if k.dark { 0.18 } else { 0.12 }), k));

    if let Some(alg) = algo_pill {
        top_badges = top_badges.child(pill_badge(&alg, k.c.text_base, k.c.layer_02, k));
    }

    let mut hero_col = col()
        .key("hero-summary")
        .w_full()
        .px(16.0)
        .py(14.0)
        .gap(10.0)
        .fill(tc.hero_bg)
        .child(
            row()
                .w_full()
                .gap(12.0)
                .items_start()
                .child(
                    row()
                        .size(40.0, 40.0)
                        .radius(10.0)
                        .center()
                        .fill(accent.alpha(if k.dark { 0.16 } else { 0.12 }))
                        .border(1.0, accent.alpha(0.35))
                        .child(icon(block_icon, 20.0).color(accent)),
                )
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(5.0)
                        .child(
                            text(blk.title())
                                .font(sized(k.ty.body_medium, 16.0))
                                .color(k.c.text_base)
                                .selectable(true)
                                .truncate(),
                        )
                        .child(top_badges),
                ),
        );

    // Certificate validity timeline bar + issuer link
    if let BlockPayload::Certificate(cert) = &blk.payload {
        let issuer_name = cert
            .issuer
            .common_name
            .as_deref()
            .unwrap_or(&cert.issuer.rfc4514);
        let chain_link = s.doc.chain.links.iter().find(|l| l.block_index == blk.index);

        let bar_color = match cert.validity_status {
            ValidityStatus::Valid => tc.emerald,
            ValidityStatus::ExpiringSoon => tc.amber,
            ValidityStatus::Expired | ValidityStatus::NotYetValid => tc.coral,
        };
        let pct = (cert.elapsed_fraction * 100.0).round() as u32;
        let fill_grow = cert.elapsed_fraction.clamp(0.01, 1.0);
        let rem_grow = (1.0 - fill_grow).max(0.001);

        let timeline = col()
            .w_full()
            .gap(4.0)
            .child(
                row()
                    .w_full()
                    .center_y()
                    .child(
                        text(format!("Issued {}", cert.not_before_utc.get(..10).unwrap_or(&cert.not_before_utc)))
                            .font(k.ty.small)
                            .color(k.c.text_muted),
                    )
                    .child(spacer())
                    .child(
                        text(format!("{} day lifetime · {pct}% elapsed", cert.total_days))
                            .font(k.ty.small)
                            .color(k.c.text_faint),
                    )
                    .child(spacer())
                    .child(
                        text(format!("Expires {}", cert.not_after_utc.get(..10).unwrap_or(&cert.not_after_utc)))
                            .font(k.ty.small_medium)
                            .color(bar_color),
                    ),
            )
            .child(
                row()
                    .w_full()
                    .h(5.0)
                    .radius(3.0)
                    .clip_rounded(3.0)
                    .fill(k.c.layer_02)
                    .child(el().h_full().grow(fill_grow).fill(bar_color))
                    .child(el().h_full().grow(rem_grow)),
            );

        let mut issuer_row = row()
            .w_full()
            .center_y()
            .gap(6.0)
            .flex_wrap()
            .child(text("Issuer:").font(k.ty.small).color(k.c.text_faint))
            .child(text(issuer_name).font(k.ty.small_medium).color(k.c.text_base));

        if let Some(link) = chain_link {
            let (ltxt, lcol) = match link.sig_status {
                SigVerifyStatus::Verified => ("· Verified ✓", tc.emerald),
                SigVerifyStatus::Invalid => ("· INVALID SIGNATURE ✗", tc.coral),
                SigVerifyStatus::ExternalIssuer => ("· External CA", k.c.text_faint),
                SigVerifyStatus::Unsupported => ("· Unverified", tc.amber),
            };
            issuer_row = issuer_row.child(text(ltxt).font(k.ty.small_medium).color(lcol));
            if let Some(iss_idx) = link.issuer_block_index
                && iss_idx != blk.index
            {
                issuer_row = issuer_row.child(
                    Button::new(format!("Inspect Issuer (#{})", iss_idx + 1))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut AppState| s.select_block(iss_idx))
                        .build(k),
                );
            }
        }

        hero_col = hero_col.child(issuer_row).child(timeline);
    }

    // Cross-block SPKI Key / CSR match links
    let related: Vec<(usize, String)> = s
        .doc
        .chain
        .key_matches
        .iter()
        .filter_map(|m| {
            let other = if m.block_a == blk.index {
                Some(m.block_b)
            } else if m.block_b == blk.index {
                Some(m.block_a)
            } else {
                None
            }?;
            let ob = s.doc.blocks.get(other)?;
            Some((other, format!("Block #{} ({})", other + 1, ob.kind_badge())))
        })
        .collect();

    if !related.is_empty() {
        let mut match_row = row()
            .w_full()
            .center_y()
            .gap(6.0)
            .flex_wrap()
            .child(icon(&icons::SHIELD_CHECK, 13.0).color(tc.emerald))
            .child(text("Matched Key Pair:").font(k.ty.small_medium).color(tc.emerald));
        for (target_idx, label) in related {
            match_row = match_row.child(
                Button::new(label)
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Mini)
                    .on_press(move |s: &mut AppState| s.select_block(target_idx))
                    .build(k),
            );
        }
        hero_col = hero_col.child(match_row);
    }

    // Quick copy / export action strip
    let mut actions = row().w_full().center_y().gap(6.0).flex_wrap();

    if let Some(fp) = blk.fingerprints() {
        let sha = fp.sha256.clone();
        actions = actions.child(
            Button::new("Copy SHA-256")
                .variant(ButtonVariant::Neutral)
                .control_size(ControlSize::Mini)
                .icon(&icons::COPY)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    s.copy_text(tx, "SHA-256 fingerprint", sha.clone());
                })
                .build(k)
                .key("hero-copy-sha256"),
        );
    }

    let spki_pin = match &blk.payload {
        BlockPayload::Certificate(c) => Some(c.public_key.spki_pin_sha256.clone()),
        BlockPayload::Csr(c) => Some(c.public_key.spki_pin_sha256.clone()),
        BlockPayload::Key(key) => key.spki_pin_sha256.clone(),
        _ => None,
    };
    if let Some(pin) = spki_pin {
        actions = actions.child(
            Button::new("Copy SPKI Pin")
                .variant(ButtonVariant::Neutral)
                .control_size(ControlSize::Mini)
                .icon(&icons::COPY)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    s.copy_text(tx, "SPKI HPKP pin", pin.clone());
                })
                .build(k)
                .key("hero-copy-spki"),
        );
    }

    let is_secret = blk.is_unencrypted_private_key();
    actions = actions.child(
        Button::new(if is_secret { "Copy Key PEM (30s)" } else { "Copy Block PEM" })
            .variant(ButtonVariant::Neutral)
            .control_size(ControlSize::Mini)
            .icon(&icons::COPY)
            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                let Some(cur) = s.current_block() else { return };
                let pem = cur.raw_pem.clone();
                if cur.is_unencrypted_private_key() {
                    s.copy_secret_text(tx, "private key PEM", pem);
                } else {
                    s.copy_text(tx, "block PEM", pem);
                }
            })
            .build(k)
            .key("hero-copy-pem"),
    );

    // Compute redacted diagnostic JSON lazily on click (never on every render frame,
    // and never exposing private key material even when reveal_secrets is on).
    actions = actions.child(
        Button::new("Copy JSON")
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Mini)
            .on_press(move |s: &mut AppState, tx: &mut Tx| {
                let Some(cur) = s.current_block() else { return };
                let json = cur.to_diagnostic_json();
                s.copy_text(tx, "decoded JSON", json);
            })
            .build(k)
            .key("hero-copy-json"),
    );

    if !blk.der.is_empty() {
        let default_name = format!("block-{}.der", blk.index + 1);
        actions = actions.child(
            Button::new("Save .der")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .icon(&icons::DOWNLOAD)
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    let Some(cur) = s.current_block() else { return };
                    let bytes = cur.der.clone();
                    let secret_file = cur.is_unencrypted_private_key();
                    let opts = FileDialogOptions::new()
                        .filter("Binary DER (*.der)", &["der"])
                        .filter("All Files (*.*)", &["*"]);
                    let opts = FileDialogOptions {
                        title: "Export Binary DER".into(),
                        file_name: Some(default_name.clone()),
                        ..opts
                    };
                    tx.save_file(opts, move |s: &mut AppState, res, _| match res {
                        Ok(Some(path)) => match write_file_secure(&path, &bytes, secret_file) {
                            Ok(()) => s.notify(format!("Saved DER to {}", path.display())),
                            Err(e) => s.notify(format!("Failed to save DER: {e}")),
                        },
                        Ok(None) => {}
                        Err(e) => s.notify(format!("Save dialog error: {e}")),
                    });
                })
                .build(k)
                .key("hero-save-der"),
        );
    }

    hero_col.child(actions)
}

fn build_tab_bar(s: &AppState, k: &Kit, tc: &ThemeColors) -> El {
    let seg = SegmentedControl::new(
        &["Overview", "Chain & Keys", "ASN.1 Tree", "Hex & Raw"],
        Some(s.tab.index()),
    )
    .key("inspector-tabs")
    .as_tabs()
    .icons(&[
        Some(&icons::CERT_BADGE),
        Some(&icons::CHAIN_LINK),
        Some(&icons::TREE_NODE),
        Some(&icons::BINARY_HEX),
    ])
    .fit()
    .on_pick(|s: &mut AppState, idx, _| s.tab = InspectorTab::from_index(idx))
    .build(k);

    row()
        .key("inspector-tab-bar")
        .w_full()
        .h(42.0)
        .px(16.0)
        .center_y()
        .gap(10.0)
        .fill(tc.toolbar_sub_bg)
        .child(seg)
        .child(spacer())
        .child(
            text(format!("{} bytes DER", s.current_block().map(|b| b.byte_len).unwrap_or(0)))
                .font(k.ty.small)
                .color(k.c.text_faint),
        )
}

fn overview_view(s: &AppState, blk: &DecodedBlock, k: &Kit, tc: &ThemeColors) -> El {
    let mut stack = col().w_full().gap(14.0).pb(28.0);

    // 1. Diagnostics callouts (errors/warnings/passes)
    let diags = blk.diagnostics();
    if !diags.is_empty() {
        let mut dcol = col().w_full().gap(6.0);
        for d in diags {
            dcol = dcol.child(diagnostic_callout(d, k));
        }
        stack = stack.child(dcol);
    }

    // 2. Preamble / RFC 1421 headers if present
    if !blk.headers.is_empty() {
        stack = stack.child(section_card(
            "PEM ENCAPSULATION HEADERS",
            None,
            kv_table(&blk.headers, k, tc),
            k,
        ));
    }

    // 3. Payload-specific deep cards
    match &blk.payload {
        BlockPayload::Certificate(cert) => {
            stack = append_cert_sections(stack, s, cert, k, tc);
        }
        BlockPayload::Csr(csr) => {
            stack = append_csr_sections(stack, s, csr, k, tc);
        }
        BlockPayload::Crl(crl) => {
            stack = append_crl_sections(stack, s, crl, k, tc);
        }
        BlockPayload::Key(key) => {
            stack = append_key_sections(stack, s, key, k, tc);
        }
        BlockPayload::Cms(cms) => {
            stack = append_cms_sections(stack, cms, k, tc);
        }
        BlockPayload::Pfx(pfx) => {
            stack = append_pfx_sections(stack, s, pfx, k, tc);
        }
        BlockPayload::SshPublicKey(ssh) => {
            stack = stack.child(section_card(
                "OPENSSH PUBLIC KEY",
                Some(&ssh.key_type),
                kv_table(&ssh.details, k, tc),
                k,
            ));
        }
        BlockPayload::Unknown(u) => {
            stack = stack.child(
                Callout::info()
                    .title(format!("Raw ASN.1 / DER Block ({})", u.pem_label))
                    .description(format!(
                        "{}. Switch to the ASN.1 Tree or Hex & Raw tabs to explore its full structure.",
                        u.parse_note
                    ))
                    .build(k),
            );
            stack = stack.child(fingerprints_card(&u.fingerprints, None, None, k, tc));
        }
        BlockPayload::Error(err) => {
            stack = stack.child(
                Callout::danger()
                    .title("Unable to Decode PEM Block")
                    .description(err.clone())
                    .build(k),
            );
        }
    }

    col()
        .key("overview-scroll")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .px(16.0)
        .pt(14.0)
        .child(stack)
        .scroll_bar(k)
}

fn append_cert_sections(mut stack: El, s: &AppState, cert: &DecodedCert, k: &Kit, tc: &ThemeColors) -> El {
    // Subject Alternative Names (SANs) — super high signal, put right near the top!
    if !cert.sans.is_empty() {
        stack = stack.child(section_card(
            "SUBJECT ALTERNATIVE NAMES (SAN)",
            Some(&format!("{} entries", cert.sans.len())),
            san_chips(&cert.sans, k, tc),
            k,
        ));
    }

    // Subject & Issuer Distinguished Names
    stack = stack.child(
        row()
            .w_full()
            .gap(12.0)
            .items_start()
            .child(col().grow(1.0).min_w(0.0).child(dn_card("SUBJECT", &cert.subject, k, tc)))
            .child(col().grow(1.0).min_w(0.0).child(dn_card("ISSUER", &cert.issuer, k, tc))),
    );

    // Core Certificate Metadata & Validity
    let mut meta = vec![
        ("X.509 Version".into(), cert.version.clone()),
        ("Serial (Hex)".into(), cert.serial_hex.clone()),
    ];
    if let Some(dec) = &cert.serial_decimal {
        meta.push(("Serial (Dec)".into(), dec.clone()));
    }
    meta.push(("Not Before".into(), cert.not_before_utc.clone()));
    meta.push(("Not After".into(), cert.not_after_utc.clone()));
    meta.push(("Validity Span".into(), format!("{} days ({})", cert.total_days, cert.validity_summary)));
    meta.push(("Policy Context".into(), cert.validation_profile.label().to_owned()));
    if cert.is_self_issued && !cert.is_self_signed {
        meta.push((
            "Self-Issued".into(),
            "Yes — Subject == Issuer DN, but NOT self-signed (e.g. CA key rollover)".into(),
        ));
    }
    meta.push(("Signature Alg".into(), format!("{} ({})", cert.signature_algorithm, cert.signature_algorithm_oid)));
    if let Some(ski) = &cert.ski_hex {
        meta.push(("Subject Key ID".into(), ski.clone()));
    }
    if let Some(aki) = &cert.aki_hex {
        meta.push(("Authority Key ID".into(), aki.clone()));
    }
    stack = stack.child(section_card("CERTIFICATE METADATA & VALIDITY", Some(cert.role.label()), kv_table(&meta, k, tc), k));

    // Public Key & Cryptography
    stack = stack.child(public_key_card(&cert.public_key, k, tc));

    // Key Usage & Extended Key Usage pills
    if !cert.key_usages.is_empty() || !cert.extended_key_usages.is_empty() {
        let mut usage_col = col().w_full().gap(10.0);
        if !cert.key_usages.is_empty() {
            let mut ku_row = row().w_full().gap(6.0).flex_wrap();
            for u in &cert.key_usages {
                ku_row = ku_row.child(pill_badge(u, tc.cyan, tc.cyan.alpha(if k.dark { 0.16 } else { 0.11 }), k));
            }
            usage_col = usage_col.child(
                col()
                    .w_full()
                    .gap(5.0)
                    .child(text("Key Usage").font(k.ty.small_medium).color(k.c.text_muted))
                    .child(ku_row),
            );
        }
        if !cert.extended_key_usages.is_empty() {
            let mut eku_row = row().w_full().gap(6.0).flex_wrap();
            for u in &cert.extended_key_usages {
                eku_row = eku_row.child(pill_badge(u, tc.emerald, tc.emerald.alpha(if k.dark { 0.16 } else { 0.11 }), k));
            }
            usage_col = usage_col.child(
                col()
                    .w_full()
                    .gap(5.0)
                    .child(text("Extended Key Usage").font(k.ty.small_medium).color(k.c.text_muted))
                    .child(eku_row),
            );
        }
        stack = stack.child(section_card("KEY USAGE & PURPOSES", None, usage_col, k));
    }

    // All X.509v3 Extensions (Expandable!)
    if !cert.extensions.is_empty() {
        stack = stack.child(extensions_card(
            "X.509v3 EXTENSIONS",
            s,
            &cert.extensions,
            k,
            tc,
        ));
    }

    // Fingerprints & Signatures
    stack = stack.child(fingerprints_card(
        &cert.fingerprints,
        Some(&cert.public_key.spki_pin_sha256),
        Some(&cert.tbs_sha256),
        k,
        tc,
    ));

    stack
}

fn append_csr_sections(mut stack: El, s: &AppState, csr: &DecodedCsr, k: &Kit, tc: &ThemeColors) -> El {
    if !csr.sans.is_empty() {
        stack = stack.child(section_card(
            "REQUESTED SANs",
            Some(&format!("{} entries", csr.sans.len())),
            san_chips(&csr.sans, k, tc),
            k,
        ));
    }
    stack = stack.child(dn_card("REQUESTED SUBJECT", &csr.subject, k, tc));
    stack = stack.child(public_key_card(&csr.public_key, k, tc));

    let meta = vec![
        ("CSR Version".into(), csr.version.clone()),
        ("Signature Alg".into(), format!("{} ({})", csr.signature_algorithm, csr.signature_algorithm_oid)),
        ("Proof of Possession".into(), csr.signature_note.clone()),
    ];
    stack = stack.child(section_card("CSR SIGNATURE & METADATA", None, kv_table(&meta, k, tc), k));

    if !csr.requested_extensions.is_empty() {
        stack = stack.child(extensions_card(
            "REQUESTED EXTENSIONS (PKCS#9)",
            s,
            &csr.requested_extensions,
            k,
            tc,
        ));
    }
    if !csr.attributes.is_empty() {
        stack = stack.child(section_card("CSR ATTRIBUTES", None, kv_table(&csr.attributes, k, tc), k));
    }
    stack = stack.child(fingerprints_card(
        &csr.fingerprints,
        Some(&csr.public_key.spki_pin_sha256),
        None,
        k,
        tc,
    ));
    stack
}

fn append_crl_sections(mut stack: El, s: &AppState, crl: &DecodedCrl, k: &Kit, tc: &ThemeColors) -> El {
    stack = stack.child(dn_card("CRL ISSUER", &crl.issuer, k, tc));

    let mut meta = vec![
        ("CRL Version".into(), crl.version.clone()),
        ("This Update".into(), crl.this_update_utc.clone()),
        ("Next Update".into(), crl.next_update_utc.clone().unwrap_or_else(|| "Not specified".into())),
        ("Signature Alg".into(), format!("{} ({})", crl.signature_algorithm, crl.signature_algorithm_oid)),
    ];
    if let Some(n) = &crl.crl_number {
        meta.push(("CRL Number".into(), n.clone()));
    }
    if let Some(a) = &crl.aki_hex {
        meta.push(("Authority Key ID".into(), a.clone()));
    }
    stack = stack.child(section_card("CRL METADATA", Some(&crl.status_summary), kv_table(&meta, k, tc), k));

    // Revoked certificates table
    let mut rev_col = col().w_full().gap(6.0);
    if crl.revoked.is_empty() {
        rev_col = rev_col.child(
            text("No revoked certificates listed in this CRL.")
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        for (i, item) in crl.revoked.iter().take(100).enumerate() {
            let reason = item.reason.as_deref().unwrap_or("Unspecified");
            rev_col = rev_col.child(
                row()
                    .key(format!("crl-rev-{i}"))
                    .w_full()
                    .px(10.0)
                    .py(7.0)
                    .gap(10.0)
                    .center_y()
                    .radius(6.0)
                    .fill(k.c.layer_02.alpha(0.65))
                    .child(
                        text(&item.serial_hex)
                            .font(sized(k.ty.mono, 11.5))
                            .color(k.c.text_base)
                            .selectable(true)
                            .grow(1.0),
                    )
                    .child(text(&item.revocation_date_utc).font(k.ty.small).color(k.c.text_muted))
                    .child(pill_badge(reason, tc.coral, tc.coral.alpha(0.16), k)),
            );
        }
        if crl.revoked.len() > 100 {
            rev_col = rev_col.child(
                text(format!("Showing first 100 of {} revoked certificates.", crl.revoked.len()))
                    .font(k.ty.small)
                    .color(k.c.text_faint),
            );
        }
    }
    stack = stack.child(section_card(
        "REVOKED CERTIFICATES",
        Some(&format!("{} entries", crl.revoked_count)),
        rev_col,
        k,
    ));

    if !crl.extensions.is_empty() {
        stack = stack.child(extensions_card("CRL EXTENSIONS", s, &crl.extensions, k, tc));
    }
    stack = stack.child(fingerprints_card(&crl.fingerprints, None, None, k, tc));
    stack
}

fn append_key_sections(mut stack: El, s: &AppState, key: &DecodedKey, k: &Kit, tc: &ThemeColors) -> El {
    stack = stack.child(section_card(
        if key.is_encrypted { "ENCRYPTION & KDF PARAMETERS" } else { "KEY PARAMETERS" },
        Some(&key.format),
        kv_table(&key.public_details, k, tc),
        k,
    ));

    if !key.secret_details.is_empty() {
        let mut sec_body = col().w_full().gap(8.0);
        sec_body = sec_body.child(
            row()
                .w_full()
                .center_y()
                .gap(8.0)
                .child(
                    text(if s.reveal_secrets {
                        "Private scalars are visible below — keep screen clear of onlookers."
                    } else {
                        "Private key parameters are masked by default for safety."
                    })
                    .font(k.ty.small)
                    .color(tc.amber)
                    .grow(1.0),
                )
                .child(
                    Button::new(if s.reveal_secrets { "Mask Secrets" } else { "Reveal Secrets" })
                        .variant(ButtonVariant::Neutral)
                        .control_size(ControlSize::Mini)
                        .icon(&icons::EYE)
                        .on_press(|s: &mut AppState| s.reveal_secrets = !s.reveal_secrets)
                        .build(k)
                        .key("btn-toggle-secrets"),
                ),
        );

        let displayed: Vec<(String, String)> = key
            .secret_details
            .iter()
            .map(|(label, val)| {
                if s.reveal_secrets {
                    (label.clone(), val.clone())
                } else {
                    (label.clone(), "••••:••••:••••:••••:••••:•••• (masked)".into())
                }
            })
            .collect();
        sec_body = sec_body.child(kv_table(&displayed, k, tc));

        stack = stack.child(section_card(
            "SENSITIVE PRIVATE KEY MATERIAL",
            Some(if s.reveal_secrets { "REVEALED" } else { "MASKED" }),
            sec_body,
            k,
        ));
    }

    stack = stack.child(fingerprints_card(
        &key.fingerprints,
        key.spki_pin_sha256.as_deref(),
        None,
        k,
        tc,
    ));
    stack
}

fn append_cms_sections(mut stack: El, cms: &DecodedCms, k: &Kit, tc: &ThemeColors) -> El {
    stack = stack.child(section_card(
        "PKCS#7 / CMS CONTAINER",
        Some(&cms.container_kind),
        kv_table(&cms.details, k, tc),
        k,
    ));

    if !cms.embedded_certs.is_empty() {
        let mut list = col().w_full().gap(6.0);
        list = list.child(
            row()
                .w_full()
                .center_y()
                .child(
                    text("Extract all embedded certificates into the PEM editor to inspect them in full detail:")
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .grow(1.0),
                )
                .child(
                    Button::new("Extract Certs to PEM")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut AppState| s.extract_cms_certs())
                        .build(k),
                ),
        );
        for (i, c) in cms.embedded_certs.iter().enumerate() {
            list = list.child(
                row()
                    .key(format!("cms-cert-{i}"))
                    .w_full()
                    .px(10.0)
                    .py(7.0)
                    .gap(8.0)
                    .center_y()
                    .radius(6.0)
                    .fill(k.c.layer_02.alpha(0.65))
                    .child(pill_badge(&c.role, tc.cyan, tc.cyan.alpha(0.16), k))
                    .child(text(&c.common_name).font(k.ty.ui_medium).color(k.c.text_base).grow(1.0))
                    .child(text(&c.validity_summary).font(k.ty.small).color(k.c.text_muted)),
            );
        }
        stack = stack.child(section_card("EMBEDDED CERTIFICATES", Some(&format!("{}", cms.embedded_certs.len())), list, k));
    }

    stack = stack.child(fingerprints_card(&cms.fingerprints, None, None, k, tc));
    stack
}

fn append_pfx_sections(
    mut stack: El,
    s: &AppState,
    pfx: &DecodedPfx,
    k: &Kit,
    tc: &ThemeColors,
) -> El {
    // 1. Inline Unlock Card when locked
    if !pfx.unlocked {
        let has_session = s.pfx_session.is_some();
        let (pw_edit, show_pw, err_msg) = if let Some(sess) = &s.pfx_session {
            (&sess.password_input, sess.show_password, sess.error.as_deref())
        } else {
            (&s.inline_pfx_password, s.inline_pfx_show_password, s.inline_pfx_error.as_deref())
        };

        let mut ti = TextInput::new(pw_edit)
            .placeholder("Enter PFX / PKCS#12 password (leave blank for empty password)...")
            .label("PFX password")
            .width(None)
            .leading_icon(&icons::LOCK)
            .on_edit(move |st: &mut AppState| {
                if has_session
                    && let Some(sess) = &mut st.pfx_session
                {
                    &mut sess.password_input
                } else {
                    &mut st.inline_pfx_password
                }
            })
            .on_key_preview(|st: &mut AppState, ev: &KeyEvent, _| {
                if ev.key == Key::Enter {
                    st.submit_pfx_password();
                    return true;
                }
                false
            });
        if !show_pw {
            ti = ti.secure();
        }
        if err_msg.is_some() {
            ti = ti.invalid(true);
        }

        let mut unlock_body = col()
            .w_full()
            .gap(10.0)
            .child(
                text("This PKCS#12 / PFX archive is encrypted. Enter its password to verify the integrity MAC and decrypt embedded certificates & private keys locally (nothing leaves your machine).")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .wrap(),
            )
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(ti.build(k).key("pfx-inline-password").grow(1.0).min_w(0.0))
                    .child(
                        Button::new(if show_pw { "Hide" } else { "Show" })
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .icon(if show_pw { &icons::EYE_OFF } else { &icons::EYE })
                            .on_press(move |st: &mut AppState| {
                                if let Some(sess) = &mut st.pfx_session {
                                    sess.show_password = !sess.show_password;
                                } else {
                                    st.inline_pfx_show_password = !st.inline_pfx_show_password;
                                }
                            })
                            .build(k)
                            .key("btn-pfx-inline-show"),
                    )
                    .child(
                        Button::new("Unlock PFX")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Small)
                            .icon(&icons::KEY)
                            .on_press(|st: &mut AppState| st.submit_pfx_password())
                            .build(k)
                            .key("btn-pfx-inline-unlock"),
                    ),
            );

        if let Some(err) = err_msg {
            unlock_body = unlock_body.child(
                Callout::danger()
                    .title("Unable to Unlock PFX")
                    .description(err.to_owned())
                    .build(k),
            );
        }

        stack = stack.child(section_card(
            "UNLOCK PKCS#12 / PFX KEYSTORE",
            Some("Encrypted"),
            unlock_body,
            k,
        ));
    }

    // 2. Container metadata
    stack = stack.child(section_card(
        "PKCS#12 / PFX CONTAINER",
        Some(pfx.mac_status.label()),
        kv_table(&pfx.details, k, tc),
        k,
    ));

    // 3. Embedded certificates + Extract buttons (when unlocked)
    if pfx.unlocked && (!pfx.certs.is_empty() || !pfx.keys.is_empty() || !pfx.crls.is_empty()) {
        let mut actions = row()
            .w_full()
            .center_y()
            .gap(8.0)
            .flex_wrap()
            .child(
                text("Inspect all decrypted certificates, private keys, and chain verification in the PEM editor:")
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .grow(1.0),
            )
            .child(
                Button::new("Extract All to PEM")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Small)
                    .on_press(|st: &mut AppState| st.extract_pfx_to_pem(true))
                    .build(k)
                    .key("btn-pfx-extract-all"),
            );
        if !pfx.certs.is_empty() && !pfx.keys.is_empty() {
            actions = actions.child(
                Button::new("Certs Only")
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(|st: &mut AppState| st.extract_pfx_to_pem(false))
                    .build(k)
                    .key("btn-pfx-extract-certs"),
            );
        }

        let mut list = col().w_full().gap(6.0).child(actions);

        for (i, c) in pfx.certs.iter().enumerate() {
            let mut title_col = col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(&c.info.common_name)
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .truncate(),
                );
            if let Some(fn_name) = &c.friendly_name
                && fn_name != &c.info.common_name
            {
                title_col = title_col.child(
                    text(format!("Friendly Name: {fn_name}"))
                        .font(k.ty.small)
                        .color(k.c.text_faint)
                        .truncate(),
                );
            }
            list = list.child(
                row()
                    .key(format!("pfx-cert-{i}"))
                    .w_full()
                    .px(10.0)
                    .py(7.0)
                    .gap(8.0)
                    .center_y()
                    .radius(6.0)
                    .fill(k.c.layer_02.alpha(0.65))
                    .child(pill_badge(&c.info.role, tc.cyan, tc.cyan.alpha(0.16), k))
                    .child(title_col)
                    .child(text(&c.info.validity_summary).font(k.ty.small).color(k.c.text_muted)),
            );
        }

        for (i, key) in pfx.keys.iter().enumerate() {
            let mut meta_parts = Vec::new();
            if let Some(fn_name) = &key.friendly_name {
                meta_parts.push(fn_name.clone());
            }
            if let Some(enc) = &key.encryption_info {
                meta_parts.push(enc.clone());
            }
            if let Some(csp) = &key.csp_name {
                meta_parts.push(csp.clone());
            }
            let meta = meta_parts.join(" · ");
            let mut key_col = col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(text(&key.label).font(k.ty.ui_medium).color(k.c.text_base).truncate());
            if !meta.is_empty() {
                key_col = key_col.child(text(meta).font(k.ty.small).color(k.c.text_faint).truncate());
            }
            list = list.child(
                row()
                    .key(format!("pfx-key-{i}"))
                    .w_full()
                    .px(10.0)
                    .py(7.0)
                    .gap(8.0)
                    .center_y()
                    .radius(6.0)
                    .fill(k.c.layer_02.alpha(0.65))
                    .child(pill_badge("Private Key", tc.violet, tc.violet.alpha(0.16), k))
                    .child(key_col),
            );
        }

        for (i, crl) in pfx.crls.iter().enumerate() {
            list = list.child(
                row()
                    .key(format!("pfx-crl-{i}"))
                    .w_full()
                    .px(10.0)
                    .py(7.0)
                    .gap(8.0)
                    .center_y()
                    .radius(6.0)
                    .fill(k.c.layer_02.alpha(0.65))
                    .child(pill_badge("CRL", tc.orange, tc.orange.alpha(0.16), k))
                    .child(text(&crl.issuer).font(k.ty.ui_medium).color(k.c.text_base).grow(1.0))
                    .child(
                        text(format!("{} revoked", crl.revoked_count))
                            .font(k.ty.small)
                            .color(k.c.text_muted),
                    ),
            );
        }

        let badge = pfx.summary_badge();
        stack = stack.child(section_card("DECRYPTED PFX SAFE BAGS", Some(&badge), list, k));
    }

    stack = stack.child(fingerprints_card(&pfx.fingerprints, None, None, k, tc));
    stack
}

// ---------- Reusable structured cards & widgets ----------

fn diagnostic_callout(d: &Diagnostic, k: &Kit) -> El {
    let base = match d.severity {
        DiagSeverity::Pass => Callout::success(),
        DiagSeverity::Info => Callout::info(),
        DiagSeverity::Warning => Callout::warning(),
        DiagSeverity::Error => Callout::danger(),
    };
    base.title(d.title.clone()).description(d.detail.clone()).build(k)
}

fn section_card(title: &str, badge: Option<&str>, body: El, k: &Kit) -> El {
    let mut header = row()
        .w_full()
        .center_y()
        .gap(8.0)
        .child(text(title).font(k.ty.small_medium).color(k.c.text_muted))
        .child(spacer());
    if let Some(b) = badge {
        header = header.child(Badge::new(b).variant(BadgeVariant::Subtle).build(k));
    }

    col()
        .w_full()
        .padding(13.0)
        .gap(10.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_muted)
        .child(header)
        .child(el().w_full().h(1.0).fill(k.c.border_muted.alpha(0.7)))
        .child(body)
}

fn dn_card(title: &str, dn: &DistinguishedName, k: &Kit, tc: &ThemeColors) -> El {
    let mut rows = col().w_full().gap(5.0);
    if dn.entries.is_empty() {
        rows = rows.child(text("(Empty Distinguished Name)").font(k.ty.small).color(k.c.text_faint));
    } else {
        for e in &dn.entries {
            rows = rows.child(
                row()
                    .w_full()
                    .gap(8.0)
                    .items_start()
                    .child(
                        row()
                            .min_w(42.0)
                            .px(5.0)
                            .py(1.0)
                            .radius(4.0)
                            .center()
                            .fill(tc.cyan.alpha(if k.dark { 0.14 } else { 0.10 }))
                            .child(text(&e.short).font(sized(k.ty.mono, 11.0)).color(tc.cyan)),
                    )
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(1.0)
                            .child(
                                text(&e.value)
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base)
                                    .selectable(true)
                                    .wrap(),
                            )
                            .child(
                                text(format!("{} ({})", e.name, e.oid))
                                    .font(k.ty.small)
                                    .color(k.c.text_faint),
                            ),
                    ),
            );
        }
    }

    let rfc_copy = dn.rfc4514.clone();
    let body = col()
        .w_full()
        .gap(8.0)
        .child(rows)
        .child(
            row()
                .w_full()
                .pt(4.0)
                .center_y()
                .gap(6.0)
                .child(
                    text(&dn.rfc4514)
                        .font(sized(k.ty.mono, 10.5))
                        .color(k.c.text_faint)
                        .selectable(true)
                        .truncate()
                        .grow(1.0),
                )
                .child(
                    Button::new("Copy DN")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut AppState, tx: &mut Tx| {
                            s.copy_text(tx, "Distinguished Name", rfc_copy.clone());
                        })
                        .build(k),
                ),
        );

    section_card(title, None, body, k)
}

fn public_key_card(pk: &PublicKeySummary, k: &Kit, tc: &ThemeColors) -> El {
    let mut rows: Vec<(String, String)> = vec![
        ("Algorithm".into(), format!("{} ({})", pk.algorithm, pk.algorithm_oid)),
    ];
    if let Some(bits) = pk.key_size_bits {
        rows.push(("Key Strength".into(), format!("{bits} bits")));
    }
    rows.extend(pk.details.clone());
    rows.push(("SPKI SHA-256".into(), pk.spki_sha256_hex.clone()));
    rows.push(("HPKP Pin".into(), pk.spki_pin_sha256.clone()));
    rows.push(("Key SHA-1".into(), pk.key_sha1_hex.clone()));

    section_card("PUBLIC KEY & CRYPTOGRAPHY", Some(&pk.short_label), kv_table(&rows, k, tc), k)
}

fn san_chips(sans: &[SanEntry], k: &Kit, tc: &ThemeColors) -> El {
    let mut wrap_row = row().w_full().gap(6.0).flex_wrap();
    for (i, san) in sans.iter().enumerate() {
        let color = match san.kind.as_str() {
            "DNS" => tc.cyan,
            "IP" => tc.violet,
            "URI" => tc.sky,
            "Email" => tc.emerald,
            _ => tc.amber,
        };
        let copy_val = san.value.clone();
        wrap_row = wrap_row.child(
            row()
                .key(format!("san-chip-{i}"))
                .role("button")
                .cursor(Cursor::Pointer)
                .px(8.0)
                .py(4.0)
                .gap(6.0)
                .center_y()
                .radius(6.0)
                .fill(color.alpha(if k.dark { 0.13 } else { 0.09 }))
                .hover(color.alpha(if k.dark { 0.22 } else { 0.15 }))
                .border(1.0, color.alpha(0.32))
                .child(text(&san.kind).font(k.ty.small_medium).color(color))
                .child(text(&san.value).font(sized(k.ty.mono, 11.5)).color(k.c.text_base))
                .on_press(move |s: &mut AppState, tx: &mut Tx| {
                    s.copy_text(tx, "SAN entry", copy_val.clone());
                }),
        );
    }
    wrap_row
}

fn extensions_card(
    title: &str,
    s: &AppState,
    exts: &[DecodedExtension],
    k: &Kit,
    tc: &ThemeColors,
) -> El {
    let mut list = col().w_full().gap(6.0);
    for (idx, ext) in exts.iter().enumerate() {
        let expanded = s.expanded_exts.contains(&ext.oid);
        let oid_toggle = ext.oid.clone();

        let mut hdr = row()
            .key(format!("ext-hdr-{idx}-{}", ext.oid))
            .role("button")
            .focusable(true)
            .cursor(Cursor::Pointer)
            .w_full()
            .px(10.0)
            .py(8.0)
            .gap(8.0)
            .center_y()
            .radius(k.radius.md)
            .fill(k.c.layer_02.alpha(if expanded { 0.9 } else { 0.55 }))
            .hover(k.c.layer_02)
            .child(
                icon(if expanded { &icons::CHEVRON_DOWN } else { &icons::CHEVRON_RIGHT }, 12.0)
                    .color(k.c.text_muted),
            )
            .child(text(&ext.name).font(k.ty.ui_medium).color(k.c.text_base));

        if ext.critical {
            hdr = hdr.child(pill_badge("CRITICAL", tc.coral, tc.coral.alpha(0.18), k));
        }

        hdr = hdr
            .child(
                text(&ext.summary)
                    .font(k.ty.small)
                    .color(k.c.text_muted)
                    .truncate()
                    .grow(1.0),
            )
            .child(text(&ext.oid).font(sized(k.ty.mono, 10.5)).color(k.c.text_faint))
            .on_press(move |s: &mut AppState| s.toggle_ext(&oid_toggle));

        let mut ext_box = col().w_full().gap(4.0).child(hdr);
        if expanded && !ext.items.is_empty() {
            ext_box = ext_box.child(
                col()
                    .w_full()
                    .pl(24.0)
                    .pr(10.0)
                    .py(6.0)
                    .child(kv_table(&ext.items, k, tc)),
            );
        }
        list = list.child(ext_box);
    }

    section_card(title, Some(&format!("{} extensions", exts.len())), list, k)
}

fn fingerprints_card(
    fp: &Fingerprints,
    spki_pin: Option<&str>,
    tbs_sha256: Option<&str>,
    k: &Kit,
    tc: &ThemeColors,
) -> El {
    let mut rows: Vec<(String, String)> = vec![
        ("SHA-256".into(), fp.sha256.clone()),
        ("SHA-1".into(), fp.sha1.clone()),
        ("SHA-512".into(), fp.sha512.clone()),
        ("MD5".into(), fp.md5.clone()),
    ];
    if let Some(pin) = spki_pin {
        rows.push(("SPKI Pin".into(), pin.to_owned()));
    }
    if let Some(tbs) = tbs_sha256 {
        rows.push(("TBS SHA-256".into(), tbs.to_owned()));
    }

    let mut stack = col().w_full().gap(6.0);
    for (idx, (label, val)) in rows.into_iter().enumerate() {
        let lbl_copy = label.clone();
        let val_copy = val.clone();
        stack = stack.child(
            row()
                .key(format!("fp-row-{idx}"))
                .w_full()
                .gap(10.0)
                .items_start()
                .child(
                    text(label)
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted)
                        .w(88.0),
                )
                .child(
                    text(val)
                        .font(sized(k.ty.mono, 11.0))
                        .color(k.c.text_base)
                        .selectable(true)
                        .wrap_anywhere()
                        .grow(1.0)
                        .min_w(0.0),
                )
                .child(
                    Button::new("Copy")
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut AppState, tx: &mut Tx| {
                            s.copy_text(tx, &lbl_copy, val_copy.clone());
                        })
                        .build(k),
                ),
        );
    }

    let _ = tc;
    section_card("FINGERPRINTS & DIGESTS", None, stack, k)
}

fn kv_table(pairs: &[(String, String)], k: &Kit, _tc: &ThemeColors) -> El {
    let mut stack = col().w_full().gap(6.0);
    for (label, val) in pairs {
        let is_hex_like = val.contains(':') || val.starts_with("0x") || val.starts_with("pin-sha256") || val.starts_with("http");
        stack = stack.child(
            row()
                .w_full()
                .gap(12.0)
                .items_start()
                .child(
                    text(label)
                        .font(k.ty.small_medium)
                        .color(k.c.text_muted)
                        .w(148.0),
                )
                .child(
                    text(val)
                        .font(if is_hex_like { sized(k.ty.mono, 11.5) } else { k.ty.ui })
                        .color(k.c.text_base)
                        .selectable(true)
                        .wrap_anywhere()
                        .grow(1.0)
                        .min_w(0.0),
                ),
        );
    }
    stack
}

pub fn pill_badge(label: &str, fg: Color, bg: Color, k: &Kit) -> El {
    row()
        .px(7.0)
        .py(2.0)
        .radius(5.0)
        .center()
        .fill(bg)
        .child(text(label).font(k.ty.small_medium).color(fg))
}

#[allow(dead_code)]
fn _health_color(h: BlockHealth, tc: &ThemeColors, k: &Kit) -> Color {
    match h {
        BlockHealth::Good => tc.emerald,
        BlockHealth::Warning => tc.amber,
        BlockHealth::Error => tc.coral,
        BlockHealth::Neutral => k.c.text_muted,
    }
}
