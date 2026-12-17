//! Chain & Key Relationship Visualizer tab:
//! Displays the certificate trust hierarchy (Leaf → Intermediate → Root),
//! real cryptographic signature verification badges, AKI↔SKI checks,
//! SPKI key-pair & CSR matches, and one-click chain reordering.

use rune::{Cursor, El, ScrollSpec, col, el, icon, row, spacer, text};
use rune_kit::{Badge, BadgeVariant, Button, ButtonVariant, Callout, ControlSize, Kit, ScrollBar};

use crate::decoder::BlockPayload;
use crate::decoder::chain::SigVerifyStatus;
use crate::decoder::x509_cert::ValidityStatus;
use crate::state::AppState;
use crate::ui::{ThemeColors, icons};

pub fn chain_view(s: &AppState, k: &Kit, tc: &ThemeColors) -> El {
    let mut content = col().w_full().gap(14.0).pb(24.0);

    // Chain summary / warnings header
    if !s.doc.chain.warnings.is_empty() {
        for (i, w) in s.doc.chain.warnings.iter().enumerate() {
            let mut callout = Callout::warning().title("Chain Advisory").description(w.clone());
            if !s.doc.chain.is_ordered_leaf_to_root && i == 0 {
                callout = callout.action(
                    Button::new("Reorder Leaf → Root")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Small)
                        .icon(&icons::SORT_ARROWS)
                        .on_press(|s: &mut AppState| s.reorder_chain())
                        .build(k),
                );
            }
            content = content.child(callout.build(k));
        }
    }

    // Section 1: Certificate Trust Hierarchy
    let mut chain_header = row()
        .w_full()
        .center_y()
        .gap(8.0)
        .child(icon(&icons::CHAIN_LINK, 15.0).color(tc.cyan))
        .child(text("CERTIFICATE TRUST CHAIN").font(k.ty.small_medium).color(k.c.text_muted))
        .child(Badge::new(&s.doc.chain.summary).variant(BadgeVariant::Subtle).build(k))
        .child(spacer());

    if s.doc.chain.links.len() > 1 {
        chain_header = chain_header.child(
            Button::new("Reorder Leaf → Root")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .icon(&icons::SORT_ARROWS)
                .on_press(|s: &mut AppState| s.reorder_chain())
                .build(k)
                .key("chain-tab-reorder"),
        );
    }

    content = content.child(chain_header);

    if s.doc.chain.links.is_empty() {
        content = content.child(
            Callout::neutral()
                .title("No X.509 Certificates Found")
                .description("Open or paste a certificate or fullchain PEM bundle to inspect chain trust and cryptographic signature links.")
                .build(k),
        );
    } else {
        // Order display by depth (Leaf -> Intermediate -> Root)
        let mut sorted = s.doc.chain.links.clone();
        sorted.sort_by_key(|l| (l.depth, l.block_index));

        let mut hierarchy = col().w_full().gap(0.0);
        for (pos, link) in sorted.iter().enumerate() {
            let Some(blk) = s.doc.blocks.get(link.block_index) else { continue };
            let BlockPayload::Certificate(cert) = &blk.payload else { continue };
            let is_sel = s.selected_block == blk.index;

            let (sig_badge_txt, sig_color) = match link.sig_status {
                SigVerifyStatus::Verified => ("Signature Verified ✓", tc.emerald),
                SigVerifyStatus::Invalid => ("Signature INVALID ✗", tc.coral),
                SigVerifyStatus::ExternalIssuer => ("External Issuer", k.c.text_muted),
                SigVerifyStatus::Unsupported => ("Unverified Alg", tc.amber),
            };

            let validity_color = match cert.validity_status {
                ValidityStatus::Valid => tc.emerald,
                ValidityStatus::ExpiringSoon => tc.amber,
                ValidityStatus::Expired | ValidityStatus::NotYetValid => tc.coral,
            };

            let bidx = blk.index;
            let node_card = col()
                .key(format!("chain-node-{bidx}"))
                .role("button")
                .focusable(true)
                .cursor(Cursor::Pointer)
                .w_full()
                .padding(12.0)
                .gap(6.0)
                .radius(k.radius.lg)
                .fill(if is_sel { tc.cyan.alpha(if k.dark { 0.12 } else { 0.08 }) } else { k.c.layer_01 })
                .hover(k.c.layer_02)
                .border(if is_sel { 1.5 } else { 1.0 }, if is_sel { tc.cyan } else { k.c.border_base })
                .on_press(move |s: &mut AppState| s.select_block(bidx))
                .child(
                    row()
                        .w_full()
                        .center_y()
                        .gap(8.0)
                        .child(
                            row()
                                .px(6.0)
                                .py(2.0)
                                .radius(5.0)
                                .fill(k.c.layer_02)
                                .child(text(format!("Block #{}", bidx + 1)).font(k.ty.small_medium).color(k.c.text_muted)),
                        )
                        .child(
                            row()
                                .px(7.0)
                                .py(2.0)
                                .radius(5.0)
                                .fill(tc.cyan.alpha(0.16))
                                .child(text(cert.role.label()).font(k.ty.small_medium).color(tc.cyan)),
                        )
                        .child(
                            text(blk.title())
                                .font(k.ty.ui_medium)
                                .color(k.c.text_base)
                                .truncate()
                                .grow(1.0),
                        )
                        .child(
                            row()
                                .px(7.0)
                                .py(2.0)
                                .radius(5.0)
                                .fill(sig_color.alpha(0.16))
                                .child(text(sig_badge_txt).font(k.ty.small_medium).color(sig_color)),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .center_y()
                        .gap(10.0)
                        .child(
                            text(format!("Key: {}", cert.public_key.short_label))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                        )
                        .child(
                            text(format!("Sig: {}", cert.signature_algorithm))
                                .font(k.ty.small)
                                .color(k.c.text_muted),
                        )
                        .child(spacer())
                        .child(
                            text(&cert.validity_summary)
                                .font(k.ty.small_medium)
                                .color(validity_color),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .center_y()
                        .gap(8.0)
                        .child(
                            text(&link.sig_detail)
                                .font(k.ty.small)
                                .color(k.c.text_faint)
                                .truncate()
                                .grow(1.0),
                        )
                        .child(match link.aki_ski_match {
                            Some(true) => text("AKI = SKI ✓").font(k.ty.small_medium).color(tc.emerald),
                            Some(false) => text("AKI ≠ SKI ✗").font(k.ty.small_medium).color(tc.coral),
                            None => text("").font(k.ty.small),
                        }),
                );

            hierarchy = hierarchy.child(node_card);

            // Connector arrow to next level up
            if pos + 1 < sorted.len() {
                let arrow_color = match link.sig_status {
                    SigVerifyStatus::Verified => tc.emerald.alpha(0.75),
                    SigVerifyStatus::Invalid => tc.coral,
                    _ => k.c.border_strong,
                };
                hierarchy = hierarchy.child(
                    row()
                        .w_full()
                        .h(26.0)
                        .pl(28.0)
                        .center_y()
                        .gap(8.0)
                        .child(el().w(2.0).h(26.0).fill(arrow_color))
                        .child(
                            text(if let Some(iss) = link.issuer_block_index {
                                if iss == link.block_index {
                                    "Self-signed trust anchor".to_owned()
                                } else {
                                    format!("↓ Signed by Block #{}", iss + 1)
                                }
                            } else {
                                "↓ External issuer (not in bundle)".to_owned()
                            })
                            .font(k.ty.small)
                            .color(k.c.text_faint),
                        ),
                );
            }
        }
        content = content.child(hierarchy);
    }

    // Section 2: Key Pair & CSR SPKI Matches
    content = content.child(
        row()
            .w_full()
            .pt(6.0)
            .center_y()
            .gap(8.0)
            .child(icon(&icons::KEY, 15.0).color(tc.violet))
            .child(text("KEY PAIR & CSR MATCHING (SPKI SHA-256)").font(k.ty.small_medium).color(k.c.text_muted)),
    );

    if s.doc.chain.key_matches.is_empty() {
        content = content.child(
            row()
                .w_full()
                .padding(12.0)
                .radius(k.radius.md)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_muted)
                .child(
                    text("No matching public/private key or CSR pairs detected across blocks in this file.")
                        .font(k.ty.small)
                        .color(k.c.text_muted),
                ),
        );
    } else {
        for (i, m) in s.doc.chain.key_matches.iter().enumerate() {
            let a = m.block_a;
            let b = m.block_b;
            let title_a = s.doc.blocks.get(a).map(|x| x.title()).unwrap_or_default();
            let title_b = s.doc.blocks.get(b).map(|x| x.title()).unwrap_or_default();
            let badge_a = s.doc.blocks.get(a).map(|x| x.kind_badge()).unwrap_or("");
            let badge_b = s.doc.blocks.get(b).map(|x| x.kind_badge()).unwrap_or("");

            content = content.child(
                row()
                    .key(format!("key-match-{i}"))
                    .w_full()
                    .px(12.0)
                    .py(10.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.md)
                    .fill(tc.emerald.alpha(if k.dark { 0.10 } else { 0.08 }))
                    .border(1.0, tc.emerald.alpha(0.40))
                    .child(icon(&icons::SHIELD_CHECK, 15.0).color(tc.emerald))
                    .child(
                        col()
                            .grow(1.0)
                            .min_w(0.0)
                            .gap(2.0)
                            .child(
                                text(format!("Block #{} ({badge_a}: {title_a})  ↔  Block #{} ({badge_b}: {title_b})", a + 1, b + 1))
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base)
                                    .wrap(),
                            )
                            .child(
                                text("Exact cryptographic public key match (identical SPKI SHA-256)")
                                    .font(k.ty.small)
                                    .color(tc.emerald),
                            ),
                    )
                    .child(
                        Button::new(format!("Jump #{}", a + 1))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut AppState| s.select_block(a))
                            .build(k),
                    )
                    .child(
                        Button::new(format!("Jump #{}", b + 1))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut AppState| s.select_block(b))
                            .build(k),
                    ),
            );
        }
    }

    col()
        .key("chain-view-scroll")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .px(16.0)
        .pt(12.0)
        .child(content)
        .scroll_bar(k)
}
