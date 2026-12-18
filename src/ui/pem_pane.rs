//! Left pane: Interactive PEM Block Navigator + Syntax-Highlighted Live PEM Editor
//! with active-block gutter bar & full-bleed line fill highlighting!

use rune::{Color, Cursor, El, LineFill, ScrollSpec, Span, col, el, icon, row, spacer, text};
use rune_kit::{Badge, BadgeVariant, Button, ButtonVariant, CodeEditor, ControlSize, Kit, ScrollBar};

use crate::decoder::{BlockHealth, BlockPayload, DecodedBlock};
use crate::state::AppState;
use crate::ui::{ThemeColors, icons};

pub fn pem_pane(s: &AppState, k: &Kit, tc: &ThemeColors) -> El {
    let block_strip = build_block_strip(s, k, tc);
    let editor_header = build_editor_header(s, k, tc);
    let editor = build_code_editor(s, k, tc);

    col()
        .key("pem-pane")
        .w_full()
        .h_full()
        .min_w(0.0)
        .min_h(0.0)
        .fill(tc.panel_bg)
        .child(block_strip)
        .child(el().w_full().h(1.0).fill(k.c.border_muted))
        .child(editor_header)
        .child(el().w_full().h(1.0).fill(k.c.border_muted))
        .child(editor)
}

fn build_block_strip(s: &AppState, k: &Kit, tc: &ThemeColors) -> El {
    let count = s.doc.blocks.len();
    let header = row()
        .w_full()
        .px(12.0)
        .pt(10.0)
        .pb(6.0)
        .center_y()
        .gap(8.0)
        .child(
            text(format!("PEM BLOCKS ({count})"))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(spacer())
        .child(if s.doc.imported_from_der {
            Badge::new("DER → PEM").variant(BadgeVariant::Accent).build(k)
        } else {
            text("Click block or line to inspect")
                .font(k.ty.small)
                .color(k.c.text_faint)
        });

    let mut list = col().w_full().px(10.0).pb(10.0).gap(5.0);
    if s.doc.blocks.is_empty() {
        list = list.child(
            row()
                .w_full()
                .px(10.0)
                .py(10.0)
                .radius(k.radius.md)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_muted)
                .child(
                    text("No PEM blocks detected yet — paste PEM/Base64 below or drop a .pem / .crt / .der / .pfx / .key file")
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap(),
                ),
        );
    } else {
        for blk in &s.doc.blocks {
            let selected = blk.index == s.selected_block;
            list = list.child(block_nav_card(blk, selected, k, tc));
        }
    }

    let scroll_list = col()
        .key("block-strip-scroll")
        .w_full()
        .shrink()
        .min_h(0.0)
        .max_h(246.0)
        .scroll(ScrollSpec { stick_bottom: false })
        .child(list)
        .scroll_bar(k);

    let mut strip = col()
        .key("block-strip")
        .w_full()
        .fill(tc.strip_bg)
        .child(header);

    // PFX session banner: lets users unlock or toggle between extracted PEM & raw PKCS#12 container
    if let Some(pfx) = &s.pfx_session {
        let unlocked = pfx.decoded.unlocked;
        let pill_col = if unlocked { tc.emerald } else { tc.amber };
        let status_txt = if unlocked {
            format!("PFX Unlocked · {} · {}", pfx.decoded.summary_badge(), pfx.decoded.mac_status.label())
        } else {
            format!("PFX Locked · {}", pfx.decoded.mac_status.label())
        };
        let action_label = if !unlocked {
            "Unlock PFX"
        } else if pfx.viewing_raw {
            "View Extracted PEM"
        } else {
            "Inspect PFX Container"
        };
        strip = strip.child(
            row()
                .key("pfx-session-bar")
                .w_full()
                .px(10.0)
                .pb(7.0)
                .child(
                    row()
                        .w_full()
                        .px(9.0)
                        .py(6.0)
                        .gap(8.0)
                        .center_y()
                        .radius(k.radius.md)
                        .fill(pill_col.alpha(if k.dark { 0.12 } else { 0.09 }))
                        .border(1.0, pill_col.alpha(0.35))
                        .child(
                            icon(if unlocked { &icons::SHIELD_CHECK } else { &icons::LOCK }, 13.0)
                                .color(pill_col),
                        )
                        .child(
                            text(status_txt)
                                .font(k.ty.small_medium)
                                .color(pill_col)
                                .truncate()
                                .grow(1.0),
                        )
                        .child(
                            Button::new(action_label)
                                .variant(if unlocked { ButtonVariant::Ghost } else { ButtonVariant::Contrast })
                                .control_size(ControlSize::Mini)
                                .on_press(|s: &mut AppState| s.toggle_pfx_raw_view())
                                .build(k)
                                .key("btn-pfx-toggle"),
                        ),
                ),
        );
    }

    strip.child(scroll_list)
}

fn block_nav_card(blk: &DecodedBlock, selected: bool, k: &Kit, tc: &ThemeColors) -> El {
    let idx = blk.index;
    let accent_color = block_accent_color(blk, tc);
    let health_color = match blk.health() {
        BlockHealth::Good => tc.emerald,
        BlockHealth::Warning => tc.amber,
        BlockHealth::Error => tc.coral,
        BlockHealth::Neutral => k.c.text_muted,
    };

    let bg = if selected {
        accent_color.alpha(if k.dark { 0.14 } else { 0.10 })
    } else {
        k.c.layer_01
    };
    let border = if selected {
        accent_color.alpha(0.75)
    } else {
        k.c.border_muted
    };

    let num_pill = row()
        .min_w(22.0)
        .h(20.0)
        .px(5.0)
        .radius(5.0)
        .center()
        .fill(if selected { accent_color } else { k.c.layer_02 })
        .child(
            text(format!("#{}", idx + 1))
                .font(k.ty.small_medium)
                .color(if selected { tc.on_accent } else { k.c.text_muted }),
        );

    let health_dot = el()
        .size(7.0, 7.0)
        .radius(3.5)
        .fill(health_color);

    let kind_pill = row()
        .px(6.0)
        .py(2.0)
        .radius(4.0)
        .fill(accent_color.alpha(if k.dark { 0.18 } else { 0.12 }))
        .child(
            text(blk.kind_badge())
                .font(k.ty.small_medium)
                .color(accent_color),
        );

    let lines_label = format!("L{}-{}", blk.line_range.0 + 1, blk.line_range.1 + 1);

    let left_col = col()
        .grow(1.0)
        .min_w(0.0)
        .gap(2.0)
        .child(
            row()
                .w_full()
                .center_y()
                .gap(6.0)
                .child(health_dot)
                .child(
                    text(blk.title())
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .truncate()
                        .grow(1.0),
                ),
        )
        .child(
            text(blk.subtitle())
                .font(k.ty.small)
                .color(k.c.text_muted)
                .truncate(),
        );

    row()
        .key(format!("block-card-{idx}"))
        .role("button")
        .label(format!("Block {}: {} ({})", idx + 1, blk.title(), blk.kind_badge()))
        .focusable(true)
        .cursor(Cursor::Pointer)
        .w_full()
        .px(9.0)
        .py(5.5)
        .gap(8.0)
        .center_y()
        .radius(k.radius.md)
        .fill(bg)
        .hover(if selected { bg } else { k.c.layer_02 })
        .border(if selected { 1.5 } else { 1.0 }, border)
        .child(num_pill)
        .child(left_col)
        .child(
            col()
                .items_end()
                .gap(2.0)
                .child(kind_pill)
                .child(text(lines_label).font(k.ty.small).color(k.c.text_faint)),
        )
        .on_press(move |s: &mut AppState| s.select_block(idx))
}

fn build_editor_header(s: &AppState, k: &Kit, tc: &ThemeColors) -> El {
    let lines = s.editor.text.lines().count().max(1);
    let sel_info = s
        .current_block()
        .map(|b| format!("Block #{} L{}-{}", b.index + 1, b.line_range.0 + 1, b.line_range.1 + 1));

    let mut bar = row()
        .key("pem-editor-header")
        .w_full()
        .h(36.0)
        .px(12.0)
        .gap(6.0)
        .center_y()
        .fill(tc.toolbar_sub_bg)
        .child(icon(&icons::FILE_CODE, 13.0).color(k.c.text_muted))
        .child(text("PEM SOURCE").font(k.ty.small_medium).color(k.c.text_muted))
        .child(
            text(format!("· {lines}L"))
                .font(k.ty.small)
                .color(k.c.text_faint),
        );
    if let Some(info) = sel_info {
        bar = bar.child(Badge::new(info).variant(BadgeVariant::Subtle).build(k));
    }
    bar = bar.child(spacer());

    if s.doc.chain.links.len() > 1 {
        bar = bar.child(
            Button::new("Reorder")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .icon(&icons::SORT_ARROWS)
                .help("Sort certificates Leaf → Intermediate → Root")
                .on_press(|s: &mut AppState| s.reorder_chain())
                .build(k)
                .key("btn-reorder-chain"),
        );
    }

    bar = bar
        .child(
            Button::new(if s.wrap_pem { "Wrap" } else { "No Wrap" })
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press(|s: &mut AppState| s.wrap_pem = !s.wrap_pem)
                .build(k)
                .key("btn-wrap-pem"),
        )
        .child(
            Button::new(if s.doc.has_unencrypted_private_key() { "Copy (30s)" } else { "Copy" })
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .icon(&icons::COPY)
                .help("Copy full PEM editor contents")
                .on_press(|s: &mut AppState, tx: &mut rune::Tx| {
                    let all = s.editor.text.clone();
                    if s.doc.has_unencrypted_private_key() {
                        s.copy_secret_text(tx, "full PEM text (contains private key)", all);
                    } else {
                        s.copy_text(tx, "full PEM text", all);
                    }
                })
                .build(k)
                .key("btn-copy-all-pem"),
        )
        .child(
            Button::new("Clear")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press(|s: &mut AppState| s.clear_editor())
                .build(k)
                .key("btn-clear-pem"),
        );

    bar
}

fn build_code_editor(s: &AppState, k: &Kit, tc: &ThemeColors) -> El {
    let dark = k.dark;
    let tc_copy = *tc;
    let muted = k.c.text_faint;
    let body_color = k.c.text_base.alpha(0.88);

    let mut fills = Vec::new();
    if let Some(blk) = s.current_block()
        && blk.byte_range.start < blk.byte_range.end
        && blk.byte_range.end <= s.editor.text.len()
    {
        let accent = block_accent_color(blk, tc);
        fills.push(
            LineFill::new(blk.byte_range.start, blk.byte_range.end)
                .bg(accent.alpha(if dark { 0.085 } else { 0.065 }))
                .left_bar(3.0, accent)
                .radius(0.0),
        );
    }

    let editor = CodeEditor::new(&s.editor)
        .key("pem-code-editor")
        .label("PEM Source Editor")
        .placeholder("Paste PEM certificates, chains, private keys, CSRs, CRLs, or drop a .pem / .crt / .der / .pfx file here...")
        .plain()
        .line_numbers(true)
        .wrap(s.wrap_pem)
        .scroll_bar(true)
        .highlight_active_line(true)
        .highlight_matching_brackets(false)
        .line_fills_include_gutter(true)
        .line_fills(fills)
        .highlight_key((s.doc_rev, dark))
        .highlight_spans(move |src: &str| highlight_pem_spans(src, &tc_copy, muted, body_color))
        .on_edit(|s: &mut AppState| &mut s.editor)
        .on_change(|s: &mut AppState, _| s.reparse_editor())
        .on_input_selection(|s: &mut AppState, _| s.sync_selection_from_caret())
        .build(k)
        .w_full()
        .shrink_by(0.0);

    let scroll = col()
        .key("pem-editor-scroll")
        .w_full()
        .grow(1.0)
        .shrink()
        .min_h(0.0)
        .scroll(ScrollSpec { stick_bottom: false })
        .child(editor)
        .scroll_bar(k);

    col()
        .key("pem-editor-host")
        .w_full()
        .grow(1.0)
        .shrink()
        .min_h(0.0)
        .fill(tc.editor_bg)
        .child(scroll)
}

/// Colorize PEM markers, RFC 1421 headers, comments, and base64 payloads!
fn highlight_pem_spans(src: &str, tc: &ThemeColors, comment_color: Color, body_color: Color) -> Vec<Span> {
    let mut spans = Vec::new();
    let mut offset = 0usize;
    let mut inside_block = false;

    for segment in src.split_inclusive('\n') {
        let len = segment.len();
        let trimmed = segment.trim();
        let line_end = offset + segment.trim_end_matches(['\r', '\n']).len();

        if line_end > offset {
            if trimmed.starts_with("-----BEGIN ") && trimmed.ends_with("-----") {
                inside_block = true;
                let c = marker_color(trimmed, tc);
                let mut sp = Span::new(offset, line_end);
                sp.color = Some(c);
                sp.weight = Some(600.0);
                spans.push(sp);
            } else if trimmed.starts_with("-----END ") && trimmed.ends_with("-----") {
                inside_block = false;
                let c = marker_color(trimmed, tc);
                let mut sp = Span::new(offset, line_end);
                sp.color = Some(c);
                sp.weight = Some(600.0);
                spans.push(sp);
            } else if !inside_block {
                let mut sp = Span::new(offset, line_end);
                sp.color = Some(comment_color);
                spans.push(sp);
            } else if trimmed.contains(':') && !trimmed.contains('=') {
                // RFC 1421 header inside PEM block (e.g. Proc-Type, DEK-Info)
                let mut sp = Span::new(offset, line_end);
                sp.color = Some(tc.amber);
                sp.weight = Some(500.0);
                spans.push(sp);
            } else {
                let mut sp = Span::new(offset, line_end);
                sp.color = Some(body_color);
                spans.push(sp);
            }
        }
        offset += len;
    }
    spans
}

fn marker_color(line: &str, tc: &ThemeColors) -> Color {
    let up = line.to_ascii_uppercase();
    if up.contains("PRIVATE KEY") {
        tc.violet
    } else if up.contains("PUBLIC KEY") {
        tc.sky
    } else if up.contains("CERTIFICATE REQUEST") {
        tc.sky
    } else if up.contains("CRL") {
        tc.orange
    } else if up.contains("CERTIFICATE") {
        tc.cyan
    } else {
        tc.amber
    }
}

pub fn block_accent_color(blk: &DecodedBlock, tc: &ThemeColors) -> Color {
    match &blk.payload {
        BlockPayload::Certificate(c) => match c.role {
            crate::decoder::x509_cert::CertRole::RootCa => tc.emerald,
            crate::decoder::x509_cert::CertRole::IntermediateCa => tc.cyan,
            crate::decoder::x509_cert::CertRole::SelfSignedLeaf => tc.amber,
            crate::decoder::x509_cert::CertRole::Leaf => tc.cyan,
        },
        BlockPayload::Csr(_) => tc.sky,
        BlockPayload::Crl(_) => tc.orange,
        BlockPayload::Key(k) => match k.category {
            crate::decoder::keys::KeyCategory::EncryptedPrivateKey => tc.emerald,
            crate::decoder::keys::KeyCategory::PrivateKey => tc.violet,
            crate::decoder::keys::KeyCategory::PublicKey => tc.sky,
            crate::decoder::keys::KeyCategory::Parameters => tc.amber,
        },
        BlockPayload::Cms(_) => tc.indigo,
        BlockPayload::Pfx(p) => {
            if p.unlocked {
                tc.emerald
            } else {
                tc.indigo
            }
        }
        BlockPayload::SshPublicKey(_) => tc.sky,
        BlockPayload::Unknown(_) => tc.amber,
        BlockPayload::Error(_) => tc.coral,
    }
}
