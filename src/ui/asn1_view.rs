//! Interactive ASN.1 DER TLV Tree Inspector tab.
//!
//! Displays every ASN.1 node with color-coded tag pills, byte offsets, header+content lengths,
//! inline OID friendly names, encapsulated OCTET/BIT STRING expansion, and a bottom detail bar
//! for the currently selected node!

use rune::{Color, Cursor, El, ScrollSpec, col, el, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, Callout, ControlSize, Kit, ScrollBar};

use crate::decoder::DecodedBlock;
use crate::decoder::asn1::Asn1Node;
use crate::state::AppState;
use crate::ui::{ThemeColors, icons, sized};

pub fn asn1_view(s: &AppState, blk: &DecodedBlock, k: &Kit, tc: &ThemeColors) -> El {
    let is_secret = blk.is_unencrypted_private_key();
    if is_secret && !s.reveal_secrets {
        return col()
            .key("asn1-view-masked")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .padding(18.0)
            .gap(12.0)
            .child(
                Callout::warning()
                    .title("Private Key ASN.1 Material Masked")
                    .description("ASN.1 scalar values and raw key bytes are hidden while Reveal Secrets is off to prevent accidental exposure.")
                    .action(
                        Button::new("Reveal Secrets")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Small)
                            .icon(&icons::EYE)
                            .on_press(|st: &mut AppState| st.reveal_secrets = true)
                            .build(k)
                            .key("asn1-reveal-secrets"),
                    )
                    .build(k),
            );
    }

    let total_nodes = count_nodes(&blk.asn1_tree);

    let toolbar = row()
        .key("asn1-toolbar")
        .w_full()
        .h(36.0)
        .px(16.0)
        .gap(8.0)
        .center_y()
        .fill(tc.toolbar_sub_bg)
        .child(icon(&icons::TREE_NODE, 14.0).color(tc.cyan))
        .child(
            text(format!("ASN.1 DER TREE · {total_nodes} nodes · {} bytes", blk.byte_len))
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(spacer())
        .child(
            Button::new("Expand All")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press(|s: &mut AppState| s.expand_all_asn1())
                .build(k)
                .key("asn1-expand-all"),
        )
        .child(
            Button::new("Collapse")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .on_press(|s: &mut AppState| s.collapse_asn1())
                .build(k)
                .key("asn1-collapse"),
        );

    let mut rows = col().w_full().px(10.0).py(8.0).gap(2.0);
    if blk.asn1_tree.is_empty() {
        rows = rows.child(
            row()
                .w_full()
                .padding(14.0)
                .child(
                    text("No ASN.1 DER structure found in this block (e.g. non-ASN.1 binary format or Base64 error).")
                        .font(k.ty.small)
                        .color(k.c.text_muted)
                        .wrap(),
                ),
        );
    } else {
        let mut rendered = 0usize;
        for node in &blk.asn1_tree {
            render_node(s, node, 0, k, tc, &mut rows, &mut rendered);
        }
    }

    let tree_scroll = col()
        .key("asn1-tree-scroll")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .child(rows)
        .scroll_bar(k);

    let selected_node = s
        .selected_asn1
        .as_deref()
        .and_then(|id| find_node(&blk.asn1_tree, id))
        .or_else(|| blk.asn1_tree.first());

    let detail_bar = build_selected_node_detail(selected_node, is_secret, k, tc);

    col()
        .key("asn1-view")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .child(toolbar)
        .child(el().w_full().h(1.0).fill(k.c.border_muted))
        .child(tree_scroll)
        .child(el().w_full().h(1.0).fill(k.c.border_base))
        .child(detail_bar)
}

fn render_node(
    s: &AppState,
    node: &Asn1Node,
    depth: usize,
    k: &Kit,
    tc: &ThemeColors,
    out: &mut El,
    rendered: &mut usize,
) {
    if *rendered >= 500 {
        return;
    }
    *rendered += 1;

    let has_children = !node.children.is_empty();
    let expanded = has_children && s.expanded_asn1.contains(&node.id);
    let selected = s.selected_asn1.as_deref() == Some(node.id.as_str());
    let indent = (depth as f32) * 16.0;
    let tag_color = tag_accent(node, tc, k);

    let id_toggle = node.id.clone();
    let id_select = node.id.clone();

    let chevron = if has_children {
        row()
            .key(format!("asn1-tog-{}", node.id))
            .size(18.0, 18.0)
            .center()
            .radius(4.0)
            .cursor(Cursor::Pointer)
            .hover(k.c.layer_03)
            .child(
                icon(if expanded { &icons::CHEVRON_DOWN } else { &icons::CHEVRON_RIGHT }, 12.0)
                    .color(k.c.text_muted),
            )
            .on_press(move |s: &mut AppState| s.toggle_asn1(&id_toggle))
    } else {
        el().size(18.0, 18.0)
    };

    let tag_pill = row()
        .px(5.0)
        .py(1.0)
        .radius(4.0)
        .fill(tag_color.alpha(if k.dark { 0.16 } else { 0.11 }))
        .child(text(&node.tag_name).font(sized(k.ty.mono, 11.0)).color(tag_color));

    let mut line = row()
        .key(format!("asn1-row-{}", node.id))
        .w_full()
        .min_h(26.0)
        .pl(6.0 + indent)
        .pr(8.0)
        .py(2.0)
        .gap(6.0)
        .center_y()
        .radius(5.0)
        .cursor(Cursor::Pointer)
        .fill(if selected { tc.cyan.alpha(if k.dark { 0.14 } else { 0.10 }) } else { Color::TRANSPARENT })
        .hover(if selected { tc.cyan.alpha(if k.dark { 0.16 } else { 0.12 }) } else { k.c.layer_01 })
        .child(chevron)
        .child(tag_pill);

    if let Some(val) = &node.value_preview {
        line = line.child(
            text(val)
                .font(sized(k.ty.mono, 11.5))
                .color(k.c.text_base)
                .truncate(),
        );
    }

    if let Some(ann) = &node.annotation {
        let ann_color = if node.tag_name == "OBJECT IDENTIFIER" {
            tc.emerald
        } else {
            k.c.text_muted
        };
        line = line.child(
            text(ann)
                .font(k.ty.small)
                .color(ann_color)
                .truncate(),
        );
    }

    line = line
        .child(spacer())
        .child(
            text(format!("@{} ({}+{} B)", node.offset, node.header_len, node.content_len))
                .font(sized(k.ty.mono, 10.5))
                .color(k.c.text_faint),
        )
        .on_press(move |s: &mut AppState| {
            s.selected_asn1 = Some(id_select.clone());
        });

    *out = std::mem::replace(out, col()).child(line);

    if expanded {
        for child in &node.children {
            render_node(s, child, depth + 1, k, tc, out, rendered);
        }
    }
}

fn build_selected_node_detail(node: Option<&Asn1Node>, is_secret: bool, k: &Kit, tc: &ThemeColors) -> El {
    let Some(n) = node else {
        return row()
            .w_full()
            .h(68.0)
            .px(16.0)
            .center_y()
            .fill(tc.strip_bg)
            .child(text("Click any ASN.1 node above to inspect its tag, byte offset, and raw hex.").font(k.ty.small).color(k.c.text_muted));
    };

    let hex_copy = n.content_hex.clone();
    let val_str = match (&n.value_preview, &n.annotation) {
        (Some(v), Some(a)) => format!("{v}  —  {a}"),
        (Some(v), None) => v.clone(),
        (None, Some(a)) => a.clone(),
        (None, None) => format!("{} ({} bytes)", n.tag_name, n.content_len),
    };

    col()
        .key("asn1-detail-bar")
        .w_full()
        .px(16.0)
        .py(10.0)
        .gap(5.0)
        .fill(tc.strip_bg)
        .child(
            row()
                .w_full()
                .center_y()
                .gap(8.0)
                .child(text(&n.tag_name).font(k.ty.ui_medium).color(tc.cyan))
                .child(
                    text(format!(
                        "Class: {} · Tag #{} · Offset: {} · Header: {} B · Content: {} B{}",
                        n.tag_class,
                        n.tag_number,
                        n.offset,
                        n.header_len,
                        n.content_len,
                        if n.encapsulated { " · Encapsulated DER" } else { "" }
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
                )
                .child(spacer())
                .child(
                    Button::new(if is_secret { "Copy Hex (30s)" } else { "Copy Hex" })
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Mini)
                        .icon(&icons::COPY)
                        .on_press(move |s: &mut AppState, tx: &mut rune::Tx| {
                            if is_secret {
                                s.copy_secret_text(tx, "private key ASN.1 hex", hex_copy.clone());
                            } else {
                                s.copy_text(tx, "ASN.1 node hex", hex_copy.clone());
                            }
                        })
                        .build(k),
                ),
        )
        .child(
            text(val_str)
                .font(sized(k.ty.mono, 11.5))
                .color(k.c.text_base)
                .selectable(true)
                .wrap(),
        )
        .child(
            text(format!("Hex: {}", n.content_hex))
                .font(sized(k.ty.mono, 11.0))
                .color(k.c.text_faint)
                .selectable(true)
                .truncate(),
        )
}

fn tag_accent(node: &Asn1Node, tc: &ThemeColors, k: &Kit) -> Color {
    if node.tag_class == "CONTEXT" {
        return tc.orange;
    }
    match node.tag_name.as_str() {
        "SEQUENCE" | "SET" => tc.cyan,
        "OBJECT IDENTIFIER" => tc.emerald,
        "INTEGER" | "ENUMERATED" => tc.violet,
        "BIT STRING" | "OCTET STRING" => tc.sky,
        "UTF8String" | "PrintableString" | "IA5String" | "BMPString" => tc.amber,
        "UTCTime" | "GeneralizedTime" => tc.indigo,
        _ => k.c.text_muted,
    }
}

fn count_nodes(nodes: &[Asn1Node]) -> usize {
    nodes.iter().map(|n| 1 + count_nodes(&n.children)).sum()
}

fn find_node<'a>(nodes: &'a [Asn1Node], id: &str) -> Option<&'a Asn1Node> {
    for n in nodes {
        if n.id == id {
            return Some(n);
        }
        if let Some(found) = find_node(&n.children, id) {
            return Some(found);
        }
    }
    None
}
