//! Canonical 16-byte-per-row Monospace Hex + ASCII Dump viewer for the selected block's DER bytes.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rune::{El, ScrollSpec, col, el, icon, row, spacer, text};
use rune_kit::{Button, ButtonVariant, ControlSize, Kit, ScrollBar};

use crate::decoder::DecodedBlock;
use crate::decoder::asn1::{format_hex_dump, format_hex_plain};
use crate::state::AppState;
use crate::ui::{ThemeColors, icons, sized};

pub fn hex_view(blk: &DecodedBlock, k: &Kit, tc: &ThemeColors) -> El {
    let total_bytes = blk.der.len();
    let max_lines = 512usize;
    let lines = format_hex_dump(&blk.der, max_lines);
    let truncated = total_bytes > max_lines * 16;

    let der_for_hex = blk.der.clone();
    let der_for_b64 = blk.der.clone();

    let toolbar = row()
        .key("hex-toolbar")
        .w_full()
        .h(36.0)
        .px(16.0)
        .gap(8.0)
        .center_y()
        .fill(tc.toolbar_sub_bg)
        .child(icon(&icons::BINARY_HEX, 14.0).color(tc.cyan))
        .child(
            text(format!(
                "RAW DER BYTES · {total_bytes} bytes · {} lines",
                total_bytes.div_ceil(16)
            ))
            .font(k.ty.small_medium)
            .color(k.c.text_muted),
        )
        .child(spacer())
        .child(
            Button::new("Copy Hex")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .icon(&icons::COPY)
                .on_press(move |s: &mut AppState, tx: &mut rune::Tx| {
                    let h = format_hex_plain(&der_for_hex, der_for_hex.len());
                    s.copy_text(tx, "raw DER hex", h);
                })
                .build(k),
        )
        .child(
            Button::new("Copy Base64")
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Mini)
                .icon(&icons::COPY)
                .on_press(move |s: &mut AppState, tx: &mut rune::Tx| {
                    let b64 = STANDARD.encode(&der_for_b64);
                    s.copy_text(tx, "Base64 DER", b64);
                })
                .build(k),
        );

    let mut dump = col().w_full().px(16.0).py(12.0).gap(2.0);
    // Column header (aligned to exact same 11.5pt monospace grid as data rows)
    dump = dump.child(
        row()
            .w_full()
            .pb(6.0)
            .gap(16.0)
            .child(text("OFFSET  ").font(sized(k.ty.mono, 11.5)).color(k.c.text_faint).w(66.0))
            .child(
                text("00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f ")
                    .font(sized(k.ty.mono, 11.5))
                    .color(k.c.text_faint)
                    .w(372.0),
            )
            .child(text("ASCII").font(sized(k.ty.mono, 11.5)).color(k.c.text_faint)),
    );

    if lines.is_empty() {
        dump = dump.child(
            text("No decoded binary bytes available for this block.")
                .font(k.ty.small)
                .color(k.c.text_muted),
        );
    } else {
        for (i, line) in lines.iter().enumerate() {
            dump = dump.child(
                row()
                    .key(format!("hex-line-{i}"))
                    .w_full()
                    .gap(16.0)
                    .child(
                        text(&line.offset)
                            .font(sized(k.ty.mono, 11.5))
                            .color(tc.cyan.alpha(0.8))
                            .w(66.0),
                    )
                    .child(
                        text(&line.hex)
                            .font(sized(k.ty.mono, 11.5))
                            .color(k.c.text_base)
                            .selectable(true)
                            .w(372.0),
                    )
                    .child(
                        text(&line.ascii)
                            .font(sized(k.ty.mono, 11.5))
                            .color(tc.emerald.alpha(0.85))
                            .selectable(true),
                    ),
            );
        }
        if truncated {
            dump = dump.child(
                row().pt(8.0).child(
                    text(format!(
                        "Showing first {} of {total_bytes} bytes — use Copy Hex or Save .der for full payload.",
                        max_lines * 16
                    ))
                    .font(k.ty.small)
                    .color(k.c.text_muted),
                ),
            );
        }
    }

    col()
        .key("hex-view")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .child(toolbar)
        .child(el().w_full().h(1.0).fill(k.c.border_muted))
        .child(
            col()
                .key("hex-scroll")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .fill(tc.editor_bg)
                .child(dump)
                .scroll_bar(k),
        )
}
