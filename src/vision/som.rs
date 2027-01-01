//! Set-of-Marks (SoM) visual annotation engine.
//!
//! Draws crisp, color-coded bounding boxes and `e1`/`e2` reference badges from the live
//! accessibility tree directly onto a screenshot PNG using a built-in 5×7 bitmap font
//! (zero external font dependencies, works across macOS, Linux, and Windows).

use image::{Rgba, RgbaImage};

use crate::platform::A11yNode;

/// An annotated interactive element returned alongside a Set-of-Marks screenshot.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SomMark {
    pub ref_id: String,
    pub role: String,
    pub label: String,
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
}

const PALETTE: &[[u8; 3]] = &[
    [124, 58, 237], // purple
    [37, 99, 235],  // blue
    [5, 150, 105],  // green
    [217, 119, 6],  // amber
    [219, 39, 119], // pink
    [8, 145, 178],  // cyan
];

fn is_interactive_node(node: &A11yNode) -> bool {
    if node.bounds.w < 6 || node.bounds.h < 6 || !node.enabled {
        return false;
    }
    let r = node.role.to_lowercase();
    let interesting_role = r.contains("button")
        || r.contains("textfield")
        || r.contains("text field")
        || r.contains("textarea")
        || r.contains("checkbox")
        || r.contains("radio")
        || r.contains("link")
        || r.contains("menuitem")
        || r.contains("menu item")
        || r.contains("tab")
        || r.contains("popup")
        || r.contains("combobox")
        || r.contains("slider")
        || r.contains("switch")
        || r.contains("row")
        || r.contains("cell");
    interesting_role || !node.actions.is_empty()
}

fn collect_marks(node: &A11yNode, out: &mut Vec<SomMark>, max_marks: usize) {
    if out.len() >= max_marks {
        return;
    }
    if is_interactive_node(node) {
        out.push(SomMark {
            ref_id: node.ref_id.clone(),
            role: node.role.clone(),
            label: node.label.clone(),
            x: node.bounds.x,
            y: node.bounds.y,
            w: node.bounds.w,
            h: node.bounds.h,
        });
    }
    for c in &node.children {
        if out.len() >= max_marks {
            break;
        }
        collect_marks(c, out, max_marks);
    }
}

/// Draw Set-of-Marks boxes & labels onto `img` using logical-to-image coordinate scaling.
pub fn annotate_image(
    img: &mut RgbaImage,
    tree: &A11yNode,
    logical_w: u32,
    logical_h: u32,
    max_marks: usize,
) -> Vec<SomMark> {
    let mut marks = Vec::new();
    collect_marks(tree, &mut marks, max_marks);

    let sx = if logical_w > 0 {
        img.width() as f64 / logical_w as f64
    } else {
        1.0
    };
    let sy = if logical_h > 0 {
        img.height() as f64 / logical_h as f64
    } else {
        1.0
    };

    for (idx, m) in marks.iter().enumerate() {
        let rgb = PALETTE[idx % PALETTE.len()];
        let border = Rgba([rgb[0], rgb[1], rgb[2], 235]);
        let badge_bg = Rgba([rgb[0], rgb[1], rgb[2], 245]);
        let white = Rgba([255, 255, 255, 255]);

        let x0 = ((m.x as f64) * sx).round() as i32;
        let y0 = ((m.y as f64) * sy).round() as i32;
        let w = ((m.w as f64) * sx).round().max(4.0) as i32;
        let h = ((m.h as f64) * sy).round().max(4.0) as i32;

        draw_rect_outline(img, x0, y0, w, h, 2, border);

        // Draw compact label pill at top-left of box
        let label = &m.ref_id;
        let scale = if img.width() >= 1600 { 2 } else { 1 };
        let pad = 3 * scale;
        let text_w = (label.len() as i32) * 6 * scale;
        let pill_w = text_w + pad * 2;
        let pill_h = 7 * scale + pad * 2;
        let py = (y0 - pill_h).max(0);
        let px = x0.max(0);

        fill_rect(img, px, py, pill_w, pill_h, badge_bg);
        draw_text(img, px + pad, py + pad, label, scale, white);
    }

    marks
}

/// Compute normalized pixel difference percentage (0.0..=100.0) between two PNG/JPEG frames
/// downsampled to a fast 160×90 luminance grid.
pub fn frame_diff_percent(frame_a: &[u8], frame_b: &[u8]) -> Option<f64> {
    let a = image::load_from_memory(frame_a).ok()?;
    let b = image::load_from_memory(frame_b).ok()?;
    let ga = a.resize_exact(160, 90, image::imageops::FilterType::Nearest).to_luma8();
    let gb = b.resize_exact(160, 90, image::imageops::FilterType::Nearest).to_luma8();

    let total = (ga.width() * ga.height()) as f64;
    if total == 0.0 {
        return Some(0.0);
    }
    let mut changed = 0u64;
    for (pa, pb) in ga.pixels().zip(gb.pixels()) {
        if pa.0[0].abs_diff(pb.0[0]) > 10 {
            changed += 1;
        }
    }
    Some(((changed as f64 / total) * 10000.0).round() / 100.0)
}

fn set_px(img: &mut RgbaImage, x: i32, y: i32, color: Rgba<u8>) {
    if x >= 0 && y >= 0 && (x as u32) < img.width() && (y as u32) < img.height() {
        img.put_pixel(x as u32, y as u32, color);
    }
}

fn fill_rect(img: &mut RgbaImage, x: i32, y: i32, w: i32, h: i32, color: Rgba<u8>) {
    for dy in 0..h {
        for dx in 0..w {
            set_px(img, x + dx, y + dy, color);
        }
    }
}

fn draw_rect_outline(img: &mut RgbaImage, x: i32, y: i32, w: i32, h: i32, t: i32, color: Rgba<u8>) {
    fill_rect(img, x, y, w, t, color);
    fill_rect(img, x, y + h - t, w, t, color);
    fill_rect(img, x, y, t, h, color);
    fill_rect(img, x + w - t, y, t, h, color);
}

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_lowercase() {
        '0' => [0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110],
        '1' => [0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
        '2' => [0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111],
        '3' => [0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110],
        '4' => [0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010],
        '5' => [0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110],
        '6' => [0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110],
        '7' => [0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000],
        '8' => [0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110],
        '9' => [0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110],
        'e' => [0b00000, 0b00000, 0b01110, 0b10001, 0b11111, 0b10000, 0b01110],
        _ => [0b00000, 0b00000, 0b00000, 0b01110, 0b00000, 0b00000, 0b00000],
    }
}

fn draw_text(img: &mut RgbaImage, x: i32, y: i32, text: &str, scale: i32, color: Rgba<u8>) {
    for (ci, ch) in text.chars().enumerate() {
        let g = glyph_5x7(ch);
        let ox = x + (ci as i32) * 6 * scale;
        for (row, bits) in g.iter().enumerate() {
            for col in 0..5 {
                if (bits >> (4 - col)) & 1 == 1 {
                    fill_rect(img, ox + col * scale, y + (row as i32) * scale, scale, scale, color);
                }
            }
        }
    }
}
