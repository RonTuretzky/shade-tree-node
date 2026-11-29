//! A QR code as a small SVG, drawn on the board so the page needs no QR library.

use qrcodegen::{QrCode, QrCodeEcc};

/// Modules of white border around the code (the QR standard asks for 4).
const BORDER: i32 = 4;

/// `text` as an SVG QR code, one path of horizontal runs. `None` if the text is too long
/// for a QR code (it never is for an address).
pub fn svg(text: &str) -> Option<String> {
    let code = QrCode::encode_text(text, QrCodeEcc::Medium).ok()?;
    let size = code.size();
    let full = size + 2 * BORDER;
    let mut out = String::with_capacity(4096);
    out.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {full} {full}\" shape-rendering=\"crispEdges\"><rect width=\"{full}\" height=\"{full}\" fill=\"#fff\"/><path fill=\"#000\" d=\""
    ));
    for y in 0..size {
        let mut x = 0;
        while x < size {
            if !code.get_module(x, y) {
                x += 1;
                continue;
            }
            let start = x;
            while x < size && code.get_module(x, y) {
                x += 1;
            }
            out.push_str(&format!(
                "M{} {}h{}v1h-{}z",
                start + BORDER,
                y + BORDER,
                x - start,
                x - start
            ));
        }
    }
    out.push_str("\"/></svg>");
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_fits_in_a_few_kilobytes() {
        let uri = "ethereum:0x7e5f4552091a69125d5dfcb7b8c2659029395bdf@11155111";
        let svg = svg(uri).unwrap();
        assert!(svg.starts_with("<svg") && svg.ends_with("</svg>"));
        assert!(svg.len() < 6000, "{} bytes", svg.len());
        // Same input, same picture: the page can cache nothing and still not flicker.
        assert_eq!(svg, super::svg(uri).unwrap());
    }
}
