//! Ctrl+click on a picture the host printed opens it full size: FeroSSH
//! writes the pixels it decoded as a fresh PNG and hands that file to the
//! Windows picture viewer. The host's own bytes never leave FeroSSH; the
//! viewer reads only a PNG FeroSSH wrote.

use std::path::PathBuf;
use std::time::Duration;

/// How long the folders of opened pictures are kept.
const KEEP: Duration = Duration::from_secs(24 * 3600);

/// A PNG of `pixels` (premultiplied `0xAARRGGBB`, `width` x `height`,
/// rows top first), with alpha only when a pixel is not opaque.
pub fn png(width: u32, height: u32, pixels: &[u32]) -> Option<Vec<u8>> {
    let n = (width as usize).checked_mul(height as usize)?;
    let pixels = pixels.get(..n)?;
    if n == 0 {
        return None;
    }
    let mut alpha = false;
    let mut rgba = Vec::with_capacity(n * 4);
    for &p in pixels {
        let [a, r, g, b] = p.to_be_bytes();
        alpha |= a != 255;
        let straight = |c: u8| match a {
            0 => 0,
            255 => c,
            _ => ((u16::from(c) * 255 + u16::from(a) / 2) / u16::from(a)).min(255) as u8,
        };
        rgba.extend_from_slice(&[straight(r), straight(g), straight(b), a]);
    }
    Some(crate::paste_upload::encode_png(width, height, &rgba, alpha))
}

/// Writes `picture` as a PNG in a fresh folder under the temporary
/// folder (folders older than a day are removed) and returns its path.
pub fn write(picture: &ferossh_render::Picture) -> std::io::Result<PathBuf> {
    let bytes = png(picture.width, picture.height, &picture.pixels)
        .ok_or_else(|| std::io::Error::other("empty picture"))?;
    let dir =
        crate::edit_local::fresh_folder(&std::env::temp_dir().join("FeroSSH-pictures"), KEEP)?;
    let path = dir.join(format!("picture-{}x{}.png", picture.width, picture.height));
    std::fs::write(&path, bytes)?;
    Ok(path)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// The colour type and unfiltered rows of a PNG.
    fn decoded(png: &[u8]) -> (u8, Vec<u8>) {
        let mut at = 8;
        let (mut kind, mut idat) = (0, Vec::new());
        while at + 8 <= png.len() {
            let len = u32::from_be_bytes(png[at..at + 4].try_into().unwrap()) as usize;
            let body = &png[at + 8..at + 8 + len];
            match &png[at + 4..at + 8] {
                b"IHDR" => kind = body[9],
                b"IDAT" => idat.extend_from_slice(body),
                _ => {}
            }
            at += 12 + len;
        }
        (
            kind,
            miniz_oxide::inflate::decompress_to_vec_zlib(&idat).unwrap(),
        )
    }

    #[test]
    fn opaque_pictures_are_rgb() {
        let png = png(2, 1, &[0xFFFF_0000, 0xFF00_80FF]).unwrap();
        assert_eq!(decoded(&png), (2, vec![0, 255, 0, 0, 0, 128, 255]));
    }

    #[test]
    fn see_through_pictures_keep_straight_alpha() {
        // Half-transparent white, premultiplied, and fully transparent.
        let png = png(2, 1, &[0x8080_8080, 0]).unwrap();
        assert_eq!(decoded(&png), (6, vec![0, 255, 255, 255, 128, 0, 0, 0, 0]));
    }

    #[test]
    fn short_or_empty_pixels_are_refused() {
        assert!(png(2, 2, &[0; 3]).is_none());
        assert!(png(0, 5, &[]).is_none());
    }
}
