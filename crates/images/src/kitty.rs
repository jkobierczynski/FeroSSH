//! The kitty graphics protocol: `ESC _ G <keys> ; <payload> ESC \`.
//!
//! Only direct transmission (`t=d`, the data in the escape sequence) is
//! taken. Files, temporary files and shared memory (`t=f`, `t=t`,
//! `t=s`) would have FeroSSH read a path on this PC that the host
//! chose, so they are refused with an error, which makes programs such
//! as `kitten icat` fall back to sending the data.

use crate::{Error, Limits, Picture};

/// One graphics command's keys.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Command {
    /// `a`: `t` transmit, `T` transmit and show, `p` show, `d` delete,
    /// `q` query.
    pub action: u8,
    /// `f`: 24 RGB, 32 RGBA, 100 PNG.
    pub format: u32,
    /// `t`: only `d` (direct) is taken.
    pub medium: u8,
    /// `o=z`: zlib-compressed.
    pub compressed: bool,
    /// `s`, `v`: pixel size for raw data.
    pub width: u32,
    pub height: u32,
    /// `i`, `I`, `p`.
    pub id: u32,
    pub number: u32,
    pub placement: u32,
    /// `m=1`: more chunks follow.
    pub more: bool,
    /// `q`: 1 hides OK replies, 2 all replies.
    pub quiet: u8,
    /// `c`, `r`: cells to show the picture in.
    pub cols: u32,
    pub rows: u32,
    /// `x`, `y`, `w`, `h`: the part of the picture shown.
    pub src_x: u32,
    pub src_y: u32,
    pub src_w: u32,
    pub src_h: u32,
    /// `C=1`: leave the cursor where it is.
    pub cursor_stays: bool,
    /// `d`: what to delete.
    pub delete: u8,
    /// `U=1`: a virtual placement, shown where the host prints Unicode
    /// placeholders ([`PLACEHOLDER`]) rather than at the cursor.
    pub virtual_placement: bool,
}

impl Command {
    /// Parses the keys before the `;` (the leading `G` already taken).
    /// Unknown keys are skipped.
    pub fn parse(keys: &[u8]) -> Command {
        let mut c = Command {
            action: b't',
            format: 32,
            medium: b'd',
            delete: b'a',
            ..Command::default()
        };
        for pair in keys.split(|&b| b == b',') {
            let Some((&k, rest)) = pair.split_first() else {
                continue;
            };
            let Some(v) = rest.strip_prefix(b"=") else {
                continue;
            };
            let num = || -> u32 {
                std::str::from_utf8(v)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0)
            };
            let ch = v.first().copied().unwrap_or(0);
            match k {
                b'a' => c.action = ch,
                b'f' => c.format = num(),
                b't' => c.medium = ch,
                b'o' => c.compressed = ch == b'z',
                b's' => c.width = num(),
                b'v' => c.height = num(),
                b'i' => c.id = num(),
                b'I' => c.number = num(),
                b'p' => c.placement = num(),
                b'm' => c.more = ch == b'1',
                b'q' => c.quiet = num().min(2) as u8,
                b'c' => c.cols = num(),
                b'r' => c.rows = num(),
                b'x' => c.src_x = num(),
                b'y' => c.src_y = num(),
                b'w' => c.src_w = num(),
                b'h' => c.src_h = num(),
                b'C' => c.cursor_stays = ch == b'1',
                b'd' => c.delete = ch,
                b'U' => c.virtual_placement = ch == b'1',
                _ => {}
            }
        }
        c
    }

    /// The reply to send for `result`, if any: kitty answers only
    /// commands that carry an id or number, and `q` silences it.
    pub fn reply(&self, result: Result<(), Error>) -> Option<Vec<u8>> {
        if (self.id == 0 && self.number == 0)
            || self.quiet >= 2
            || (self.quiet == 1 && result.is_ok())
        {
            return None;
        }
        let mut out = String::from("\x1b_G");
        if self.id != 0 {
            out.push_str(&format!("i={}", self.id));
        }
        if self.number != 0 {
            if self.id != 0 {
                out.push(',');
            }
            out.push_str(&format!("I={}", self.number));
        }
        if self.placement != 0 {
            out.push_str(&format!(",p={}", self.placement));
        }
        out.push(';');
        out.push_str(match result {
            Ok(()) => "OK",
            Err(Error::Invalid) => "EINVAL:malformed picture",
            Err(Error::TooLarge) => "EFBIG:picture too large",
            Err(Error::Unsupported) => "EINVAL:not supported",
            Err(Error::NotFound) => "ENOENT:no such image",
        });
        out.push_str("\x1b\\");
        Some(out.into_bytes())
    }

    /// Decodes the whole payload (base64, chunks joined).
    pub fn decode(&self, payload: &[u8], limits: &Limits) -> Result<Picture, Error> {
        if self.medium != b'd' {
            return Err(Error::Unsupported);
        }
        if payload.len() > limits.max_encoded {
            return Err(Error::TooLarge);
        }
        let data = crate::base64::decode(payload, limits.max_encoded)?;
        let raw_max = limits.max_pixels.saturating_mul(4);
        let data = if self.compressed {
            crate::inflate(&data, raw_max.max(limits.max_encoded))?
        } else {
            data
        };
        match self.format {
            100 => crate::png::decode(&data, limits),
            24 => crate::from_raw(&data, self.width, self.height, false, limits),
            32 => crate::from_raw(&data, self.width, self.height, true, limits),
            _ => Err(Error::Unsupported),
        }
    }
}

/// The character a host prints where a virtual placement (`U=1`) is to
/// show: kitty's Unicode placeholder. Its foreground colour carries the
/// image id; combining marks from [`DIACRITICS`] carry the row, the
/// column and the id's top byte.
pub const PLACEHOLDER: char = '\u{10EEEE}';

/// The combining marks that number rows and columns in Unicode
/// placeholders, in order: kitty's `rowcolumn-diacritics.txt`.
pub const DIACRITICS: [u32; 297] = [
    0x0305, 0x030D, 0x030E, 0x0310, 0x0312, 0x033D, 0x033E, 0x033F, 0x0346, 0x034A, 0x034B, 0x034C,
    0x0350, 0x0351, 0x0352, 0x0357, 0x035B, 0x0363, 0x0364, 0x0365, 0x0366, 0x0367, 0x0368, 0x0369,
    0x036A, 0x036B, 0x036C, 0x036D, 0x036E, 0x036F, 0x0483, 0x0484, 0x0485, 0x0486, 0x0487, 0x0592,
    0x0593, 0x0594, 0x0595, 0x0597, 0x0598, 0x0599, 0x059C, 0x059D, 0x059E, 0x059F, 0x05A0, 0x05A1,
    0x05A8, 0x05A9, 0x05AB, 0x05AC, 0x05AF, 0x05C4, 0x0610, 0x0611, 0x0612, 0x0613, 0x0614, 0x0615,
    0x0616, 0x0617, 0x0657, 0x0658, 0x0659, 0x065A, 0x065B, 0x065D, 0x065E, 0x06D6, 0x06D7, 0x06D8,
    0x06D9, 0x06DA, 0x06DB, 0x06DC, 0x06DF, 0x06E0, 0x06E1, 0x06E2, 0x06E4, 0x06E7, 0x06E8, 0x06EB,
    0x06EC, 0x0730, 0x0732, 0x0733, 0x0735, 0x0736, 0x073A, 0x073D, 0x073F, 0x0740, 0x0741, 0x0743,
    0x0745, 0x0747, 0x0749, 0x074A, 0x07EB, 0x07EC, 0x07ED, 0x07EE, 0x07EF, 0x07F0, 0x07F1, 0x07F3,
    0x0816, 0x0817, 0x0818, 0x0819, 0x081B, 0x081C, 0x081D, 0x081E, 0x081F, 0x0820, 0x0821, 0x0822,
    0x0823, 0x0825, 0x0826, 0x0827, 0x0829, 0x082A, 0x082B, 0x082C, 0x082D, 0x0951, 0x0953, 0x0954,
    0x0F82, 0x0F83, 0x0F86, 0x0F87, 0x135D, 0x135E, 0x135F, 0x17DD, 0x193A, 0x1A17, 0x1A75, 0x1A76,
    0x1A77, 0x1A78, 0x1A79, 0x1A7A, 0x1A7B, 0x1A7C, 0x1B6B, 0x1B6D, 0x1B6E, 0x1B6F, 0x1B70, 0x1B71,
    0x1B72, 0x1B73, 0x1CD0, 0x1CD1, 0x1CD2, 0x1CDA, 0x1CDB, 0x1CE0, 0x1DC0, 0x1DC1, 0x1DC3, 0x1DC4,
    0x1DC5, 0x1DC6, 0x1DC7, 0x1DC8, 0x1DC9, 0x1DCB, 0x1DCC, 0x1DD1, 0x1DD2, 0x1DD3, 0x1DD4, 0x1DD5,
    0x1DD6, 0x1DD7, 0x1DD8, 0x1DD9, 0x1DDA, 0x1DDB, 0x1DDC, 0x1DDD, 0x1DDE, 0x1DDF, 0x1DE0, 0x1DE1,
    0x1DE2, 0x1DE3, 0x1DE4, 0x1DE5, 0x1DE6, 0x1DFE, 0x20D0, 0x20D1, 0x20D4, 0x20D5, 0x20D6, 0x20D7,
    0x20DB, 0x20DC, 0x20E1, 0x20E7, 0x20E9, 0x20F0, 0x2CEF, 0x2CF0, 0x2CF1, 0x2DE0, 0x2DE1, 0x2DE2,
    0x2DE3, 0x2DE4, 0x2DE5, 0x2DE6, 0x2DE7, 0x2DE8, 0x2DE9, 0x2DEA, 0x2DEB, 0x2DEC, 0x2DED, 0x2DEE,
    0x2DEF, 0x2DF0, 0x2DF1, 0x2DF2, 0x2DF3, 0x2DF4, 0x2DF5, 0x2DF6, 0x2DF7, 0x2DF8, 0x2DF9, 0x2DFA,
    0x2DFB, 0x2DFC, 0x2DFD, 0x2DFE, 0x2DFF, 0xA66F, 0xA67C, 0xA67D, 0xA6F0, 0xA6F1, 0xA8E0, 0xA8E1,
    0xA8E2, 0xA8E3, 0xA8E4, 0xA8E5, 0xA8E6, 0xA8E7, 0xA8E8, 0xA8E9, 0xA8EA, 0xA8EB, 0xA8EC, 0xA8ED,
    0xA8EE, 0xA8EF, 0xA8F0, 0xA8F1, 0xAAB0, 0xAAB2, 0xAAB3, 0xAAB7, 0xAAB8, 0xAABE, 0xAABF, 0xAAC1,
    0xFE20, 0xFE21, 0xFE22, 0xFE23, 0xFE24, 0xFE25, 0xFE26, 0x10A0F, 0x10A38, 0x1D185, 0x1D186,
    0x1D187, 0x1D188, 0x1D189, 0x1D1AA, 0x1D1AB, 0x1D1AC, 0x1D1AD, 0x1D242, 0x1D243, 0x1D244,
];

/// The number a placeholder's combining mark stands for.
pub fn diacritic_index(c: char) -> Option<u32> {
    DIACRITICS
        .binary_search(&u32::from(c))
        .ok()
        .map(|i| i as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_diacritics_number_rows_and_columns() {
        assert_eq!(diacritic_index('\u{305}'), Some(0));
        assert_eq!(diacritic_index('\u{30D}'), Some(1));
        assert_eq!(diacritic_index('\u{1D244}'), Some(296));
        assert_eq!(diacritic_index('\u{301}'), None);
        assert!(Command::parse(b"a=T,U=1,i=5").virtual_placement);
    }

    #[test]
    fn parses_keys() {
        let c = Command::parse(b"a=T,f=24,s=2,v=1,i=7,q=1,m=1,C=1,zz=3,bad");
        assert_eq!(
            (c.action, c.format, c.width, c.height, c.id),
            (b'T', 24, 2, 1, 7)
        );
        assert!(c.more && c.cursor_stays);
        assert_eq!(c.quiet, 1);
        let d = Command::parse(b"");
        assert_eq!((d.action, d.format, d.medium), (b't', 32, b'd'));
    }

    #[test]
    fn decodes_raw_and_refuses_files() {
        let c = Command::parse(b"f=24,s=1,v=1");
        let p = c.decode(b"/wAA", &Limits::DEFAULT).map(|p| p.pixels);
        assert_eq!(p, Ok(vec![0xFFFF_0000]));
        // A path on this PC, base64: refused.
        let f = Command::parse(b"t=f,f=100");
        assert_eq!(
            f.decode(b"L2V0Yy9wYXNzd2Q=", &Limits::DEFAULT),
            Err(Error::Unsupported)
        );
    }

    #[test]
    fn compressed() {
        let z = miniz_oxide::deflate::compress_to_vec_zlib(&[0, 255, 0, 255], 6);
        let b64 = crate::base64::encode(&z);
        let c = Command::parse(b"f=32,s=1,v=1,o=z");
        assert_eq!(
            c.decode(b64.as_bytes(), &Limits::DEFAULT).map(|p| p.pixels),
            Ok(vec![0xFF00_FF00])
        );
    }

    #[test]
    fn replies() {
        let c = Command::parse(b"i=31,a=q");
        assert_eq!(c.reply(Ok(())), Some(b"\x1b_Gi=31;OK\x1b\\".to_vec()));
        assert_eq!(
            c.reply(Err(Error::Unsupported)),
            Some(b"\x1b_Gi=31;EINVAL:not supported\x1b\\".to_vec())
        );
        assert_eq!(Command::parse(b"a=T").reply(Ok(())), None);
        assert_eq!(Command::parse(b"i=1,q=1").reply(Ok(())), None);
        assert_eq!(Command::parse(b"i=1,q=2").reply(Err(Error::Invalid)), None);
    }
}
