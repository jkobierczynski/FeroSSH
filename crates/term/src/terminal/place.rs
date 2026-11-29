//! Showing the pictures [`crate::images::Scanner`] takes out of the
//! output: decoding them within limits and marking the cells they cover.

use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line};
use alacritty_terminal::term::cell::{Cell as TermCell, Hyperlink};
use alacritty_terminal::vte::ansi::Color;
use alacritty_terminal::vte::ansi::Handler;
use ferossh_images::kitty::{self, Command};
use ferossh_images::{Error, Limits, iterm};

use super::{MAX_COLS, MAX_ROWS, Terminal, WATCH_BUMP};
use crate::images::{MARKER_ID, Marker, Piece, Scanner, Sequence, Store, Virtual};

/// Replies to kitty graphics commands kept between two `take_actions`.
const MAX_REPLIES: usize = 64;

/// A pane's inline images, while they are on.
#[derive(Debug, Default)]
pub(super) struct Images {
    scanner: Scanner,
    pub store: Store,
    /// Kitty answers, each with how many emulator events were queued
    /// before it, so `take_actions` keeps them in the order the host
    /// asked (a kitty query and then device attributes is how programs
    /// look for kitty graphics).
    pub replies: Vec<(usize, Vec<u8>)>,
}

/// Where the cursor goes after a picture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum After {
    /// To the picture's left edge on the line below it (Sixel).
    Below,
    /// Just right of the picture's last row (kitty, iTerm2).
    Right,
    /// Nowhere (kitty's `C=1`).
    Stay,
}

impl Terminal {
    /// Splits `bytes` into text for the emulator and pictures, and handles
    /// each in order.
    pub(super) fn feed_with_images(&mut self, bytes: &[u8]) {
        let Some(images) = self.images.as_mut() else {
            self.feed_text(bytes);
            return;
        };
        for piece in images.scanner.scan(bytes) {
            match piece {
                Piece::Text(range) => {
                    if let Some(text) = bytes.get(range) {
                        self.feed_text(text);
                    }
                }
                Piece::Held(held) => self.feed_text(&held),
                Piece::Image(seq) => self.show(seq),
            }
        }
    }

    fn show(&mut self, seq: Sequence) {
        let limits = Limits::DEFAULT;
        match seq {
            Sequence::Sixel(body) => {
                if let Ok(p) = ferossh_images::sixel::decode(&body, &limits) {
                    let cells = self.cells_for(p.width, p.height);
                    self.add_and_place(p, cells, Some(After::Below));
                }
            }
            Sequence::Iterm(body) => {
                let (file, payload) = iterm::parse(&body);
                if !file.inline {
                    return;
                }
                if let Ok(p) = iterm::decode(payload, &limits) {
                    let cells = self.iterm_cells(&file, p.width, p.height);
                    self.add_and_place(p, cells, Some(After::Right));
                }
            }
            Sequence::Kitty(body) => self.kitty(&body),
            Sequence::TooLong(keys) => {
                if let Some(images) = &mut self.images {
                    images.store.chunks = None;
                }
                if let Some(keys) = keys {
                    let cmd = Command::parse(&keys);
                    self.reply(&cmd, Err(Error::TooLarge));
                }
            }
        }
    }

    /// One kitty graphics command, joining chunked transmissions.
    fn kitty(&mut self, body: &[u8]) {
        let Some(images) = &mut self.images else {
            return;
        };
        let (keys, payload) = match body.iter().position(|&b| b == b';') {
            Some(at) => (
                body.get(..at).unwrap_or(&[]),
                body.get(at + 1..).unwrap_or(&[]),
            ),
            None => (body, &[][..]),
        };
        let cmd = Command::parse(keys);
        let (cmd, payload) = match images.store.chunks.take() {
            Some((first, _)) if first.is_empty() => {
                // The rest of a transmission already refused.
                if cmd.more {
                    images.store.chunks = Some((Vec::new(), Vec::new()));
                }
                return;
            }
            Some((first, mut data)) => {
                if data.len() + payload.len() > Limits::DEFAULT.max_encoded {
                    let first = Command::parse(&first);
                    if cmd.more {
                        // Swallow the rest of it.
                        images.store.chunks = Some((Vec::new(), Vec::new()));
                    }
                    drop(data);
                    self.reply(&first, Err(Error::TooLarge));
                    return;
                }
                data.extend_from_slice(payload);
                if cmd.more {
                    images.store.chunks = Some((first, data));
                    return;
                }
                let mut first_cmd = Command::parse(&first);
                first_cmd.quiet = first_cmd.quiet.max(cmd.quiet);
                (first_cmd, data)
            }
            None if cmd.more => {
                images.store.chunks = Some((keys.to_vec(), payload.to_vec()));
                return;
            }
            None => (cmd, payload.to_vec()),
        };
        let limits = Limits::DEFAULT;
        match cmd.action {
            b'q' => {
                let result = cmd.decode(&payload, &limits).map(|_| ());
                self.reply(&cmd, result);
            }
            b't' | b'T' => match cmd.decode(&payload, &limits) {
                Ok(p) => {
                    // The whole picture is kept; a crop is the placement's.
                    let Some(key) = self.add_and_place(p, (1, 1), None) else {
                        return;
                    };
                    let picture = self.images.as_mut().and_then(|images| {
                        if cmd.id != 0 {
                            images.store.set_kitty(cmd.id, key);
                        }
                        images.store.get(key).cloned()
                    });
                    let result = match picture {
                        Some(picture) if cmd.action == b'T' => self.kitty_show(&cmd, &picture),
                        _ => Ok(()),
                    };
                    self.reply(&cmd, result);
                }
                Err(e) => self.reply(&cmd, Err(e)),
            },
            b'p' => {
                let found = self
                    .images
                    .as_ref()
                    .and_then(|i| i.store.kitty(cmd.id))
                    .cloned();
                let result = match found {
                    Some(picture) => self.kitty_show(&cmd, &picture),
                    None => Err(Error::NotFound),
                };
                self.reply(&cmd, result);
            }
            b'd' => self.kitty_delete(&cmd),
            _ => self.reply(&cmd, Err(Error::Unsupported)),
        }
    }

    /// Places a kept kitty picture as `cmd` says: the part `x`, `y`, `w`
    /// and `h` pick (a copy, noted as the image's), over `c` x `r` cells.
    fn kitty_show(
        &mut self,
        cmd: &Command,
        picture: &ferossh_render::Picture,
    ) -> Result<(), Error> {
        if cmd.virtual_placement {
            return self.kitty_virtual(cmd, picture);
        }
        let after = if cmd.cursor_stays {
            After::Stay
        } else {
            After::Right
        };
        if cmd.src_x | cmd.src_y | cmd.src_w | cmd.src_h == 0 {
            let cells = self.kitty_cells(cmd, picture.width, picture.height);
            self.place(picture.key, cells, after);
            return Ok(());
        }
        let w = if cmd.src_w == 0 {
            picture.width
        } else {
            cmd.src_w
        };
        let h = if cmd.src_h == 0 {
            picture.height
        } else {
            cmd.src_h
        };
        let whole = ferossh_images::Picture {
            width: picture.width,
            height: picture.height,
            pixels: picture.pixels.to_vec(),
        };
        let part = whole
            .crop(cmd.src_x, cmd.src_y, w, h)
            .ok_or(Error::Invalid)?;
        let cells = self.kitty_cells(cmd, part.width, part.height);
        let key = self.add_and_place(part, cells, Some(after));
        if let (Some(images), Some(key)) = (&mut self.images, key)
            && cmd.id != 0
        {
            images.store.derive_kitty(cmd.id, key);
        }
        Ok(())
    }

    /// `U=1`: a virtual placement. Nothing is drawn at the cursor; the
    /// picture shows where the host prints Unicode placeholders with
    /// this image's id, fitted into `c` x `r` cells with its shape kept,
    /// centred, as kitty does. Programs that redraw their screens (TUIs,
    /// tmux) use it, since placeholders are text they can move.
    fn kitty_virtual(
        &mut self,
        cmd: &Command,
        picture: &ferossh_render::Picture,
    ) -> Result<(), Error> {
        if cmd.id == 0 {
            return Err(Error::Invalid);
        }
        let whole = ferossh_images::Picture {
            width: picture.width,
            height: picture.height,
            pixels: picture.pixels.to_vec(),
        };
        let cropped = cmd.src_x | cmd.src_y | cmd.src_w | cmd.src_h != 0;
        let part = if cropped {
            let w = if cmd.src_w == 0 {
                whole.width
            } else {
                cmd.src_w
            };
            let h = if cmd.src_h == 0 {
                whole.height
            } else {
                cmd.src_h
            };
            whole
                .crop(cmd.src_x, cmd.src_y, w, h)
                .ok_or(Error::Invalid)?
        } else {
            whole
        };
        let (cols, rows) = self.kitty_cells(cmd, part.width, part.height);
        let (cols, rows) = (cols.clamp(1, MAX_COLS), rows.clamp(1, MAX_ROWS));
        let (cw, ch) = self.cell_px();
        let boxed = letterbox(
            &part,
            cols as u64 * u64::from(cw),
            rows as u64 * u64::from(ch),
        );
        let key = match boxed {
            Some(b) => self.add_and_place(b, (cols, rows), None),
            None if cropped => self.add_and_place(part, (cols, rows), None),
            // The picture as sent fits the cells: no copy.
            None => Some(picture.key),
        };
        let images = self.images.as_mut().ok_or(Error::Invalid)?;
        let key = key.ok_or(Error::Invalid)?;
        if key != picture.key {
            images.store.derive_kitty(cmd.id, key);
        }
        images.store.set_virtual(
            cmd.id,
            Virtual {
                key,
                cols: cols as u16,
                rows: rows as u16,
            },
        );
        Ok(())
    }

    /// The pictures Unicode placeholders in viewport row `line` stand
    /// for, cell by cell; `None` when there are none.
    pub(super) fn placeholders(
        &self,
        line: Line,
    ) -> Option<Vec<Option<(ferossh_render::PictureCell, &ferossh_render::Picture)>>> {
        let images = self.images.as_ref()?;
        let row = &self.term.grid()[line];
        let cols = self.term.columns();
        if !(0..cols).any(|x| row[Column(x)].c == kitty::PLACEHOLDER) {
            return None;
        }
        let mut out = Vec::with_capacity(cols);
        // The cell before: image id, row and column, for marks left out.
        let mut prev: Option<(u32, u32, u32)> = None;
        for x in 0..cols {
            let cell = &row[Column(x)];
            if cell.c != kitty::PLACEHOLDER {
                prev = None;
                out.push(None);
                continue;
            }
            let low = match cell.fg {
                Color::Spec(rgb) => {
                    u32::from(rgb.r) << 16 | u32::from(rgb.g) << 8 | u32::from(rgb.b)
                }
                Color::Indexed(i) => u32::from(i),
                Color::Named(_) => 0,
            };
            let mut marks = cell
                .zerowidth()
                .into_iter()
                .flatten()
                .map(|&c| kitty::diacritic_index(c));
            let (r, c, top) = (
                marks.next().flatten(),
                marks.next().flatten(),
                marks.next().flatten(),
            );
            // A mark left out follows the cell before, as in kitty: the
            // same row, the next column, the same top byte of the id.
            let follows = prev
                .filter(|(pid, prow, _)| pid & 0xFF_FFFF == low && r.is_none_or(|r| r == *prow));
            let id = match (top, follows) {
                (Some(t), _) => low | t << 24,
                (None, Some((pid, ..))) => pid,
                (None, None) => low,
            };
            let row_no = r.or(follows.map(|(_, r, _)| r)).unwrap_or(0);
            let col_no = c.or(follows.map(|(.., c)| c + 1)).unwrap_or(0);
            prev = Some((id, row_no, col_no));
            let found = images.store.virtual_of(id).and_then(|(v, picture)| {
                (row_no < u32::from(v.rows) && col_no < u32::from(v.cols)).then_some((
                    ferossh_render::PictureCell {
                        key: v.key,
                        row: row_no as u16,
                        col: col_no as u16,
                        rows: v.rows,
                        cols: v.cols,
                    },
                    picture,
                ))
            });
            out.push(found);
        }
        Some(out)
    }

    /// `a=d`: lower case removes pictures from the screen, upper case
    /// forgets their data too.
    fn kitty_delete(&mut self, cmd: &Command) {
        let Some(images) = &mut self.images else {
            return;
        };
        let free = cmd.delete.is_ascii_uppercase();
        let which = match cmd.delete.to_ascii_lowercase() {
            b'a' => None,
            b'i' => {
                let keys = images.store.kitty_keys(cmd.id);
                if keys.is_empty() {
                    return;
                }
                Some(keys)
            }
            // Deleting by position, z-index or animation frame: nothing
            // FeroSSH keeps apart, so nothing to do.
            _ => return,
        };
        let id = which.is_some().then_some(cmd.id);
        images.store.remove_virtual(id);
        if free {
            images.store.free_kitty(id);
        }
        let screen = self.term.screen_lines();
        let cols = self.term.columns();
        let grid = self.term.grid_mut();
        for line in 0..screen {
            for col in 0..cols {
                let cell = &mut grid[Line(line as i32)][Column(col)];
                let hit = cell
                    .hyperlink()
                    .filter(|h| h.id() == MARKER_ID)
                    .and_then(|h| Marker::parse(h.uri()))
                    .is_some_and(|m| which.as_ref().is_none_or(|k| k.contains(&m.key)));
                if hit {
                    *cell = TermCell::default();
                }
            }
        }
    }

    fn reply(&mut self, cmd: &Command, result: Result<(), Error>) {
        // Queries held back by a synchronized update answer first, as
        // they were asked first.
        if self.sync_deadline().is_some() {
            self.flush_sync();
        }
        if let (Some(images), Some(reply)) = (&mut self.images, cmd.reply(result))
            && images.replies.len() < MAX_REPLIES
        {
            let queued = self.events.0.borrow().len();
            images.replies.push((queued, reply));
        }
    }

    /// The pixel size of a cell, at least one pixel each way.
    fn cell_px(&self) -> (u32, u32) {
        (
            u32::from(self.cell_px.0).max(1),
            u32::from(self.cell_px.1).max(1),
        )
    }

    /// Cells a `w` x `h` picture covers at its own size.
    fn cells_for(&self, w: u32, h: u32) -> (usize, usize) {
        let (cw, ch) = self.cell_px();
        (w.div_ceil(cw) as usize, h.div_ceil(ch) as usize)
    }

    /// Cells for a kitty picture: `c` and `r` if given (one of them
    /// keeps the shape), else its own size.
    fn kitty_cells(&self, cmd: &Command, w: u32, h: u32) -> (usize, usize) {
        let (cw, ch) = self.cell_px();
        let (w64, h64) = (u64::from(w.max(1)), u64::from(h.max(1)));
        match (cmd.cols, cmd.rows) {
            (0, 0) => self.cells_for(w, h),
            (c, 0) => {
                let px_h = u64::from(c) * u64::from(cw) * h64 / w64;
                (c as usize, px_h.div_ceil(u64::from(ch)) as usize)
            }
            (0, r) => {
                let px_w = u64::from(r) * u64::from(ch) * w64 / h64;
                (px_w.div_ceil(u64::from(cw)) as usize, r as usize)
            }
            (c, r) => (c as usize, r as usize),
        }
    }

    /// Cells for an iTerm2 picture, from its width and height arguments.
    fn iterm_cells(&self, file: &iterm::File, w: u32, h: u32) -> (usize, usize) {
        let (cw, ch) = (f64::from(self.cell_px().0), f64::from(self.cell_px().1));
        let (pw, ph) = (f64::from(w.max(1)), f64::from(h.max(1)));
        let side = |e: iterm::Extent, cell: f64, cells: usize| -> Option<f64> {
            match e {
                iterm::Extent::Auto => None,
                iterm::Extent::Cells(n) => Some(f64::from(n) * cell),
                iterm::Extent::Pixels(n) => Some(f64::from(n)),
                iterm::Extent::Percent(p) => Some(cells as f64 * cell * f64::from(p) / 100.0),
            }
        };
        let tw = side(file.width, cw, self.cols());
        let th = side(file.height, ch, self.rows());
        let (tw, th) = match (tw, th) {
            (None, None) => (pw, ph),
            (Some(tw), None) => (tw, tw * ph / pw),
            (None, Some(th)) => (th * pw / ph, th),
            (Some(tw), Some(th)) if file.keep_shape => {
                let scale = (tw / pw).min(th / ph);
                (pw * scale, ph * scale)
            }
            (Some(tw), Some(th)) => (tw, th),
        };
        (
            (tw / cw).ceil().max(1.0) as usize,
            (th / ch).ceil().max(1.0) as usize,
        )
    }

    /// Keeps `picture` and shows it; returns its key.
    fn add_and_place(
        &mut self,
        picture: ferossh_images::Picture,
        cells: (usize, usize),
        after: Option<After>,
    ) -> Option<u32> {
        let images = self.images.as_mut()?;
        let key = images.store.add(picture).key;
        if let Some(after) = after {
            self.place(key, cells, after);
        }
        Some(key)
    }

    /// Lays picture `key` over `cols` x `rows` cells from the cursor,
    /// scrolling as needed, and moves the cursor `after` it.
    fn place(&mut self, key: u32, cells: (usize, usize), after: After) {
        // Output held back by a synchronized update goes in first, so the
        // picture lands where the host meant.
        if self.sync_deadline().is_some() {
            self.flush_sync();
        }
        // Lines a picture scrolls count for a stop pattern as text does.
        if self.stop.is_some() && after != After::Stay {
            self.watched(|t| t.lay_out(key, cells, after));
        } else {
            self.lay_out(key, cells, after);
        }
    }

    fn lay_out(&mut self, key: u32, (cols, rows): (usize, usize), after: After) {
        let (cols, rows) = (cols.clamp(1, MAX_COLS), rows.clamp(1, MAX_ROWS));
        let width = self.term.columns();
        let screen = self.term.screen_lines();
        let start = self.term.grid().cursor.point;
        let c0 = start.column.0.min(width.saturating_sub(1));
        let shown = cols.min(width - c0);
        // At most two screens of it: more could not be seen at once, and
        // a host asking for a huge size should not cost more than
        // clearing the screen does. The rest is cut off, not squeezed.
        // (and within what a watched feed may scroll).
        let laid = rows.min(screen * 2).min(screen + WATCH_BUMP - 1);
        for j in 0..laid {
            let line = if after == After::Stay {
                let l = start.line.0 + j as i32;
                if l >= screen as i32 {
                    break;
                }
                Line(l)
            } else {
                if j > 0 {
                    self.term.linefeed();
                }
                self.term.grid().cursor.point.line
            };
            let marker = Marker {
                key,
                row: j as u16,
                rows: rows as u16,
                cols: cols as u16,
                left: c0 as u16,
            };
            // One cell carries the link and the rest share it.
            let mut template = TermCell::default();
            template.set_hyperlink(Some(Hyperlink::new(Some(MARKER_ID), marker.uri())));
            let row = &mut self.term.grid_mut()[line];
            for i in c0..c0 + shown {
                row[Column(i)] = template.clone();
            }
        }
        if after == After::Below {
            self.term.linefeed();
        }
        let cursor = &mut self.term.grid_mut().cursor;
        match after {
            After::Below => {
                cursor.point.column = Column(c0);
                cursor.input_needs_wrap = false;
            }
            After::Right => {
                let col = c0 + shown;
                if col >= width {
                    cursor.point.column = Column(width - 1);
                    cursor.input_needs_wrap = true;
                } else {
                    cursor.point.column = Column(col);
                    cursor.input_needs_wrap = false;
                }
            }
            After::Stay => {}
        }
        self.repair();
    }

    /// The part of a picture `cell`, in column `x`, shows, if it is
    /// part of one still kept.
    pub(super) fn picture_cell(
        &self,
        cell: &TermCell,
        x: usize,
    ) -> Option<(ferossh_render::PictureCell, &ferossh_render::Picture)> {
        let images = self.images.as_ref()?;
        let link = cell.hyperlink()?;
        if link.id() != MARKER_ID {
            return None;
        }
        let at = Marker::parse(link.uri())?.at(x)?;
        Some((at, images.store.get(at.key)?))
    }

    /// The picture under a viewport cell, for opening it full size.
    pub fn picture_at(&self, col: usize, row: usize) -> Option<ferossh_render::Picture> {
        let point = self.grid_point(col, row);
        let cell = &self.term.grid()[point];
        if let Some((_, picture)) = self.picture_cell(cell, point.column.0) {
            return Some(picture.clone());
        }
        let row = self.placeholders(point.line)?;
        let (_, picture) = row.into_iter().nth(point.column.0)??;
        Some(picture.clone())
    }

    /// Turns inline images on or off. Off, the sequences go to the
    /// emulator, which ignores them, and kept pictures are dropped.
    pub fn set_images(&mut self, on: bool) {
        match (on, self.images.is_some()) {
            (true, false) => self.images = Some(Images::default()),
            (false, true) => self.images = None,
            _ => {}
        }
    }

    pub fn images_on(&self) -> bool {
        self.images.is_some()
    }

    /// Replies to kitty graphics commands since the last call, each with
    /// its place among the emulator's events.
    pub(super) fn take_image_replies(&mut self) -> Vec<(usize, Vec<u8>)> {
        self.images
            .as_mut()
            .map(|i| std::mem::take(&mut i.replies))
            .unwrap_or_default()
    }
}

/// `p` padded with clear pixels to the shape of a `box_w` x `box_h` pixel
/// box, centred, so drawing it over the box keeps its shape; `None` when
/// it has that shape already (to a pixel) or the padding would pass the
/// picture limits.
fn letterbox(
    p: &ferossh_images::Picture,
    box_w: u64,
    box_h: u64,
) -> Option<ferossh_images::Picture> {
    let (w, h) = (u64::from(p.width), u64::from(p.height));
    if w == 0 || h == 0 || box_w == 0 || box_h == 0 {
        return None;
    }
    // Wider than the box: taller canvas; else a wider one.
    let (nw, nh) = if w * box_h > h * box_w {
        (w, (w * box_h).div_ceil(box_w))
    } else {
        ((h * box_w).div_ceil(box_h), h)
    };
    if nw.abs_diff(w) <= 1 && nh.abs_diff(h) <= 1 {
        return None;
    }
    let (nw, nh) = (u32::try_from(nw).ok()?, u32::try_from(nh).ok()?);
    if !Limits::DEFAULT.allows(nw, nh) {
        return None;
    }
    let (left, top) = ((nw - p.width) / 2, (nh - p.height) / 2);
    let mut pixels = vec![0u32; nw as usize * nh as usize];
    for (y, src) in p.pixels.chunks_exact(p.width as usize).enumerate() {
        let at = (top as usize + y) * nw as usize + left as usize;
        if let Some(dst) = pixels.get_mut(at..at + src.len()) {
            dst.copy_from_slice(src);
        }
    }
    Some(ferossh_images::Picture {
        width: nw,
        height: nh,
        pixels,
    })
}
