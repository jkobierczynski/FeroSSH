//! Zooming a picture the host printed, over the text around it.
//!
//! A click on a picture selects it (an outline shows which); Ctrl+wheel
//! then makes it larger or smaller while the text stays as it is: the
//! picture is drawn over the rows around it, or leaves blank cells when
//! smaller. Only the drawing changes: the host, the terminal's cells and
//! copied text never see a zoom. Esc or a click elsewhere ends the
//! selection; the zoom stays with the picture until Ctrl+0 resets it.

use ferossh_render::Grid;

/// Smallest and largest zoom, as a share of the cells a picture covers.
pub const MIN: f32 = 0.25;
pub const MAX: f32 = 8.0;
/// Zoom per wheel line (three lines a notch: about 1.26 a notch).
pub const PER_LINE: f32 = 1.08;
/// Zoom per Ctrl+= or Ctrl+- (one notch).
pub const PER_KEY: f32 = 1.26;

/// How one picture is zoomed. `dx` and `dy` move its top-left corner from
/// where its cells put it, in the picture's own width and height, so the
/// zoom follows the picture when the text scrolls or the font changes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Zoom {
    pub scale: f32,
    pub dx: f32,
    pub dy: f32,
}

impl Default for Zoom {
    fn default() -> Self {
        Self {
            scale: 1.0,
            dx: 0.0,
            dy: 0.0,
        }
    }
}

impl Zoom {
    pub fn is_plain(&self) -> bool {
        *self == Self::default()
    }

    /// Zoomed by `factor` about `point` (window pixels), which stays over
    /// the same spot of the picture; `natural` is where the cells put it.
    /// Back near 100% it snaps to exactly where the cells put it.
    pub fn by(self, factor: f32, natural: Rect, point: (f32, f32)) -> Self {
        let (nw, nh) = (natural.width().max(1.0), natural.height().max(1.0));
        let now = self.placed(natural);
        let scale = (self.scale * factor).clamp(MIN, MAX);
        if (scale - 1.0).abs() < 0.04 {
            return Self::default();
        }
        // The picture's spot under the pointer, 0..1 across and down.
        let u = (point.0 - now.left) / now.width().max(1.0);
        let v = (point.1 - now.top) / now.height().max(1.0);
        let left = point.0 - u * scale * nw;
        let top = point.1 - v * scale * nh;
        Self {
            scale,
            dx: (left - natural.left) / nw,
            dy: (top - natural.top) / nh,
        }
    }

    /// Where the picture is drawn, its cells putting it at `natural`.
    pub fn placed(&self, natural: Rect) -> Rect {
        let (nw, nh) = (natural.width(), natural.height());
        let left = natural.left + self.dx * nw;
        let top = natural.top + self.dy * nh;
        Rect {
            left,
            top,
            right: left + self.scale * nw,
            bottom: top + self.scale * nh,
        }
    }
}

/// A rectangle in window pixels.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Rect {
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
}

impl Rect {
    pub fn width(&self) -> f32 {
        self.right - self.left
    }

    pub fn height(&self) -> f32 {
        self.bottom - self.top
    }

    pub fn contains(&self, (x, y): (f32, f32)) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }

    pub fn centre(&self) -> (f32, f32) {
        (
            (self.left + self.right) / 2.0,
            (self.top + self.bottom) / 2.0,
        )
    }
}

/// Where picture `key`'s cells put it: the column and row of its top-left
/// cell (either may be off the screen, so below zero) and its size in
/// cells. `None` when none of its cells is on the screen.
pub fn anchor(grid: &Grid, key: u32) -> Option<(i32, i32, u16, u16)> {
    (0..grid.rows()).find_map(|y| {
        let row = grid.row(y)?;
        row.iter().enumerate().find_map(|(x, cell)| {
            let p = cell.picture.filter(|p| p.key == key)?;
            Some((
                x as i32 - i32::from(p.col),
                y as i32 - i32::from(p.row),
                p.cols,
                p.rows,
            ))
        })
    })
}

/// Where picture `key`'s cells put it in the window, cell (0, 0) being at
/// `origin` and cells `cw` x `ch` pixels.
pub fn natural(grid: &Grid, key: u32, origin: (i32, i32), (cw, ch): (u32, u32)) -> Option<Rect> {
    let (x, y, cols, rows) = anchor(grid, key)?;
    let (cw, ch) = (cw as f32, ch as f32);
    let left = origin.0 as f32 + x as f32 * cw;
    let top = origin.1 as f32 + y as f32 * ch;
    Some(Rect {
        left,
        top,
        right: left + f32::from(cols) * cw,
        bottom: top + f32::from(rows) * ch,
    })
}

/// A pane's selected picture and the zooms of its pictures.
#[derive(Clone, Debug, Default)]
pub struct Pictures {
    pub selected: Option<u32>,
    zooms: Vec<(u32, Zoom)>,
}

impl Pictures {
    pub fn zoom(&self, key: u32) -> Zoom {
        self.zooms
            .iter()
            .find(|(k, _)| *k == key)
            .map_or_else(Zoom::default, |(_, z)| *z)
    }

    pub fn set_zoom(&mut self, key: u32, zoom: Zoom) {
        self.zooms.retain(|(k, _)| *k != key);
        if !zoom.is_plain() {
            self.zooms.push((key, zoom));
        }
    }

    /// Forgets pictures the grid no longer has (cleared, or gone from the
    /// history).
    pub fn prune(&mut self, grid: &Grid) {
        self.zooms.retain(|(k, _)| grid.picture(*k).is_some());
        if self.selected.is_some_and(|k| grid.picture(k).is_none()) {
            self.selected = None;
        }
    }

    /// The pictures drawn apart from their cells, as (key, where, selected):
    /// the zoomed ones and the selected one, the selected one last so it
    /// is drawn on top.
    pub fn placed(
        &self,
        grid: &Grid,
        origin: (i32, i32),
        cell: (u32, u32),
    ) -> Vec<(u32, Rect, bool)> {
        let mut keys: Vec<u32> = self
            .zooms
            .iter()
            .map(|(k, _)| *k)
            .filter(|k| Some(*k) != self.selected)
            .collect();
        keys.extend(self.selected);
        keys.into_iter()
            .filter_map(|k| {
                let n = natural(grid, k, origin, cell)?;
                Some((k, self.zoom(k).placed(n), Some(k) == self.selected))
            })
            .collect()
    }

    /// The picture drawn at `point`, the topmost first, among the pictures
    /// drawn apart from their cells.
    pub fn hit(
        &self,
        grid: &Grid,
        origin: (i32, i32),
        cell: (u32, u32),
        point: (f32, f32),
    ) -> Option<u32> {
        self.placed(grid, origin, cell)
            .into_iter()
            .rev()
            .find(|(_, r, _)| r.contains(point))
            .map(|(k, ..)| k)
    }
}

/// How much the enlarged view (a double click) scales a `w` x `h`
/// picture to fit `room_w` x `room_h` pixels: as large as fits, at most
/// [`MAX`] times; enlarged two times or more, by whole times, so that
/// small pictures (icons, pixel art) stay crisp.
pub fn popup_scale(w: u32, h: u32, room_w: i32, room_h: i32) -> f32 {
    if w == 0 || h == 0 || room_w <= 0 || room_h <= 0 {
        return 1.0;
    }
    let fit = (room_w as f32 / w as f32).min(room_h as f32 / h as f32);
    let scale = fit.min(MAX);
    if scale >= 2.0 { scale.floor() } else { scale }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ferossh_render::{Cell, Picture, PictureCell};
    use std::sync::Arc;

    fn grid_with_picture(key: u32, at: (usize, usize), rows: u16, cols: u16, skip: u16) -> Grid {
        let mut g = Grid::new(20, 10);
        g.set_pictures(vec![Picture {
            key,
            width: 40,
            height: 20,
            pixels: Arc::from(vec![0u32; 800]),
        }]);
        for r in skip..rows {
            for c in 0..cols {
                let (x, y) = (at.0 + usize::from(c), at.1 + usize::from(r - skip));
                if let Some(cell) = g.cell_mut(x, y) {
                    *cell = Cell {
                        picture: Some(PictureCell {
                            key,
                            row: r,
                            col: c,
                            rows,
                            cols,
                        }),
                        ..Cell::default()
                    };
                }
            }
        }
        g
    }

    #[test]
    fn anchor_finds_the_top_left_even_off_screen() {
        let g = grid_with_picture(7, (3, 2), 4, 5, 0);
        assert_eq!(anchor(&g, 7), Some((3, 2, 5, 4)));
        // The top two rows scrolled off: the anchor is above the screen.
        let g = grid_with_picture(7, (3, 0), 4, 5, 2);
        assert_eq!(anchor(&g, 7), Some((3, -2, 5, 4)));
        assert_eq!(anchor(&g, 8), None);
    }

    #[test]
    fn natural_place_in_pixels() {
        let g = grid_with_picture(7, (3, 2), 4, 5, 0);
        let n = natural(&g, 7, (10, 20), (8, 16)).unwrap();
        assert_eq!(
            n,
            Rect {
                left: 34.0,
                top: 52.0,
                right: 74.0,
                bottom: 116.0
            }
        );
    }

    #[test]
    fn zoom_keeps_the_spot_under_the_pointer() {
        let n = Rect {
            left: 100.0,
            top: 100.0,
            right: 200.0,
            bottom: 150.0,
        };
        let point = (150.0, 110.0);
        let z = Zoom::default().by(2.0, n, point);
        let p = z.placed(n);
        assert!((p.width() - 200.0).abs() < 1e-3);
        assert!((p.height() - 100.0).abs() < 1e-3);
        // The point was half across and a fifth down; it still is.
        assert!(((point.0 - p.left) / p.width() - 0.5).abs() < 1e-4);
        assert!(((point.1 - p.top) / p.height() - 0.2).abs() < 1e-4);
        // The zoom follows the picture when its cells move (scrolling).
        let moved = Rect {
            top: 40.0,
            bottom: 90.0,
            ..n
        };
        assert!((z.placed(moved).top - (p.top - 60.0)).abs() < 1e-3);
    }

    #[test]
    fn zoom_is_bounded_and_snaps_back() {
        let n = Rect {
            left: 0.0,
            top: 0.0,
            right: 10.0,
            bottom: 10.0,
        };
        let mut z = Zoom::default();
        for _ in 0..100 {
            z = z.by(PER_KEY, n, (3.0, 3.0));
        }
        assert_eq!(z.scale, MAX);
        for _ in 0..200 {
            z = z.by(1.0 / PER_KEY, n, (3.0, 3.0));
        }
        assert_eq!(z.scale, MIN);
        let z = Zoom::default().by(PER_LINE, n, (3.0, 3.0));
        assert!(z.by(1.0 / PER_LINE, n, (3.0, 3.0)).is_plain());
    }

    #[test]
    fn popup_scale_fits_and_stays_crisp() {
        // A 1000x500 picture on a 1800x900 screen: 1.8 times.
        assert!((popup_scale(1000, 500, 1800, 900) - 1.8).abs() < 1e-4);
        // A 4000x2000 one is shrunk to fit.
        assert!((popup_scale(4000, 2000, 1800, 900) - 0.45).abs() < 1e-4);
        // A 64x64 icon: whole times, at most MAX.
        assert_eq!(popup_scale(64, 64, 1800, 900), MAX);
        assert_eq!(popup_scale(300, 200, 1800, 900), 4.0);
        assert_eq!(popup_scale(0, 10, 100, 100), 1.0);
    }

    #[test]
    fn selection_hits_and_prunes() {
        let g = grid_with_picture(7, (3, 2), 4, 5, 0);
        let mut pics = Pictures {
            selected: Some(7),
            ..Pictures::default()
        };
        let n = natural(&g, 7, (0, 0), (10, 10)).unwrap();
        pics.set_zoom(7, Zoom::default().by(2.0, n, (n.left, n.top)));
        // Larger now: a point below its cells is on it.
        assert_eq!(pics.hit(&g, (0, 0), (10, 10), (35.0, 70.0)), Some(7));
        assert_eq!(pics.hit(&g, (0, 0), (10, 10), (5.0, 5.0)), None);
        assert_eq!(pics.placed(&g, (0, 0), (10, 10)).len(), 1);
        pics.prune(&Grid::new(20, 10));
        assert_eq!(pics.selected, None);
        assert!(pics.zoom(7).is_plain());
    }
}
