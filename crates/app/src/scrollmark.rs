//! The scroll position mark: a thin bar at a pane's right edge, shown only
//! while the view is scrolled back. Its length is the share of the history
//! in view, its place where that view sits.
//!
//! With the mouse at the pane's right edge it grows into a see-through
//! scroll bar ([`bar`]) that a drag or a click moves through the history.

/// Where the mark goes along a track `len` pixels long, as (offset, length)
/// from the track's start, or `None` at the live bottom (or with no
/// history). `rows` is the screen height, `history` the lines above it and
/// `back` how far the view is scrolled back. The mark is at least `min`
/// pixels long so that it stays visible in a long history.
pub fn thumb(len: i32, rows: usize, history: usize, back: usize, min: i32) -> Option<(i32, i32)> {
    if back == 0 {
        return None;
    }
    bar(len, rows, history, back, min)
}

/// The scroll bar's thumb, as [`thumb`] but also at the live bottom: the
/// bar shows whenever there is history to scroll through.
pub fn bar(len: i32, rows: usize, history: usize, back: usize, min: i32) -> Option<(i32, i32)> {
    if history == 0 || rows == 0 || len <= 0 {
        return None;
    }
    let back = back.min(history);
    let total = (history + rows) as f64;
    let size = ((f64::from(len) * rows as f64 / total).round() as i32)
        .max(min)
        .min(len);
    // The view's top line runs from 0 (oldest) to `history` (live).
    let at = (history - back) as f64 / history as f64;
    let offset = (f64::from(len - size) * at).round() as i32;
    Some((offset, size))
}

/// How far back to scroll so that the thumb's top sits `offset` pixels
/// down a track `len` long, the thumb being `size` long: the inverse of
/// [`bar`]. Above the track is the oldest line, below it the live bottom.
pub fn back_at(offset: i32, len: i32, size: i32, history: usize) -> usize {
    let room = len - size;
    if room <= 0 || history == 0 {
        return 0;
    }
    let at = f64::from(offset.clamp(0, room)) / f64::from(room);
    history - (at * history as f64).round() as usize
}

#[cfg(test)]
mod tests {
    use super::{back_at, bar, thumb};

    #[test]
    fn bar_shows_at_the_bottom_too() {
        assert_eq!(bar(480, 24, 24, 0, 8), Some((240, 240)));
        assert_eq!(bar(480, 24, 0, 0, 8), None);
    }

    #[test]
    fn back_at_inverts_the_bar() {
        for back in [0, 1, 7, 500, 999, 1000] {
            let bar = bar(400, 24, 1000, back, 8);
            assert!(bar.is_some(), "no bar at {back}");
            let (offset, size) = bar.unwrap_or_default();
            let got = back_at(offset, 400, size, 1000);
            // A pixel covers several lines of a long history.
            assert!(
                got.abs_diff(back) <= 1000 / (400 - size) as usize + 1,
                "{back} -> {got}"
            );
        }
        // Past either end of the track: the oldest line, the live bottom.
        assert_eq!(back_at(-50, 400, 40, 1000), 1000);
        assert_eq!(back_at(999, 400, 40, 1000), 0);
        // A thumb as long as the track cannot move.
        assert_eq!(back_at(10, 400, 400, 1000), 0);
    }

    #[test]
    fn hidden_at_the_bottom_and_without_history() {
        assert_eq!(thumb(400, 24, 1000, 0, 8), None);
        assert_eq!(thumb(400, 24, 0, 0, 8), None);
        assert_eq!(thumb(0, 24, 1000, 5, 8), None);
    }

    #[test]
    fn size_is_the_share_in_view() {
        // 24 of 48 lines in view: half the track.
        assert_eq!(thumb(480, 24, 24, 24, 8), Some((0, 240)));
        // One line back of 24 history: just above the bottom.
        assert_eq!(thumb(480, 24, 24, 1, 8), Some((230, 240)));
    }

    #[test]
    fn top_of_the_history_is_the_top_of_the_track() {
        assert_eq!(thumb(400, 24, 10_000, 10_000, 8).map(|t| t.0), Some(0));
        // Scrolled further than the history (it was trimmed): still the top.
        assert_eq!(thumb(400, 24, 100, 500, 8).map(|t| t.0), Some(0));
    }

    #[test]
    fn long_history_keeps_a_minimum_length() {
        // 24 of 100 024 lines would be a fraction of a pixel; one line
        // back sits at the very bottom.
        assert_eq!(thumb(400, 24, 100_000, 1, 8), Some((392, 8)));
    }
}
