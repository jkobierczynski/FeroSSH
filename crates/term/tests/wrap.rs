//! Window > Wrap long lines turned off: long lines stay one row that the
//! view scrolls across, the host keeps the pane's width, and full-screen
//! programs on the alternate screen still wrap.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ferossh_render::{Flags, Grid};
use ferossh_term::{NO_WRAP_COLS, Settings, Terminal};

fn term(cols: usize, rows: usize) -> Terminal {
    Terminal::new(cols, rows, &Settings::default())
}

fn line(t: &Terminal, y: usize) -> String {
    let mut g = Grid::new(1, 1);
    t.draw_into(&mut g, true);
    g.row(y)
        .unwrap()
        .iter()
        .filter(|c| !c.flags.contains(Flags::WIDE_SPACER))
        .map(|c| c.ch)
        .collect::<String>()
        .trim_end()
        .to_owned()
}

fn cursor(t: &Terminal) -> Option<(usize, usize)> {
    let mut g = Grid::new(1, 1);
    t.draw_into(&mut g, true).map(|c| (c.x, c.y))
}

#[test]
fn wraps_by_default() {
    let mut t = term(10, 4);
    assert!(t.wraps());
    t.feed(b"0123456789abcdef");
    assert_eq!(line(&t, 0), "0123456789");
    assert_eq!(line(&t, 1), "abcdef");
    assert_eq!(t.line_width(), 10);
}

#[test]
fn off_keeps_a_long_line_on_one_row() {
    let mut t = term(10, 4);
    t.set_wrap(false);
    assert!(!t.wraps());
    // The host is still told the pane's width.
    assert_eq!(t.cols(), 10);
    t.feed(b"0123456789abcdef\r\nnext");
    assert_eq!(line(&t, 0), "0123456789");
    assert_eq!(line(&t, 1), "next");
    assert_eq!(t.line_width(), 16);
    t.scroll_columns(4);
    assert_eq!(t.hscroll(), 4);
    assert_eq!(line(&t, 0), "456789abcd");
    // No further than the longest line in view.
    t.scroll_columns(100);
    assert_eq!(t.hscroll(), 6);
    assert_eq!(line(&t, 0), "6789abcdef");
    t.scroll_columns(-100);
    assert_eq!(t.hscroll(), 0);
}

#[test]
fn the_host_turning_auto_wrap_on_does_not_wrap() {
    let mut t = term(10, 4);
    t.set_wrap(false);
    t.feed(b"\x1b[?7h0123456789abcdef");
    assert_eq!(line(&t, 1), "");
    assert_eq!(t.line_width(), 16);
}

#[test]
fn lines_past_the_limit_are_cut() {
    let mut t = term(10, 4);
    t.set_wrap(false);
    let long = "x".repeat(NO_WRAP_COLS + 20);
    t.feed(long.as_bytes());
    assert_eq!(line(&t, 1), "");
    assert_eq!(t.line_width(), NO_WRAP_COLS);
}

#[test]
fn turning_it_back_on_wraps_the_long_lines() {
    let mut t = term(10, 4);
    t.set_wrap(false);
    t.feed(b"0123456789abcdef\r\n");
    t.scroll_columns(3);
    t.set_wrap(true);
    assert_eq!(t.hscroll(), 0);
    // As when a window narrows: the line's start moves up into history.
    assert_eq!(t.history_len(), 1);
    assert_eq!(line(&t, 0), "abcdef");
    // And off again joins them.
    t.set_wrap(false);
    assert_eq!(line(&t, 0), "0123456789");
    assert_eq!(t.line_width(), 16);
}

#[test]
fn the_alternate_screen_wraps_as_the_program_expects() {
    let mut t = term(10, 4);
    t.set_wrap(false);
    t.feed(b"0123456789abcdef\r\n");
    t.scroll_columns(3);
    t.feed(b"\x1b[?1049h\x1b[H0123456789ABC");
    assert_eq!(t.hscroll(), 0);
    assert_eq!(line(&t, 0), "0123456789");
    assert_eq!(line(&t, 1), "ABC");
    // Leaving it: the long line is one row again.
    t.feed(b"\x1b[?1049l");
    assert_eq!(line(&t, 0), "0123456789");
    assert_eq!(t.line_width(), 16);
    t.feed(b"more");
    assert_eq!(t.line_width(), 16);
}

#[test]
fn the_cursor_hides_off_to_the_side_and_typing_brings_it_back() {
    let mut t = term(10, 4);
    t.set_wrap(false);
    t.feed(b"0123456789abcdef\r\n$ ");
    assert_eq!(cursor(&t), Some((2, 1)));
    t.scroll_columns(5);
    assert_eq!(cursor(&t), None);
    t.reveal_cursor();
    assert_eq!(t.hscroll(), 0);
    assert_eq!(cursor(&t), Some((2, 1)));
}

#[test]
fn a_resize_keeps_long_lines_unwrapped() {
    let mut t = term(10, 4);
    t.set_wrap(false);
    t.feed(b"0123456789abcdef\r\n");
    t.resize(6, 4);
    assert_eq!(t.cols(), 6);
    assert_eq!(line(&t, 0), "012345");
    assert_eq!(line(&t, 1), "");
    t.resize(20, 4);
    assert_eq!(line(&t, 0), "0123456789abcdef");
    assert_eq!(t.line_width(), 20);
}

/// Random host output, alternate screens, resizes, scrolling and the
/// wrap setting mixed together: nothing panics and the view stays inside
/// the lines.
#[test]
fn survives_a_random_mix() {
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let pieces: [&[u8]; 12] = [
        b"\x1b[?1049h",
        b"\x1b[?1049l",
        b"\x1b[?7l",
        b"\x1b[?7h",
        b"\r\n",
        b"\x1b[999C",
        b"\x1b[2J\x1b[H",
        b"\xe4\xb8\xad\xe6\x96\x87",
        b"\x1b[5@",
        b"\x1b[3P",
        b"\x1bc",
        b"0123456789abcdefghijklmnopqrstuvwxyz",
    ];
    for _ in 0..12 {
        let mut t = term(12, 5);
        let mut g = Grid::new(1, 1);
        for _ in 0..250 {
            let r = next();
            match r % 9 {
                0 => t.set_wrap(r & 16 == 0),
                1 => t.resize((r >> 8) as usize % 40, (r >> 16) as usize % 8),
                2 => t.scroll_columns(((r >> 8) % 41) as i32 - 20),
                3 => t.scroll_lines(((r >> 8) % 11) as i32 - 5),
                4 => t.reveal_cursor(),
                5 => t.select_start(
                    (r >> 8) as usize % 30,
                    1,
                    false,
                    ferossh_term::SelectionKind::Simple,
                ),
                _ => t.feed(pieces[(r >> 8) as usize % pieces.len()]),
            }
            assert!(t.hscroll() + t.cols() <= t.line_width().max(t.cols()));
            let _ = t.draw_into(&mut g, true);
            let _ = t.selection_text();
        }
    }
}
