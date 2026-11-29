//! Escape-sequence behaviour, checked the way vttest checks it: feed bytes,
//! then compare the screen and the replies.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use ferossh_render::{Cell, Color, CursorShape, Flags, Grid, Rgb, Theme};
use ferossh_term::{
    Action, Key, KeyOptions, MAX_COLS, MAX_ROWS, Mods, MouseButton, MouseEvent, SelectionKind,
    Settings, ShiftEnter, Terminal,
};

fn term(cols: usize, rows: usize) -> Terminal {
    Terminal::new(cols, rows, &Settings::default())
}

fn screen(t: &Terminal) -> (Grid, Option<ferossh_render::Cursor>) {
    let mut g = Grid::new(1, 1);
    let cursor = t.draw_into(&mut g, true);
    (g, cursor)
}

fn line(t: &Terminal, y: usize) -> String {
    let (g, _) = screen(t);
    g.row(y)
        .unwrap()
        .iter()
        .filter(|c| !c.flags.contains(Flags::WIDE_SPACER))
        .map(|c| c.ch)
        .collect::<String>()
        .trim_end()
        .to_owned()
}

fn cell(t: &Terminal, x: usize, y: usize) -> Cell {
    *screen(t).0.cell(x, y).unwrap()
}

fn cursor(t: &Terminal) -> (usize, usize) {
    let c = screen(t).1.unwrap();
    (c.x, c.y)
}

fn replies(t: &mut Terminal) -> Vec<String> {
    t.take_actions()
        .into_iter()
        .filter_map(|a| match a {
            Action::Reply(b) => Some(String::from_utf8(b).unwrap()),
            _ => None,
        })
        .collect()
}

#[test]
fn text_wraps_and_line_feeds() {
    let mut t = term(10, 3);
    t.feed(b"hello\r\nabcdefghijKL");
    assert_eq!(line(&t, 0), "hello");
    assert_eq!(line(&t, 1), "abcdefghij");
    assert_eq!(line(&t, 2), "KL");
    assert_eq!(cursor(&t), (2, 2));
}

#[test]
fn cursor_movement_and_erase() {
    let mut t = term(20, 5);
    // Fill the screen with E (DECALN), as vttest's first screens do.
    t.feed(b"\x1b#8");
    assert_eq!(line(&t, 4), "E".repeat(20));
    // CUP, then erase to end of line, then erase below.
    t.feed(b"\x1b[2;5H\x1b[K\x1b[4;1H\x1b[J");
    assert_eq!(line(&t, 1), "EEEE");
    assert_eq!(line(&t, 3), "");
    assert_eq!(line(&t, 4), "");
    // Relative moves.
    t.feed(b"\x1b[1;1H\x1b[2B\x1b[3C*");
    assert_eq!(&line(&t, 2)[..5], "EEE*E");
}

#[test]
fn scroll_region() {
    let mut t = term(5, 5);
    t.feed(b"1\r\n2\r\n3\r\n4\r\n5");
    // Region rows 2-4; a line feed at its bottom scrolls only the region.
    t.feed(b"\x1b[2;4r\x1b[4;1H\nX");
    let rows: Vec<_> = (0..5).map(|y| line(&t, y)).collect();
    assert_eq!(rows, ["1", "3", "4", "X", "5"]);
}

#[test]
fn colours_and_attributes() {
    let mut t = term(20, 2);
    t.feed(
        b"\x1b[1;31mA\x1b[0;38;5;196mB\x1b[38;2;1;2;3;48;5;4mC\x1b[0;3;4;7;9;2mD\x1b[0;91mE\x1b[0m",
    );
    let a = cell(&t, 0, 0);
    assert_eq!((a.fg, a.flags), (Color::Indexed(1), Flags::BOLD));
    assert_eq!(cell(&t, 1, 0).fg, Color::Indexed(196));
    let c = cell(&t, 2, 0);
    assert_eq!(c.fg, Color::Rgb(Rgb::new(1, 2, 3)));
    assert_eq!(c.bg, Color::Indexed(4));
    let d = cell(&t, 3, 0).flags;
    for f in [
        Flags::ITALIC,
        Flags::UNDERLINE,
        Flags::INVERSE,
        Flags::STRIKEOUT,
        Flags::DIM,
    ] {
        assert!(d.contains(f), "{f:?}");
    }
    assert_eq!(cell(&t, 4, 0).fg, Color::Indexed(9));
    assert_eq!(cell(&t, 5, 0).fg, Color::Default);
}

#[test]
fn wide_and_combining_characters() {
    let mut t = term(10, 2);
    t.feed("日e\u{301}x".as_bytes());
    let (g, _) = screen(&t);
    assert!(g.cell(0, 0).unwrap().flags.contains(Flags::WIDE));
    assert!(g.cell(1, 0).unwrap().flags.contains(Flags::WIDE_SPACER));
    let e = g.cell(2, 0).unwrap();
    assert_eq!(e.ch, 'e');
    assert_eq!(g.cluster(e), "\u{301}");
    assert_eq!(g.cell(3, 0).unwrap().ch, 'x');
}

#[test]
fn alternate_screen_restores_the_main_one() {
    let mut t = term(10, 3);
    t.feed(b"main");
    t.feed(b"\x1b[?1049h\x1b[2J\x1b[Halt");
    assert_eq!(line(&t, 0), "alt");
    t.feed(b"\x1b[?1049l");
    assert_eq!(line(&t, 0), "main");
    assert_eq!(cursor(&t), (4, 0));
}

#[test]
fn scrollback_keeps_the_configured_lines() {
    let mut t = Terminal::new(10, 5, &Settings::new(20));
    for i in 0..100 {
        t.feed(format!("line {i}\r\n").as_bytes());
    }
    assert_eq!(t.history_len(), 20);
    assert_eq!(line(&t, 3), "line 99");
    t.scroll_to_top();
    assert_eq!(t.display_offset(), 20);
    assert_eq!(line(&t, 0), "line 76");
    // No cursor while it is scrolled out of view.
    assert!(screen(&t).1.is_none());
    t.scroll_to_bottom();
    assert_eq!(t.display_offset(), 0);
    t.clear_scrollback();
    assert_eq!(t.history_len(), 0);
}

#[test]
fn scrollback_default_and_limit() {
    assert_eq!(Settings::default().scrollback, 10_000);
    assert_eq!(
        Settings::new(usize::MAX).scrollback,
        Settings::MAX_SCROLLBACK
    );
}

#[test]
fn wheel_scrolls_history_or_sends_keys() {
    let mut t = term(10, 3);
    t.feed(b"1\r\n2\r\n3\r\n4\r\n5");
    assert_eq!(t.wheel(1, 0, 0, Mods::NONE), None);
    assert_eq!(t.display_offset(), 1);
    t.scroll_to_bottom();
    // Full-screen programs get arrow keys for the wheel.
    t.feed(b"\x1b[?1049h");
    assert_eq!(t.wheel(-2, 0, 0, Mods::NONE).unwrap(), b"\x1b[B\x1b[B");
    // With mouse reporting the wheel is a mouse button.
    t.feed(b"\x1b[?1000h\x1b[?1006h");
    assert_eq!(t.wheel(1, 2, 1, Mods::NONE).unwrap(), b"\x1b[<64;3;2M");
}

#[test]
fn mouse_modes_are_set_by_the_host() {
    let mut t = term(10, 3);
    assert!(!t.mouse_reporting());
    let press = MouseEvent::Press(MouseButton::Left);
    assert!(t.mouse(press, 0, 0, Mods::NONE).is_none());
    t.feed(b"\x1b[?1002h\x1b[?1006h");
    assert!(t.mouse_reporting());
    assert_eq!(t.mouse(press, 1, 2, Mods::NONE).unwrap(), b"\x1b[<0;2;3M");
    t.feed(b"\x1b[?1002l");
    assert!(!t.mouse_reporting());
}

#[test]
fn keys_follow_cursor_key_mode() {
    let mut t = term(10, 3);
    assert_eq!(t.key(Key::Up, Mods::NONE).unwrap(), b"\x1b[A");
    t.feed(b"\x1b[?1h");
    assert_eq!(t.key(Key::Up, Mods::NONE).unwrap(), b"\x1bOA");
    t.feed(b"\x1b[20h");
    assert_eq!(t.key(Key::Enter, Mods::NONE).unwrap(), b"\r\n");
}

#[test]
fn the_kitty_keyboard_protocol_is_there_only_when_allowed() {
    let shift = Mods {
        shift: true,
        ..Mods::NONE
    };
    // Off: the query is not answered and the push does nothing, so the
    // program keeps to xterm's keys.
    let mut t = term(10, 3);
    t.feed(b"\x1b[?u\x1b[>1u");
    assert!(replies(&mut t).is_empty());
    assert_eq!(t.key(Key::Escape, Mods::NONE).unwrap(), b"\x1b");
    // On: the program asks for it and gets it.
    t.set_keys(KeyOptions {
        kitty: true,
        shift_enter: ShiftEnter::EscCr,
    });
    t.feed(b"\x1b[?u");
    assert_eq!(replies(&mut t), ["\x1b[?0u"]);
    assert_eq!(t.key(Key::Enter, shift).unwrap(), b"\x1b\r");
    // Every flag asked for; only "disambiguate" is said to be on.
    t.feed(b"\x1b[>31u\x1b[?u");
    assert_eq!(replies(&mut t), ["\x1b[?1u"]);
    assert_eq!(t.key(Key::Escape, Mods::NONE).unwrap(), b"\x1b[27u");
    assert_eq!(t.key(Key::Enter, shift).unwrap(), b"\x1b[13;2u");
    assert_eq!(t.text('\x03', false), b"\x1b[99;5u");
    assert_eq!(t.text('x', false), b"x");
    assert_eq!(t.key(Key::F(3), Mods::NONE).unwrap(), b"\x1b[13~");
    assert_eq!(t.key(Key::F(3), shift).unwrap(), b"\x1b[13;2~");
    assert_eq!(t.key(Key::F(1), Mods::NONE).unwrap(), b"\x1bOP");
    // The program pops it when it exits: xterm's keys again.
    t.feed(b"\x1b[<u");
    assert_eq!(t.key(Key::Escape, Mods::NONE).unwrap(), b"\x1b");
    assert_eq!(t.text('\x03', false), b"\x03");
    // Turned off while a program has it on: it ends.
    t.feed(b"\x1b[>1u");
    t.set_keys(KeyOptions::default());
    assert_eq!(t.key(Key::Escape, Mods::NONE).unwrap(), b"\x1b");
    assert_eq!(t.key(Key::Enter, shift).unwrap(), b"\r");
}

fn kitty_term() -> Terminal {
    let mut t = term(10, 3);
    t.set_keys(KeyOptions {
        kitty: true,
        shift_enter: ShiftEnter::Enter,
    });
    t
}

#[test]
fn thousands_of_kitty_keyboard_pushes_do_not_crash() {
    // alacritty_terminal 0.26 panics on a push onto a full keyboard mode
    // stack (4096 modes); the stacks are emptied before that.
    let pushes = b"\x1b[>1u".repeat(5000);
    let mut t = kitty_term();
    t.feed(&pushes);
    t.feed(b"\x1b[?u");
    assert_eq!(replies(&mut t), ["\x1b[?1u"]);
    // Popping everything gets xterm's keys back.
    t.feed(b"\x1b[<9999u\x1b[?u");
    assert_eq!(replies(&mut t), ["\x1b[?0u"]);
    assert_eq!(t.key(Key::Escape, Mods::NONE).unwrap(), b"\x1b");

    // A byte at a time, with a saved title (which alacritty trims
    // instead of the keyboard stack, so it would grow without end), on
    // both screens, and held back by a synchronized update.
    let mut t = kitty_term();
    let mut output = b"\x1b]0;t\x07\x1b[22t".to_vec();
    output.extend_from_slice(&pushes);
    output.extend_from_slice(b"\x1b[?1049h");
    output.extend_from_slice(&pushes);
    output.extend_from_slice(b"\x1b[?1049l\x1b[?2026h");
    output.extend_from_slice(&pushes);
    for byte in &output {
        t.feed(std::slice::from_ref(byte));
    }
    t.flush_sync();
    t.feed(&pushes);
    // Turned off and on with pushes held back by a synchronized update:
    // they go in before the count starts again.
    t.feed(b"\x1b[?2026h");
    t.feed(&pushes[..pushes.len() / 2]);
    t.set_keys(KeyOptions::default());
    t.set_keys(KeyOptions {
        kitty: true,
        shift_enter: ShiftEnter::Enter,
    });
    t.feed(b"\x1b[?2026h");
    t.feed(&pushes);
    t.flush_sync();
    t.feed(b"\x1b[?u");
    assert_eq!(replies(&mut t), ["\x1b[?1u"]);
}

#[test]
fn pushes_held_back_while_the_protocol_is_off_do_not_crash_once_it_is_on() {
    let pushes = b"\x1b[>1u".repeat(5000);
    // 2500 stay held back until the setter runs; 5000 reach the guard's
    // limit while the protocol is still off.
    for (whole, held) in [(true, 2500), (false, 2500), (true, 5000), (false, 5000)] {
        let mut t = term(10, 3);
        t.feed(b"\x1b[?2026h");
        t.feed(&pushes[..held * 5]);
        assert_eq!(t.sync_deadline().is_some(), held < 4000);
        let mut settings = Settings::new(100);
        settings.keys.kitty = true;
        if whole {
            t.set_settings(&settings);
        } else {
            t.set_keys(settings.keys);
        }
        t.flush_sync();
        t.feed(&pushes);
        t.feed(b"\x1b[?u");
        assert_eq!(replies(&mut t), ["\x1b[?1u"]);
    }
}

#[test]
fn the_kitty_keyboard_protocol_stays_on_past_a_watched_screen_switch() {
    let mut t = kitty_term();
    t.set_stop_pattern(Some("boom")).unwrap();
    t.feed(b"line\r\n\x1b[?1049h");
    t.feed(b"\x1b[>1u\x1b[?u");
    assert_eq!(replies(&mut t), ["\x1b[?1u"]);
    assert_eq!(t.key(Key::Escape, Mods::NONE).unwrap(), b"\x1b[27u");
}

#[test]
fn ctrl_chords_without_a_character_use_the_kitty_form_when_asked() {
    let ctrl = Mods {
        ctrl: true,
        ..Mods::NONE
    };
    let mut t = kitty_term();
    assert_eq!(t.ctrl_key(' ', 0, ctrl), b"\0");
    t.feed(b"\x1b[>1u");
    assert_eq!(t.ctrl_key(' ', 0, ctrl), b"\x1b[32;5u");
    assert_eq!(t.ctrl_key('/', 0x1f, ctrl), b"\x1b[47;5u");
}

#[test]
fn the_screen_text_is_what_the_host_left_there() {
    let mut t = term(10, 3);
    t.feed(b"one\r\ntwo  \r\n\xe4\xb8\xad!");
    assert_eq!(t.screen_text(), ["one", "two", "\u{4e2d}!"]);
    t.feed(b"\r\nfour");
    assert_eq!(t.screen_text(), ["two", "\u{4e2d}!", "four"]);
    // Concealed text stays blank; combining marks stay with their letter.
    let mut t = term(20, 2);
    t.feed(b"pw: \x1b[8msecret\x1b[28m ok\r\ne\xcc\x81t\xc3\xa9");
    assert_eq!(t.screen_text(), ["pw:        ok", "e\u{301}t\u{e9}"]);
}

#[test]
fn device_queries_get_fixed_replies() {
    let mut t = term(80, 24);
    t.feed(b"\x1b[3;7H\x1b[6n\x1b[c\x1b[5n");
    assert_eq!(replies(&mut t), ["\x1b[3;7R", "\x1b[?6c", "\x1b[0n"]);
    t.set_cell_size(9, 18);
    t.feed(b"\x1b[18t\x1b[14t");
    assert_eq!(replies(&mut t), ["\x1b[8;24;80t", "\x1b[4;432;720t"]);
    // The cell size (CSI 16 t), in its place among the others, also when
    // the query is split across reads.
    t.feed(b"\x1b[14t\x1b[1");
    t.feed(b"6t\x1b[c\x1b[16t");
    assert_eq!(
        replies(&mut t),
        [
            "\x1b[4;432;720t",
            "\x1b[6;18;9t",
            "\x1b[?6c",
            "\x1b[6;18;9t"
        ]
    );
    // Near misses are not queries.
    t.feed(b"\x1b[116t\x1b[16;1t\x1b\x1b[16t");
    assert_eq!(replies(&mut t), ["\x1b[6;18;9t"]);
}

#[test]
fn colour_queries_answer_from_the_theme() {
    let mut t = term(10, 2);
    let theme = Theme::by_name("One Half Light").unwrap_or_default();
    t.set_theme(&theme);
    t.feed(b"\x1b]10;?\x07\x1b]4;1;?\x1b\\");
    let fg = theme.foreground;
    let red = theme.ansi[1];
    let hex = |c: Rgb| {
        format!(
            "rgb:{0:02x}{0:02x}/{1:02x}{1:02x}/{2:02x}{2:02x}",
            c.r, c.g, c.b
        )
    };
    assert_eq!(
        replies(&mut t),
        [
            format!("\x1b]10;{}\x07", hex(fg)),
            format!("\x1b]4;1;{}\x1b\\", hex(red))
        ]
    );
    // A colour the host redefined is reported and drawn as redefined.
    t.feed(b"\x1b]4;1;rgb:12/34/56\x07\x1b]4;1;?\x07\x1b[31mR");
    assert_eq!(
        replies(&mut t),
        ["\x1b]4;1;rgb:1212/3434/5656\x07".to_owned()]
    );
    assert_eq!(cell(&t, 0, 0).fg, Color::Rgb(Rgb::new(0x12, 0x34, 0x56)));
}

#[test]
fn injection_prone_queries_are_not_answered() {
    let mut t = term(20, 2);
    t.feed(b"\x1b]2;rm -rf ~\x07");
    // Title report (CSI 21 t), icon label report (CSI 20 t), DECRQSS,
    // clipboard read (OSC 52 ?), and xterm's font query.
    t.feed(b"\x1b[21t\x1b[20t\x1bP$qm\x1b\\\x1b]52;c;?\x07\x1b]50;?\x07");
    let actions = t.take_actions();
    assert_eq!(actions, [Action::Title(Some("rm -rf ~".to_owned()))]);
}

#[test]
fn titles_are_sanitised() {
    let mut t = term(10, 2);
    t.feed("\x1b]0;a\u{202E}b\u{9b}c\x07\x1b]2;\x07".as_bytes());
    assert_eq!(
        t.take_actions(),
        [
            Action::Title(Some("abc".to_owned())),
            Action::Title(Some(String::new()))
        ]
    );
}

fn titles(t: &mut Terminal) -> Vec<Option<String>> {
    t.take_actions()
        .into_iter()
        .filter_map(|a| match a {
            Action::Title(t) => Some(t),
            _ => None,
        })
        .collect()
}

#[test]
fn full_screen_apps_give_the_title_back() {
    let mc = Some("mc [user@Debian]:~".to_owned());
    // mc where terminfo has no title stack (smcup is only 1049h): the
    // title from before comes back when it leaves.
    let mut t = term(20, 4);
    t.feed(b"\x1b[?1049h\x1b]0;mc [user@Debian]:~\x07\x1b[?1049l");
    assert_eq!(titles(&mut t), [mc.clone(), None]);
    t.feed(b"\x1b]2;bash\x07\x1b[?1049h");
    t.feed(b"\x1b]0;mc [user@Debian]:~\x07");
    t.feed(b"\x1b[?1049l");
    assert_eq!(
        titles(&mut t),
        [Some("bash".to_owned()), mc.clone(), Some("bash".to_owned())]
    );
    // Byte by byte, and with other modes in the same sequence.
    for (enter, leave) in [("?1049h", "?1049l"), ("?1;1049h", "?1049;1l")] {
        let mut t = term(20, 4);
        let bytes = format!("\x1b[{enter}\x1b]0;mc\x07x\x1b[{leave}");
        for b in bytes.as_bytes() {
            t.feed(&[*b]);
        }
        assert_eq!(titles(&mut t), [Some("mc".to_owned()), None], "{enter}");
    }
    // With a title stack (xterm-256color smcup and rmcup), the app's own
    // restore and ours agree.
    let mut t = term(20, 4);
    t.feed(b"\x1b]2;bash\x07\x1b[?1049h\x1b[22;0;0t\x1b]0;mc\x07");
    t.feed(b"\x1b[?1049l\x1b[23;0;0t");
    assert_eq!(titles(&mut t).last(), Some(&Some("bash".to_owned())));
}

#[test]
fn titles_outside_full_screen_apps_stay() {
    // An app that leaves its title on purpose by setting it after the
    // alternate screen, and one that never changed it.
    let mut t = term(20, 4);
    t.feed(b"\x1b[?1049h\x1b[?1049l\x1b]0;job done\x07");
    assert_eq!(titles(&mut t), [Some("job done".to_owned())]);
    t.feed(b"\x1b[?1049hless\x1b[?1049l");
    assert_eq!(titles(&mut t), Vec::<Option<String>>::new());
    // An app that set the old title back itself.
    t.feed(b"\x1b[?1049h\x1b]0;vim\x07\x1b]0;job done\x07\x1b[?1049l");
    assert_eq!(
        titles(&mut t),
        [Some("vim".to_owned()), Some("job done".to_owned())]
    );
}

#[test]
fn clipboard_writes_need_confirmation() {
    let mut t = term(10, 2);
    // "hello" in base64, to the clipboard and to the primary selection.
    t.feed(b"\x1b]52;c;aGVsbG8=\x07\x1b]52;p;aGVsbG8=\x07");
    assert_eq!(
        t.take_actions(),
        [Action::ClipboardRequest("hello".to_owned())]
    );
}

#[test]
fn bell_is_reported() {
    let mut t = term(10, 2);
    t.feed(b"\x07");
    assert_eq!(t.take_actions(), [Action::Bell]);
}

#[test]
fn hyperlinks_are_kept_per_cell() {
    let mut t = term(20, 2);
    t.feed(b"\x1b]8;;https://example.com\x1b\\link\x1b]8;;\x1b\\ plain");
    assert_eq!(t.link_at(0, 0).as_deref(), Some("https://example.com"));
    assert_eq!(t.link_at(3, 0).as_deref(), Some("https://example.com"));
    assert_eq!(t.link_at(5, 0), None);
}

#[test]
fn bracketed_paste_and_focus_reports() {
    let mut t = term(10, 2);
    assert_eq!(t.paste("a\nb").bytes, b"a\rb");
    t.feed(b"\x1b[?2004h");
    assert_eq!(t.paste("a\nb").bytes, b"\x1b[200~a\rb\x1b[201~");
    assert_eq!(t.focus(false), None);
    t.feed(b"\x1b[?1004h");
    assert_eq!(t.focus(false).unwrap(), b"\x1b[O");
    assert_eq!(t.focus(true).unwrap(), b"\x1b[I");
}

#[test]
fn mouse_selection_copies_text() {
    let mut t = term(20, 3);
    t.feed(b"one two three\r\nfour");
    t.select_start(4, 0, false, SelectionKind::Simple);
    t.select_update(6, 0, true);
    assert_eq!(t.selection_text().as_deref(), Some("two"));
    // Selected cells are drawn inverted.
    assert!(cell(&t, 5, 0).flags.contains(Flags::INVERSE));
    t.select_start(9, 0, false, SelectionKind::Word);
    assert_eq!(t.selection_text().as_deref(), Some("three"));
    t.select_start(0, 1, false, SelectionKind::Line);
    assert_eq!(t.selection_text().as_deref(), Some("four\n"));
    t.select_clear();
    assert!(!t.has_selection());
}

#[test]
fn search_finds_text_in_scrollback() {
    let mut t = term(40, 3);
    t.feed(b"needle one\r\n");
    for i in 0..50 {
        t.feed(format!("filler {i}\r\n").as_bytes());
    }
    t.feed(b"Needle two (x)\r\n");
    t.search_open();
    t.search_set("needle");
    // Case-insensitive, nearest first.
    assert!(t.search_found());
    assert_eq!(t.selection_text().as_deref(), Some("Needle"));
    t.search_next(true);
    assert_eq!(t.selection_text().as_deref(), Some("needle"));
    assert!(t.display_offset() > 40);
    // Capitals make it case-sensitive; regex syntax is literal.
    t.search_set("Needle two (x)");
    assert_eq!(t.selection_text().as_deref(), Some("Needle two (x)"));
    t.search_set("absent");
    assert!(!t.search_found());
    // The search bar takes the bottom row.
    let (g, cur) = screen(&t);
    let bar: String = g.row(2).unwrap().iter().map(|c| c.ch).collect();
    assert!(bar.starts_with(" Find: absent"), "{bar}");
    assert!(bar.contains("no match"));
    assert_eq!(cur.unwrap().shape, CursorShape::Beam);
    t.search_close();
    assert!(!t.search_active());
}

#[test]
fn synchronized_updates_wait_for_the_end() {
    let mut t = term(10, 2);
    t.feed(b"\x1b[?2026hhidden");
    assert_eq!(line(&t, 0), "");
    assert!(t.sync_deadline().is_some());
    t.flush_sync();
    assert_eq!(line(&t, 0), "hidden");
    t.feed(b"\x1b[?2026h!\x1b[?2026l");
    assert_eq!(line(&t, 0), "hidden!");
}

#[test]
fn resize_reflows_and_keeps_history() {
    let mut t = term(10, 3);
    t.feed(b"abcdefghijkl");
    t.resize(6, 3);
    assert_eq!(line(&t, 0), "abcdef");
    assert_eq!(line(&t, 1), "ghijkl");
    t.resize(20, 3);
    assert_eq!(line(&t, 0), "abcdefghijkl");
    t.resize(0, 0);
    assert_eq!((t.cols(), t.rows()), (2, 1));
}

#[test]
fn cursor_shape_follows_decscusr_and_focus() {
    let mut t = term(10, 2);
    assert_eq!(screen(&t).1.unwrap().shape, CursorShape::Block);
    t.feed(b"\x1b[6 q");
    assert_eq!(screen(&t).1.unwrap().shape, CursorShape::Beam);
    t.feed(b"\x1b[4 q");
    assert_eq!(screen(&t).1.unwrap().shape, CursorShape::Underline);
    let mut g = Grid::new(1, 1);
    assert_eq!(
        t.draw_into(&mut g, false).unwrap().shape,
        CursorShape::Hollow
    );
    t.feed(b"\x1b[?25l");
    assert!(screen(&t).1.is_none());
}

#[test]
fn unchanged_rows_stay_clean() {
    let mut t = term(10, 3);
    let mut g = Grid::new(1, 1);
    t.feed(b"a\r\nb");
    t.draw_into(&mut g, true);
    g.clear_dirty();
    t.feed(b"c");
    t.draw_into(&mut g, true);
    assert_eq!(g.dirty_span(), Some((1, 1)));
}

#[test]
fn garbage_does_not_panic() {
    let mut t = term(7, 3);
    // A cheap deterministic byte soup heavy in escape introducers.
    let mut x: u32 = 0x1234_5678;
    let mut bytes = Vec::new();
    for _ in 0..200_000 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        let b = match x % 7 {
            0 => 0x1b,
            1 => b'[',
            2 => b';',
            3 => b'0' + (x >> 8) as u8 % 10,
            _ => (x >> 16) as u8,
        };
        bytes.push(b);
    }
    for chunk in bytes.chunks(97) {
        t.feed(chunk);
        let _ = t.take_actions();
    }
    t.resize(3, 2);
    t.feed(&bytes[..1000]);
    let _ = screen(&t);
}

#[test]
fn deleting_lines_while_scrolled_back_keeps_the_view_in_history() {
    // Three lines of history, viewed one line back.
    let mut t = Terminal::new(10, 5, &Settings::new(100));
    for i in 0..8 {
        t.feed(format!("line {i}\r\n").as_bytes());
    }
    t.scroll_lines(1);
    // Delete lines from the middle of the screen, again and again. None
    // of them goes into history, but alacritty_terminal moves the view
    // back for each one.
    for _ in 0..10 {
        t.feed(b"\x1b[3H\x1b[2M");
        let _ = screen(&t);
    }
    // The view stops at the oldest line instead of reaching past it.
    assert_eq!(line(&t, 0), "line 0");
    // A scroll region under a status line does the same.
    t.feed(b"\x1b[2;5r\x1b[5H");
    for _ in 0..10 {
        t.feed(b"\n");
        let _ = screen(&t);
    }
    assert_eq!(line(&t, 0), "line 0");
}

/// Inputs the `term_feed` fuzz target once crashed or hung on, run the way
/// it runs them (without its user actions). They are the files in
/// `fuzz/regressions/term_feed`.
#[test]
fn fuzz_regressions_do_not_panic() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fuzz/regressions/term_feed"
    );
    let mut count = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let data = std::fs::read(entry.unwrap().path()).unwrap();
        let Some((&split, stream)) = data.split_first() else {
            continue;
        };
        count += 1;
        let mut t = Terminal::new(20, 6, &Settings::new(50));
        let mut g = Grid::new(1, 1);
        for (i, chunk) in stream.chunks(usize::from(split % 64).max(1)).enumerate() {
            t.feed(chunk);
            let _ = t.take_actions();
            match (split as usize + i) % 11 {
                0 => t.resize(usize::from(chunk[0] % 30), usize::from(split % 9)),
                1 => t.scroll_lines(i32::from(chunk[0] as i8)),
                2 => {
                    t.select_start(usize::from(chunk[0]), 1, true, SelectionKind::Word);
                    let _ = t.selection_text();
                }
                3 => {
                    t.search_open();
                    t.search_set(&String::from_utf8_lossy(&chunk[..chunk.len().min(4)]));
                }
                4 => t.flush_sync(),
                _ => {}
            }
            let _ = t.draw_into(&mut g, i % 2 == 0);
        }
    }
    assert!(count >= 10, "only {count} regression inputs found");
}

#[test]
fn block_selection_from_the_right_half_of_the_last_column_is_empty() {
    let mut t = term(20, 6);
    t.feed(b"abcdefghijklmnopqrst\r\nabcdefghijklmnopqrst");
    // Alt+drag from the right half of the last cell, down and to its
    // left half: no whole cell is covered.
    t.select_start(19, 0, true, SelectionKind::Block);
    t.select_update(19, 1, false);
    assert_eq!(t.selection_text(), None);
    t.select_update(19, 1, true);
    assert_eq!(t.selection_text(), None);
    let _ = screen(&t);
    // From the left half it covers the last column.
    t.select_start(19, 0, false, SelectionKind::Block);
    t.select_update(19, 1, true);
    assert_eq!(t.selection_text().as_deref(), Some("t\nt"));
}

#[test]
fn copying_a_line_that_wraps_a_wide_character_takes_it_from_the_next_line() {
    // "中" does not fit in the last column, so it wraps and leaves a
    // spacer there.
    let mut t = Terminal::new(10, 3, &Settings::new(100));
    t.feed("123456789中x\r\nb\r\nc\r\nd\r\ne".as_bytes());
    // The wrapped line is now the oldest line of history.
    t.scroll_to_top();
    assert_eq!(line(&t, 0), "123456789");
    t.select_start(0, 0, false, SelectionKind::Simple);
    t.select_update(9, 0, true);
    assert_eq!(t.selection_text().as_deref(), Some("123456789中"));
    t.select_start(0, 0, false, SelectionKind::Block);
    t.select_update(9, 0, true);
    assert_eq!(t.selection_text().as_deref(), Some("123456789中"));
    t.select_start(3, 0, false, SelectionKind::Line);
    assert_eq!(t.selection_text().as_deref(), Some("123456789中x\n"));

    // With a line above it, upstream would have added that line's first
    // character.
    let mut t = Terminal::new(10, 3, &Settings::new(100));
    t.feed("a\r\n123456789中x".as_bytes());
    t.select_start(0, 1, false, SelectionKind::Simple);
    t.select_update(9, 1, true);
    assert_eq!(t.selection_text().as_deref(), Some("123456789中"));
}

#[test]
fn deleting_a_wide_character_leaves_no_spacer_under_the_cursor() {
    // CSI P on "中" at the start of the line moves its spacer to column 0,
    // where the cursor is.
    let mut t = term(10, 2);
    t.feed("中x\r\x1b[P".as_bytes());
    let (_, cursor) = screen(&t);
    assert_eq!(cursor.map(|c| (c.x, c.y)), Some((0, 0)));
    // The left-over spacer shows as a blank cell.
    assert_eq!(line(&t, 0), " x");
}

#[test]
fn a_synchronized_update_keeps_the_view_in_history() {
    let mut t = Terminal::new(10, 5, &Settings::new(100));
    for i in 0..8 {
        t.feed(format!("line {i}\r\n").as_bytes());
    }
    t.scroll_lines(1);
    // The same deletes as above, held back by a synchronized update and
    // applied when it ends.
    t.feed(b"\x1b[?2026h");
    for _ in 0..10 {
        t.feed(b"\x1b[3H\x1b[2M");
    }
    t.flush_sync();
    let _ = screen(&t);
    assert_eq!(line(&t, 0), "line 0");
}

#[test]
fn searching_past_a_wide_character_that_was_overwritten_ends() {
    // From a fuzzer find: narrowing the terminal leaves a line ending in
    // a spacer that says a wide character goes on at the start of the
    // next line, and "M" then overwrites that character. Upstream's
    // search loops forever on such a line.
    let mut t = Terminal::new(20, 6, &Settings::new(50));
    t.feed(b"M\xa5\xe4");
    t.resize(18, 1);
    t.feed(b"\xa2\x95\x00\xff\xff\xe4\xa2\x95\x00\x08\xcd");
    t.resize(25, 1);
    t.feed(b"\xa5\xe4\xa2\x95\x00\x00\x1b\x00\x08\xa2\x08");
    t.resize(8, 1);
    t.feed(b"M");
    t.scroll_lines(1);
    t.search_open();
    t.search_set(" ");
    let _ = screen(&t);
}

#[test]
fn prompt_line_is_the_text_before_the_cursor() {
    let mut t = term(40, 5);
    t.feed(b"total 0\r\nuser@Debian:~/Downloads$ ");
    assert_eq!(
        t.prompt_line().as_deref(),
        Some("user@Debian:~/Downloads$ ")
    );
    assert_eq!(
        t.prompt_line()
            .as_deref()
            .and_then(ferossh_term::prompt_dir)
            .map(|d| d.path),
        Some(b"~/Downloads".to_vec())
    );
    t.feed(b"ls");
    assert_eq!(
        t.prompt_line().as_deref(),
        Some("user@Debian:~/Downloads$ ls")
    );
    // Full-screen programs draw no prompt.
    t.feed(b"\x1b[?1049h");
    assert_eq!(t.prompt_line(), None);
}

#[test]
fn all_text_holds_scrollback_and_screen() {
    let mut t = Terminal::new(10, 5, &Settings::new(20));
    for i in 0..30 {
        t.feed(format!("line {i}\r\n").as_bytes());
    }
    t.feed(b"$ ");
    let all = t.all_text();
    // 20 lines of history plus the screen, oldest first.
    assert_eq!(all.first().unwrap(), "line 6");
    assert_eq!(all[all.len() - 2], "line 29");
    assert_eq!(all.last().unwrap(), "$");
    assert_eq!(all.len(), 25);
    // Scrolling back does not change what is saved.
    t.scroll_to_top();
    assert_eq!(t.all_text(), all);
}

#[test]
fn all_text_joins_wrapped_lines_and_keeps_wide_characters() {
    let mut t = term(5, 4);
    t.feed("abcdefgh\r\n漢字x\r\n".as_bytes());
    assert_eq!(t.all_text(), vec!["abcdefgh", "漢字x"]);
    let mut t = term(20, 4);
    t.feed(b"a\tb\r\n");
    assert_eq!(t.all_text(), vec!["a       b"]);
    // Blank lines in the middle stay; the empty screen below the text goes.
    let mut t = term(10, 6);
    t.feed(b"one\r\n\r\ntwo\r\n");
    assert_eq!(t.all_text(), vec!["one", "", "two"]);
    assert!(term(10, 4).all_text().is_empty());
}

#[test]
fn input_line_reads_what_was_typed_after_the_prompt() {
    let mut t = term(20, 5);
    t.feed(b"total 0\r\nuser@h:~$ ");
    let mut mark = t.input_mark().unwrap();
    assert_eq!(mark.prompt(), "user@h:~$ ");
    t.feed(b"git st");
    let line = t.input_line(&mut mark).unwrap();
    assert_eq!(line.before, "git st");
    assert_eq!(line.after, "");
    // Left arrow: the cursor is inside the line.
    t.feed(b"\x08\x08");
    let line = t.input_line(&mut mark).unwrap();
    assert_eq!(line.before, "git ");
    assert_eq!(line.after, "st");
    // A line that wraps onto the next row.
    t.feed(b"\x1b[Kstatus --short --branch");
    let line = t.input_line(&mut mark).unwrap();
    assert_eq!(line.before, "git status --short --branch");
    // Output moves the cursor off the line.
    t.feed(b"\r\n## main\r\n");
    assert_eq!(t.input_line(&mut mark), None);
}

#[test]
fn input_line_follows_a_prompt_redrawn_elsewhere() {
    let mut t = term(30, 6);
    t.feed(b"a\r\nb\r\n$ ");
    let mut mark = t.input_mark().unwrap();
    t.feed(b"ls -l");
    // Ctrl+L: the screen is cleared and the prompt drawn at the top.
    t.feed(b"\x1b[H\x1b[2J$ ls -l");
    assert_eq!(t.input_line(&mut mark).unwrap().before, "ls -l");
    t.feed(b"a");
    assert_eq!(t.input_line(&mut mark).unwrap().before, "ls -la");
}

#[test]
fn input_line_stops_at_a_right_hand_prompt() {
    let mut t = term(40, 3);
    // zsh draws the right-hand prompt with the prompt, before typing.
    t.feed(b"% \x1b[34G[main]\x1b[3G");
    let mut mark = t.input_mark().unwrap();
    t.feed(b"make");
    let line = t.input_line(&mut mark).unwrap();
    assert_eq!(line.before, "make");
    assert_eq!(line.after, "");
}

#[test]
fn input_mark_is_none_on_the_alternate_screen() {
    let mut t = term(20, 5);
    t.feed(b"$ ");
    let mut mark = t.input_mark().unwrap();
    t.feed(b"\x1b[?1049h");
    assert!(t.input_mark().is_none());
    assert_eq!(t.input_line(&mut mark), None);
}

#[test]
fn input_text_reads_the_line_after_enter() {
    let mut t = term(20, 5);
    t.feed(b"$ ");
    let mark = t.input_mark().unwrap();
    t.feed(b"echo one two three four");
    t.feed(b"\r\none two three four\r\n$ ");
    assert_eq!(
        t.input_text(&mark).as_deref(),
        Some("echo one two three four")
    );
}

#[test]
fn a_gap_inside_a_command_is_not_a_right_hand_prompt() {
    let mut t = term(40, 4);
    t.feed(b"$ ");
    let mut mark = t.input_mark().unwrap();
    t.feed(b"echo \"a   b\"");
    assert_eq!(t.input_line(&mut mark).unwrap().before, "echo \"a   b\"");
    // The cursor before the gap: text still follows it.
    t.feed(b"\x1b[5D");
    let line = t.input_line(&mut mark).unwrap();
    assert_eq!(line.after, "   b\"");
    t.feed(b"\r\na   b\r\n$ ");
    assert_eq!(t.input_text(&mark).as_deref(), Some("echo \"a   b\""));
}

#[test]
fn a_gap_inside_a_command_at_the_edge_is_not_a_right_hand_prompt() {
    // `echo "a   b"` leaves two blank cells on a 16-column row.
    let mut t = term(16, 4);
    t.feed(b"$ ");
    let mut mark = t.input_mark().unwrap();
    t.feed(b"echo \"a   b\"");
    t.feed(b"\x1b[5D");
    let line = t.input_line(&mut mark).unwrap();
    assert_eq!(line.before, "echo \"a");
    assert_eq!(line.after, "   b\"");
    t.feed(b"\r\na   b\r\n$ ");
    assert_eq!(t.input_text(&mark).as_deref(), Some("echo \"a   b\""));
}

#[test]
fn a_right_hand_prompt_one_cell_from_the_edge_is_cut() {
    let mut t = term(40, 3);
    // zsh's RPROMPT, one cell in from the edge.
    t.feed(b"% \x1b[34G[main]\x1b[3G");
    let mark = t.input_mark().unwrap();
    t.feed(b"make\r\n");
    assert_eq!(t.input_text(&mark).as_deref(), Some("make"));
}

#[test]
fn input_line_follows_a_command_wrapped_over_many_rows() {
    // 350 characters on 20 columns: 18 rows.
    let mut t = term(20, 30);
    t.feed(b"$ ");
    let mut mark = t.input_mark().unwrap();
    let cmd = "x".repeat(350);
    t.feed(cmd.as_bytes());
    assert_eq!(t.input_line(&mut mark).unwrap().before, cmd);
    assert!(t.input_here(&mark));
    t.feed(b"\r\n$ ");
    assert_eq!(t.input_text(&mark).as_deref(), Some(cmd.as_str()));
}

#[test]
fn input_text_is_none_for_a_line_longer_than_any_kept() {
    let mut t = term(20, 200);
    t.feed(b"$ ");
    let mark = t.input_mark().unwrap();
    t.feed(b"echo safe");
    t.feed(" ".repeat(2200).as_bytes());
    t.feed(b"other\r\n$ ");
    assert_eq!(t.input_text(&mark), None);
}

#[test]
fn input_line_follows_a_long_line_of_wide_characters() {
    // 550 double-width characters on 20 columns: 55 rows.
    let mut t = term(20, 80);
    t.feed(b"$ ");
    let mut mark = t.input_mark().unwrap();
    let cmd = "\u{754c}".repeat(550);
    t.feed(cmd.as_bytes());
    assert_eq!(t.input_line(&mut mark).unwrap().before, cmd);
    // An odd width leaves a blank cell at each row's end.
    let mut t = term(19, 130);
    t.feed(b"$ ");
    let mut mark = t.input_mark().unwrap();
    let cmd = "\u{754c}".repeat(1024);
    t.feed(cmd.as_bytes());
    assert_eq!(t.input_line(&mut mark).unwrap().before, cmd);
}

/// A size from a hostile tmux server (up to 10,000 x 10,000) is clamped
/// instead of allocating gigabytes.
#[test]
fn grid_size_is_capped() {
    let mut t = Terminal::new(10_000, 10_000, &Settings::default());
    assert_eq!((t.cols(), t.rows()), (MAX_COLS, MAX_ROWS));
    t.resize(80, 24);
    assert_eq!((t.cols(), t.rows()), (80, 24));
    t.resize(usize::MAX, usize::MAX);
    assert_eq!((t.cols(), t.rows()), (MAX_COLS, MAX_ROWS));
}
