//! [`Tmux`] against a real tmux: attach, split, type, save the layout,
//! attach again from a fresh controller (another PC), switch layout mode,
//! and detach. tmux runs as `tmux -C` over pipes, which speaks the same
//! protocol as `-CC` without the terminal, so the test adds the DCS that
//! `-CC` would write. Skipped where tmux is missing.
//!
//! With `FEROSSH_TMUX_CONTAINER` set to a running container (one of the
//! `interop/` images), tmux runs inside it instead, which is how CI covers
//! other tmux versions.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use ferossh_tmuxcc::saved::Look;
use ferossh_tmuxcc::{MIN_VERSION, Version, WINDOW_SIZES_VERSION};

use ferossh_ipc::Message;
use ferossh_zmodem::session::Step;

use crate::layout::{Dir, PaneId as Native, Workspace};
use crate::ssh::Effect;
use crate::tmux::{Action, Mode, Tmux};
use crate::tmux_zmodem::{CHANNEL, Engines};
use crate::zmodem::Transfer;

/// One tmux server for the test, on its own socket.
struct Server {
    socket: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = tmux().args(["-L", &self.socket, "kill-server"]).status();
    }
}

/// An offer to detach other clients: (have, want, others).
type Crowded = ((u16, u16), (u16, u16), u32);

/// A control client and what the window would hold.
struct Harness {
    child: Child,
    stdin: ChildStdin,
    output: Receiver<Vec<u8>>,
    tmux: Tmux,
    ws: Workspace,
    /// Each native pane's size and everything fed to it.
    panes: BTreeMap<Native, ((u16, u16), Vec<u8>)>,
    gateway_shown: bool,
    /// The session names the saved looks gave new panes.
    names: BTreeMap<Native, String>,
    pickers: Vec<Vec<String>>,
    notices: Vec<String>,
    /// Offers to detach other clients: (have, want, others).
    crowded: Vec<Crowded>,
    /// Everything tmux sent, for a failing test to show.
    seen: Vec<u8>,
    /// The ZMODEM engines every pane's output passes, as in the window.
    zmodem: Engines,
    /// What the engines said about transfers, by pane.
    zmodem_said: Vec<(Native, Message)>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `tmux`, here or in `FEROSSH_TMUX_CONTAINER`, with the shell the tests
/// expect.
fn tmux() -> Command {
    match std::env::var("FEROSSH_TMUX_CONTAINER") {
        Ok(id) if !id.is_empty() => {
            let mut c = Command::new("docker");
            c.args([
                "exec",
                "-i",
                "-e",
                "SHELL=/bin/sh",
                "-e",
                "PS1=$ ",
                &id,
                "tmux",
            ]);
            c
        }
        _ => {
            let mut c = Command::new("tmux");
            c.env("SHELL", "/bin/sh").env("PS1", "$ ");
            c
        }
    }
}

/// Whether the host tmux runs on (the container, if any) has `program`.
fn has_program(program: &str) -> bool {
    let check = format!("command -v {program}");
    let mut c = match std::env::var("FEROSSH_TMUX_CONTAINER") {
        Ok(id) if !id.is_empty() => {
            let mut c = Command::new("docker");
            c.args(["exec", &id, "sh", "-c", &check]);
            c
        }
        _ => {
            let mut c = Command::new("sh");
            c.args(["-c", &check]);
            c
        }
    };
    c.output().is_ok_and(|o| o.status.success())
}

fn tmux_available() -> bool {
    let found = tmux().arg("-V").output().is_ok_and(|o| o.status.success());
    if !found {
        assert!(
            std::env::var_os("FEROSSH_REQUIRE_TMUX").is_none(),
            "FEROSSH_REQUIRE_TMUX is set but tmux is missing"
        );
        eprintln!("tmux not found; skipping");
    }
    found
}

impl Harness {
    fn attach(server: &Server, preferred: Mode) -> Self {
        Self::start(
            server,
            preferred,
            &["new-session", "-A", "-s", "e2e", "-x", "80", "-y", "24"],
            |_| {},
        )
    }

    /// A control client running tmux command `args`; `prep` is done to
    /// the controller first (what was typed before tmux started).
    fn start(
        server: &Server,
        preferred: Mode,
        args: &[&str],
        prep: impl FnOnce(&mut Tmux),
    ) -> Self {
        let mut child = tmux()
            .args(["-L", &server.socket, "-f", "/dev/null", "-C"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let (tx, output) = channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 65536];
            while let Ok(n) = stdout.read(&mut buf) {
                if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        let (ws, gateway) = Workspace::new();
        let mut h = Self {
            child,
            stdin,
            output,
            tmux: Tmux::new(gateway, preferred, 1000),
            ws,
            panes: BTreeMap::new(),
            gateway_shown: false,
            names: BTreeMap::new(),
            pickers: Vec::new(),
            notices: Vec::new(),
            crowded: Vec::new(),
            seen: Vec::new(),
            zmodem: Engines::default(),
            zmodem_said: Vec::new(),
        };
        prep(&mut h.tmux);
        // What `tmux -CC` writes before its first line.
        let actions = h.tmux.feed(&mut h.ws, b"\x1bP1000p");
        h.apply(actions);
        h
    }

    fn apply(&mut self, actions: Vec<Action>) {
        for a in actions {
            match a {
                Action::Write(bytes) => {
                    let _ = self.stdin.write_all(&bytes);
                }
                Action::Create {
                    native,
                    cols,
                    rows,
                    look,
                    ..
                } => {
                    self.panes.insert(native, ((cols, rows), Vec::new()));
                    if let Some(name) = look.name {
                        self.names.insert(native, name);
                    }
                }
                Action::Feed { native, bytes } => {
                    let step = self.zmodem.output(native, &bytes, Instant::now());
                    self.zmodem_step(native, step);
                }
                Action::Resize { native, cols, rows } => {
                    if let Some(p) = self.panes.get_mut(&native) {
                        p.0 = (cols, rows);
                    }
                }
                Action::Remove { native } => {
                    self.panes.remove(&native);
                }
                Action::Named { natives, name } => {
                    for n in natives {
                        match &name {
                            Some(name) => self.names.insert(n, name.clone()),
                            None => self.names.remove(&n),
                        };
                    }
                }
                Action::ShowGateway => self.gateway_shown = true,
                Action::Picker(names) => self.pickers.push(names),
                Action::Notice(text) => self.notices.push(text),
                Action::Crowded {
                    have, want, others, ..
                } => {
                    self.crowded.push((have, want, others));
                }
                _ => {}
            }
        }
        let _ = self.stdin.flush();
    }

    /// Carries out what pane `native`'s ZMODEM engine decided, as
    /// `Window::run_tmux_zmodem` does.
    fn zmodem_step(&mut self, native: Native, step: Step) {
        for msg in step.ui {
            match msg {
                Message::Data { bytes, .. } => {
                    if let Some(p) = self.panes.get_mut(&native) {
                        p.1.extend_from_slice(&bytes);
                    }
                }
                msg => self.zmodem_said.push((native, msg)),
            }
        }
        if !step.server.is_empty() {
            let actions = self.tmux.input_raw(native, &step.server);
            self.apply(actions);
        }
    }

    /// The window's answers for pane `native`'s engine.
    fn zmodem_effects(&mut self, native: Native, effects: Vec<Effect>) {
        for e in effects {
            if let Effect::Send(msg) = e
                && let Some(step) = self.zmodem.answer(native, &msg, Instant::now())
            {
                self.zmodem_step(native, step);
            }
        }
    }

    /// Runs a ZMODEM transfer in pane `native` to its end, with the
    /// window's side `transfer`; returns how it ended ("" when well).
    fn zmodem_transfer(&mut self, native: Native, mut transfer: Transfer) -> String {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            for (pane, msg) in std::mem::take(&mut self.zmodem_said) {
                assert_eq!(pane, native);
                let ended = match &msg {
                    Message::ZmodemEnd { error, .. } => Some(error.clone()),
                    _ => None,
                };
                let (effects, over) = transfer.on_worker(msg);
                self.zmodem_effects(native, effects);
                if let Some(error) = ended {
                    assert!(over);
                    return error;
                }
            }
            assert!(Instant::now() < end, "the transfer timed out");
            for (pane, step) in self.zmodem.tick(Instant::now()) {
                self.zmodem_step(pane, step);
            }
            if let Ok(bytes) = self.output.recv_timeout(Duration::from_millis(20)) {
                self.seen.extend_from_slice(&bytes);
                let actions = self.tmux.feed(&mut self.ws, &bytes);
                self.apply(actions);
            }
        }
    }

    /// Feeds tmux's output until `done` holds.
    fn until(&mut self, what: &str, mut done: impl FnMut(&Self) -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !done(self) {
            let left = end.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "timed out waiting for {what}");
            match self
                .output
                .recv_timeout(left.min(Duration::from_millis(100)))
            {
                Ok(bytes) => {
                    self.seen.extend_from_slice(&bytes);
                    let actions = self.tmux.feed(&mut self.ws, &bytes);
                    self.apply(actions);
                }
                Err(RecvTimeoutError::Timeout) => {
                    for (pane, step) in self.zmodem.tick(Instant::now()) {
                        self.zmodem_step(pane, step);
                    }
                }
                // `tmux -C` ends without the string terminator `-CC`
                // writes; add it.
                Err(RecvTimeoutError::Disconnected) if self.tmux.active() => {
                    let actions = self.tmux.feed(&mut self.ws, b"\x1b\\");
                    self.apply(actions);
                }
                Err(_) => {}
            }
        }
    }

    /// Pane size reports as the window's layout pass would make them.
    fn sizes(&mut self, cells: impl Fn(Native) -> (u16, u16)) {
        let actions = self.tmux.sync_sizes(&self.ws, &|n| Some(cells(n)));
        self.apply(actions);
    }

    fn save(&mut self, look: impl Fn(Native) -> Look) {
        let actions = self.tmux.sync_saved(&self.ws, &look);
        self.apply(actions);
    }

    fn text(&self, native: Native) -> String {
        String::from_utf8_lossy(&self.panes[&native].1).into_owned()
    }

    fn shown(&self) -> usize {
        self.ws.all_panes().len()
    }
}

fn tmux_cmd(server: &Server, args: &[&str]) -> String {
    let out = tmux()
        .args(["-L", &server.socket])
        .args(args)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// The tmux under test, from `tmux -V` ("tmux 3.2a").
fn version() -> Version {
    let out = tmux().arg("-V").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    Version::parse(text.trim().trim_start_matches("tmux ")).unwrap()
}

#[test]
fn real_tmux_round_trip() {
    if !tmux_available() {
        return;
    }
    if version() < WINDOW_SIZES_VERSION {
        eprintln!(
            "tmux {} has no per-window sizes; see older_tmux_*",
            version()
        );
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-{}", std::process::id()),
    };
    let mut a = Harness::attach(&server, Mode::Ferossh);
    a.until("the first pane", |h| h.shown() == 1 && !h.panes.is_empty());
    let first = a.ws.all_panes()[0];
    assert_ne!(first, a.tmux.gateway);
    assert_eq!(a.tmux.mode(), Mode::Ferossh);
    assert_eq!(
        tmux_cmd(
            &server,
            &["show-options", "-v", "-t", "e2e", "@ferossh-mode"]
        ),
        "ferossh"
    );

    // Each native pane sizes its own window.
    a.sizes(|_| (100, 30));
    a.until("the new size", |h| h.panes[&first].0 == (100, 30));

    // Typing reaches the shell, and its output comes back.
    let actions = a.tmux.input(first, b"echo one-$((40+2))\r");
    a.apply(actions);
    a.until("the echo", |h| h.text(first).contains("one-42"));

    // A native split is a new tmux window beside the pane.
    let actions = a.tmux.split(first, Dir::Right);
    a.apply(actions);
    a.until("the split", |h| h.shown() == 2);
    let second = a.ws.focused();
    assert_ne!(second, first);
    assert_eq!(a.ws.tabs.len(), 1);
    a.sizes(|n| if n == first { (60, 30) } else { (40, 30) });
    a.until("both sizes", |h| {
        h.panes[&first].0 == (60, 30) && h.panes[&second].0 == (40, 30)
    });
    let actions = a.tmux.input(second, b"echo two\r");
    a.apply(actions);
    a.until("the second echo", |h| h.text(second).contains("two"));
    // A program like htop or vim turns on application cursor keys and
    // keypad, and click reports in SGR form.
    let actions = a.tmux.input(
        second,
        b"printf '\\033[?1h\\033=\\033[?1000h\\033[?1006h'\r",
    );
    a.apply(actions);
    a.until("the mouse modes", |_| {
        tmux_cmd(
            &server,
            &["list-panes", "-s", "-t", "e2e", "-F", "#{mouse_sgr_flag}"],
        )
        .contains('1')
    });
    // The second session gets a name: its window takes it in tmux.
    let actions = a.tmux.rename(second, Some("db one"));
    a.apply(actions);
    a.until("the window name", |_| {
        tmux_cmd(
            &server,
            &["list-windows", "-t", "e2e", "-F", "#{window_name}"],
        )
        .lines()
        .any(|l| l == "db one")
    });
    a.save(|n| Look {
        font: Some("Consolas".into()),
        size: Some(if n == first { 10.0 } else { 18.0 }),
        theme: Some("Nord".into()),
        name: (n == second).then(|| "db one".to_owned()),
    });
    a.until("the saved layout", |_| {
        tmux_cmd(
            &server,
            &["show-options", "-v", "-t", "e2e", "@ferossh-layout"],
        )
        .contains("tab=r500(")
    });

    // Another PC attaches: same tab, same split, history back.
    let mut b = Harness::attach(&server, Mode::Ferossh);
    b.until("the restored panes", |h| {
        h.shown() == 2 && h.panes.values().all(|p| !p.1.is_empty())
    });
    assert_eq!(b.ws.tabs.len(), 1);
    let restored = b.ws.all_panes();
    assert!(b.text(restored[0]).contains("one-42"));
    assert!(b.text(restored[1]).contains("two"));
    // The name comes back with the pane, and only there.
    assert_eq!(
        b.names.iter().collect::<Vec<_>>(),
        [(&restored[1], &"db one".to_owned())]
    );
    // The same mouse modes come back, and no motion reports (1003),
    // which would type garbage at the shell once htop is gone.
    let modes = b.text(restored[1]);
    assert!(modes.contains("\x1b[?1000h\x1b[?1006h"), "{modes:?}");
    assert!(!modes.contains("\x1b[?1003h"), "{modes:?}");
    // Arrow keys go out as vim asked for them (ESC O A, not ESC [ A).
    let mut term = ferossh_term::Terminal::new(40, 30, &ferossh_term::Settings::default());
    term.feed(modes.as_bytes());
    assert_eq!(
        term.key(ferossh_term::Key::Up, ferossh_term::Mods::default()),
        Some(b"\x1bOA".to_vec()),
        "{modes:?}"
    );
    assert!(!b.text(restored[0]).contains("\x1b[?1000h"));
    drop(b);

    // tmux layout: each window becomes a tab, and splits are tmux's.
    let actions = a.tmux.set_mode(Mode::Tmux);
    a.apply(actions);
    a.until("tabs per window", |h| {
        h.ws.tabs.len() == 2 && h.shown() == 2
    });
    assert_eq!(a.tmux.mode(), Mode::Tmux);
    let pane = a.ws.focused();
    let actions = a.tmux.split(pane, Dir::Down);
    a.apply(actions);
    a.until("the tmux split", |h| h.shown() == 3);
    let tab = a.ws.tab_of(a.ws.focused()).unwrap();
    assert_eq!(a.ws.tabs[tab].root.panes().len(), 2);
    assert_eq!(
        tmux_cmd(
            &server,
            &["list-panes", "-t", "e2e", "-s", "-F", "#{pane_id}"]
        )
        .lines()
        .count(),
        3
    );

    // Closing a pane closes it in tmux.
    let closing = a.ws.focused();
    let actions = a.tmux.close(closing);
    a.apply(actions);
    a.until("the closed pane", |h| {
        h.shown() == 2 && !h.panes.contains_key(&closing)
    });

    // The picker offers the other sessions.
    tmux_cmd(&server, &["new-session", "-d", "-s", "other"]);
    let actions = a.tmux.pick_session();
    a.apply(actions);
    a.until("the picker", |h| !h.pickers.is_empty());
    assert_eq!(a.pickers[0], ["other"]);

    // Detaching brings the gateway back; tmux keeps the session.
    let actions = a.tmux.detach();
    a.apply(actions);
    a.until("the detach", |h| h.gateway_shown && !h.tmux.active());
    assert_eq!(a.ws.all_panes(), [a.tmux.gateway]);
    assert!(a.panes.is_empty());
    assert!(tmux_cmd(&server, &["list-sessions", "-F", "#{session_name}"]).contains("e2e"));
}

/// tmux 3.0 to 3.2 cannot size windows one by one, so FeroSSH layout falls
/// back to tmux layout, says so, and everything else still works:
/// typing, tmux splits, reattach with history and mouse modes, detach.
#[test]
fn older_tmux_falls_back_to_tmux_layout() {
    if !tmux_available() {
        return;
    }
    let v = version();
    if v < MIN_VERSION || v >= WINDOW_SIZES_VERSION {
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-old-{}", std::process::id()),
    };
    let mut a = Harness::attach(&server, Mode::Ferossh);
    a.until("the first pane", |h| h.shown() == 1 && !h.panes.is_empty());
    assert_eq!(a.tmux.mode(), Mode::Tmux);
    assert!(
        a.notices.iter().any(|n| n.contains("older than 3.3")),
        "{:?}",
        a.notices
    );
    let first = a.ws.all_panes()[0];
    let actions = a.tmux.input(first, b"echo one-$((40+2))\r");
    a.apply(actions);
    a.until("the echo", |h| h.text(first).contains("one-42"));

    let actions = a.tmux.split(first, Dir::Down);
    a.apply(actions);
    a.until("the tmux split", |h| h.shown() == 2);
    assert_eq!(a.ws.tabs.len(), 1);
    let second = a.ws.focused();
    let actions = a
        .tmux
        .input(second, b"printf '\\033[?1000h\\033[?1006h'; echo two\r");
    a.apply(actions);
    a.until("the second echo", |h| h.text(second).contains("two"));
    a.until("the mouse modes", |_| {
        tmux_cmd(
            &server,
            &["list-panes", "-s", "-t", "e2e", "-F", "#{mouse_sgr_flag}"],
        )
        .contains('1')
    });

    // Another PC attaches: the same split and history, the same mouse
    // modes and no motion reports.
    let mut b = Harness::attach(&server, Mode::Ferossh);
    b.until("the restored panes", |h| {
        h.shown() == 2 && h.panes.values().all(|p| !p.1.is_empty())
    });
    assert_eq!(b.ws.tabs.len(), 1);
    let texts: Vec<String> = b.ws.all_panes().iter().map(|&n| b.text(n)).collect();
    assert!(texts.iter().any(|t| t.contains("one-42")), "{texts:?}");
    let modes = texts.iter().find(|t| t.contains("two")).unwrap();
    assert!(modes.contains("\x1b[?1000h\x1b[?1006h"), "{modes:?}");
    assert!(!modes.contains("\x1b[?1003h"), "{modes:?}");
    drop(b);

    let actions = a.tmux.detach();
    a.apply(actions);
    a.until("the detach", |h| h.gateway_shown && !h.tmux.active());
    assert!(tmux_cmd(&server, &["list-sessions", "-F", "#{session_name}"]).contains("e2e"));
}

/// tmux before 3.0 is refused with a message and the client detaches;
/// the session stays. (Over pipes tmux 2.6 then prints no `%exit`, which
/// it does with `-CC` on a terminal, so the test checks tmux's side.)
#[test]
fn too_old_tmux_is_refused() {
    if !tmux_available() || version() >= MIN_VERSION {
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-ancient-{}", std::process::id()),
    };
    let mut a = Harness::attach(&server, Mode::Ferossh);
    a.until("the refusal", |h| !h.notices.is_empty());
    assert!(
        a.notices[0].contains("needs tmux 3.0 or later"),
        "{:?}",
        a.notices
    );
    assert!(a.panes.is_empty());
    a.until("the detach", |_| {
        tmux_cmd(&server, &["list-clients", "-F", "#{client_name}"]).is_empty()
    });
    assert!(tmux_cmd(&server, &["list-sessions", "-F", "#{session_name}"]).contains("e2e"));
}

#[test]
fn real_tmux_other_client_keeping_the_window_small_is_detached() {
    if !tmux_available() || version() < WINDOW_SIZES_VERSION {
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-crowd-{}", std::process::id()),
    };
    // A client left behind (another PC, or a dropped connection) asked
    // for a small window.
    let mut old = Harness::attach(&server, Mode::Ferossh);
    old.until("the old client's pane", |h| !h.panes.is_empty());
    old.sizes(|_| (60, 20));
    old.until("the small size", |h| {
        h.panes.values().any(|p| p.0 == (60, 20)) && h.crowded.is_empty()
    });

    // A client of another session, which must stay.
    let _ = tmux_cmd(&server, &["new-session", "-d", "-s", "other"]);
    let mut bystander = tmux()
        .args(["-L", &server.socket, "-C", "attach", "-t", "other"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let mut b = Harness::attach(&server, Mode::Ferossh);
    b.until("the pane", |h| !h.panes.is_empty());
    b.sizes(|_| (100, 30));
    // tmux keeps the window at the smallest client's size; FeroSSH asks.
    b.until("the offer to detach", |h| !h.crowded.is_empty());
    assert_eq!(b.crowded, [((60, 20), (100, 30), 1)]);
    let actions = b.tmux.detach_others(None);
    b.apply(actions);
    b.until("the full size", |h| {
        h.panes.values().all(|p| p.0 == (100, 30))
    });
    let clients = tmux_cmd(&server, &["list-clients", "-F", "#{session_name}"]);
    let mut clients: Vec<&str> = clients.lines().collect();
    clients.sort_unstable();
    assert_eq!(clients, ["e2e", "other"]);
    let _ = bystander.kill();
    let _ = bystander.wait();
}

#[test]
fn real_tmux_counts_the_other_clients_of_the_session() {
    if !tmux_available() || version() < MIN_VERSION {
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-shared-{}", std::process::id()),
    };
    let mut a = Harness::attach(&server, Mode::Tmux);
    a.until("the first client's pane", |h| !h.panes.is_empty());
    a.until("the first count", |h| !h.tmux.maybe_shared());
    assert_eq!(a.tmux.others_attached(), 0);

    // A second connection to the same session: both know of the other,
    // the first from tmux's notification.
    let mut b = Harness::attach(&server, Mode::Tmux);
    b.until("the second client's pane", |h| !h.panes.is_empty());
    b.until("the second client's count", |h| {
        h.tmux.others_attached() == 1
    });
    a.until("the first client told", |h| h.tmux.others_attached() == 1);
    assert!(a.tmux.maybe_shared() && b.tmux.maybe_shared());

    // The second one leaves by detaching: the session and its window stay
    // for the first, which counts itself alone again (tmux 3.2 and later
    // tell control clients when another detaches).
    let actions = b.tmux.detach();
    b.apply(actions);
    b.until("the detach", |h| !h.tmux.active());
    if version() >= (Version { major: 3, minor: 2 }) {
        a.until("the first client alone", |h| !h.tmux.maybe_shared());
    }
    assert!(a.tmux.active());
    assert_eq!(a.shown(), 1);
    let windows = tmux_cmd(
        &server,
        &["list-windows", "-t", "e2e", "-F", "#{window_id}"],
    );
    assert_eq!(windows.lines().count(), 1, "{windows}");
}

#[test]
fn real_tmux_split_in_the_same_directory() {
    // Older tmux is refused before any pane appears.
    if !tmux_available() || version() < MIN_VERSION {
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-here-{}", std::process::id()),
    };
    let mut a = Harness::attach(&server, Mode::Ferossh);
    a.until("the first pane", |h| h.shown() == 1 && !h.panes.is_empty());
    let first = a.ws.all_panes()[0];
    // A space and a `#`, which tmux would read as a format.
    let dir = format!("/tmp/ferossh here #{}", std::process::id());
    let line = format!("mkdir -p '{dir}' && cd '{dir}' && echo in-$((40+2))\r");
    let actions = a.tmux.input(first, line.as_bytes());
    a.apply(actions);
    a.until("the cd", |h| h.text(first).contains("in-42"));

    // Older tmux falls back to tmux layout: a tmux split; both start
    // there.
    let actions = a.tmux.split(first, Dir::Right);
    a.apply(actions);
    a.until("the split", |h| h.shown() == 2);
    let second = a.ws.focused();
    assert_ne!(second, first);
    let actions = a.tmux.input(second, b"echo \"at:$(pwd):\"\r");
    a.apply(actions);
    a.until("the new pane's directory", |h| {
        h.text(second).contains(&format!("at:{dir}:"))
    });
    let _ = tmux_cmd(&server, &["run-shell", &format!("rmdir '{dir}'")]);
}

#[test]
fn real_tmux_new_tab_follows_the_pane_not_the_start_directory() {
    if !tmux_available() || version() < MIN_VERSION {
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-start-{}", std::process::id()),
    };
    let mut a = Harness::attach(&server, Mode::Ferossh);
    a.until("the first pane", |h| h.shown() == 1 && !h.panes.is_empty());
    let first = a.ws.all_panes()[0];
    let dir = format!("/tmp/ferossh start #{}", std::process::id());
    let line = format!("mkdir -p '{dir}' && cd '{dir}' && echo made-$((40+2))\r");
    let actions = a.tmux.input(first, line.as_bytes());
    a.apply(actions);
    a.until("the mkdir", |h| h.text(first).contains("made-42"));

    // The host's start directory is only for when the pane's is not
    // known; tmux always knows it.
    a.tmux.start_dir = Some("/".into());
    let actions = a.tmux.new_tab(first);
    a.apply(actions);
    a.until("the new tab", |h| h.ws.all_panes().len() == 2);
    let second = *a.ws.all_panes().iter().find(|&&p| p != first).unwrap();
    let actions = a.tmux.input(second, b"echo \"at:$(pwd):\"\r");
    a.apply(actions);
    a.until("the new tab's directory", |h| {
        h.text(second).contains(&format!("at:{dir}:"))
    });
    let _ = tmux_cmd(&server, &["run-shell", &format!("rmdir '{dir}'")]);
}

#[test]
fn real_tmux_workspace_makes_a_gone_session_again() {
    use ferossh_config::workspace::{Layout, Open, PaneSpec, TabSpec};

    use crate::workspaces::{TmuxPlan, tmux_rebuild};

    // The rebuild runs a local `sh`; the containers are covered by the
    // attach tests.
    let container = std::env::var_os("FEROSSH_TMUX_CONTAINER").is_some_and(|v| !v.is_empty());
    if container || !tmux_available() || version() < WINDOW_SIZES_VERSION {
        return;
    }
    let id = std::process::id();
    let server = Server {
        socket: format!("ferossh-e2e-ws-{id}"),
    };
    // A folder of the test's own, gone when the test ends however it
    // ends.
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let scratch = Scratch(std::env::temp_dir().join(format!("ferossh ws {id}")));
    let _ = std::fs::remove_dir_all(&scratch.0);
    std::fs::create_dir(&scratch.0).unwrap();
    let base = &scratch.0;
    let (left, right) = (base.join("it's left"), base.join("right #1"));
    std::fs::create_dir(&left).unwrap();
    std::fs::create_dir(&right).unwrap();
    // `tmux` on the PATH is this test's server.
    let real = Command::new("sh")
        .args(["-c", "command -v tmux"])
        .output()
        .unwrap();
    let real = String::from_utf8_lossy(&real.stdout).trim().to_owned();
    let shim = base.join("bin");
    std::fs::create_dir(&shim).unwrap();
    std::fs::write(
        shim.join("tmux"),
        format!(
            "#!/bin/sh\nexec '{real}' -L '{}' -f /dev/null \"$@\"\n",
            server.socket
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(shim.join("tmux"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }
    let pane = |dir: Option<&std::path::Path>, name: Option<&str>| {
        let mut p = PaneSpec::new(Open::Connection("web1".into()));
        p.tmux = Some("e2e".into());
        p.dir = dir.map(|d| d.to_string_lossy().into_owned());
        p.name = name.map(Into::into);
        Layout::Pane(p)
    };
    let plan = TmuxPlan {
        destination: "web1".into(),
        session: "e2e".into(),
        tabs: vec![TabSpec {
            root: Layout::Split {
                down: false,
                ratio: 0.3,
                first: Box::new(pane(Some(&left), Some("logs"))),
                second: Box::new(Layout::Split {
                    down: true,
                    ratio: 0.5,
                    first: Box::new(pane(Some(&right), None)),
                    second: Box::new(pane(None, None)),
                }),
            },
            focus: 1,
        }],
        active: 0,
    };
    let line = tmux_rebuild(&plan).unwrap();
    let path = format!(
        "{}:{}",
        shim.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run = || {
        let status = Command::new("sh")
            .args(["-c", &format!("{line}true")])
            .env("PATH", &path)
            .env("SHELL", "/bin/sh")
            .env("PS1", "$ ")
            .status()
            .unwrap();
        assert!(status.success());
    };
    run();
    assert_eq!(
        tmux_cmd(&server, &["list-windows", "-t", "e2e"])
            .lines()
            .count(),
        3
    );
    // The session is there now: nothing more is made.
    run();
    assert_eq!(
        tmux_cmd(&server, &["list-windows", "-t", "e2e"])
            .lines()
            .count(),
        3
    );

    let mut a = Harness::attach(&server, Mode::Ferossh);
    a.until("the three panes", |h| h.shown() == 3 && h.panes.len() == 3);
    assert_eq!(a.ws.tabs.len(), 1);
    let panes = a.ws.tabs[0].root.panes();
    match &a.ws.tabs[0].root {
        crate::layout::Node::Split { axis, ratio, .. } => {
            assert_eq!(*axis, crate::layout::Axis::Row);
            assert!((ratio - 0.3).abs() < 0.01, "{ratio}");
        }
        other => panic!("not a split: {other:?}"),
    }
    assert_eq!(a.names.get(&panes[0]).map(String::as_str), Some("logs"));
    for (native, dir) in [(panes[0], &left), (panes[1], &right)] {
        let actions = a.tmux.input(native, b"echo \"at:$(pwd):\"\r");
        a.apply(actions);
        let want = format!("at:{}:", dir.display());
        a.until("the pane's directory", |h| h.text(native).contains(&want));
    }
}

#[test]
fn real_tmux_agent_window_is_marked_and_found_again() {
    if !tmux_available() || version() < MIN_VERSION {
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-agent-{}", std::process::id()),
    };
    let mut a = Harness::attach(&server, Mode::Ferossh);
    a.until("the first pane", |h| h.shown() == 1 && !h.panes.is_empty());
    let first = a.ws.all_panes()[0];
    // The agent is whatever the command line runs: here a printf, typed
    // at the new window's shell.
    let actions = a
        .tmux
        .start_agent(first, "printf 'agent-%s\\n' $((40+2))", None, None);
    a.apply(actions);
    a.until("the agent's tab", |h| h.ws.all_panes().len() == 2);
    let agent = *a.ws.all_panes().iter().find(|&&p| p != first).unwrap();
    a.until("the agent's output", |h| h.text(agent).contains("agent-42"));
    assert_eq!(a.tmux.agent_of(agent), Some("printf"));
    assert_eq!(a.tmux.agent_of(first), None);
    // The shell stays when the agent's command ends.
    let actions = a.tmux.input(agent, b"echo still-$((1+1))\r");
    a.apply(actions);
    a.until("the shell after the agent", |h| {
        h.text(agent).contains("still-2")
    });
    drop(a);

    // Attached again (a reconnect, another PC): still an agent's window.
    let mut b = Harness::attach(&server, Mode::Ferossh);
    b.until("both panes again", |h| h.ws.all_panes().len() == 2);
    let agents: Vec<_> =
        b.ws.all_panes()
            .into_iter()
            .filter_map(|p| b.tmux.agent_of(p))
            .collect();
    assert_eq!(agents, ["printf"]);
}

#[test]
fn real_tmux_agent_start_line_makes_the_session_then_adds_to_it() {
    // The line runs a local `sh`; the containers are covered by the
    // attach tests.
    let container = std::env::var_os("FEROSSH_TMUX_CONTAINER").is_some_and(|v| !v.is_empty());
    if container || !tmux_available() || version() < MIN_VERSION {
        return;
    }
    let id = std::process::id();
    let server = Server {
        socket: format!("ferossh-e2e-agents-{id}"),
    };
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    // A `#` in the directory must not be read as a tmux format.
    let scratch = Scratch(std::env::temp_dir().join(format!("ferossh #agents {id}")));
    let _ = std::fs::remove_dir_all(&scratch.0);
    let shim = scratch.0.join("bin");
    std::fs::create_dir_all(&shim).unwrap();
    let real = Command::new("sh")
        .args(["-c", "command -v tmux"])
        .output()
        .unwrap();
    let real = String::from_utf8_lossy(&real.stdout).trim().to_owned();
    std::fs::write(
        shim.join("tmux"),
        format!(
            "#!/bin/sh\nexec '{real}' -L '{}' -f /dev/null \"$@\"\n",
            server.socket
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(shim.join("tmux"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }
    let path = format!(
        "{}:{}",
        shim.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run_in = |command: &str, worktree: Option<&crate::worktree::Worktree>| {
        let line = crate::agents::start_line(command, worktree);
        // The line's own status: the last tmux call's.
        let status = Command::new("sh")
            .args(["-c", &line])
            .current_dir(&scratch.0)
            .env("PATH", &path)
            .env("SHELL", "/bin/sh")
            .env("PS1", "$ ")
            .status()
            .unwrap();
        assert!(status.success());
    };
    let run = |command: &str| run_in(command, None);
    // First the session is made, then a second agent joins it. What the
    // commands print differs from what is typed, so it shows they ran.
    run("printf 'out-%s\\n' first");
    run("printf 'out-%s\\n' 'second agent'");
    let windows = tmux_cmd(
        &server,
        &[
            "list-windows",
            "-t",
            "=agents",
            "-F",
            "#{window_name} #{@ferossh-agent} #{pane_current_path}",
        ],
    );
    let dir = scratch.0.canonicalize().unwrap();
    let dir = dir.display();
    assert_eq!(
        windows.trim(),
        format!("printf printf {dir}\nprintf printf {dir}")
    );
    for (window, want) in [("0", "out-first"), ("1", "out-second agent")] {
        let target = format!("=agents:{window}");
        let mut screen = String::new();
        // The keys can arrive before the shell's first prompt, which then
        // lands in front of the output (`$ out-first`, `# out-first`); the
        // typed line itself ends differently.
        let shown = |screen: &str| screen.lines().any(|l| l.trim_end().ends_with(want));
        for _ in 0..50 {
            screen = tmux_cmd(&server, &["capture-pane", "-p", "-t", &target]);
            if shown(&screen) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(shown(&screen), "{screen}");
    }
    // An agent in a worktree starts in its folder, whatever the shell's,
    // and its window says which one it is.
    let wt_dir = scratch
        .0
        .canonicalize()
        .unwrap()
        .join("app #1 it's-claude-2");
    std::fs::create_dir_all(&wt_dir).unwrap();
    let wt = crate::worktree::Worktree {
        branch: "claude-2".into(),
        path: wt_dir.display().to_string(),
    };
    run_in("printf 'out-%s\\n' third", Some(&wt));
    let third = tmux_cmd(
        &server,
        &[
            "display-message",
            "-p",
            "-t",
            "=agents:2",
            "#{@ferossh-agent}|#{@ferossh-worktree}|#{pane_current_path}",
        ],
    );
    assert_eq!(
        third.trim(),
        format!("printf|claude-2 {}|{}", wt.path, wt.path)
    );
}

#[test]
fn real_tmux_watcher_sees_but_changes_nothing() {
    // attach-session -f arrived in tmux 3.2.
    if !tmux_available() || version() < WINDOW_SIZES_VERSION {
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-watch-{}", std::process::id()),
    };
    let mut owner = Harness::attach(&server, Mode::Ferossh);
    owner.until("the owner's pane", |h| !h.panes.is_empty());
    owner.sizes(|_| (100, 30));
    owner.until("the owner's size", |h| {
        h.panes.values().all(|p| p.0 == (100, 30))
    });

    // What Join a shared session types, for this account's own tmux.
    let mut watcher = Harness::start(
        &server,
        Mode::Ferossh,
        &[
            "attach-session",
            "-f",
            "read-only,ignore-size",
            "-t",
            "=e2e",
        ],
        |t| {
            let typed = t.join(None, Some("e2e"), false);
            assert!(matches!(&typed[..], [Action::Write(_)]));
        },
    );
    watcher.until("the watcher's pane", |h| !h.panes.is_empty());
    assert_eq!(watcher.tmux.joined(), Some(false));
    // The watcher sees the owner's size and output, and its own size
    // changes nothing.
    assert!(watcher.panes.values().all(|p| p.0 == (100, 30)));
    watcher.sizes(|_| (60, 20));
    let owner_pane = *owner.panes.keys().next().unwrap();
    let typed = owner.tmux.input(owner_pane, b"echo shared-$((6*7))\r");
    owner.apply(typed);
    watcher.until("the owner's output", |h| {
        h.panes.keys().any(|n| h.text(*n).contains("shared-42"))
    });
    let watcher_pane = *watcher.panes.keys().next().unwrap();
    let typed = watcher.tmux.input(watcher_pane, b"echo nope-$((6*7))\r");
    assert!(!typed.iter().any(|a| matches!(a, Action::Write(_))));
    watcher.apply(typed);
    let flags = tmux_cmd(&server, &["list-clients", "-F", "#{client_readonly}"]);
    let mut flags: Vec<&str> = flags.lines().collect();
    flags.sort_unstable();
    assert_eq!(flags, ["0", "1"]);
    // Closing the watcher's pane leaves; the owner's window stays, at
    // the owner's size.
    let actions = watcher.tmux.close(watcher_pane);
    watcher.apply(actions);
    watcher.until("the watcher to leave", |h| !h.tmux.active());
    let windows = tmux_cmd(
        &server,
        &[
            "list-windows",
            "-t",
            "e2e",
            "-F",
            "#{window_width}x#{window_height}",
        ],
    );
    assert_eq!(windows, "100x30");
    let screen = tmux_cmd(&server, &["capture-pane", "-p", "-t", "e2e"]);
    assert!(!screen.contains("nope-42"), "{screen}");
    assert!(screen.contains("shared-42"), "{screen}");
}

/// A program on the alternate screen (vim, less, mc, htop, top) when
/// another PC attaches: its screen shows, and the shell's comes back once
/// it quits. A paste is bracketed as the program asked, which tmux knows
/// though the native terminal cannot after a reattach.
#[test]
fn real_tmux_reattach_with_a_full_screen_program() {
    if !tmux_available() || version() < MIN_VERSION {
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-alt-{}", std::process::id()),
    };
    let mut a = Harness::attach(&server, Mode::Tmux);
    a.until("the first pane", |h| h.shown() == 1 && !h.panes.is_empty());
    let first = a.ws.all_panes()[0];
    // Like vim: the alternate screen and bracketed paste on, then it
    // reads 14 bytes (a bracketed "hi") and shows them, ESC as E.
    let actions = a.tmux.input(
        first,
        b"printf 'SHELL\\055MARK\\n'; printf '\\033[?1049h\\033[HFULL\\055MARK\\033[?2004h'; \
          stty raw -echo; dd bs=1 count=14 2>/dev/null | tr '\\033' E; sleep 600\r",
    );
    a.apply(actions);
    a.until("the alternate screen", |_| {
        tmux_cmd(
            &server,
            &["display-message", "-p", "-t", "e2e", "#{alternate_on}"],
        ) == "1"
    });
    drop(a);

    let mut b = Harness::attach(&server, Mode::Tmux);
    b.until("the restored pane", |h| {
        h.panes.len() == 1 && h.panes.values().all(|p| !p.1.is_empty())
    });
    let pane = *b.panes.keys().next().unwrap();
    let mut term = ferossh_term::Terminal::new(80, 24, &ferossh_term::Settings::default());
    term.feed(b.text(pane).as_bytes());
    let screen = term.screen_text().join("\n");
    assert!(screen.contains("FULL-MARK"), "{screen}");
    assert!(!screen.contains("SHELL-MARK"), "{screen}");
    // The program quits: the shell's screen is back, without its screen.
    term.feed(b"\x1b[?1049l");
    let screen = term.screen_text().join("\n");
    assert!(screen.contains("SHELL-MARK"), "{screen}");
    assert!(!screen.contains("FULL-MARK"), "{screen}");

    // This native terminal never saw bracketed paste turned on, yet the
    // program gets the paste bracketed.
    let actions = b.tmux.input(pane, b"\x1b[200~hi\x1b[201~");
    b.apply(actions);
    b.until("the bracketed paste", |_| {
        tmux_cmd(&server, &["capture-pane", "-p", "-t", "e2e"]).contains("E[200~hiE[201~")
    });
}

/// A real `top` (on the normal screen: procps top does not use the
/// alternate one), where the host has it: its screen comes back on
/// attach and after FeroSSH resizes the pane.
#[test]
fn real_tmux_reattach_shows_top() {
    if !tmux_available() || version() < MIN_VERSION || !has_program("top") {
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-top-{}", std::process::id()),
    };
    let mut a = Harness::attach(&server, Mode::Tmux);
    a.until("the first pane", |h| h.shown() == 1 && !h.panes.is_empty());
    let first = a.ws.all_panes()[0];
    let actions = a.tmux.input(first, b"clear; top -d 600\r");
    a.apply(actions);
    a.until("top", |_| {
        tmux_cmd(&server, &["capture-pane", "-p", "-t", "e2e"]).contains("Tasks:")
    });
    drop(a);

    let mut b = Harness::attach(&server, Mode::Ferossh);
    b.until("the restored pane", |h| {
        h.panes.len() == 1 && h.panes.values().all(|p| !p.1.is_empty())
    });
    let pane = *b.panes.keys().next().unwrap();
    // Another size: top draws itself again for it.
    b.sizes(|_| (100, 30));
    b.until("top drawn again", |h| {
        h.text(pane).matches("Tasks:").count() >= 2
    });
    let mut term = ferossh_term::Terminal::new(100, 30, &ferossh_term::Settings::default());
    term.feed(b.text(pane).as_bytes());
    let screen = term.screen_text().join("\n");
    assert!(screen.contains("Tasks:"), "{screen}");
}

/// A real `nano` (on the alternate screen), where the host has it: its
/// screen comes back on attach, not the shell's.
#[test]
fn real_tmux_reattach_shows_nano() {
    if !tmux_available() || version() < MIN_VERSION || !has_program("nano") {
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-nano-{}", std::process::id()),
    };
    let mut a = Harness::attach(&server, Mode::Tmux);
    a.until("the first pane", |h| h.shown() == 1 && !h.panes.is_empty());
    let first = a.ws.all_panes()[0];
    let actions = a.tmux.input(first, b"echo SHELL; nano\r");
    a.apply(actions);
    a.until("nano on the alternate screen", |_| {
        tmux_cmd(
            &server,
            &["display-message", "-p", "-t", "e2e", "#{alternate_on}"],
        ) == "1"
            && tmux_cmd(&server, &["capture-pane", "-p", "-t", "e2e"]).contains("GNU nano")
    });
    drop(a);

    let mut b = Harness::attach(&server, Mode::Tmux);
    b.until("the restored pane", |h| {
        h.panes.len() == 1 && h.panes.values().all(|p| !p.1.is_empty())
    });
    let pane = *b.panes.keys().next().unwrap();
    let mut term = ferossh_term::Terminal::new(80, 24, &ferossh_term::Settings::default());
    term.feed(b.text(pane).as_bytes());
    let screen = term.screen_text().join("\n");
    assert!(screen.contains("GNU nano"), "{screen}");
    assert!(!screen.contains("SHELL"), "{screen}");
}

/// A window linked into another session too: closing its pane here takes
/// it out of this session only. A client of a grouped session counts as
/// another client, since a window closed there closes for it too.
#[test]
fn real_tmux_linked_windows_and_session_groups() {
    if !tmux_available() || version() < MIN_VERSION {
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-linked-{}", std::process::id()),
    };
    let mut a = Harness::attach(&server, Mode::Tmux);
    a.until("the first pane", |h| h.shown() == 1 && !h.panes.is_empty());
    a.until("the first count", |h| !h.tmux.maybe_shared());
    let first = a.ws.all_panes()[0];
    let actions = a.tmux.new_tab(first);
    a.apply(actions);
    a.until("the second tab", |h| h.shown() == 2);
    let second = a.ws.focused();
    let window = tmux_cmd(
        &server,
        &["display-message", "-p", "-t", "e2e:1", "#{window_id}"],
    );
    tmux_cmd(&server, &["new-session", "-d", "-s", "other"]);
    tmux_cmd(&server, &["link-window", "-s", &window, "-t", "other:"]);

    let actions = a.tmux.close(second);
    a.apply(actions);
    a.until("the pane gone here", |h| h.shown() == 1);
    let others = tmux_cmd(
        &server,
        &["list-windows", "-t", "other", "-F", "#{window_id}"],
    );
    assert!(others.lines().any(|l| l == window), "{others}");
    let ours = tmux_cmd(
        &server,
        &["list-windows", "-t", "e2e", "-F", "#{window_id}"],
    );
    assert!(!ours.lines().any(|l| l == window), "{ours}");

    // Our first window linked into "other" and taken out of it there:
    // tmux tells this client %window-close, yet the pane stays here.
    let kept = tmux_cmd(
        &server,
        &["display-message", "-p", "-t", "e2e:0", "#{window_id}"],
    );
    tmux_cmd(&server, &["link-window", "-s", &kept, "-t", "other:"]);
    tmux_cmd(&server, &["unlink-window", "-t", &format!("other:{kept}")]);
    let start = Instant::now();
    a.until("a moment", |_| start.elapsed() > Duration::from_millis(500));
    assert_eq!(a.shown(), 1);
    assert!(a.panes.contains_key(&first));

    // Another client on a session grouped with this one.
    tmux_cmd(
        &server,
        &["new-session", "-d", "-s", "grouped", "-t", "e2e"],
    );
    let mut b = Harness::start(
        &server,
        Mode::Tmux,
        &["attach-session", "-t", "grouped"],
        |_| {},
    );
    b.until("the grouped client's pane", |h| !h.panes.is_empty());
    a.until("the grouped client counted", |h| {
        h.tmux.others_attached() == 1
    });
}

/// A zoom made in another client shows here and stays: the next layout
/// sync leaves it. Prefix `z` zooms in tmux, and moving to another pane
/// ends the zoom there too.
#[test]
fn real_tmux_zoom_is_followed_not_undone() {
    if !tmux_available() || version() < MIN_VERSION {
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-zoom-{}", std::process::id()),
    };
    let mut a = Harness::attach(&server, Mode::Tmux);
    a.until("the first pane", |h| h.shown() == 1 && !h.panes.is_empty());
    let first = a.ws.all_panes()[0];
    let actions = a.tmux.split(first, Dir::Right);
    a.apply(actions);
    a.until("the split", |h| h.shown() == 2);
    let zoomed = |s: &Server| {
        tmux_cmd(
            s,
            &[
                "display-message",
                "-p",
                "-t",
                "e2e",
                "#{window_zoomed_flag}",
            ],
        ) == "1"
    };

    // Another client zooms the first pane.
    let target = format!("%{}", a.tmux.pane_of(first).unwrap());
    tmux_cmd(&server, &["resize-pane", "-Z", "-t", &target]);
    a.until("the zoom here", |h| h.ws.is_zoomed(first));
    let cells = |n: Native| if n == first { (80, 24) } else { (40, 24) };
    a.sizes(cells);
    a.sizes(cells);
    let start = Instant::now();
    a.until("a moment", |_| start.elapsed() > Duration::from_millis(300));
    assert!(zoomed(&server), "a layout sync undid the zoom");

    // Unzoomed there: here too.
    tmux_cmd(&server, &["resize-pane", "-Z", "-t", &target]);
    a.until("the zoom ended here", |h| !h.ws.is_zoomed(first));

    // Prefix z zooms in tmux, and the tab follows.
    let actions = a.tmux.zoom(first);
    a.apply(actions);
    a.until("z", |h| h.ws.is_zoomed(first));
    assert!(zoomed(&server));
    // Another pane gets the focus: the zoom ends in tmux too.
    let other = a.ws.all_panes().into_iter().find(|p| *p != first).unwrap();
    assert!(a.ws.focus(other));
    a.sizes(|n| if n == other { (40, 24) } else { (39, 24) });
    a.until("the zoom ended in tmux", |_| !zoomed(&server));
}

#[test]
fn real_tmux_two_ferossh_clients_share_the_splits() {
    // Following another client's layout needs `refresh-client -B` (3.2)
    // and FeroSSH's layout (3.3).
    if !tmux_available() || version() < WINDOW_SIZES_VERSION {
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-follow-{}", std::process::id()),
    };
    let layout = || {
        tmux_cmd(
            &server,
            &["show-options", "-v", "-t", "e2e", "@ferossh-layout"],
        )
    };
    let mut a = Harness::attach(&server, Mode::Ferossh);
    a.until("a's pane", |h| h.shown() == 1 && !h.panes.is_empty());
    a.save(|_| Look::default());
    let mut b = Harness::attach(&server, Mode::Ferossh);
    b.until("b's pane", |h| h.shown() == 1 && !h.panes.is_empty());
    b.save(|_| Look::default());

    // A splits: B shows the new window beside the first, not as a tab.
    let first = a.ws.focused();
    let actions = a.tmux.split(first, Dir::Right);
    a.apply(actions);
    a.until("a's split", |h| h.shown() == 2);
    a.save(|_| Look::default());
    let written = layout();
    b.until("the split in b", |h| h.shown() == 2 && h.ws.tabs.len() == 1);
    b.save(|_| Look::default());
    assert_eq!(layout(), written, "b wrote its own view over a's");

    // B splits the other way: A follows.
    let actions = b.tmux.split(b.ws.focused(), Dir::Down);
    b.apply(actions);
    b.until("b's split", |h| h.shown() == 3);
    b.save(|_| Look::default());
    a.until("the split in a", |h| h.shown() == 3 && h.ws.tabs.len() == 1);
    a.save(|_| Look::default());
    let settled = layout();
    // Neither writes again: they do not take turns.
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(2500) {
        for h in [&mut a, &mut b] {
            let tick = Instant::now();
            h.until("a moment", |_| tick.elapsed() > Duration::from_millis(200));
            h.save(|_| Look::default());
        }
    }
    assert_eq!(layout(), settled);
    assert_eq!(a.ws.tabs.len(), 1);
    assert_eq!(b.ws.tabs.len(), 1);

    // A new tab in A stays a tab in B.
    let actions = a.tmux.new_tab(a.ws.focused());
    a.apply(actions);
    a.until("a's tab", |h| h.ws.tabs.len() == 2);
    a.save(|_| Look::default());
    b.until("the tab in b", |h| h.shown() == 4 && h.ws.tabs.len() == 2);
}

#[test]
fn real_tmux_window_names_given_elsewhere_name_the_tab() {
    if !tmux_available() || version() < MIN_VERSION {
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-names-{}", std::process::id()),
    };
    let mut a = Harness::attach(&server, Mode::Ferossh);
    a.until("the pane", |h| h.shown() == 1 && !h.panes.is_empty());
    let first = a.ws.all_panes()[0];
    // Another client (or prefix ,) names the window.
    tmux_cmd(&server, &["rename-window", "-t", "e2e:", "my db"]);
    a.until("the name", |h| {
        h.names.get(&first).map(String::as_str) == Some("my db")
    });
    // Back to tmux's automatic name: the tab's own title again.
    tmux_cmd(
        &server,
        &["set-option", "-w", "-t", "e2e:", "automatic-rename", "on"],
    );
    let end = Instant::now() + Duration::from_secs(10);
    while a.names.contains_key(&first) && Instant::now() < end {
        // tmux before 3.2 renames from its loop's last step, and the
        // notification waits for the next thing the server does (output,
        // a key, any command): give it one.
        tmux_cmd(&server, &["show-options", "-g", "-q", "base-index"]);
        let tick = Instant::now();
        a.until("a moment", |h| {
            tick.elapsed() > Duration::from_millis(100) || !h.names.contains_key(&first)
        });
    }
    let seen = String::from_utf8_lossy(&a.seen).into_owned();
    let lines: Vec<&str> = seen.lines().filter(|l| !l.starts_with("%output")).collect();
    let tail = lines[lines.len().saturating_sub(40)..].join("\n");
    assert!(
        !a.names.contains_key(&first),
        "tmux sent:\n{tail}\ntmux says: {}",
        tmux_cmd(
            &server,
            &[
                "display-message",
                "-p",
                "-t",
                "e2e:",
                "#{automatic-rename} [#{window_name}] [#{pane_current_command}]"
            ]
        )
    );
}

/// `sz` and `rz` in a tmux pane: tmux's control mode carries the pane's
/// output escaped, so the window spots the transfer and runs it, with
/// what goes to the server typed through `send-keys -H`. Both directions,
/// with a file holding every byte value (ZMODEM's ZDLE among them) and
/// one larger than a subpacket. Skipped without lrzsz.
#[test]
fn real_tmux_zmodem_sz_and_rz() {
    if !tmux_available() {
        return;
    }
    if std::env::var("FEROSSH_TMUX_CONTAINER").is_ok_and(|c| !c.is_empty()) {
        // The files live on this side.
        eprintln!("ZMODEM through tmux runs only against a local tmux");
        return;
    }
    if !has_program("sz") || !has_program("rz") {
        assert!(
            std::env::var_os("FEROSSH_REQUIRE_LRZSZ").is_none(),
            "FEROSSH_REQUIRE_LRZSZ is set but lrzsz is missing"
        );
        eprintln!("lrzsz not found; skipping");
        return;
    }
    let server = Server {
        socket: format!("ferossh-e2e-zm-{}", std::process::id()),
    };
    let dir = std::env::temp_dir().join(format!("ferossh-tmux-zm-{}", std::process::id()));
    let remote = dir.join("remote");
    let local = dir.join("local");
    std::fs::create_dir_all(&remote).unwrap();
    std::fs::create_dir_all(&local).unwrap();
    let mut data: Vec<u8> = (0..=255u8).cycle().take(200_000).collect();
    data.extend_from_slice(b"**\x18B00000000000000\r\x8a\x11 a start inside a file");
    std::fs::write(remote.join("all.bin"), &data).unwrap();
    std::fs::write(local.join("up.bin"), &data[..70_000]).unwrap();

    let mut h = Harness::attach(&server, Mode::Ferossh);
    h.until("the first pane", |h| h.shown() == 1 && !h.panes.is_empty());
    let pane = h.ws.all_panes()[0];

    // sz: the server sends, the window receives.
    let typed = format!("cd {} && sz all.bin\r", remote.display());
    let actions = h.tmux.input(pane, typed.as_bytes());
    h.apply(actions);
    h.until("sz to start", |h| {
        h.zmodem_said
            .iter()
            .any(|(_, m)| matches!(m, Message::ZmodemStart { upload: false, .. }))
    });
    h.zmodem_said.clear();
    assert!(
        !h.text(pane).contains("B0000"),
        "the start showed in the terminal"
    );
    let (transfer, effects) = Transfer::receive(CHANNEL, local.clone());
    h.zmodem_effects(pane, effects);
    let ended = h.zmodem_transfer(pane, transfer);
    assert_eq!(ended, "", "sz failed");
    assert_eq!(std::fs::read(local.join("all.bin")).unwrap(), data);
    assert!(!h.zmodem.busy(pane));

    // rz: the server receives, the window sends.
    let actions = h.tmux.input(pane, b"rz\r");
    h.apply(actions);
    h.until("rz to start", |h| {
        h.zmodem_said
            .iter()
            .any(|(_, m)| matches!(m, Message::ZmodemStart { upload: true, .. }))
    });
    h.zmodem_said.clear();
    let (transfer, effects) = Transfer::send(CHANNEL, &[local.join("up.bin")]);
    h.zmodem_effects(pane, effects);
    let ended = h.zmodem_transfer(pane, transfer.unwrap());
    assert_eq!(ended, "", "rz failed");
    h.until("rz to write the file", |_| {
        std::fs::read(remote.join("up.bin")).is_ok_and(|got| got == data[..70_000])
    });

    // The terminal works as before.
    let actions = h.tmux.input(pane, b"echo after-$((6*7))\r");
    h.apply(actions);
    h.until("the shell after the transfers", |h| {
        h.text(pane).contains("after-42")
    });
    let _ = std::fs::remove_dir_all(&dir);
}
