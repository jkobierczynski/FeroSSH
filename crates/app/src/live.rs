//! The side pane's session manager: every session open right now, in
//! every tab (and a snippet run's sessions that no tab shows), with its
//! kind, tab and state. Enter or a double-click shows a session, F2
//! renames it, Delete closes it (the window asks first), and typing
//! filters the list. The
//! saved hosts are the connection manager's (see [`crate::sessions`]).
//!
//! The window builds the [`LiveSession`]s on each draw, so the list is
//! always the live state; the view keeps only the filter, the selection
//! (by pane, so it stays on its session as others come and go) and the
//! scroll. Keys come in as [`SideKey`]s and what the user asked for goes
//! out as a [`LiveAction`].

use ferossh_render::{Cell, Color, Flags, Grid, Rgb};

use crate::layout::PaneId;
use crate::sessions::{SideKey, put_right};
use crate::tabstrip::{Palette, fit};

/// Lines above the list: the title and the filter line.
pub const HEADER: usize = 2;

/// Lines each session takes: its target, then its tab, state and notes.
const LINES: usize = 2;

/// The longest name a session may be given, in characters.
pub const MAX_NAME: usize = 64;

/// A name as typed, made fit to show and to save: control characters
/// dropped, spaces trimmed, at most [`MAX_NAME`] characters. `None` when
/// nothing is left, which clears the name.
pub fn clean_name(text: &str) -> Option<String> {
    let name: String = text
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME)
        .collect();
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

/// What a session runs over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Ssh,
    Mosh,
    /// An SFTP-only login: file transfer, no shell.
    Sftp,
    /// A tunnel-only login (`ssh -N`): forwards, no shell.
    Tunnel,
    Telnet,
    WinRm,
    Serial,
    Tmux,
    Desktop,
    Local,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Ssh => "SSH",
            Kind::Mosh => "Mosh",
            Kind::Sftp => "SFTP",
            Kind::Tunnel => "tunnels",
            Kind::Telnet => "Telnet",
            Kind::WinRm => "WinRM",
            Kind::Serial => "serial",
            Kind::Tmux => "tmux",
            Kind::Desktop => "desktop",
            Kind::Local => "local",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveState {
    Connected,
    Connecting,
    /// Dropped, waiting to connect again on its own.
    Reconnecting,
    /// Closed, refused or blocked; the pane still shows what it printed.
    Ended,
}

impl LiveState {
    fn name(self) -> &'static str {
        match self {
            LiveState::Connected => "connected",
            LiveState::Connecting => "connecting",
            LiveState::Reconnecting => "reconnecting",
            LiveState::Ended => "ended",
        }
    }
}

/// A coding agent running in a session (Session > Coding agents).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agent {
    /// Its name, such as `claude`.
    pub name: String,
    /// What it does: working, needs you, quiet or idle.
    pub state: &'static str,
    /// For how long, spoken: `3 min`.
    pub since: Option<String>,
    /// How long it has waited for you, while it needs you.
    pub waited: Option<std::time::Duration>,
    /// What it last said ([`crate::agents::last_line`]).
    pub last: Option<String>,
    /// The git branch it works on: its own worktree's, or the one its
    /// folder has checked out, as last looked up.
    pub branch: Option<String>,
    /// The web server ports it printed lately: `ports 5173, 3000`.
    pub ports: Option<String>,
    /// Its latest notification, with its time: `14:05 Needs your input`.
    pub note: Option<String>,
}

impl Agent {
    /// `claude · working 3 min`.
    fn describe(&self) -> String {
        match &self.since {
            Some(t) => format!("{} \u{b7} {} {t}", self.name, self.state),
            None => format!("{} \u{b7} {}", self.name, self.state),
        }
    }
}

/// One open session, as the window sees it now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveSession {
    pub pane: PaneId,
    /// The tab it is in, from 0; `None` for a snippet run's session that
    /// no tab shows.
    pub tab: Option<usize>,
    /// Hidden by the user (Window > Hide pane): in no tab, running on.
    pub hidden: bool,
    pub kind: Kind,
    /// The coding agent it runs, if it is one's tmux window.
    pub agent: Option<Agent>,
    /// `user@host[:port]`, the COM port, or the tmux pane's host.
    pub target: String,
    /// The name the user gave the session, shown instead of the target.
    pub name: Option<String>,
    /// The title the host set, when there is one.
    pub title: Option<String>,
    pub state: LiveState,
    /// Short notes for the detail line: tmux, forwards, logging and so on.
    pub notes: Vec<&'static str>,
    /// What the shell's marks (OSC 133) say of its last command, when it
    /// failed: `last command failed (exit 2)`.
    pub command: Option<String>,
    /// The window's focused pane.
    pub focused: bool,
}

/// The filter that lists the coding agents only.
pub const AGENTS_ONLY: &str = "is:agent";

impl LiveSession {
    fn matches(&self, query: &str) -> bool {
        let q = query.trim().to_lowercase();
        // Session > Coding agents > Agent dashboard: the agents only, not a
        // host that happens to have "agent" in its name.
        if q == AGENTS_ONLY {
            return self.agent.is_some();
        }
        if let Some(rest) = q.strip_prefix(AGENTS_ONLY) {
            let rest = rest.trim();
            return self.agent.is_some() && (rest.is_empty() || self.matches(rest));
        }
        q.is_empty()
            || self.target.to_lowercase().contains(&q)
            || self
                .name
                .as_deref()
                .is_some_and(|n| n.to_lowercase().contains(&q))
            || self
                .title
                .as_deref()
                .is_some_and(|t| t.to_lowercase().contains(&q))
            || self.kind.name().to_lowercase().contains(&q)
            || self.agent.as_ref().is_some_and(|a| {
                "agent".contains(&q)
                    || a.name.to_lowercase().contains(&q)
                    || a.state.contains(&q)
                    || a.branch
                        .as_deref()
                        .is_some_and(|b| b.to_lowercase().contains(&q))
            })
    }

    /// The second line: where it is, its state and the notes.
    fn detail(&self) -> String {
        let mut parts = vec![match self.tab {
            Some(i) => format!("tab {}", i + 1),
            None if self.hidden => "hidden".to_owned(),
            None => "no tab".to_owned(),
        }];
        parts.push(self.state.name().to_owned());
        if let Some(a) = &self.agent {
            parts.push(a.describe());
        }
        if self.name.is_some() {
            parts.push(self.target.clone());
        }
        parts.extend(self.notes.iter().map(|n| (*n).to_owned()));
        parts.extend(self.command.clone());
        if let Some(t) = self.title.as_deref().filter(|t| *t != self.target) {
            parts.push(t.to_owned());
        }
        parts.join(" · ")
    }
}

/// What the window should do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveAction {
    /// Show the session: its tab and pane, with the keyboard.
    Show(PaneId),
    /// Take the session's pane out of its tab; it runs on, listed here.
    Hide(PaneId),
    /// Close the session's pane, after asking.
    Close(PaneId),
    /// Give the session this name; `None` clears it.
    Rename(PaneId, Option<String>),
    Leave,
}

/// A name being typed for a session.
#[derive(Debug)]
struct Renaming {
    pane: PaneId,
    text: String,
    /// What the field started with: Enter on it unchanged changes nothing.
    was: String,
}

#[derive(Debug, Default)]
pub struct LiveView {
    query: String,
    /// The selected session's pane, kept across changes to the list.
    pane: Option<PaneId>,
    /// Its index in the filtered list, for when that pane goes away.
    at: usize,
    /// The first session shown.
    scroll: usize,
    rename: Option<Renaming>,
}

impl LiveView {
    /// Sessions that fit in a grid of `rows` lines.
    pub fn visible(rows: usize) -> usize {
        (rows.saturating_sub(HEADER) / LINES).max(1)
    }

    /// The sessions that match the filter, coding agents first.
    fn shown<'a>(&self, all: &'a [LiveSession]) -> Vec<&'a LiveSession> {
        let mut shown: Vec<&LiveSession> = all.iter().filter(|s| s.matches(&self.query)).collect();
        // Agents first; the dashboard puts the ones waiting for you on
        // top, the longest waiting first.
        if self.dashboard() {
            shown.sort_by_key(|s| std::cmp::Reverse(s.agent.as_ref().and_then(|a| a.waited)));
        } else {
            shown.sort_by_key(|s| s.agent.is_none());
        }
        shown
    }

    /// Puts the selection back on its pane, or on the session now at its
    /// place; `follow` scrolls it into sight (not after wheel scrolling).
    fn clamp(&mut self, shown: &[&LiveSession], visible: usize, follow: bool) {
        if let Some(i) = self
            .pane
            .and_then(|p| shown.iter().position(|s| s.pane == p))
        {
            self.at = i;
        }
        self.at = self.at.min(shown.len().saturating_sub(1));
        self.pane = shown.get(self.at).map(|s| s.pane);
        if follow && self.at < self.scroll {
            self.scroll = self.at;
        }
        if follow && self.at >= self.scroll + visible {
            self.scroll = self.at + 1 - visible;
        }
        self.scroll = self.scroll.min(shown.len().saturating_sub(visible));
    }

    fn pick(&mut self, at: usize, shown: &[&LiveSession]) {
        self.at = at.min(shown.len().saturating_sub(1));
        self.pane = shown.get(self.at).map(|s| s.pane);
    }

    /// Starts on the focused pane's session, with no filter.
    pub fn reset(&mut self, all: &[LiveSession]) {
        self.query.clear();
        self.scroll = 0;
        self.pane = all.iter().find(|s| s.focused).map(|s| s.pane);
        self.at = 0;
        self.rename = None;
    }

    /// Selects `pane`'s session and opens its name for typing, starting
    /// with the name it has, or what it shows now.
    pub fn start_rename(&mut self, pane: PaneId, all: &[LiveSession], rows: usize) {
        let Some(s) = all.iter().find(|s| s.pane == pane) else {
            return;
        };
        let was = s
            .name
            .clone()
            .or_else(|| s.title.clone())
            .unwrap_or_else(|| s.target.clone());
        if !s.matches(&self.query) {
            self.query.clear();
        }
        self.pane = Some(pane);
        self.rename = Some(Renaming {
            pane,
            text: was.clone(),
            was,
        });
        let shown = self.shown(all);
        self.clamp(&shown, Self::visible(rows), true);
    }

    /// A name is being typed.
    pub fn renaming(&self) -> bool {
        self.rename.is_some()
    }

    /// Pasted text goes into the name being typed, on one line.
    pub fn paste(&mut self, text: &str) {
        if let Some(r) = &mut self.rename {
            let room = MAX_NAME.saturating_sub(r.text.chars().count());
            r.text.extend(
                text.chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .take(room),
            );
        }
    }

    /// Keys while a name is typed: Enter keeps it, Escape drops it.
    fn rename_key(&mut self, key: SideKey, all: &[LiveSession]) -> Option<LiveAction> {
        let r = self.rename.as_mut()?;
        match key {
            SideKey::Enter { .. } => {
                let r = self.rename.take()?;
                let named = all.iter().find(|s| s.pane == r.pane)?.name.is_some();
                // Enter on the text it started with: nothing changes,
                // unless the field was emptied first.
                if r.text == r.was && !named {
                    return None;
                }
                return Some(LiveAction::Rename(r.pane, clean_name(&r.text)));
            }
            SideKey::Escape => self.rename = None,
            SideKey::Backspace => {
                r.text.pop();
            }
            // Delete empties the field, for clearing the name.
            SideKey::Delete => r.text.clear(),
            SideKey::Char(c) if !c.is_control() && r.text.chars().count() < MAX_NAME => {
                r.text.push(c);
            }
            _ => {}
        }
        None
    }

    pub fn key(&mut self, key: SideKey, all: &[LiveSession], rows: usize) -> Option<LiveAction> {
        let visible = Self::visible(rows);
        let mut shown = self.shown(all);
        // The session being named went away.
        if self
            .rename
            .as_ref()
            .is_some_and(|r| !shown.iter().any(|s| s.pane == r.pane))
        {
            self.rename = None;
        }
        if self.rename.is_some() {
            return self.rename_key(key, all);
        }
        self.clamp(&shown, visible, false);
        match key {
            SideKey::Edit => {
                if let Some(p) = self.pane {
                    self.start_rename(p, all, rows);
                }
                return None;
            }
            SideKey::Up => self.pick(self.at.saturating_sub(1), &shown),
            SideKey::Down => self.pick(self.at + 1, &shown),
            SideKey::PageUp => self.pick(self.at.saturating_sub(visible), &shown),
            SideKey::PageDown => self.pick(self.at + visible, &shown),
            SideKey::Home => self.pick(0, &shown),
            SideKey::End => self.pick(usize::MAX, &shown),
            SideKey::Enter { .. } => return self.pane.map(LiveAction::Show),
            SideKey::Delete => return self.pane.map(LiveAction::Close),
            SideKey::Escape => {
                if self.query.is_empty() {
                    return Some(LiveAction::Leave);
                }
                self.query.clear();
            }
            SideKey::Backspace => {
                self.query.pop();
            }
            SideKey::Char(c) if !c.is_control() && self.query.chars().count() < 60 => {
                self.query.push(c);
                // A new filter starts at its first match.
                self.pane = None;
                self.at = 0;
            }
            _ => {}
        }
        shown = self.shown(all);
        self.clamp(&shown, visible, true);
        None
    }

    /// A click on grid row `y` selects the session there; a double-click
    /// also shows it.
    pub fn click(
        &mut self,
        y: usize,
        double: bool,
        all: &[LiveSession],
        rows: usize,
    ) -> Option<LiveAction> {
        // A click ends the typing of a name, as Escape does.
        self.rename = None;
        let shown = self.shown(all);
        let i = y.checked_sub(HEADER)? / LINES + self.scroll;
        let pane = shown.get(i)?.pane;
        self.pick(i, &shown);
        self.clamp(&shown, Self::visible(rows), true);
        double.then_some(LiveAction::Show(pane))
    }

    /// Wheel scrolling by `by` lines (positive: up).
    pub fn scroll_by(&mut self, by: i32, all: &[LiveSession], rows: usize) {
        let max = self.shown(all).len().saturating_sub(Self::visible(rows));
        // In sessions, which take two lines each.
        let n = (by.unsigned_abs() as usize).div_ceil(LINES);
        self.scroll = if by > 0 {
            self.scroll.saturating_sub(n)
        } else {
            (self.scroll + n).min(max)
        };
    }

    /// Draws the view; `focused` shows the selection and the input cursor.
    pub fn draw(&mut self, grid: &mut Grid, palette: &Palette, focused: bool, all: &[LiveSession]) {
        let width = grid.cols();
        let visible = Self::visible(grid.rows());
        let shown = self.shown(all);
        if self
            .rename
            .as_ref()
            .is_some_and(|r| !shown.iter().any(|s| s.pane == r.pane))
        {
            self.rename = None;
        }
        self.clamp(&shown, visible, false);
        let line = |text: &str, fg: Rgb, bg: Rgb, flags: Flags| -> Vec<Cell> {
            let mut cells: Vec<Cell> = fit(text, width)
                .chars()
                .map(|c| Cell::new(c, Color::Rgb(fg), Color::Rgb(bg), flags))
                .collect();
            cells.resize(
                width,
                Cell::new(' ', Color::Rgb(fg), Color::Rgb(bg), Flags::empty()),
            );
            cells.truncate(width);
            cells
        };
        let bg = palette.strip;
        if let Some(r) = &self.rename {
            let mut title = line(" Rename session", palette.text, bg, Flags::BOLD);
            put_right(&mut title, "Esc cancels", 16, palette.dim, bg);
            grid.set_row(0, title);
            let field = format!(" Name: {}{}", r.text, if focused { "▏" } else { "" });
            grid.set_row(
                1,
                line(&field, palette.text, palette.active, Flags::empty()),
            );
        } else {
            let mut title = line(" Sessions", palette.text, bg, Flags::BOLD);
            if !all.is_empty() {
                put_right(&mut title, &all.len().to_string(), 10, palette.dim, bg);
            }
            grid.set_row(0, title);
            let (filter, fg) = match (self.query.is_empty(), focused) {
                (true, false) => (" Ctrl+Shift+L to pick one".to_owned(), palette.dim),
                (true, true) => (
                    " Enter shows, F2 renames, Del closes, type to filter".to_owned(),
                    palette.dim,
                ),
                (false, _) => (
                    format!(" / {}{}", self.query, if focused { "▏" } else { "" }),
                    palette.text,
                ),
            };
            grid.set_row(1, line(&filter, fg, palette.active, Flags::empty()));
        }
        let green = Rgb::new(0x98, 0xc3, 0x79);
        let amber = Rgb::new(0xe5, 0xb5, 0x3b);
        for y in 0..visible * LINES {
            let row = HEADER + y;
            let i = self.scroll + y / LINES;
            let Some(s) = shown.get(i) else {
                let text = match (y, all.is_empty()) {
                    (0, true) => " No sessions are open.",
                    (0, false) => " No match",
                    _ => "",
                };
                grid.set_row(row, line(text, palette.dim, bg, Flags::empty()));
                continue;
            };
            let naming = self.rename.as_ref().is_some_and(|r| r.pane == s.pane);
            let chosen = (focused && i == self.at) || naming;
            let row_bg = if chosen { palette.active } else { bg };
            if y % LINES == 1 {
                let detail = format!("   {}", s.detail());
                grid.set_row(row, line(&detail, palette.dim, row_bg, Flags::empty()));
                continue;
            }
            let flags = if s.focused || chosen {
                Flags::BOLD
            } else {
                Flags::empty()
            };
            let text = format!(" ● {}", s.name.as_deref().unwrap_or(&s.target));
            let mut cells = line(&text, palette.text, row_bg, flags);
            if let Some(dot) = cells.get_mut(1) {
                dot.fg = Color::Rgb(match s.state {
                    LiveState::Connected => green,
                    LiveState::Connecting | LiveState::Reconnecting => amber,
                    LiveState::Ended => palette.dim,
                });
                dot.flags = Flags::empty();
            }
            let used = text.chars().count() + 2;
            put_right(&mut cells, s.kind.name(), used, palette.dim, row_bg);
            grid.set_row(row, cells);
        }
    }
}

/// The Tab column: the tab's number, `hidden` or `-`.
fn tab_text(s: &LiveSession) -> String {
    match s.tab {
        Some(i) => (i + 1).to_string(),
        None if s.hidden => "hidden".to_owned(),
        None => "-".to_owned(),
    }
}

/// A session as the native list view shows it: one row, in columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveRow {
    pub pane: PaneId,
    /// The name, or the target.
    pub label: String,
    pub kind: &'static str,
    /// The coding agent it runs, by name, or empty.
    pub agent: String,
    pub tab: String,
    pub state: &'static str,
    /// The target when the session has a name, the notes and the title.
    pub details: String,
    /// The window's focused pane.
    pub focused: bool,
}

impl LiveView {
    /// The filter (for the native search box).
    pub fn query(&self) -> &str {
        &self.query
    }

    /// Sets the filter (from the native search box), at most 60
    /// characters.
    pub fn set_query(&mut self, query: &str) {
        let query: String = query.chars().take(60).collect();
        if query != self.query {
            self.query = query;
            self.pane = None;
            self.at = 0;
            self.scroll = 0;
        }
    }

    /// Ends the typing of a name without changing it.
    pub fn cancel_rename(&mut self) {
        self.rename = None;
    }

    /// The session whose name is being typed (to start the native list's
    /// in-place edit on it).
    pub fn renaming_pane(&self) -> Option<PaneId> {
        self.rename.as_ref().map(|r| r.pane)
    }

    /// Whether the filter lists the coding agents only (Session > Coding
    /// agents > Agent dashboard): then the rows show each agent's host,
    /// name, state and last line, the ones waiting for you first.
    pub fn dashboard(&self) -> bool {
        self.query.trim().to_lowercase().starts_with(AGENTS_ONLY)
    }

    /// The sessions that match the filter, as native list rows.
    pub fn rows(&self, all: &[LiveSession]) -> Vec<LiveRow> {
        if self.dashboard() {
            return self
                .shown(all)
                .into_iter()
                .filter_map(|s| {
                    let a = s.agent.as_ref()?;
                    Some(LiveRow {
                        pane: s.pane,
                        label: s.name.clone().unwrap_or_else(|| s.target.clone()),
                        kind: "agent",
                        agent: a.name.clone(),
                        tab: tab_text(s),
                        state: if s.state == LiveState::Connected {
                            a.state
                        } else {
                            s.state.name()
                        },
                        details: {
                            // A named session's host is still told.
                            let host = s.name.as_ref().map(|_| s.target.as_str());
                            let since = a
                                .since
                                .as_deref()
                                .filter(|_| s.state == LiveState::Connected);
                            let branch = a.branch.as_ref().map(|b| format!("branch {b}"));
                            [
                                branch.as_deref(),
                                host,
                                since,
                                a.ports.as_deref(),
                                s.command.as_deref(),
                                a.note.as_deref(),
                                a.last.as_deref(),
                            ]
                            .into_iter()
                            .flatten()
                            .filter(|t| !t.is_empty())
                            .collect::<Vec<_>>()
                            .join(" \u{b7} ")
                        },
                        focused: s.focused,
                    })
                })
                .collect();
        }
        self.shown(all)
            .into_iter()
            .map(|s| {
                let mut details: Vec<String> = Vec::new();
                if let Some(a) = &s.agent {
                    details.push(a.describe());
                }
                if s.name.is_some() {
                    details.push(s.target.clone());
                }
                details.extend(s.notes.iter().map(|n| (*n).to_owned()));
                details.extend(s.command.clone());
                if let Some(t) = s.title.as_deref().filter(|t| *t != s.target) {
                    details.push(t.to_owned());
                }
                LiveRow {
                    pane: s.pane,
                    label: s.name.clone().unwrap_or_else(|| s.target.clone()),
                    kind: if s.agent.is_some() {
                        "agent"
                    } else {
                        s.kind.name()
                    },
                    agent: s.agent.as_ref().map(|a| a.name.clone()).unwrap_or_default(),
                    tab: tab_text(s),
                    state: match &s.agent {
                        Some(a) if s.state == LiveState::Connected => a.state,
                        _ => s.state.name(),
                    },
                    details: details.join(" \u{b7} "),
                    focused: s.focused,
                }
            })
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use ferossh_render::Theme;

    fn session(pane: PaneId, tab: Option<usize>, target: &str, state: LiveState) -> LiveSession {
        LiveSession {
            pane,
            tab,
            hidden: false,
            kind: Kind::Ssh,
            agent: None,
            target: target.into(),
            name: None,
            title: None,
            state,
            notes: Vec::new(),
            command: None,
            focused: false,
        }
    }

    fn sample() -> Vec<LiveSession> {
        let mut db = session(2, Some(0), "me@db", LiveState::Connecting);
        db.notes = vec!["tmux"];
        db.title = Some("vim".into());
        let mut com = session(3, Some(1), "COM3 115200 8N1", LiveState::Connected);
        com.kind = Kind::Serial;
        com.focused = true;
        vec![
            session(1, Some(0), "me@web", LiveState::Connected),
            db,
            com,
            session(4, None, "me@core", LiveState::Ended),
        ]
    }

    #[test]
    fn agents_come_first_with_their_state() {
        let mut all = sample();
        all[2].kind = Kind::Tmux;
        all[2].agent = Some(Agent {
            name: "claude".into(),
            state: "needs you",
            since: None,
            waited: None,
            last: None,
            branch: None,
            ports: None,
            note: None,
        });
        let mut v = LiveView::default();
        let rows = v.rows(&all);
        assert_eq!(rows[0].pane, 3);
        assert_eq!(rows[0].kind, "agent");
        assert_eq!(rows[0].state, "needs you");
        assert!(rows[0].details.starts_with("claude \u{b7} needs you"));
        v.set_query("agent");
        assert_eq!(v.rows(&all).len(), 1);
        v.set_query("claude");
        assert_eq!(v.rows(&all).len(), 1);
        // A host named like an agent shows for the text, not for the
        // agents-only filter.
        all.push(session(5, Some(2), "me@agent-build", LiveState::Connected));
        v.set_query("agent");
        assert_eq!(v.rows(&all).len(), 2);
        v.set_query(AGENTS_ONLY);
        let rows = v.rows(&all);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].pane, 3);
    }

    #[test]
    fn a_failed_last_command_is_told() {
        let mut all = sample();
        all[1].command = Some("last command failed (exit 2)".into());
        let v = LiveView::default();
        let rows = v.rows(&all);
        let row = rows.iter().find(|r| r.pane == all[1].pane).unwrap();
        assert!(
            row.details.contains("last command failed (exit 2)"),
            "{}",
            row.details
        );
        assert!(all[1].detail().contains("last command failed (exit 2)"));
        // In the dashboard too, before the agent's last line.
        all[1].agent = Some(Agent {
            name: "claude".into(),
            state: "failed",
            since: Some("1 min".into()),
            waited: None,
            last: Some("Bye".into()),
            branch: None,
            ports: None,
            note: None,
        });
        all[1].state = LiveState::Connected;
        let mut v = LiveView::default();
        v.set_query(AGENTS_ONLY);
        let rows = v.rows(&all);
        assert_eq!(rows[0].state, "failed");
        assert_eq!(
            rows[0].details,
            "1 min \u{b7} last command failed (exit 2) \u{b7} Bye"
        );
    }

    #[test]
    fn the_dashboard_shows_who_waits_longest_first() {
        let mut all = sample();
        let agent = |name: &str, state, since: &str, waited: Option<u64>, last: &str| Agent {
            name: name.into(),
            state,
            since: Some(since.into()),
            waited: waited.map(std::time::Duration::from_secs),
            last: Some(last.into()),
            branch: None,
            ports: None,
            note: None,
        };
        all[0].agent = Some(agent("codex", "working", "2 min", None, "Running tests"));
        all[1].agent = Some(agent(
            "claude",
            "needs you",
            "30 s",
            Some(30),
            "Run npm test?",
        ));
        all[1].state = LiveState::Connected;
        all[2].agent = Some(agent(
            "aider",
            "needs you",
            "5 min",
            Some(300),
            "Apply edit?",
        ));
        let mut v = LiveView::default();
        v.set_query(AGENTS_ONLY);
        assert!(v.dashboard());
        let rows = v.rows(&all);
        let panes: Vec<_> = rows.iter().map(|r| r.pane).collect();
        assert_eq!(panes, [3, 2, 1], "waiting longest first, then the rest");
        assert_eq!(rows[0].agent, "aider");
        assert_eq!(rows[0].state, "needs you");
        assert_eq!(rows[0].details, "5 min \u{b7} Apply edit?");
        assert_eq!(rows[2].details, "2 min \u{b7} Running tests");
        // A named session keeps its host in sight.
        all[2].name = Some("Build".into());
        let rows = v.rows(&all);
        assert_eq!(rows[0].label, "Build");
        assert_eq!(
            rows[0].details,
            format!("{} \u{b7} 5 min \u{b7} Apply edit?", all[2].target)
        );
        // An agent in its own worktree shows its branch first, and is
        // found by it.
        if let Some(a) = all[0].agent.as_mut() {
            a.branch = Some("codex-2".into());
        }
        let rows = v.rows(&all);
        assert_eq!(
            rows[2].details,
            "branch codex-2 \u{b7} 2 min \u{b7} Running tests"
        );
        // The ports it printed and its latest notification come before
        // its last line.
        if let Some(a) = all[0].agent.as_mut() {
            a.ports = Some("port 5173".into());
            a.note = Some("14:05 Build done".into());
        }
        let rows = v.rows(&all);
        assert_eq!(
            rows[2].details,
            "branch codex-2 \u{b7} 2 min \u{b7} port 5173 \u{b7} 14:05 Build done \u{b7} Running tests"
        );
        v.set_query("is:agent codex-2");
        assert_eq!(v.rows(&all).len(), 1);
        v.set_query(AGENTS_ONLY);
        // A word after the filter narrows it.
        v.set_query("is:agent web");
        assert_eq!(v.rows(&all).len(), 1);
        v.set_query("agent");
        assert!(!v.dashboard());
    }

    #[test]
    fn native_rows_follow_the_filter_and_show_names() {
        let mut all = sample();
        all[0].name = Some("Web front".into());
        let mut v = LiveView::default();
        let rows = v.rows(&all);
        assert_eq!(rows.len(), all.len());
        assert_eq!(rows[0].label, "Web front");
        assert_eq!(rows[0].details, "me@web");
        assert_eq!(rows[0].tab, "1");
        assert_eq!(rows[1].details, "tmux \u{b7} vim");
        assert_eq!(rows[1].state, "connecting");
        assert_eq!(rows[3].tab, "-");
        assert!(rows[2].focused);
        // A pane the user hid says so instead of a tab.
        all[3].hidden = true;
        assert_eq!(v.rows(&all)[3].tab, "hidden");
        assert!(all[3].detail().starts_with("hidden · "));
        v.set_query("db");
        let rows = v.rows(&all);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].pane, 2);
    }

    #[test]
    fn native_rename_can_be_cancelled() {
        let all = sample();
        let mut v = LiveView::default();
        v.start_rename(2, &all, 20);
        assert_eq!(v.renaming_pane(), Some(2));
        v.cancel_rename();
        assert!(!v.renaming());
    }

    fn texts(v: &mut LiveView, all: &[LiveSession], rows: usize) -> Vec<String> {
        let mut grid = Grid::new(40, rows);
        v.draw(&mut grid, &Palette::of(&Theme::default()), true, all);
        (0..rows)
            .map(|y| {
                grid.row(y)
                    .unwrap()
                    .iter()
                    .map(|c| c.ch)
                    .collect::<String>()
                    .trim_end()
                    .to_owned()
            })
            .collect()
    }

    #[test]
    fn lists_each_session_with_its_tab_state_and_kind() {
        let all = sample();
        let mut v = LiveView::default();
        let t = texts(&mut v, &all, 12);
        assert!(
            t[0].starts_with(" Sessions") && t[0].ends_with('4'),
            "{:?}",
            t[0]
        );
        assert_eq!(t[2], format!("{:<36}SSH", " ● me@web"));
        assert_eq!(t[3], "   tab 1 · connected");
        assert_eq!(t[5], "   tab 1 · connecting · tmux · vim");
        assert!(t[6].starts_with(" ● COM3") && t[6].ends_with("serial"));
        assert_eq!(t[9], "   no tab · ended");
        assert!(texts(&mut v, &[], 6)[2].contains("No sessions are open."));
    }

    #[test]
    fn enter_shows_and_delete_closes_the_selected_session() {
        let all = sample();
        let mut v = LiveView::default();
        v.reset(&all);
        // It starts on the focused pane's session.
        assert_eq!(
            v.key(SideKey::Enter { split: false }, &all, 12),
            Some(LiveAction::Show(3))
        );
        v.key(SideKey::Up, &all, 12);
        assert_eq!(v.key(SideKey::Delete, &all, 12), Some(LiveAction::Close(2)));
        v.key(SideKey::End, &all, 12);
        assert_eq!(
            v.key(SideKey::Enter { split: true }, &all, 12),
            Some(LiveAction::Show(4))
        );
        assert_eq!(v.key(SideKey::Escape, &all, 12), Some(LiveAction::Leave));
    }

    #[test]
    fn selection_follows_its_session_when_others_close() {
        let mut all = sample();
        let mut v = LiveView::default();
        v.key(SideKey::Down, &all, 12);
        v.key(SideKey::Down, &all, 12);
        all.remove(0);
        assert_eq!(
            v.key(SideKey::Enter { split: false }, &all, 12),
            Some(LiveAction::Show(3))
        );
        // Its own session gone, the one now at its place is picked.
        all.retain(|s| s.pane != 3);
        assert_eq!(
            v.key(SideKey::Enter { split: false }, &all, 12),
            Some(LiveAction::Show(4))
        );
    }

    #[test]
    fn typing_filters_and_escape_clears_first() {
        let all = sample();
        let mut v = LiveView::default();
        for c in "com".chars() {
            v.key(SideKey::Char(c), &all, 12);
        }
        let t = texts(&mut v, &all, 12);
        assert_eq!(t[1], " / com▏");
        // Only the serial port's target has "com" in it.
        assert!(t[2].starts_with(" ● COM3"));
        assert_eq!(t[4], "");
        v.key(SideKey::Escape, &all, 12);
        v.key(SideKey::Char('x'), &all, 12);
        assert!(texts(&mut v, &all, 12)[2].contains("No match"));
        assert_eq!(v.key(SideKey::Enter { split: false }, &all, 12), None);
    }

    #[test]
    fn clicks_pick_and_double_clicks_show() {
        let all = sample();
        let mut v = LiveView::default();
        assert_eq!(v.click(HEADER + 3, false, &all, 12), None);
        assert_eq!(v.key(SideKey::Delete, &all, 12), Some(LiveAction::Close(2)));
        assert_eq!(
            v.click(HEADER + 4, true, &all, 12),
            Some(LiveAction::Show(3))
        );
        assert_eq!(v.click(0, true, &all, 12), None);
        assert_eq!(v.click(HEADER + 40, true, &all, 12), None);
    }

    #[test]
    fn wheel_scrolls_by_sessions() {
        let all = sample();
        let mut v = LiveView::default();
        // Room for two sessions in 6 rows.
        v.scroll_by(-3, &all, 6);
        assert_eq!(
            texts(&mut v, &all, 6)[2],
            format!("{:<33}serial", " ● COM3 115200 8N1")
        );
        v.scroll_by(-9, &all, 6);
        assert!(texts(&mut v, &all, 6)[2].starts_with(" ● COM3"));
        v.scroll_by(1, &all, 6);
        assert!(texts(&mut v, &all, 6)[2].starts_with(" ● me@db"));
    }

    #[test]
    fn f2_renames_the_selected_session() {
        let mut all = sample();
        let mut v = LiveView::default();
        v.reset(&all);
        v.key(SideKey::Up, &all, 12);
        assert_eq!(v.key(SideKey::Edit, &all, 12), None);
        assert!(v.renaming());
        // It starts with what the session shows: the host's title.
        let t = texts(&mut v, &all, 12);
        assert!(t[0].starts_with(" Rename session"), "{:?}", t[0]);
        assert_eq!(t[1], " Name: vim▏");
        // Enter on it unchanged keeps the title as it is, unnamed.
        assert_eq!(v.key(SideKey::Enter { split: false }, &all, 12), None);
        assert!(!v.renaming());
        v.key(SideKey::Edit, &all, 12);
        for _ in 0..3 {
            v.key(SideKey::Backspace, &all, 12);
        }
        for c in " prod db ".chars() {
            v.key(SideKey::Char(c), &all, 12);
        }
        assert_eq!(
            v.key(SideKey::Enter { split: false }, &all, 12),
            Some(LiveAction::Rename(2, Some("prod db".into())))
        );
        // Named, it shows the name, with the target on the detail line.
        all[1].name = Some("prod db".into());
        let t = texts(&mut v, &all, 12);
        assert!(t[4].starts_with(" ● prod db"), "{:?}", t[4]);
        assert!(
            t[5].starts_with("   tab 1 · connecting · me@db · tmux"),
            "{:?}",
            t[5]
        );
        // The name filters too.
        for c in "prod".chars() {
            v.key(SideKey::Char(c), &all, 12);
        }
        assert!(texts(&mut v, &all, 12)[2].starts_with(" ● prod db"));
        // Delete empties the field; Enter then clears the name.
        v.start_rename(2, &all, 12);
        assert_eq!(texts(&mut v, &all, 12)[1], " Name: prod db▏");
        v.key(SideKey::Delete, &all, 12);
        assert_eq!(
            v.key(SideKey::Enter { split: false }, &all, 12),
            Some(LiveAction::Rename(2, None))
        );
    }

    #[test]
    fn escape_and_clicks_cancel_a_rename() {
        let all = sample();
        let mut v = LiveView::default();
        v.start_rename(4, &all, 12);
        v.key(SideKey::Char('x'), &all, 12);
        // Keys that would act on the list only type.
        assert_eq!(v.key(SideKey::Delete, &all, 12), None);
        assert_eq!(v.key(SideKey::Escape, &all, 12), None);
        assert!(!v.renaming());
        // The selection stayed on the session.
        assert_eq!(
            v.key(SideKey::Enter { split: false }, &all, 12),
            Some(LiveAction::Show(4))
        );
        v.start_rename(1, &all, 12);
        v.click(HEADER, false, &all, 12);
        assert!(!v.renaming());
        // A session that went away ends its rename.
        v.start_rename(3, &all, 12);
        let fewer: Vec<_> = all.iter().filter(|s| s.pane != 3).cloned().collect();
        assert_eq!(v.key(SideKey::Char('a'), &fewer, 12), None);
        assert!(!v.renaming());
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(clean_name("  web \u{7}1 "), Some("web 1".into()));
        assert_eq!(clean_name(" \t "), None);
        assert_eq!(
            clean_name(&"x".repeat(100)).map(|n| n.len()),
            Some(MAX_NAME)
        );
    }
}
