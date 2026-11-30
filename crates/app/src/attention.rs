//! When a pane wants the user: the notifications a host asks for, the
//! bell, and the quiet after a stretch of output (a coding agent that
//! finished, or stopped to ask something, without saying so).
//!
//! Platform-neutral: the window feeds it times and decides what to show;
//! [`crate::toast`] puts the Windows notification up.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// Output that stops for this long has gone quiet.
pub const QUIET_AFTER: Duration = Duration::from_secs(5);
/// A stretch of output shorter than this (an echo, a prompt, a redraw
/// after a resize) is not work worth telling about when it ends.
pub const MIN_WORK: Duration = Duration::from_secs(8);
/// Windows notifications for one pane come at most this often; the badge
/// shows what came between.
pub const NOTIFY_EVERY: Duration = Duration::from_secs(10);

/// What a watched pane is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Nothing seen yet since the watch started or the user typed.
    Idle,
    /// Output is coming, since this time.
    Working(Instant),
    /// Output stopped at this time after a stretch of work.
    Quiet(Instant),
}

/// Watches one pane's output for the quiet after work.
#[derive(Clone, Debug, Default)]
pub struct Watch {
    /// When the current stretch of output began, and its last output.
    burst: Option<(Instant, Instant)>,
    /// When the last stretch long enough to count ended.
    quiet: Option<Instant>,
    /// A stretch that went quiet but was not told yet, because output
    /// came again before the next tick: how long it lasted.
    untold: Option<Duration>,
}

impl Watch {
    pub fn new() -> Self {
        Self::default()
    }

    /// The host sent output at `now` (live output only, not FeroSSH's own
    /// notices).
    pub fn output(&mut self, now: Instant) {
        self.burst = Some(match self.burst {
            Some((start, last)) if now.saturating_duration_since(last) < QUIET_AFTER => {
                (start, now)
            }
            // The stretch before went quiet between two ticks: it still
            // counts, once.
            Some(_) => {
                if let Some(worked) = self.ended() {
                    self.untold = Some(worked);
                }
                (now, now)
            }
            None => (now, now),
        });
        self.quiet = None;
    }

    /// The user typed in the pane: what comes next is an answer to that,
    /// so the stretch so far is not work that went quiet.
    pub fn typed(&mut self) {
        self.burst = None;
        self.quiet = None;
        self.untold = None;
    }

    /// Called about once a second: once, when a stretch of work has just
    /// gone quiet, how long that stretch lasted.
    pub fn tick(&mut self, now: Instant) -> Option<Duration> {
        if let Some(worked) = self.untold.take() {
            return Some(worked);
        }
        let (_, last) = self.burst?;
        if now.saturating_duration_since(last) < QUIET_AFTER {
            return None;
        }
        self.ended()
    }

    /// Ends the current stretch, quiet since its last output; how long it
    /// lasted if that was long enough to count.
    fn ended(&mut self) -> Option<Duration> {
        let (start, last) = self.burst.take()?;
        let worked = last.saturating_duration_since(start);
        if worked < MIN_WORK {
            return None;
        }
        self.quiet = Some(last);
        Some(worked)
    }

    pub fn state(&self, now: Instant) -> State {
        match (self.burst, self.quiet) {
            (Some((start, last)), _) if now.saturating_duration_since(last) < QUIET_AFTER => {
                State::Working(start)
            }
            (_, Some(at)) => State::Quiet(at),
            _ => State::Idle,
        }
    }
}

/// Spaces out the Windows notifications of one pane.
#[derive(Clone, Copy, Debug, Default)]
pub struct Throttle {
    last: Option<Instant>,
}

impl Throttle {
    /// Whether a notification may go up at `now`; if so, it counts.
    pub fn allow(&mut self, now: Instant) -> bool {
        if self
            .last
            .is_some_and(|t| now.saturating_duration_since(t) < NOTIFY_EVERY)
        {
            return false;
        }
        self.last = Some(now);
        true
    }
}

/// `d` the way a notification says it: "40 s", "3 min", "2 h 5 min".
pub fn spoken(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min", s / 60),
        _ if s % 3600 / 60 == 0 => format!("{} h", s / 3600),
        _ => format!("{} h {} min", s / 3600, s % 3600 / 60),
    }
}

/// The notification's heading: where, then what asked. The pane comes
/// first because Windows cuts a long heading short.
pub fn heading(what: Option<&str>, pane: &str) -> String {
    match what {
        Some(w) if !w.is_empty() && w != pane => format!("{pane} · {w}"),
        _ => pane.to_owned(),
    }
}

/// How many notifications Window > Recent notifications keeps.
pub const MAX_HISTORY: usize = 30;
/// The longest text of one, in characters, as the menu shows it.
const MAX_NOTE: usize = 90;

/// A notification as Window > Recent notifications lists it: what went
/// up (or would have, with FeroSSH in front), for which pane, and when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note<K> {
    pub pane: K,
    /// The local time, `14:05`.
    pub at: String,
    /// Its heading and the first line of its text.
    pub text: String,
    /// The first line of its text alone (the heading names the pane),
    /// or the heading when it had none.
    pub line: String,
    /// How many times in a row it came (a bell that keeps ringing).
    pub count: u32,
}

/// The recent notifications, newest last; at most [`MAX_HISTORY`].
#[derive(Clone, Debug)]
pub struct History<K> {
    notes: VecDeque<Note<K>>,
}

impl<K> Default for History<K> {
    fn default() -> Self {
        Self {
            notes: VecDeque::new(),
        }
    }
}

impl<K: Copy + Eq> History<K> {
    /// Pane `pane` asked for attention at `at` with `heading` and `body`.
    /// The same again from the same pane, right after, only counts up.
    pub fn push(&mut self, pane: K, at: String, heading: &str, body: &str) {
        let first = body.lines().map(str::trim).find(|l| !l.is_empty());
        let text = match first {
            Some(line) => format!("{heading}: {line}"),
            None => heading.to_owned(),
        };
        let text = crate::tabstrip::fit(&text, MAX_NOTE);
        let line = crate::tabstrip::fit(first.unwrap_or(heading), MAX_NOTE);
        if let Some(last) = self.notes.back_mut()
            && last.pane == pane
            && last.text == text
        {
            last.count = last.count.saturating_add(1);
            last.at = at;
            return;
        }
        if self.notes.len() >= MAX_HISTORY {
            self.notes.pop_front();
        }
        self.notes.push_back(Note {
            pane,
            at,
            text,
            line,
            count: 1,
        });
    }

    /// Newest first, as the menu lists them.
    pub fn newest_first(&self) -> impl Iterator<Item = &Note<K>> {
        self.notes.iter().rev()
    }

    /// The `i`th in [`Self::newest_first`].
    pub fn get(&self, i: usize) -> Option<&Note<K>> {
        self.notes
            .len()
            .checked_sub(i + 1)
            .and_then(|j| self.notes.get(j))
    }

    /// Pane `pane`'s latest notification.
    pub fn latest(&self, pane: K) -> Option<&Note<K>> {
        self.notes.iter().rev().find(|n| n.pane == pane)
    }

    pub fn clear(&mut self) {
        self.notes.clear();
    }
}

impl<K> Note<K> {
    /// Its menu item: a dot while its pane still wants the user, the
    /// time, the text, `(3x)` for repeats, and `(closed)` once its pane
    /// is gone. `&` doubled, as a menu reads it as an access key.
    pub fn label(&self, waiting: bool, open: bool) -> String {
        let mut s = String::new();
        s.push_str(if waiting { "\u{25cf} " } else { "    " });
        s.push_str(&self.at);
        s.push_str("  ");
        s.push_str(&self.text.replace('&', "&&"));
        if self.count > 1 {
            s.push_str(&format!(" ({}x)", self.count));
        }
        if !open {
            s.push_str(" (closed)");
        }
        s
    }
}

/// The pane Window > Go to the next pane that wants you goes to: of
/// `waiting` (each pane that wants the user, with when it began to), the
/// one that has waited longest, not counting `current`, the one the user
/// is in.
pub fn next_waiting<K: Copy + Eq>(
    waiting: impl IntoIterator<Item = (K, Option<Instant>)>,
    current: K,
) -> Option<K> {
    waiting
        .into_iter()
        .filter(|&(k, _)| k != current)
        // `None` (no time kept) sorts first: it has waited longest.
        .min_by_key(|&(_, since)| since)
        .map(|(k, _)| k)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(t0: Instant, s: u64) -> Instant {
        t0 + Duration::from_secs(s)
    }

    #[test]
    fn quiet_after_work_fires_once() {
        let t0 = Instant::now();
        let mut w = Watch::new();
        assert_eq!(w.tick(at(t0, 1)), None);
        // Ten seconds of output, every two seconds.
        for s in (0..=10).step_by(2) {
            w.output(at(t0, s));
        }
        assert_eq!(w.state(at(t0, 11)), State::Working(t0));
        assert_eq!(w.tick(at(t0, 12)), None);
        assert_eq!(w.tick(at(t0, 15)), Some(Duration::from_secs(10)));
        assert_eq!(w.tick(at(t0, 16)), None);
        assert_eq!(w.state(at(t0, 16)), State::Quiet(at(t0, 10)));
    }

    #[test]
    fn quiet_between_two_ticks_still_counts() {
        let t0 = Instant::now();
        let mut w = Watch::new();
        for s in 0..=10 {
            w.output(at(t0, s));
        }
        assert_eq!(w.tick(at(t0, 14)), None);
        // Output again just after five quiet seconds, before the tick.
        w.output(at(t0, 15) + Duration::from_millis(100));
        assert_eq!(w.tick(at(t0, 16)), Some(Duration::from_secs(10)));
        assert_eq!(w.tick(at(t0, 17)), None);
        assert_eq!(
            w.state(at(t0, 17)),
            State::Working(at(t0, 15) + Duration::from_millis(100))
        );
    }

    #[test]
    fn short_bursts_and_typing_do_not_count() {
        let t0 = Instant::now();
        let mut w = Watch::new();
        w.output(t0);
        w.output(at(t0, 3));
        assert_eq!(w.tick(at(t0, 9)), None);
        assert_eq!(w.state(at(t0, 9)), State::Idle);
        // Long output, then the user types: the stretch is over.
        for s in 0..10 {
            w.output(at(t0, 20 + s));
        }
        w.typed();
        assert_eq!(w.state(at(t0, 29)), State::Idle);
        w.output(at(t0, 30));
        assert_eq!(w.tick(at(t0, 36)), None);
    }

    #[test]
    fn a_gap_ends_a_stretch() {
        let t0 = Instant::now();
        let mut w = Watch::new();
        w.output(t0);
        w.output(at(t0, 4));
        // Six seconds later: a new stretch, not the old one going on.
        w.output(at(t0, 10));
        assert_eq!(w.state(at(t0, 10)), State::Working(at(t0, 10)));
        assert_eq!(w.tick(at(t0, 11)), None);
    }

    #[test]
    fn throttle_spaces_notifications() {
        let t0 = Instant::now();
        let mut t = Throttle::default();
        assert!(t.allow(t0));
        assert!(!t.allow(at(t0, 3)));
        assert!(t.allow(at(t0, 10)));
    }

    #[test]
    fn says_durations_and_headings() {
        assert_eq!(spoken(Duration::from_secs(40)), "40 s");
        assert_eq!(spoken(Duration::from_secs(185)), "3 min");
        assert_eq!(spoken(Duration::from_secs(7200)), "2 h");
        assert_eq!(spoken(Duration::from_secs(7500)), "2 h 5 min");
        assert_eq!(heading(Some("Codex"), "web-1"), "web-1 · Codex");
        assert_eq!(heading(None, "web-1"), "web-1");
        assert_eq!(heading(Some(""), "web-1"), "web-1");
    }

    #[test]
    fn history_counts_repeats_and_keeps_the_newest() {
        let mut h = History::default();
        h.push(1u32, "10:00".into(), "web1", "The bell rang.");
        h.push(1, "10:01".into(), "web1", "The bell rang.");
        h.push(
            2,
            "10:02".into(),
            "db · claude",
            "\n  Needs your input\nmore",
        );
        assert_eq!(h.newest_first().count(), 2);
        assert_eq!(
            h.get(0).map(|n| n.text.as_str()),
            Some("db · claude: Needs your input")
        );
        assert_eq!(
            h.get(1).map(|n| (n.count, n.at.as_str())),
            Some((2, "10:01"))
        );
        assert_eq!(h.get(1).map(|n| n.pane), Some(1));
        assert_eq!(h.get(2), None);
        assert_eq!(
            h.latest(2).map(|n| n.line.as_str()),
            Some("Needs your input")
        );
        assert_eq!(h.latest(1).map(|n| n.line.as_str()), Some("The bell rang."));
        assert_eq!(h.latest(7), None);
        for i in 0..MAX_HISTORY + 5 {
            h.push(3, "11:00".into(), &format!("n{i}"), "");
        }
        assert_eq!(h.newest_first().count(), MAX_HISTORY);
        assert_eq!(h.get(0).map(|n| n.text.as_str()), Some("n34"));
        h.clear();
        assert_eq!(h.newest_first().count(), 0);
    }

    #[test]
    fn note_labels_escape_ampersands_and_say_what_changed() {
        let mut h = History::default();
        h.push(1u32, "09:15".into(), "a&b", "x");
        h.push(1, "09:16".into(), "a&b", "x");
        assert_eq!(
            h.get(0).map(|n| n.label(true, true)).as_deref(),
            Some("\u{25cf} 09:16  a&&b: x (2x)")
        );
        assert_eq!(
            h.get(0).map(|n| n.label(false, false)).as_deref(),
            Some("    09:16  a&&b: x (2x) (closed)")
        );
        let long = "y".repeat(300);
        h.push(2, "09:17".into(), "h", &long);
        assert!(h.get(0).is_some_and(|n| n.text.chars().count() <= MAX_NOTE));
    }

    #[test]
    fn next_waiting_is_the_one_waiting_longest_but_not_this_one() {
        let t0 = Instant::now();
        let waiting = [
            (1u32, Some(at(t0, 5))),
            (2, Some(at(t0, 1))),
            (3, Some(at(t0, 3))),
        ];
        assert_eq!(next_waiting(waiting, 9), Some(2));
        assert_eq!(next_waiting(waiting, 2), Some(3));
        assert_eq!(next_waiting([(4u32, None), (2, Some(t0))], 9), Some(4));
        assert_eq!(next_waiting([(2u32, Some(t0))], 2), None);
        assert_eq!(next_waiting(Vec::<(u32, Option<Instant>)>::new(), 1), None);
    }
}
