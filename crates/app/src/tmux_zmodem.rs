//! ZMODEM in tmux panes.
//!
//! In tmux's control mode the worker only sees the protocol: a pane's
//! output arrives as `%output %3 **\030B00...`, with every control byte
//! written out in octal, so the worker's watch for `rz` and `sz` never
//! matches. The window decodes `%output` ([`crate::tmux`]), so for a tmux
//! pane it runs the same engine as the worker ([`ferossh_zmodem::session`])
//! on the decoded bytes, and sends what the engine says back to the
//! server as `send-keys -H`, which tmux writes to the pane unchanged.
//!
//! The engine answers in the same messages as the worker, so the rest of
//! the window ([`crate::zmodem`], the dialogs) treats a tmux pane like any
//! other. Messages for the engine carry [`CHANNEL`]; the pane says which
//! engine.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use ferossh_ipc::{ChannelId, Message};
use ferossh_zmodem::session::{Step, Zmodem};

use crate::layout::PaneId;

/// The channel in the messages of a tmux pane's engine. Only the pane
/// routes them, so any number does.
pub const CHANNEL: ChannelId = 0;

/// The shortest wait the window's timer is set for.
const MIN_WAIT: Duration = Duration::from_millis(10);

struct Engine {
    zm: Zmodem,
    /// When the server last said something, or the engine last woke.
    heard: Instant,
}

impl Engine {
    fn wake(&self) -> Option<Instant> {
        self.zm.patience().map(|p| self.heard + p)
    }
}

/// The engines of the tmux panes, by native pane.
#[derive(Default)]
pub struct Engines {
    panes: HashMap<PaneId, Engine>,
}

impl Engines {
    /// Output from tmux pane `pane`: what the terminal shows and what is
    /// said about a transfer, in order, and any answer for the server.
    pub fn output(&mut self, pane: PaneId, bytes: &[u8], now: Instant) -> Step {
        let engine = self.panes.entry(pane).or_insert_with(|| Engine {
            zm: Zmodem::new(CHANNEL),
            heard: now,
        });
        engine.heard = now;
        engine.zm.on_server(bytes)
    }

    /// A message from the window for pane `pane`'s engine; `None` when it
    /// is not one (or the pane has none).
    pub fn answer(&mut self, pane: PaneId, msg: &Message, now: Instant) -> Option<Step> {
        let engine = self.panes.get_mut(&pane)?;
        let step = engine.zm.on_ui(msg)?;
        engine.heard = now;
        Some(step)
    }

    /// Typing in pane `pane`: taken (Ctrl+C cancels, the rest goes
    /// nowhere) while a transfer runs or waits for an answer.
    pub fn typed(&mut self, pane: PaneId, bytes: &[u8], now: Instant) -> Option<Step> {
        if !self.busy(pane) {
            return None;
        }
        let msg = Message::Data {
            channel: CHANNEL,
            bytes: bytes.to_vec(),
        };
        self.answer(pane, &msg, now)
    }

    /// Whether a transfer runs, or waits for the user, in pane `pane`.
    pub fn busy(&self, pane: PaneId) -> bool {
        self.panes.get(&pane).is_some_and(|e| e.zm.busy())
    }

    /// Wakes the engines whose time came: a transfer's server went quiet,
    /// or the first bytes of what looked like a start are shown after all.
    pub fn tick(&mut self, now: Instant) -> Vec<(PaneId, Step)> {
        let mut steps = Vec::new();
        for (&pane, engine) in &mut self.panes {
            if engine.wake().is_some_and(|at| at <= now) {
                engine.heard = now;
                steps.push((pane, engine.zm.timeout()));
            }
        }
        steps
    }

    /// How long until [`Engines::tick`] has work, if it will.
    pub fn next_wait(&self, now: Instant) -> Option<Duration> {
        self.panes
            .values()
            .filter_map(Engine::wake)
            .min()
            .map(|at| at.saturating_duration_since(now).max(MIN_WAIT))
    }

    /// Pane `pane` is gone (closed, or tmux detached).
    pub fn remove(&mut self, pane: PaneId) {
        self.panes.remove(&pane);
    }

    /// Keeps only the engines of the panes `alive` says still are.
    pub fn retain(&mut self, alive: impl Fn(PaneId) -> bool) {
        self.panes.retain(|&pane, _| alive(pane));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use ferossh_ipc::ZmodemAnswer;

    fn shown(step: &Step) -> Vec<u8> {
        step.ui
            .iter()
            .filter_map(|m| match m {
                Message::Data { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    #[test]
    fn ordinary_output_passes_and_holds_nothing() {
        let mut e = Engines::default();
        let now = Instant::now();
        let step = e.output(1, b"$ ls\r\n", now);
        assert_eq!(shown(&step), b"$ ls\r\n");
        assert!(e.next_wait(now).is_none());
        assert!(e.typed(1, b"x", now).is_none());
    }

    #[test]
    fn a_held_star_shows_after_a_moment() {
        let mut e = Engines::default();
        let now = Instant::now();
        let step = e.output(1, b"a*\x18", now);
        assert_eq!(shown(&step), b"a*");
        let wait = e.next_wait(now).unwrap();
        assert!(e.tick(now).is_empty());
        let steps = e.tick(now + wait);
        assert_eq!(shown(&steps[0].1), b"\x18");
        assert!(e.next_wait(now + wait).is_none());
    }

    #[test]
    fn sz_asks_and_off_shows_the_output() {
        let mut e = Engines::default();
        let now = Instant::now();
        let step = e.output(3, b"rz\r**\x18B00000000000000\r\x8a\x11", now);
        assert!(step.ui.iter().any(|m| matches!(
            m,
            Message::ZmodemStart {
                channel: CHANNEL,
                upload: false
            }
        )));
        assert!(e.busy(3));
        // Typing goes nowhere while the user decides.
        assert_eq!(e.typed(3, b"ls", now), Some(Step::default()));
        let off = Message::ZmodemAnswer {
            channel: CHANNEL,
            answer: ZmodemAnswer::Off,
        };
        let step = e.answer(3, &off, now).unwrap();
        assert!(shown(&step).starts_with(b"**\x18B00"));
        assert!(!e.busy(3));
        // Another pane's messages are not this one's.
        assert!(e.answer(4, &off, now).is_none());
    }
}
