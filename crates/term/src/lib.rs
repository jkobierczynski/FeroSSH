//! VT emulation wrapper, sanitising, paste and clipboard policy.
//!
//! [`Terminal`] wraps `alacritty_terminal`, which parses the host's output
//! (through `vte`) into a grid with scrollback. This crate adds what the
//! spec's terminal-escape hardening asks for on top of it:
//!
//! - OSC 52 clipboard writes come out as [`Action::ClipboardRequest`] for
//!   the UI to confirm; clipboard reads are never answered.
//! - Window titles and OSC 8 link targets are sanitised before the UI sees
//!   them ([`sanitize_title`], [`check_link`]).
//! - Pastes are stripped of control characters and bracketed when the host
//!   asks for it ([`prepare_paste`]).
//! - Only fixed-format replies go back to the host: device attributes,
//!   status and mode reports, colours and sizes. Nothing that echoes
//!   host-chosen text (title reports, DECRQSS, clipboard reads) is
//!   answered.
//!
//! OSC 7 working-directory reports come out as
//! [`Action::WorkingDirectory`], for the file view to follow, and the
//! desktop notifications of OSC 9, 777 and 99 as [`Action::Notify`]. The
//! OSC 133 marks of shell integration are kept in the grid, for jumping
//! between commands and selecting one's output, and a finished command
//! comes out as [`Action::CommandFinished`].
//!
//! [`LogWriter`] writes a tab's session log, as plain text or raw bytes;
//! [`cast`] records a pane's output with its timing and plays it back.
//!
//! It also encodes keys and mouse events the way xterm does, honouring the
//! modes the host has set. Everything here is platform-neutral and tested
//! on any host.

pub mod cast;
pub mod chain;
mod cwd;
pub mod highlight;
mod images;
mod input;
mod log;
mod notify;
mod sanitize;
mod terminal;

pub use cwd::{WorkingDir, prompt_dir};
pub use input::{Key, KeyOptions, Mods, MouseButton, MouseEvent, ShiftEnter};
pub use log::{Clock, LogWriter, Sealed, log_file_name};
pub use notify::{MAX_NOTIFICATION, Notification};
pub use sanitize::{
    Paste, check_link, clipboard_preview, prepare_paste, sanitize_title, text_link,
};
pub use terminal::{
    Action, CommandEnd, CommandStatus, InputLine, InputMark, MAX_COLS, MAX_ROWS, NO_WRAP_COLS,
    SelectionKind, Settings, Terminal,
};
