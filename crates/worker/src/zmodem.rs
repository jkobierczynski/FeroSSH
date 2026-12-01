//! ZMODEM in a shell's channel: the engine is [`ferossh_zmodem::session`];
//! the pumps (SSH and Telnet) add its timer.

pub(crate) use ferossh_zmodem::session::{Step, Zmodem};

/// Sleeps until `at`, or for ever without one: the pumps' ZMODEM timer.
pub(crate) async fn sleep_until(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}
