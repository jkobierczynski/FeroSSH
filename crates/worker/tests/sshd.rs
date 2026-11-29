//! End-to-end tests against a real OpenSSH server.
//!
//! Each test starts its own `sshd` on a free local port with a throwaway
//! host key and user key, then drives the worker over its message channels
//! the way the UI does: it checks the host key, offers the user key, checks
//! and answers the sign request through the auth crate, and runs a command.
//! Without `sshd` and `ssh-keygen` (Windows CI) the tests pass without
//! running; the Linux CI job has both.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use ferossh_auth::keyfile::KeyFile;
use ferossh_auth::userauth;
use ferossh_ipc::{ForwardTarget, Message, PROTOCOL_VERSION};
use russh::keys::PublicKey;
use tokio::sync::mpsc;

const SSHD: &str = "/usr/sbin/sshd";

struct Server {
    dir: PathBuf,
    port: u16,
    child: Child,
    host_key: Vec<u8>,
    user_key: PathBuf,
    /// The CA that signed the host certificate, if the server has one.
    ca_key: Option<Vec<u8>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn keygen(path: &Path, kind: &str) {
    let ok = Command::new("ssh-keygen")
        .args(["-q", "-t", kind, "-N", "", "-C", "test", "-f"])
        .arg(path)
        .status()
        .unwrap()
        .success();
    assert!(ok);
}

fn public_blob(path: &Path) -> Vec<u8> {
    let text = std::fs::read_to_string(path.with_extension("pub")).unwrap();
    PublicKey::from_openssh(text.trim())
        .unwrap()
        .to_bytes()
        .unwrap()
}

fn available() -> bool {
    let found = Path::new(SSHD).exists()
        && Command::new("ssh-keygen")
            .arg("-?")
            .stderr(Stdio::null())
            .status()
            .is_ok();
    if !found {
        // CI sets this so a missing sshd fails instead of passing quietly.
        assert!(
            std::env::var_os("FEROSSH_REQUIRE_SSHD").is_none(),
            "FEROSSH_REQUIRE_SSHD is set but sshd or ssh-keygen is missing"
        );
        eprintln!("sshd or ssh-keygen not found; skipping");
    }
    found
}

/// Starts sshd with `extra` appended to a minimal config.
fn start(name: &str, extra: &str) -> Server {
    start_full(name, extra, None)
}

/// Like [`start`], with a host certificate for `principals` signed by a
/// fresh CA (`ssh-keygen -s -h -n principals`), valid for `validity`
/// (`-V`).
fn start_with_cert(name: &str, principals: &str, validity: &str) -> Server {
    start_full(name, "", Some((principals, validity)))
}

fn start_full(name: &str, extra: &str, cert: Option<(&str, &str)>) -> Server {
    let dir = std::env::temp_dir().join(format!("ferossh-sshd-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let host = dir.join("host_ed25519");
    let user = dir.join("user_ed25519");
    keygen(&host, "ed25519");
    keygen(&user, "ed25519");
    std::fs::copy(user.with_extension("pub"), dir.join("authorized_keys")).unwrap();
    let mut extra = extra.to_owned();
    let mut ca_key = None;
    if let Some((principals, validity)) = cert {
        let ca = dir.join("ca_ed25519");
        keygen(&ca, "ed25519");
        let ok = Command::new("ssh-keygen")
            .args(["-q", "-h", "-I", "ferossh-test", "-z", "42", "-s"])
            .arg(&ca)
            .args(["-n", principals, "-V", validity])
            .arg(host.with_extension("pub"))
            .status()
            .unwrap()
            .success();
        assert!(ok);
        extra.push_str(&format!(
            "\nHostCertificate {}\n",
            dir.join("host_ed25519-cert.pub").display()
        ));
        ca_key = Some(public_blob(&ca));
    }
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = format!(
        "ListenAddress 127.0.0.1\nPort {port}\nHostKey {host}\nAuthorizedKeysFile {keys}\n\
         PidFile none\nStrictModes no\nUsePAM no\nPermitRootLogin yes\n\
         PasswordAuthentication no\nKbdInteractiveAuthentication no\n{extra}\n",
        host = host.display(),
        keys = dir.join("authorized_keys").display(),
    );
    std::fs::write(dir.join("sshd_config"), config).unwrap();
    // sshd running as root wants its privilege separation directory.
    let _ = std::fs::create_dir_all("/run/sshd");
    let child = Command::new(SSHD)
        .args(["-D", "-e", "-f"])
        .arg(dir.join("sshd_config"))
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Wait for sshd's own banner, not just an open port, so a slow start
    // cannot be mistaken for a refused login.
    for _ in 0..100 {
        if banner(port) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Server {
        host_key: public_blob(&host),
        user_key: user,
        ca_key,
        dir,
        port,
        child,
    }
}

/// True once something on `port` greets with an SSH banner.
fn banner(port: u16) -> bool {
    use std::io::Read;
    let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let mut first = [0u8; 4];
    stream.read_exact(&mut first).is_ok() && &first == b"SSH-"
}

fn whoami() -> String {
    std::env::var("USER")
        .ok()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| {
            let out = Command::new("id").arg("-un").output().unwrap();
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        })
}

/// What the fake UI saw.
#[derive(Default, Debug)]
struct Seen {
    output: Vec<u8>,
    exit: Option<u32>,
    connected: Option<(String, String, String)>,
    disconnected: String,
    signed: usize,
    /// A host certificate's CA, principals, key id and serial.
    cert: Option<(Vec<u8>, Vec<String>, String, u64)>,
    /// The host keys the server listed after the login.
    announced: Vec<Vec<u8>>,
    /// The proof of them: empty when it checked out.
    proven: Option<String>,
}

/// Plays the UI for one connection until the worker reports it is gone.
async fn run_ui(server: &Server, command: &str, trust: bool) -> Seen {
    run_ui_with(server, command, trust, vec![]).await
}

/// [`run_ui`] with the key types the UI's known_hosts lists for the host.
async fn run_ui_with(server: &Server, command: &str, trust: bool, known: Vec<String>) -> Seen {
    let (to_worker, worker_in) = mpsc::channel(64);
    let (worker_out, mut from_worker) = mpsc::channel(64);
    tokio::spawn(ferossh_worker::serve(worker_in, worker_out));
    let user = whoami();
    let key = KeyFile::load(&server.user_key).unwrap();
    let send = |m| {
        let tx = to_worker.clone();
        async move { tx.send(m).await.unwrap() }
    };
    send(Message::Hello {
        version: PROTOCOL_VERSION,
    })
    .await;
    send(Message::Connect {
        channel: 1,
        host: "127.0.0.1".into(),
        port: server.port,
        user: user.clone(),
        cols: 80,
        rows: 24,
        host_key_algs: known,
        x11: None,
        legacy: false,
        timing: Default::default(),
        tunnel: None,
        shell: true,
        options: Default::default(),
        family: Default::default(),
        gssapi: false,
        proxy: None,
        sshfp: None,
    })
    .await;
    // As the UI does: the pane's pixel size follows the login at once.
    send(Message::Resize {
        channel: 1,
        cols: 80,
        rows: 24,
        width: 720,
        height: 432,
    })
    .await;
    let mut seen = Seen::default();
    let deadline = tokio::time::sleep(Duration::from_secs(30));
    tokio::pin!(deadline);
    loop {
        let msg = tokio::select! {
            m = from_worker.recv() => m.expect("worker hung up"),
            () = &mut deadline => panic!("timed out; so far {seen:?}"),
        };
        match msg {
            Message::Hello { version } => assert_eq!(version, PROTOCOL_VERSION),
            Message::HostKey { key, .. } => {
                assert_eq!(key, server.host_key);
                send(Message::HostKeyVerdict {
                    channel: 1,
                    accept: trust,
                })
                .await;
            }
            Message::HostCert {
                ca,
                key,
                principals,
                key_id,
                serial,
                valid_after,
                valid_before,
                ..
            } => {
                assert_eq!(key, server.host_key);
                assert!(valid_after < valid_before);
                seen.cert = Some((ca, principals, key_id, serial));
                send(Message::HostKeyVerdict {
                    channel: 1,
                    accept: trust,
                })
                .await;
            }
            Message::IdentitiesRequest { .. } => {
                send(Message::Identities {
                    channel: 1,
                    keys: vec![key.public.clone()],
                })
                .await;
            }
            Message::SignRequest { key: k, data, .. } => {
                assert_eq!(k, key.public);
                userauth::check(&data, &user, &k).expect("a user-auth request");
                seen.signed += 1;
                send(Message::Signature {
                    channel: 1,
                    signature: key.sign(None, &data).unwrap(),
                })
                .await;
            }
            Message::HostKeysAnnounced { keys, .. } => {
                seen.announced = keys.clone();
                send(Message::HostKeysProve { channel: 1, keys }).await;
            }
            Message::HostKeysProven { keys, error, .. } => {
                assert_eq!(keys, seen.announced);
                seen.proven = Some(error);
            }
            Message::Connected {
                kex,
                cipher,
                host_key,
                ..
            } => {
                seen.connected = Some((kex, cipher, host_key));
                // A new key exchange (`~R`) while the shell runs changes
                // nothing the shell sees.
                send(Message::Rekey { channel: 1 }).await;
                send(Message::Data {
                    channel: 1,
                    bytes: command.as_bytes().to_vec(),
                })
                .await;
            }
            Message::Data { bytes, .. } => seen.output.extend_from_slice(&bytes),
            Message::ExitStatus { code, .. } => seen.exit = Some(code),
            Message::Disconnected { reason, .. } => {
                seen.disconnected = reason;
                return seen;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[tokio::test]
async fn logs_in_with_a_key_and_runs_a_shell() {
    if !available() {
        return;
    }
    let server = start("login", "");
    let seen = run_ui(&server, "echo fero$((6*7)); exit 3\n", true).await;
    let output = String::from_utf8_lossy(&seen.output);
    assert!(output.contains("fero42"), "{seen:?}");
    assert_eq!(seen.exit, Some(3));
    assert_eq!(seen.signed, 1);
    let (kex, cipher, host_key) = seen
        .connected
        .clone()
        .unwrap_or_else(|| panic!("not connected: {seen:?}"));
    // OpenSSH 9.9 and later offer ML-KEM; older ones stop at curve25519.
    assert!(
        kex == "mlkem768x25519-sha256" || kex == "curve25519-sha256",
        "{kex}"
    );
    assert_eq!(cipher, "chacha20-poly1305@openssh.com");
    assert_eq!(host_key, "ssh-ed25519");
}

/// The pty carries the pane's size in pixels too, for programs that size
/// pictures by it (`kitten icat`, `chafa`, `timg`).
#[tokio::test]
async fn the_pty_has_the_panes_pixel_size() {
    if !available() || Command::new("python3").arg("-V").output().is_err() {
        return;
    }
    let server = start("pixels", "");
    let probe = "python3 -c 'import fcntl,struct,termios;\
print(\"px\",*struct.unpack(\"4H\",fcntl.ioctl(0,termios.TIOCGWINSZ,bytes(8))))'; exit\n";
    let seen = run_ui(&server, probe, true).await;
    let output = String::from_utf8_lossy(&seen.output);
    assert!(output.contains("px 24 80 720 432"), "{seen:?}");
}

/// UpdateHostKeys: OpenSSH lists its host keys after the login, and
/// proves it holds them when asked; a new key exchange (`~R`) on the way
/// breaks nothing.
#[tokio::test]
async fn proves_the_host_keys_it_announces() {
    if !available() {
        return;
    }
    let server = start("hostkeys", "");
    let seen = run_ui(&server, "sleep 1; echo done; exit\n", true).await;
    assert!(
        String::from_utf8_lossy(&seen.output).contains("done"),
        "{seen:?}"
    );
    assert_eq!(seen.announced, vec![server.host_key.clone()], "{seen:?}");
    assert_eq!(seen.proven.as_deref(), Some(""), "{seen:?}");
}

/// With a CA for the host in known_hosts, the server's host certificate
/// comes to the UI to decide; without one, the plain key does.
#[tokio::test]
async fn host_certificates_when_a_cert_authority_is_known() {
    if !available() {
        return;
    }
    let server = start_with_cert("cert", "127.0.0.1,localhost", "-5m:+1h");
    let known = vec![ferossh_worker::crypto_policy::CERT_AUTHORITY.to_owned()];
    let seen = run_ui_with(&server, "echo fero$((6*7)); exit\n", true, known).await;
    let (ca, principals, key_id, serial) = seen.cert.clone().expect("a host certificate");
    assert_eq!(Some(ca), server.ca_key);
    assert_eq!(principals, ["127.0.0.1", "localhost"]);
    assert_eq!((key_id.as_str(), serial), ("ferossh-test", 42));
    assert!(
        String::from_utf8_lossy(&seen.output).contains("fero42"),
        "{seen:?}"
    );

    let seen = run_ui(&server, "exit\n", true).await;
    assert!(seen.cert.is_none());
    assert!(seen.connected.is_some(), "{seen:?}");

    // The UI's refusal stops the login.
    let known = vec![ferossh_worker::crypto_policy::CERT_AUTHORITY.to_owned()];
    let seen = run_ui_with(&server, "", false, known).await;
    assert_eq!(seen.signed, 0);
    assert!(seen.disconnected.contains("not accepted"), "{seen:?}");
}

#[tokio::test]
async fn rejected_host_key_stops_before_authentication() {
    if !available() {
        return;
    }
    let server = start("reject", "");
    let seen = run_ui(&server, "", false).await;
    assert_eq!(seen.signed, 0);
    assert!(seen.disconnected.contains("not accepted"), "{seen:?}");
}

#[tokio::test]
async fn refuses_servers_with_only_banned_algorithms() {
    if !available() {
        return;
    }
    let cases = [
        ("cbc", "Ciphers aes128-cbc,aes256-ctr"),
        (
            "sha1kex",
            "KexAlgorithms diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1",
        ),
        ("nistkex", "KexAlgorithms ecdh-sha2-nistp256"),
        (
            "etm",
            "Ciphers aes256-ctr\nMACs hmac-sha2-256-etm@openssh.com",
        ),
    ];
    for (name, config) in cases {
        let server = start(name, config);
        let seen = run_ui(&server, "", true).await;
        assert!(seen.connected.is_none(), "{name}: {seen:?}");
        assert!(
            seen.disconnected.contains("FeroSSH allows"),
            "{name}: {}",
            seen.disconnected
        );
    }
}

#[tokio::test]
async fn falls_back_to_aes_gcm() {
    if !available() {
        return;
    }
    let server = start(
        "gcm",
        "Ciphers aes256-gcm@openssh.com\nKexAlgorithms curve25519-sha256",
    );
    let seen = run_ui(&server, "exit\n", true).await;
    let (kex, cipher, _) = seen
        .connected
        .clone()
        .unwrap_or_else(|| panic!("not connected: {seen:?}"));
    assert_eq!(kex, "curve25519-sha256");
    assert_eq!(cipher, "aes256-gcm@openssh.com");
}

/// A second shell opened with `OpenChannel` rides on the first one's
/// connection: no second host key check or login, and the connection
/// outlives the first shell.
#[tokio::test]
async fn second_shell_shares_the_connection() {
    if !available() {
        return;
    }
    let server = start("mux", "");
    let (to_worker, worker_in) = mpsc::channel(64);
    let (worker_out, mut from_worker) = mpsc::channel(64);
    tokio::spawn(ferossh_worker::serve(worker_in, worker_out));
    let user = whoami();
    let key = KeyFile::load(&server.user_key).unwrap();
    let send = |m| {
        let tx = to_worker.clone();
        async move { tx.send(m).await.unwrap() }
    };
    send(Message::Hello {
        version: PROTOCOL_VERSION,
    })
    .await;
    send(Message::Connect {
        channel: 1,
        host: "127.0.0.1".into(),
        port: server.port,
        user: user.clone(),
        cols: 80,
        rows: 24,
        host_key_algs: vec![],
        x11: None,
        legacy: false,
        timing: Default::default(),
        tunnel: None,
        shell: true,
        options: Default::default(),
        family: Default::default(),
        gssapi: false,
        proxy: None,
        sshfp: None,
    })
    .await;
    let (mut host_keys, mut signed) = (0, 0);
    let mut output: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
    let mut ended: [Option<String>; 2] = [None, None];
    let mut connected2: Option<(String, String)> = None;
    let deadline = tokio::time::sleep(Duration::from_secs(30));
    tokio::pin!(deadline);
    while ended[1].is_none() {
        let msg = tokio::select! {
            m = from_worker.recv() => m.expect("worker hung up"),
            () = &mut deadline => panic!("timed out: {output:?} {ended:?}"),
        };
        match msg {
            Message::Hello { .. } => {}
            Message::HostKey { channel, .. } => {
                host_keys += 1;
                send(Message::HostKeyVerdict {
                    channel,
                    accept: true,
                })
                .await;
            }
            Message::IdentitiesRequest { channel } => {
                send(Message::Identities {
                    channel,
                    keys: vec![key.public.clone()],
                })
                .await;
            }
            Message::SignRequest { channel, data, .. } => {
                signed += 1;
                send(Message::Signature {
                    channel,
                    signature: key.sign(None, &data).unwrap(),
                })
                .await;
            }
            Message::Connected { channel: 1, .. } => {
                send(Message::OpenChannel {
                    channel: 2,
                    connection: 1,
                    cols: 80,
                    rows: 24,
                    x11: None,
                    options: Default::default(),
                })
                .await;
            }
            Message::Connected {
                channel: 2,
                kex,
                cipher,
                ..
            } => {
                connected2 = Some((kex, cipher));
                // The first shell exits; the second must keep working.
                send(Message::Data {
                    channel: 1,
                    bytes: b"echo one$((1+1)); exit\n".to_vec(),
                })
                .await;
            }
            Message::Data { channel, bytes } => {
                let i = usize::from(channel == 2);
                output[i].extend_from_slice(&bytes);
            }
            Message::ExitStatus { .. } | Message::HostKeysAnnounced { .. } => {}
            Message::Disconnected { channel: 1, reason } => {
                assert!(reason.contains("stays open"), "{reason}");
                ended[0] = Some(reason);
                send(Message::Data {
                    channel: 2,
                    bytes: b"echo two$((1+1)); exit\n".to_vec(),
                })
                .await;
            }
            Message::Disconnected { channel: 2, reason } => ended[1] = Some(reason),
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!((host_keys, signed), (1, 1));
    let (kex, _) = connected2.unwrap();
    assert!(!kex.is_empty());
    assert!(String::from_utf8_lossy(&output[0]).contains("one2"));
    assert!(String::from_utf8_lossy(&output[1]).contains("two2"));
    assert_eq!(ended[1].as_deref(), Some("Connection closed."));

    // The connection is gone now: opening on it fails cleanly.
    send(Message::OpenChannel {
        channel: 3,
        connection: 1,
        cols: 80,
        rows: 24,
        x11: None,
        options: Default::default(),
    })
    .await;
    loop {
        match from_worker.recv().await.unwrap() {
            Message::Disconnected { channel: 3, reason } => {
                assert!(reason.contains("closed"), "{reason}");
                break;
            }
            Message::Data { .. } | Message::ExitStatus { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// Logs in on channel 1 and returns the worker's channels once the shell
/// is open.
#[cfg(unix)]
async fn login(server: &Server) -> (mpsc::Sender<Message>, mpsc::Receiver<Message>) {
    login_at(server, server.port).await
}

/// Like [`login`], connecting to `port` (a relay in front of the server).
#[cfg(unix)]
async fn login_at(server: &Server, port: u16) -> (mpsc::Sender<Message>, mpsc::Receiver<Message>) {
    login_with(server, port, true).await
}

/// Like [`login_at`]; without `shell`, the login asks for none, as a jump
/// host's and an SFTP-only connection's do.
#[cfg(unix)]
async fn login_with(
    server: &Server,
    port: u16,
    shell: bool,
) -> (mpsc::Sender<Message>, mpsc::Receiver<Message>) {
    let (to_worker, worker_in) = mpsc::channel(64);
    let (worker_out, mut from_worker) = mpsc::channel(64);
    tokio::spawn(ferossh_worker::serve(worker_in, worker_out));
    let user = whoami();
    let key = KeyFile::load(&server.user_key).unwrap();
    to_worker
        .send(Message::Hello {
            version: PROTOCOL_VERSION,
        })
        .await
        .unwrap();
    to_worker
        .send(Message::Connect {
            channel: 1,
            host: "127.0.0.1".into(),
            port,
            user,
            cols: 80,
            rows: 24,
            host_key_algs: vec![],
            x11: None,
            legacy: false,
            timing: Default::default(),
            tunnel: None,
            shell,
            options: Default::default(),
            family: Default::default(),
            gssapi: false,
            proxy: None,
            sshfp: None,
        })
        .await
        .unwrap();
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(30), from_worker.recv())
            .await
            .expect("timed out logging in")
            .expect("worker hung up");
        let reply = match msg {
            Message::HostKey { channel, .. } => Message::HostKeyVerdict {
                channel,
                accept: true,
            },
            Message::IdentitiesRequest { channel } => Message::Identities {
                channel,
                keys: vec![key.public.clone()],
            },
            Message::SignRequest { channel, data, .. } => Message::Signature {
                channel,
                signature: key.sign(None, &data).unwrap(),
            },
            Message::Connected { .. } => return (to_worker, from_worker),
            Message::Disconnected { reason, .. } => panic!("login failed: {reason}"),
            _ => continue,
        };
        to_worker.send(reply).await.unwrap();
    }
}

/// A TCP relay to `port` for one connection; the returned stream is its
/// client side, which a test shuts down to cut the network.
#[cfg(unix)]
fn relay(port: u16) -> (u16, std::sync::mpsc::Receiver<std::net::TcpStream>) {
    use std::net::TcpStream;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let local = listener.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (client, _) = listener.accept().unwrap();
        let server = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tx.send(client.try_clone().unwrap()).unwrap();
        let pipe = |mut from: TcpStream, mut to: TcpStream| {
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut from, &mut to);
                let _ = to.shutdown(std::net::Shutdown::Both);
                let _ = from.shutdown(std::net::Shutdown::Both);
            })
        };
        pipe(client.try_clone().unwrap(), server.try_clone().unwrap());
        pipe(server, client);
    });
    (local, rx)
}

/// A connection that breaks under the open shell is reported as lost, so
/// the UI can reconnect; a shell that exits is not (see
/// [`second_shell_shares_the_connection`], which fails on any `Lost`).
#[cfg(unix)]
#[tokio::test]
async fn a_broken_connection_is_reported_as_lost() {
    if !available() {
        return;
    }
    let server = start("lost", "");
    let (port, cut) = relay(server.port);
    let (_to_worker, mut from_worker) = login_at(&server, port).await;
    let client = cut.recv().unwrap();
    client.shutdown(std::net::Shutdown::Both).unwrap();
    let mut lost = false;
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(30), from_worker.recv())
            .await
            .expect("timed out")
            .expect("worker hung up");
        match msg {
            Message::Lost { channel: 1 } => lost = true,
            Message::Disconnected { channel: 1, reason } => {
                assert!(lost, "no Lost before: {reason}");
                assert!(!reason.contains("stays open"), "{reason}");
                break;
            }
            Message::Data { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// An SFTP-only account (`ForceCommand internal-sftp`, where a shell
/// would end at once): a login without a shell lists and fetches files,
/// and a connection that breaks under it is lost, not closed, so the UI
/// logs in again.
#[cfg(unix)]
#[tokio::test]
async fn sftp_only_login_without_a_shell() {
    use ferossh_sftp::{Remote, State};
    if !available() {
        return;
    }
    let server = start(
        "sftp-only",
        "Subsystem sftp internal-sftp\nForceCommand internal-sftp",
    );
    let (port, cut) = relay(server.port);
    let (to_worker, mut from_worker) = login_with(&server, port, false).await;
    let remote_dir = server.dir.join("files");
    let local_dir = server.dir.join("local");
    std::fs::create_dir_all(&remote_dir).unwrap();
    std::fs::create_dir_all(&local_dir).unwrap();
    std::fs::write(remote_dir.join("report.txt"), b"only files here").unwrap();

    let mut remote = Remote::new("test");
    remote.attach(2, 1);
    let dir = remote_dir.to_str().unwrap().as_bytes().to_vec();
    remote.browse(&dir);
    drive(&mut remote, &to_worker, &mut from_worker, |r| {
        r.is_ready() && !r.listing.loading && r.listing.path == dir
    })
    .await;
    let names: Vec<&[u8]> = remote.listing.entries.iter().map(|e| &e.name[..]).collect();
    assert_eq!(names, [&b"report.txt"[..]]);
    let report = remote.listing.entries[0].clone();
    remote.download(&report, &local_dir).unwrap();
    drive(&mut remote, &to_worker, &mut from_worker, |r| {
        r.jobs().iter().all(|j| j.state.finished())
    })
    .await;
    assert_eq!(
        remote.jobs()[0].state,
        State::Done,
        "{:?}",
        remote.jobs()[0].note
    );
    assert_eq!(
        std::fs::read(local_dir.join("report.txt")).unwrap(),
        b"only files here"
    );

    // The network goes: the login without a shell reports it lost.
    let client = cut.recv().unwrap();
    client.shutdown(std::net::Shutdown::Both).unwrap();
    let mut lost = false;
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(30), from_worker.recv())
            .await
            .expect("timed out")
            .expect("worker hung up");
        match msg {
            Message::Lost { channel: 1 } => lost = true,
            Message::Disconnected { channel: 1, reason } => {
                assert!(lost, "no Lost before: {reason}");
                break;
            }
            _ => {}
        }
    }
}

/// Runs the UI's transfer queue against the worker until `done` holds.
#[cfg(unix)]
async fn drive(
    remote: &mut ferossh_sftp::Remote,
    to_worker: &mpsc::Sender<Message>,
    from_worker: &mut mpsc::Receiver<Message>,
    done: impl Fn(&ferossh_sftp::Remote) -> bool,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        for msg in remote.take_outbox() {
            to_worker.send(msg).await.unwrap();
        }
        if done(remote) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out: {:?}",
            remote.jobs()
        );
        match tokio::time::timeout(Duration::from_millis(20), from_worker.recv()).await {
            Ok(Some(msg)) if msg.channel() == Some(2) => {
                if let Message::Disconnected { reason, .. } = &msg {
                    panic!("SFTP ended: {reason}");
                }
                remote.on_message(msg);
            }
            Ok(Some(_)) => {}
            Ok(None) => panic!("worker hung up"),
            Err(_) => remote.poll(),
        }
    }
}

/// SFTP on the shell's connection: list, download, upload and a folder
/// download, each checked with the server's sha256sum, and a link out of
/// the folder left alone.
#[cfg(unix)]
#[tokio::test]
async fn transfers_files_over_sftp() {
    use ferossh_sftp::{Remote, State};
    if !available() {
        return;
    }
    let server = start("sftp", "Subsystem sftp internal-sftp");
    let (to_worker, mut from_worker) = login(&server).await;
    let remote_dir = server.dir.join("files");
    let local_dir = server.dir.join("local");
    std::fs::create_dir_all(&remote_dir).unwrap();
    std::fs::create_dir_all(&local_dir).unwrap();
    let data: Vec<u8> = (0..3_000_000u32).map(|i| (i % 253) as u8).collect();
    std::fs::write(remote_dir.join("big.bin"), &data).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", remote_dir.join("passwd-link")).unwrap();

    let mut remote = Remote::new("test");
    remote.verify = true;
    remote.attach(2, 1);
    drive(&mut remote, &to_worker, &mut from_worker, |r| {
        r.is_ready() && !r.listing.loading
    })
    .await;
    assert!(remote.home.is_some());
    let dir = remote_dir.to_str().unwrap().as_bytes().to_vec();
    remote.browse(&dir);
    drive(&mut remote, &to_worker, &mut from_worker, |r| {
        !r.listing.loading && r.listing.path == dir
    })
    .await;
    let names: Vec<&[u8]> = remote.listing.entries.iter().map(|e| &e.name[..]).collect();
    assert_eq!(names, [&b"big.bin"[..], b"passwd-link"]);

    let settled = |r: &Remote| r.jobs().iter().all(|j| j.state.finished());
    let big = remote.listing.entries[0].clone();
    remote.download(&big, &local_dir).unwrap();
    drive(&mut remote, &to_worker, &mut from_worker, settled).await;
    let job = &remote.jobs()[0];
    assert_eq!(job.state, State::Done, "{:?}", job.note);
    assert_eq!(job.note.as_deref(), Some("SHA-256 verified"));
    assert_eq!(std::fs::read(local_dir.join("big.bin")).unwrap(), data);

    let up = local_dir.join("up.bin");
    std::fs::write(&up, &data[..1_000_001]).unwrap();
    remote.upload(&up, &dir).unwrap();
    drive(&mut remote, &to_worker, &mut from_worker, settled).await;
    let job = &remote.jobs()[1];
    assert_eq!(job.state, State::Done, "{:?}", job.note);
    assert_eq!(job.note.as_deref(), Some("SHA-256 verified"));
    assert_eq!(
        std::fs::read(remote_dir.join("up.bin")).unwrap(),
        &data[..1_000_001]
    );

    // New folder, rename, permissions and an edited file put back, on a
    // real server; each change lists the folder again.
    {
        use std::os::unix::fs::PermissionsExt;
        let listed = |r: &Remote| !r.listing.loading && r.pending_changes() == 0;
        remote.make_folder(b"made").unwrap();
        drive(&mut remote, &to_worker, &mut from_worker, listed).await;
        assert!(remote_dir.join("made").is_dir());
        remote.rename(b"made", b"renamed").unwrap();
        drive(&mut remote, &to_worker, &mut from_worker, listed).await;
        assert!(remote_dir.join("renamed").is_dir());
        remote.chmod(b"renamed", 0o700);
        drive(&mut remote, &to_worker, &mut from_worker, listed).await;
        let mode = std::fs::metadata(remote_dir.join("renamed"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        assert!(remote.notice.is_none(), "{:?}", remote.notice);
        std::fs::remove_dir(remote_dir.join("renamed")).unwrap();

        let script = remote_dir.join("run.sh");
        std::fs::write(&script, "old").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o750)).unwrap();
        let edited = local_dir.join("run.sh");
        std::fs::write(&edited, "edited").unwrap();
        let id = remote
            .put_back(&edited, script.to_str().unwrap().as_bytes(), Some(0o750))
            .unwrap();
        drive(&mut remote, &to_worker, &mut from_worker, settled).await;
        assert_eq!(remote.job_state(id), Some(State::Done));
        assert_eq!(std::fs::read_to_string(&script).unwrap(), "edited");
        let mode = std::fs::metadata(&script).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o750);
        std::fs::remove_file(&script).unwrap();
    }

    // The whole folder: the link to /etc/passwd stays behind.
    remote.browse(remote_dir.parent().unwrap().to_str().unwrap().as_bytes());
    drive(&mut remote, &to_worker, &mut from_worker, |r| {
        !r.listing.loading
    })
    .await;
    let files = remote
        .listing
        .entries
        .iter()
        .find(|e| e.name == b"files")
        .unwrap()
        .clone();
    let into = local_dir.join("copy");
    std::fs::create_dir_all(&into).unwrap();
    remote.download(&files, &into).unwrap();
    drive(&mut remote, &to_worker, &mut from_worker, settled).await;
    let folder = remote.jobs().last().unwrap();
    let folder = remote
        .jobs()
        .iter()
        .find(|j| j.parent.is_none() && j.name == "files")
        .unwrap_or(folder);
    assert_eq!(folder.state, State::Done, "{:?}", folder.note);
    assert!(
        folder
            .note
            .as_deref()
            .unwrap_or_default()
            .contains("1 link skipped"),
        "{:?}",
        folder.note
    );
    assert_eq!(std::fs::read(into.join("files/big.bin")).unwrap(), data);
    assert!(!into.join("files/passwd-link").exists());

    // Closing the SFTP channel leaves the shell's connection alone.
    to_worker.send(Message::Close { channel: 2 }).await.unwrap();
    to_worker
        .send(Message::Data {
            channel: 1,
            bytes: b"echo still$((40+2)); exit\n".to_vec(),
        })
        .await
        .unwrap();
    let mut out = Vec::new();
    loop {
        match from_worker.recv().await.unwrap() {
            Message::Data { channel: 1, bytes } => out.extend(bytes),
            Message::Disconnected { channel: 1, .. } => break,
            _ => {}
        }
    }
    assert!(String::from_utf8_lossy(&out).contains("still42"));
}

/// Checksums of files whose names a shell would run: the name reaches
/// the server's `sha256sum` through `xargs -0` on stdin, never on the
/// command line, so nothing in it runs and both transfers verify.
#[cfg(unix)]
#[tokio::test]
async fn checksums_hostile_names_without_running_them() {
    use ferossh_sftp::{Remote, State};
    if !available() {
        return;
    }
    let server = start("sftp-names", "Subsystem sftp internal-sftp");
    let (to_worker, mut from_worker) = login(&server).await;
    let remote_dir = server.dir.join("files");
    let local_dir = server.dir.join("local");
    std::fs::create_dir_all(&remote_dir).unwrap();
    std::fs::create_dir_all(&local_dir).unwrap();
    // A file name cannot hold `/`, so the commands touch a relative name:
    // the server runs the checksum in the user's home folder.
    let canary_s = format!("ferossh-ran-{}", std::process::id());
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .unwrap();
    let canary = home.join(&canary_s);
    let _ = std::fs::remove_file(&canary);
    // Breaks out of the old single quotes, and runs under sh, cmd.exe
    // (`&`) and backticks alike; a newline makes sha256sum escape it.
    let name = format!("it's '$(touch {canary_s})'&touch {canary_s}&`touch {canary_s}`\nx");
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(remote_dir.join(&name), &data).unwrap();

    let mut remote = Remote::new("test");
    remote.verify = true;
    remote.attach(2, 1);
    drive(&mut remote, &to_worker, &mut from_worker, |r| {
        r.is_ready() && !r.listing.loading
    })
    .await;
    let dir = remote_dir.to_str().unwrap().as_bytes().to_vec();
    remote.browse(&dir);
    drive(&mut remote, &to_worker, &mut from_worker, |r| {
        !r.listing.loading && r.listing.path == dir
    })
    .await;
    let entry = remote
        .listing
        .entries
        .iter()
        .find(|e| e.name == name.as_bytes())
        .expect("the file is listed")
        .clone();

    let settled = |r: &Remote| r.jobs().iter().all(|j| j.state.finished());
    remote.download(&entry, &local_dir).unwrap();
    drive(&mut remote, &to_worker, &mut from_worker, settled).await;
    let job = &remote.jobs()[0];
    assert_eq!(job.state, State::Done, "{:?}", job.note);
    assert_eq!(job.note.as_deref(), Some("SHA-256 verified"));

    // Uploading a local file of that name checks `<name>.filepart` too.
    let up_dir = remote_dir.join("up");
    std::fs::create_dir_all(&up_dir).unwrap();
    // (The download above was saved under a name Windows can hold.)
    let up = local_dir.join("up").join(&name);
    std::fs::create_dir_all(up.parent().unwrap()).unwrap();
    std::fs::write(&up, &data).unwrap();
    remote
        .upload(&up, up_dir.to_str().unwrap().as_bytes())
        .unwrap();
    drive(&mut remote, &to_worker, &mut from_worker, settled).await;
    let job = &remote.jobs()[1];
    assert_eq!(job.state, State::Done, "{:?}", job.note);
    assert_eq!(job.note.as_deref(), Some("SHA-256 verified"));
    assert_eq!(std::fs::read(up_dir.join(&name)).unwrap(), data);

    let ran = canary.exists();
    let _ = std::fs::remove_file(&canary);
    assert!(!ran, "a command in the file name ran");
}

/// What [`through`] saw.
#[derive(Debug, Default)]
struct Chain {
    output: Vec<u8>,
    /// Why the target's session ended.
    disconnected: String,
    /// Host key checks and signatures, per worker.
    host_keys: Vec<usize>,
    signed: Vec<usize>,
    /// Why each tunnel ended, as its jump host's worker said.
    tunnel_ends: Vec<String>,
    connected: Option<(String, String, String)>,
}

/// Plays the UI for a login to `target` through `hops` jump hosts (all
/// the same sshd here), one worker each, the way the window does: each
/// jump host logs in without a shell, its worker opens a `direct-tcpip`
/// stream to the next hop, and the next hop's worker runs its SSH
/// connection over that stream, which this side only relays.
async fn through(
    jump: &Server,
    target_port: u16,
    target_key: &Server,
    hops: usize,
    command: &str,
) -> Chain {
    let user = whoami();
    let keys = [
        KeyFile::load(&jump.user_key).unwrap(),
        KeyFile::load(&target_key.user_key).unwrap(),
    ];
    let (events_tx, mut events) = mpsc::channel::<(usize, Message)>(256);
    let mut to: Vec<mpsc::Sender<Message>> = Vec::new();
    for i in 0..=hops {
        let (to_worker, worker_in) = mpsc::channel(64);
        let (worker_out, mut from_worker) = mpsc::channel(64);
        tokio::spawn(ferossh_worker::serve(worker_in, worker_out));
        let events_tx = events_tx.clone();
        tokio::spawn(async move {
            while let Some(m) = from_worker.recv().await {
                if events_tx.send((i, m)).await.is_err() {
                    return;
                }
            }
        });
        to_worker
            .send(Message::Hello {
                version: PROTOCOL_VERSION,
            })
            .await
            .unwrap();
        to.push(to_worker);
    }
    // Worker i's tunnel to worker i + 1.
    let tunnel = |i: usize| 100 + u32::try_from(i).unwrap();
    let connect = |i: usize| Message::Connect {
        channel: 1,
        host: "127.0.0.1".into(),
        port: if i == hops { target_port } else { jump.port },
        user: user.clone(),
        cols: 80,
        rows: 24,
        host_key_algs: vec![],
        x11: None,
        legacy: false,
        timing: Default::default(),
        tunnel: i.checked_sub(1).map(tunnel),
        shell: i == hops,
        options: Default::default(),
        family: Default::default(),
        gssapi: false,
        proxy: None,
        sshfp: None,
    };
    to[0].send(connect(0)).await.unwrap();
    let mut seen = Chain {
        host_keys: vec![0; hops + 1],
        signed: vec![0; hops + 1],
        ..Chain::default()
    };
    let deadline = tokio::time::sleep(Duration::from_secs(60));
    tokio::pin!(deadline);
    loop {
        let (i, msg) = tokio::select! {
            m = events.recv() => m.expect("workers hung up"),
            () = &mut deadline => panic!("timed out; so far {seen:?}"),
        };
        let key = if i == hops { &keys[1] } else { &keys[0] };
        let channel = msg.channel();
        // Tunnel bytes go straight across, untouched.
        let peer = match channel {
            Some(c) if i < hops && c == tunnel(i) => Some(i + 1),
            Some(c) if i > 0 && c == tunnel(i - 1) => Some(i - 1),
            _ => None,
        };
        if let Some(peer) = peer {
            match msg {
                Message::Data { .. } | Message::Window { .. } | Message::Eof { .. } => {
                    to[peer].send(msg).await.unwrap();
                }
                Message::Disconnected { channel, reason } => {
                    if peer > i {
                        seen.tunnel_ends.push(reason);
                    }
                    let _ = to[peer].send(Message::Close { channel }).await;
                }
                Message::ForwardOpened { .. } => {}
                other => panic!("unexpected on a tunnel: {other:?}"),
            }
            continue;
        }
        let reply = match msg {
            Message::HostKey { channel, .. } => {
                seen.host_keys[i] += 1;
                Message::HostKeyVerdict {
                    channel,
                    accept: true,
                }
            }
            Message::IdentitiesRequest { channel } => Message::Identities {
                channel,
                keys: vec![key.public.clone()],
            },
            Message::SignRequest {
                channel,
                data,
                key: k,
            } => {
                assert_eq!(k, key.public, "worker {i} asked for another hop's key");
                userauth::check(&data, &user, &k).expect("a user-auth request");
                seen.signed[i] += 1;
                Message::Signature {
                    channel,
                    signature: key.sign(None, &data).unwrap(),
                }
            }
            Message::Connected {
                kex,
                cipher,
                host_key,
                ..
            } if i == hops => {
                seen.connected = Some((kex, cipher, host_key));
                Message::Data {
                    channel: 1,
                    bytes: command.as_bytes().to_vec(),
                }
            }
            Message::Connected { .. } => {
                to[i]
                    .send(Message::ForwardOpen {
                        channel: tunnel(i),
                        connection: 1,
                        target: Some(ForwardTarget::Tcp(
                            "127.0.0.1".into(),
                            if i + 1 == hops {
                                target_port
                            } else {
                                jump.port
                            },
                        )),
                        origin_host: "127.0.0.1".into(),
                        origin_port: 0,
                        keep: true,
                    })
                    .await
                    .unwrap();
                connect(i + 1)
            }
            Message::Data { bytes, .. } if i == hops => {
                seen.output.extend_from_slice(&bytes);
                continue;
            }
            Message::Disconnected { reason, .. } if i == hops => {
                seen.disconnected = reason;
                return seen;
            }
            Message::Disconnected { reason, .. } => {
                panic!("jump host {i} ended early: {reason}; so far {seen:?}")
            }
            _ => continue,
        };
        let target = if matches!(reply, Message::Connect { .. }) {
            i + 1
        } else {
            i
        };
        to[target].send(reply).await.unwrap();
    }
}

/// `ProxyJump`: the target's login runs in its own worker, over a stream
/// the jump host's worker opened, through one jump host and through
/// two. Each hop checks its own host key and signs its own login.
#[tokio::test]
async fn logs_in_through_jump_hosts() {
    if !available() {
        return;
    }
    let jump = start("jump", "");
    let target = start("jump-target", "");
    for hops in [1, 2] {
        let seen = through(
            &jump,
            target.port,
            &target,
            hops,
            "echo fero$((6*7)); exit 3\n",
        )
        .await;
        let output = String::from_utf8_lossy(&seen.output);
        assert!(output.contains("fero42"), "{hops} hops: {seen:?}");
        assert_eq!(seen.host_keys, vec![1; hops + 1], "{seen:?}");
        assert_eq!(seen.signed, vec![1; hops + 1], "{seen:?}");
        // A connection that cannot be tried again starts with AES-GCM.
        let (_, cipher, _) = seen.connected.clone().unwrap();
        assert_eq!(cipher, "aes256-gcm@openssh.com");
    }
}

/// A big transfer through the tunnel: the flow control holds on both
/// hops and nothing is lost or reordered.
#[tokio::test]
async fn bulk_data_survives_the_tunnel() {
    if !available() {
        return;
    }
    let jump = start("jump-bulk", "");
    let target = start("jump-bulk-target", "");
    let seen = through(
        &jump,
        target.port,
        &target,
        1,
        "head -c 3000000 /dev/zero | tr '\\0' x | sha256sum; exit\n",
    )
    .await;
    let output = String::from_utf8_lossy(&seen.output);
    let expected = {
        let out = Command::new("sh")
            .args(["-c", "head -c 3000000 /dev/zero | tr '\\0' x | sha256sum"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned()
    };
    assert!(output.contains(&expected), "{seen:?}");
}

/// A jump host that cannot reach the target says why, and the target's
/// login ends instead of hanging.
#[tokio::test]
async fn a_jump_host_that_cannot_reach_the_target_says_so() {
    if !available() {
        return;
    }
    let jump = start("jump-nowhere", "");
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let seen = through(&jump, closed, &jump, 1, "").await;
    assert!(seen.connected.is_none(), "{seen:?}");
    assert!(
        seen.tunnel_ends
            .iter()
            .any(|r| r.contains(&closed.to_string())),
        "{seen:?}"
    );
}

/// A jump host whose sshd forbids forwarding: the tunnel is refused.
#[tokio::test]
async fn a_jump_host_without_forwarding_refuses_the_tunnel() {
    if !available() {
        return;
    }
    let jump = start("jump-noforward", "AllowTcpForwarding no");
    let target = start("jump-noforward-target", "");
    let seen = through(&jump, target.port, &target, 1, "").await;
    assert!(seen.connected.is_none(), "{seen:?}");
    assert!(
        seen.tunnel_ends
            .iter()
            .any(|r| r.contains("does not forward connections")),
        "{seen:?}"
    );
}

/// Whether `lrzsz` is installed, for the ZMODEM test.
#[cfg(unix)]
fn have_lrzsz() -> bool {
    let found = Command::new("sz")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok();
    if !found {
        assert!(
            std::env::var_os("FEROSSH_REQUIRE_LRZSZ").is_none(),
            "FEROSSH_REQUIRE_LRZSZ is set but sz is missing"
        );
        eprintln!("lrzsz not found; skipping");
    }
    found
}

/// ZMODEM in the shell: `sz` sends a file to the UI, `rz` takes one from
/// it, and the shell carries on after both.
#[cfg(unix)]
#[tokio::test]
async fn transfers_files_with_zmodem() {
    use ferossh_ipc::{ZmodemAnswer, ZmodemUpload};
    if !available() || !have_lrzsz() {
        return;
    }
    let server = start("zmodem", "");
    let (to_worker, mut from_worker) = login(&server).await;
    let dir = server.dir.join("zm");
    std::fs::create_dir_all(&dir).unwrap();
    // Every byte value, ZDLE runs, CR after @.
    let data: Vec<u8> = (0..500_000u32)
        .map(|i| match i % 1000 {
            0..=3 => 0x18,
            4 => b'@',
            5 => b'\r',
            _ => (i.wrapping_mul(2_654_435_761) >> 13) as u8,
        })
        .collect();
    std::fs::write(dir.join("down.bin"), &data).unwrap();
    let send = |text: String| {
        let to_worker = to_worker.clone();
        async move {
            to_worker
                .send(Message::Data {
                    channel: 1,
                    bytes: text.into_bytes(),
                })
                .await
                .unwrap();
        }
    };
    send(format!("cd '{}' && sz down.bin\n", dir.display())).await;

    let up: Vec<u8> = data.iter().rev().copied().collect();
    let mut received = Vec::new();
    let mut ends = 0;
    let mut shown = Vec::new();
    // What to type at the next prompt once a transfer ended: lrzsz drops
    // what arrives while it puts the terminal back.
    let mut next: Option<(&str, usize)> = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let msg = tokio::time::timeout_at(deadline, from_worker.recv())
            .await
            .expect("timed out")
            .expect("worker hung up");
        let reply = match msg {
            Message::Data { bytes, .. } => {
                shown.extend(bytes);
                if let Some((text, from)) = next
                    && String::from_utf8_lossy(&shown[from..]).contains("$ ")
                        | String::from_utf8_lossy(&shown[from..]).contains("# ")
                {
                    next = None;
                    send(text.into()).await;
                    if ends == 2 {
                        break;
                    }
                }
                continue;
            }
            Message::ZmodemStart { channel, upload } => Message::ZmodemAnswer {
                channel,
                answer: if upload {
                    ZmodemAnswer::Send(vec![ZmodemUpload {
                        name: b"up.bin".to_vec(),
                        size: up.len() as u64,
                        mtime: 1_700_000_000,
                    }])
                } else {
                    ZmodemAnswer::Receive
                },
            },
            Message::ZmodemFile {
                channel,
                name,
                size,
            } => {
                assert_eq!(name, b"down.bin");
                assert_eq!(size, Some(data.len() as u64));
                Message::ZmodemFileAnswer {
                    channel,
                    accept: true,
                }
            }
            Message::ZmodemData { bytes, .. } => {
                received.extend(bytes);
                continue;
            }
            Message::ZmodemRead {
                channel,
                file,
                offset,
                len,
            } => {
                assert_eq!(file, 0);
                let start = offset as usize;
                let end = (start + len as usize).min(up.len());
                Message::ZmodemChunk {
                    channel,
                    offset,
                    bytes: up[start..end].to_vec(),
                }
            }
            Message::ZmodemFileDone { skipped, .. } => {
                assert!(!skipped);
                continue;
            }
            Message::ZmodemEnd { error, .. } => {
                assert_eq!(error, "", "transfer failed");
                ends += 1;
                if ends == 1 {
                    assert!(received == data, "received {} bytes", received.len());
                }
                // rz writes the file when it exits, after the transfer.
                let text = if ends == 1 {
                    "rz\n"
                } else {
                    "echo zm$((40+2)); exit\n"
                };
                next = Some((text, shown.len()));
                continue;
            }
            Message::Disconnected { reason, .. } => panic!("shell ended: {reason}"),
            _ => continue,
        };
        to_worker.send(reply).await.unwrap();
    }
    loop {
        match from_worker.recv().await.unwrap() {
            Message::Data { channel: 1, bytes } => shown.extend(bytes),
            Message::Disconnected { channel: 1, .. } => break,
            _ => {}
        }
    }
    let shown = String::from_utf8_lossy(&shown);
    assert!(shown.contains("zm42"), "{shown}");
    // None of the transfer reached the terminal.
    assert!(!shown.contains("B0100"), "{shown}");
    assert!(std::fs::read(dir.join("up.bin")).unwrap() == up);
}

/// Whether `mosh-server` is installed (CI sets FEROSSH_REQUIRE_MOSH).
#[cfg(unix)]
fn mosh_available() -> bool {
    let found = Command::new("mosh-server")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok();
    if !found {
        assert!(
            std::env::var_os("FEROSSH_REQUIRE_MOSH").is_none(),
            "FEROSSH_REQUIRE_MOSH is set but mosh-server is missing"
        );
        eprintln!("mosh-server not found; skipping");
    }
    found
}

/// A Mosh session: the worker logs in over SSH, starts `mosh-server`,
/// and from then on the terminal goes over UDP; typing and resizing
/// work, and the shell exiting ends the session.
#[cfg(unix)]
#[tokio::test]
async fn mosh_session_after_an_ssh_login() {
    if !available() || !mosh_available() {
        return;
    }
    let server = start("mosh", "");
    let (to_worker, worker_in) = mpsc::channel(64);
    let (worker_out, mut from_worker) = mpsc::channel(64);
    tokio::spawn(ferossh_worker::serve(worker_in, worker_out));
    let key = KeyFile::load(&server.user_key).unwrap();
    to_worker
        .send(Message::Hello {
            version: PROTOCOL_VERSION,
        })
        .await
        .unwrap();
    to_worker
        .send(Message::Connect {
            channel: 1,
            host: "127.0.0.1".into(),
            port: server.port,
            user: whoami(),
            cols: 80,
            rows: 24,
            host_key_algs: vec![],
            x11: None,
            legacy: false,
            timing: Default::default(),
            tunnel: None,
            shell: true,
            options: ferossh_ipc::ShellOptions {
                command: Some("PS1='mosh> ' exec /bin/sh -i".into()),
                mosh: Some(Box::new(ferossh_ipc::MoshOptions {
                    server: "mosh-server".into(),
                    ports: None,
                    predict: ferossh_ipc::MoshPredict::Adaptive,
                })),
                ..Default::default()
            },
            family: Default::default(),
            gssapi: false,
            proxy: None,
            sshfp: None,
        })
        .await
        .unwrap();
    let mut screen = ferossh_mosh::screen::Screen::new(80, 24);
    let text = |s: &ferossh_mosh::screen::Screen| -> String {
        s.rows
            .iter()
            .map(|r| r.cells.iter().map(|c| c.text.as_str()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    };
    let mut cipher = String::new();
    let mut step = 0;
    let reason = loop {
        let msg = tokio::time::timeout(Duration::from_secs(30), from_worker.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out at step {step}: {}", text(&screen)))
            .expect("worker hung up");
        let reply = match msg {
            Message::HostKey { channel, .. } => Message::HostKeyVerdict {
                channel,
                accept: true,
            },
            Message::IdentitiesRequest { channel } => Message::Identities {
                channel,
                keys: vec![key.public.clone()],
            },
            Message::SignRequest { channel, data, .. } => Message::Signature {
                channel,
                signature: key.sign(None, &data).unwrap(),
            },
            Message::Connected { cipher: c, .. } => {
                cipher = c;
                continue;
            }
            Message::Data { bytes, .. } => {
                screen.apply(&bytes);
                let shown = text(&screen);
                match step {
                    0 if shown.contains("mosh> ") => {
                        step = 1;
                        Message::Data {
                            channel: 1,
                            bytes: b"echo over$((40+2))udp\r".to_vec(),
                        }
                    }
                    1 if shown.contains("over42udp") => {
                        step = 2;
                        screen.resize(100, 30);
                        to_worker
                            .send(Message::Resize {
                                channel: 1,
                                cols: 100,
                                rows: 30,
                                width: 0,
                                height: 0,
                            })
                            .await
                            .unwrap();
                        Message::Data {
                            channel: 1,
                            bytes: b"stty size\r".to_vec(),
                        }
                    }
                    2 if shown.contains("30 100") => {
                        step = 3;
                        Message::Data {
                            channel: 1,
                            bytes: b"exit\r".to_vec(),
                        }
                    }
                    _ => continue,
                }
            }
            Message::Disconnected { reason, .. } => break reason,
            _ => continue,
        };
        to_worker.send(reply).await.unwrap();
    };
    assert_eq!(step, 3, "{reason}: {}", text(&screen));
    assert!(
        cipher.starts_with("Mosh aes128-ocb, UDP 127.0.0.1:"),
        "{cipher}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn samples_the_servers_load_for_the_status_bar() {
    if !available() {
        return;
    }
    let server = start("stats", "");
    let (to_worker, mut from_worker) = login(&server).await;
    to_worker
        .send(Message::StatsOpen {
            channel: 9,
            connection: 1,
            interval: 1,
        })
        .await
        .unwrap();
    // The first sample has memory and disk; the second, compared with
    // it, CPU and network too.
    let mut samples = Vec::new();
    while samples.len() < 2 {
        let msg = tokio::time::timeout(Duration::from_secs(30), from_worker.recv())
            .await
            .expect("timed out")
            .expect("worker hung up");
        match msg {
            Message::Stats { channel: 9, stats } => samples.push(stats),
            Message::Disconnected { channel: 9, reason } => panic!("{reason}"),
            _ => {}
        }
    }
    let (first, second) = (samples[0], samples[1]);
    let (used, all) = first.mem.expect("memory");
    assert!(all > 0 && used <= all);
    let (used, size) = first.disk.expect("disk");
    assert!(size > 0 && used <= size);
    assert_eq!((first.cpu, first.net), (None, None));
    assert!(second.cpu.is_some_and(|c| c <= 1000), "{second:?}");
    assert!(second.net.is_some(), "{second:?}");

    to_worker.send(Message::Close { channel: 9 }).await.unwrap();
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(30), from_worker.recv())
            .await
            .expect("timed out")
            .expect("worker hung up");
        if let Message::Disconnected { channel: 9, .. } = msg {
            break;
        }
    }
}

/// Tabs, panes and File transfer opened and closed again on a shared
/// connection give their sessions back: sshd's `MaxSessions` counts the
/// ones still open, and a channel the worker only dropped stayed open on
/// the server until the server refused new ones ("administratively
/// prohibited").
#[cfg(unix)]
#[tokio::test]
async fn closed_channels_free_their_sessions() {
    if !available() {
        return;
    }
    // The login's own shell, plus one more at a time.
    let server = start("sessions", "MaxSessions 2\nSubsystem sftp internal-sftp");
    let (to_worker, mut from_worker) = login(&server).await;
    let mut channel = 10;
    for round in 0..4 {
        for sftp in [false, true] {
            // The server frees a closed session once its shell has gone:
            // give it a moment, never forever.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                channel += 1;
                let open = if sftp {
                    Message::SftpOpen {
                        channel,
                        connection: 1,
                    }
                } else {
                    Message::OpenChannel {
                        channel,
                        connection: 1,
                        cols: 80,
                        rows: 24,
                        x11: None,
                        options: Default::default(),
                    }
                };
                to_worker.send(open).await.unwrap();
                let refused = loop {
                    let msg = tokio::time::timeout(Duration::from_secs(30), from_worker.recv())
                        .await
                        .expect("timed out")
                        .expect("worker hung up");
                    match msg {
                        Message::Connected { channel: c, .. }
                        | Message::SftpReady { channel: c, .. }
                            if c == channel =>
                        {
                            break None;
                        }
                        Message::Disconnected { channel: c, reason } if c == channel => {
                            break Some(reason);
                        }
                        _ => {}
                    }
                };
                match refused {
                    None => break,
                    Some(reason) => {
                        assert!(
                            tokio::time::Instant::now() < deadline,
                            "round {round}, sftp {sftp}: {reason}"
                        );
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
            to_worker.send(Message::Close { channel }).await.unwrap();
            loop {
                let msg = tokio::time::timeout(Duration::from_secs(30), from_worker.recv())
                    .await
                    .expect("timed out closing")
                    .expect("worker hung up");
                if matches!(msg, Message::Disconnected { channel: c, .. } if c == channel) {
                    break;
                }
            }
        }
    }
}

/// tinysshd behind ucspi-tcp's `tcpserver`, with the user key appended to
/// the account's own `~/.ssh/authorized_keys` (tinysshd reads no other),
/// taken out again when dropped. Only with `FEROSSH_TINYSSHD_TEST=1`, as
/// it changes that file.
#[cfg(unix)]
struct Tiny {
    server: Server,
    line: String,
}

#[cfg(unix)]
impl Drop for Tiny {
    fn drop(&mut self) {
        let Some(home) = std::env::var_os("HOME") else {
            return;
        };
        let path = Path::new(&home).join(".ssh/authorized_keys");
        if let Ok(text) = std::fs::read_to_string(&path) {
            let kept: String = text
                .lines()
                .filter(|l| l.trim() != self.line.trim())
                .map(|l| format!("{l}\n"))
                .collect();
            let _ = std::fs::write(&path, kept);
        }
    }
}

#[cfg(unix)]
fn tinysshd(name: &str) -> Option<Tiny> {
    if std::env::var("FEROSSH_TINYSSHD_TEST").as_deref() != Ok("1")
        || !Path::new("/usr/sbin/tinysshd").exists()
        || Command::new("tcpserver").arg("-h").output().is_err()
    {
        return None;
    }
    let dir = std::env::temp_dir().join(format!("ferossh-tiny-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let keys = dir.join("keys");
    assert!(
        Command::new("/usr/sbin/tinysshd-makekey")
            .arg(&keys)
            .status()
            .unwrap()
            .success()
    );
    let user = dir.join("user_ed25519");
    keygen(&user, "ed25519");
    let line = std::fs::read_to_string(user.with_extension("pub")).unwrap();
    let ssh = Path::new(&std::env::var_os("HOME").unwrap()).join(".ssh");
    std::fs::create_dir_all(&ssh).unwrap();
    // Only a missing file is empty: one that cannot be read is left alone.
    let mut ak = match std::fs::read_to_string(ssh.join("authorized_keys")) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => panic!("cannot read ~/.ssh/authorized_keys: {e}"),
    };
    if !ak.is_empty() && !ak.ends_with('\n') {
        ak.push('\n');
    }
    ak.push_str(&line);
    std::fs::write(ssh.join("authorized_keys"), ak).unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let child = Command::new("tcpserver")
        .args([
            "-HRDl0",
            "127.0.0.1",
            &port.to_string(),
            "/usr/sbin/tinysshd",
        ])
        .args(["-x", "sftp=/usr/lib/openssh/sftp-server"])
        .arg(&keys)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if banner(port) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Some(Tiny {
        server: Server {
            dir,
            port,
            child,
            host_key: Vec::new(),
            user_key: user,
            ca_key: None,
        },
        line,
    })
}

/// The reason channel `channel` ended, skipping what comes before.
#[cfg(unix)]
async fn ended(from_worker: &mut mpsc::Receiver<Message>, channel: u32) -> Result<(), String> {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(30), from_worker.recv())
            .await
            .expect("timed out")
            .expect("worker hung up");
        match msg {
            Message::Connected { channel: c, .. } | Message::SftpReady { channel: c, .. }
                if c == channel =>
            {
                return Ok(());
            }
            Message::Disconnected { channel: c, reason } if c == channel => return Err(reason),
            _ => {}
        }
    }
}

/// tinysshd takes one session per connection: a second shell or SFTP on
/// the login's connection is refused, and says so.
#[cfg(unix)]
#[tokio::test]
async fn tinysshd_takes_one_session_per_connection() {
    let Some(tiny) = tinysshd("one") else {
        return;
    };
    let (to_worker, mut from_worker) = login(&tiny.server).await;
    to_worker
        .send(Message::Data {
            channel: 1,
            bytes: b"echo tiny$((40+2))\n".to_vec(),
        })
        .await
        .unwrap();
    let mut out = Vec::new();
    while !String::from_utf8_lossy(&out).contains("tiny42") {
        match tokio::time::timeout(Duration::from_secs(30), from_worker.recv())
            .await
            .expect("no shell output")
            .unwrap()
        {
            Message::Data { bytes, .. } => out.extend_from_slice(&bytes),
            Message::Disconnected { reason, .. } => panic!("{reason}"),
            _ => {}
        }
    }
    to_worker
        .send(Message::OpenChannel {
            channel: 2,
            connection: 1,
            cols: 80,
            rows: 24,
            x11: None,
            options: Default::default(),
        })
        .await
        .unwrap();
    let shell = ended(&mut from_worker, 2).await.unwrap_err();
    eprintln!("second shell: {shell}");
    to_worker
        .send(Message::SftpOpen {
            channel: 3,
            connection: 1,
        })
        .await
        .unwrap();
    let sftp = ended(&mut from_worker, 3).await.unwrap_err();
    eprintln!("sftp: {sftp}");
    assert!(shell.contains("one session per connection"), "{shell}");
    assert!(sftp.contains("one session per connection"), "{sftp}");

    // What that message suggests works: an SFTP-only login has its one
    // session free for SFTP.
    let (to_worker, mut from_worker) = login_with(&tiny.server, tiny.server.port, false).await;
    to_worker
        .send(Message::SftpOpen {
            channel: 2,
            connection: 1,
        })
        .await
        .unwrap();
    ended(&mut from_worker, 2).await.unwrap();
}
