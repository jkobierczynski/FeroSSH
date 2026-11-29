//! The UI side of one SSH connection.
//!
//! [`SshSession`] answers the worker's questions: it checks host keys
//! against known_hosts and asks the user about new ones, lists keys and
//! signs through the broker after checking each request, and asks for
//! passwords, passphrases and one-time codes. Prompts are shown in the
//! terminal pane itself, as OpenSSH does in a console, and typed into a
//! local line editor that never reaches the host or the log.
//!
//! A host reached through jump hosts (`ProxyJump`) is a chain of logins,
//! each in a worker of its own: every jump host logs in without a shell
//! and its worker opens a `direct-tcpip` stream to the next hop, over
//! which the next hop's worker runs its own SSH connection. The window
//! only relays that stream's bytes ([`Effect::Tunnel`]), which are the
//! next hop's encrypted connection: a jump host that took over its worker
//! sees no more of the target than the jump host itself does. Each hop
//! checks its own host key against known_hosts and signs its own login.
//! A `ProxyCommand` is a local program whose input and output the window
//! relays the same way ([`Effect::ProxyCommand`]). A SOCKS 5 or HTTP
//! proxy (`ProxyServer`) needs no relay: the first login's worker talks to
//! it itself, in the sandbox; only the proxy's password is asked for here
//! and kept in the Windows Credential Manager once the proxy took it.
//!
//! It only returns [`Effect`]s; the window carries them out. That keeps
//! this logic platform-neutral and tested on any host.

use std::cell::Cell;
use std::path::PathBuf;

use ferossh_auth::gss::{self, GssOutput, GssStepJob};
use ferossh_auth::{
    AgentChoice, Identity, Job, KeyChoice, KeyFileSpec, Reply, SignError, Source, userauth,
};
use ferossh_config::known_hosts::{self, KnownHosts, Status};
use ferossh_config::ssh_config::{
    AddressFamily, EscapeChar, RequestTty, SessionType, StrictHostKeyChecking, UpdateHostKeys,
    VerifyHostKeyDns,
};
use ferossh_config::sshfp::{self, Verdict};
use ferossh_config::{ForwardSpec, ProxyKind, ProxyServer, hostkey, ssh_config};
use ferossh_ipc::{
    ChannelId, Family, GssReply, MAX_DATA_CHUNK, Message, MoshOptions, PromptField, PromptKind,
    Secrets, ShellOptions, SshfpRecord, Timing, X11Auth,
};
use ferossh_worker::crypto_policy;
use zeroize::Zeroizing;

/// Wrong passphrases allowed per key before it is skipped.
const PASSPHRASE_TRIES: u8 = 3;

const DIM: &str = "\x1b[0;90m";
const RED: &str = "\x1b[0;31m";
const AMBER: &str = "\x1b[0;33m";
const BOLD: &str = "\x1b[1m";
const RESET: &str = "\x1b[0m";

/// A host certificate as the worker reports it.
#[derive(Debug)]
struct HostCert {
    ca: Vec<u8>,
    key: Vec<u8>,
    principals: Vec<String>,
    /// Valid from, valid before: seconds since the Unix epoch.
    valid: (u64, u64),
    key_id: String,
    serial: u64,
}

/// Where to connect, after applying `ssh_config`.
#[derive(Debug, Clone)]
pub struct Target {
    /// What the user typed, which names the tab.
    pub alias: String,
    /// The destination as typed (`user@host:port` or the name), to
    /// resolve the login again for a reconnect or a split.
    pub typed: String,
    pub hostname: String,
    pub port: u16,
    pub user: String,
    pub key_files: Vec<KeyFileSpec>,
    /// ssh_config's `Tag`, which picks a colour theme.
    pub tag: Option<String>,
    /// Port forwards from ssh_config (after `ClearAllForwardings`).
    pub forwards: Vec<ForwardSpec>,
    pub forward_x11: bool,
    pub gateway_ports: bool,
    /// ConnectTimeout and ServerAlive*, over FeroSSH's defaults.
    pub timing: Timing,
    /// The jump hosts to go through (`ProxyJump`), first first, nested
    /// ones included; each without jumps of its own.
    pub jumps: Vec<Target>,
    /// The program that carries the connection to the first hop
    /// (`ProxyCommand`): the first jump host, or this host without jumps.
    pub proxy_command: Option<ProxyCommand>,
    /// The SOCKS 5 or HTTP proxy the connection to the first hop goes
    /// through (`ProxyServer`).
    pub proxy_server: Option<ProxyServer>,
    /// `CertificateFile`s, expanded.
    pub certificates: Vec<PathBuf>,
    /// `IdentitiesOnly yes`.
    pub identities_only: bool,
    /// `IdentityAgent`.
    pub agent: AgentChoice,
    /// `ForwardAgent yes` (or the connection form's *Forward agent*).
    pub forward_agent: bool,
    /// `SetEnv`, then the local variables `SendEnv` names.
    pub env: Vec<(String, String)>,
    /// `RemoteCommand`: run instead of a login shell.
    pub command: Option<String>,
    /// Whether the shell gets a terminal (`RequestTTY`).
    pub pty: bool,
    pub strict: StrictHostKeyChecking,
    /// `VerifyHostKeyDNS`: also check the host key against SSHFP records.
    pub verify_dns: VerifyHostKeyDns,
    /// `UpdateHostKeys`: learn the server's other host keys after the
    /// login.
    pub update_host_keys: UpdateHostKeys,
    /// `EscapeChar`, when ssh_config sets it for the host; otherwise the
    /// window's setting applies.
    pub escape_char: Option<EscapeChar>,
    /// `UserKnownHostsFile`, expanded: read all, write the first. `None`
    /// for the usual `~/.ssh/known_hosts`; empty for `none`.
    pub known_hosts_files: Option<Vec<PathBuf>>,
    /// `HostKeyAlias`: the name the host key is kept under.
    pub host_key_alias: Option<String>,
    pub family: Family,
    /// Log in with the Windows logon's Kerberos tickets when the server
    /// offers it: `GSSAPIAuthentication`, else when Windows logged on to
    /// a domain.
    pub gssapi: bool,
    /// `GSSAPIDelegateCredentials yes`.
    pub gssapi_delegate: bool,
    /// `GSSAPIServerIdentity`: the name in the server's service principal
    /// when not [`Target::hostname`].
    pub gssapi_host: Option<String>,
    /// Run the shell as a Mosh session: start `mosh-server` over this SSH
    /// login and talk to it over UDP. Never shares a connection.
    pub mosh: Option<Box<MoshOptions>>,
    /// File transfer only: log in without asking for a shell, for
    /// SFTP-only accounts (`ForceCommand internal-sftp`). Never shares a
    /// connection, since no shell can open on it.
    pub sftp_only: bool,
    /// Where File transfer starts on an SFTP-only login typed as an
    /// `sftp://` address with a path.
    pub sftp_folder: Option<String>,
    /// Port forwards only, like `ssh -N` (`SessionType none`, the
    /// connection type *SSH tunnels only*, or `-N` on the command line):
    /// log in without asking for a shell. Never shares a connection, so
    /// its forwards stay up whatever the shells do.
    pub tunnel_only: bool,
}

/// What the command line adds to an SSH login: `-N` (no shell, the
/// forwards only) and `-L`, `-R`, `-D` forwards.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extras {
    pub no_shell: bool,
    pub forwards: Vec<ForwardSpec>,
}

impl Extras {
    pub fn is_empty(&self) -> bool {
        !self.no_shell && self.forwards.is_empty()
    }

    /// Adds these to `target`, after its config's.
    pub fn apply(&self, target: &mut Target) {
        target.tunnel_only |= self.no_shell;
        for f in &self.forwards {
            if !target.forwards.contains(f) {
                target.forwards.push(f.clone());
            }
        }
    }
}

/// A `ProxyCommand` to run: never through a shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyCommand {
    /// The line as the config has it, before the tokens are filled in:
    /// what the user approves once.
    pub line: String,
    pub program: String,
    pub args: Vec<String>,
}

/// The user's environment the target is resolved in.
#[derive(Debug, Clone)]
pub struct Env {
    pub home: PathBuf,
    pub local_user: String,
    /// The text of `~/.ssh/config`, if any, followed by the hosts
    /// imported from PuTTY. `Include` lines are read relative to `home`.
    pub config: String,
    /// This PC's environment variables, for `SendEnv`.
    pub vars: Vec<(String, String)>,
}

/// The variables a target sends: `SetEnv`'s, then the local ones whose
/// names `SendEnv` patterns match (not ones `SetEnv` already set).
fn env_for(cfg: &ssh_config::HostConfig, vars: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = cfg.set_env.clone();
    for (name, value) in vars {
        if ssh_config::valid_env_name(name)
            && cfg
                .send_env
                .iter()
                .any(|p| ferossh_config::pattern::match_pattern(name, p))
            && !out.iter().any(|(n, _)| n == name)
        {
            out.push((name.clone(), value.clone()));
        }
    }
    out
}

impl Env {
    /// `~/.ssh/known_hosts`, or the portable data folder's.
    pub fn known_hosts(&self) -> PathBuf {
        crate::portable::known_hosts().unwrap_or_else(|| self.home.join(".ssh").join("known_hosts"))
    }
}

impl Target {
    /// Resolves `[user@]host[:port]` with the config; `None` if it does not
    /// parse.
    pub fn resolve(typed: &str, env: &Env) -> Option<Self> {
        Self::resolve_route(typed, env).ok()
    }

    /// Like [`Self::resolve`], and says what is wrong: a name that does
    /// not parse, or jump hosts that loop or nest too deep.
    pub fn resolve_route(typed: &str, env: &Env) -> Result<Self, String> {
        Self::resolve_at(typed, env, 0)
    }

    /// `depth` counts the jump hosts already on the way here.
    fn resolve_at(typed: &str, env: &Env, depth: usize) -> Result<Self, String> {
        let mut target = Self::resolve_host(typed, env)
            .ok_or_else(|| format!("\"{}\" is not a host name.", sanitize(typed)))?;
        let includes = ssh_config::DirIncludes {
            home: env.home.clone(),
        };
        // The user typed, as resolve_host has it: `Match user` sees the
        // same config both times.
        let typed_user = ssh_config::parse_destination(typed).and_then(|(u, _, _)| u);
        let ctx = ssh_config::MatchContext {
            local_user: &env.local_user,
            user: typed_user.as_deref(),
        };
        let proxy = ssh_config::resolve_for(&env.config, &target.alias, &includes, &ctx).proxy;
        match proxy {
            Some(ssh_config::Proxy::Jump(hops)) => {
                for (i, hop) in hops.iter().enumerate() {
                    if depth + target.jumps.len() >= ssh_config::MAX_HOPS {
                        return Err(format!(
                            "The jump hosts on the way to {} go more than {} deep; do they \
                             loop through each other?",
                            sanitize(typed),
                            ssh_config::MAX_HOPS
                        ));
                    }
                    // As in OpenSSH, only the first jump host's own
                    // ProxyJump or ProxyCommand applies: it is reached as
                    // a host of its own, the others through the one before.
                    let mut hop = if i == 0 {
                        Self::resolve_at(hop, env, depth + 1)?
                    } else {
                        Self::resolve_host(hop, env).ok_or_else(|| {
                            format!("The jump host \"{}\" is not a host name.", sanitize(hop))
                        })?
                    };
                    if i == 0 {
                        target.proxy_command = hop.proxy_command.take();
                        target.proxy_server = hop.proxy_server.take();
                        target.jumps.append(&mut hop.jumps);
                    }
                    target.jumps.push(hop);
                }
            }
            Some(ssh_config::Proxy::Command(argv)) => {
                let t = &target;
                target.proxy_command =
                    ssh_config::proxy_command(&argv, &t.hostname, t.port, &t.user, &t.alias).map(
                        |(program, args)| ProxyCommand {
                            line: argv.join(" "),
                            program,
                            args,
                        },
                    );
            }
            Some(ssh_config::Proxy::Server(server)) => target.proxy_server = Some(server),
            Some(ssh_config::Proxy::Direct) | None => {}
        }
        Ok(target)
    }

    /// The host itself, without the way there.
    pub(crate) fn resolve_host(typed: &str, env: &Env) -> Option<Self> {
        let (user, alias, port) = ssh_config::parse_destination(typed)?;
        let includes = ssh_config::DirIncludes {
            home: env.home.clone(),
        };
        let ctx = ssh_config::MatchContext {
            local_user: &env.local_user,
            user: user.as_deref(),
        };
        let cfg = ssh_config::resolve_for(&env.config, &alias, &includes, &ctx);
        let forwards = cfg.active_forwards().to_vec();
        let home = env.home.to_string_lossy();
        let user = user
            .or_else(|| cfg.user.clone())
            .unwrap_or_else(|| env.local_user.clone());
        let expand = |s: &str| ssh_config::expand_path(s, &home, &env.local_user, &alias, &user);
        let hostname = cfg
            .hostname
            .as_deref()
            .map(expand)
            .unwrap_or_else(|| alias.clone());
        let mut key_files: Vec<KeyFileSpec> = cfg
            .identity_files
            .iter()
            .map(|f| KeyFileSpec {
                path: PathBuf::from(expand(f)),
                explicit: true,
            })
            .collect();
        // Like ssh: the default keys only when the config names none.
        if key_files.is_empty() {
            for name in DEFAULT_KEYS {
                key_files.push(KeyFileSpec {
                    path: env.home.join(".ssh").join(name),
                    explicit: false,
                });
            }
        }
        let command = cfg.remote_command.clone().filter(|c| !c.trim().is_empty());
        // Windows sets USERDNSDOMAIN for a domain logon, which is when it
        // holds Kerberos tickets; elsewhere Kerberos is tried only when
        // the config asks.
        let domain_logon = env
            .vars
            .iter()
            .any(|(n, v)| n.eq_ignore_ascii_case("USERDNSDOMAIN") && !v.is_empty());
        let pty = match cfg.request_tty {
            Some(RequestTty::No) => false,
            Some(RequestTty::Yes | RequestTty::Force) => true,
            Some(RequestTty::Auto) | None => command.is_none(),
        };
        Some(Self {
            certificates: cfg
                .certificate_files
                .iter()
                .map(|f| PathBuf::from(expand(f)))
                .collect(),
            identities_only: cfg.identities_only == Some(true),
            agent: AgentChoice::from_config(cfg.identity_agent.as_deref()),
            forward_agent: cfg.forward_agent == Some(true),
            env: env_for(&cfg, &env.vars),
            command,
            pty,
            strict: cfg
                .strict_host_key_checking
                .unwrap_or(StrictHostKeyChecking::Ask),
            verify_dns: cfg.verify_host_key_dns.unwrap_or(VerifyHostKeyDns::No),
            update_host_keys: cfg.update_host_keys.unwrap_or(UpdateHostKeys::Yes),
            escape_char: cfg.escape_char,
            known_hosts_files: cfg
                .user_known_hosts_files
                .as_ref()
                .map(|files| files.iter().map(|f| PathBuf::from(expand(f))).collect()),
            host_key_alias: cfg.host_key_alias.clone(),
            gssapi: cfg.gssapi_authentication.unwrap_or(domain_logon),
            gssapi_delegate: cfg.gssapi_delegate_credentials == Some(true),
            gssapi_host: cfg.gssapi_server_identity.clone(),
            mosh: None,
            sftp_only: false,
            sftp_folder: None,
            tunnel_only: cfg.session_type == Some(SessionType::None),
            family: match cfg.address_family {
                Some(AddressFamily::Inet) => Family::V4,
                Some(AddressFamily::Inet6) => Family::V6,
                Some(AddressFamily::Any) | None => Family::Any,
            },
            port: port.or(cfg.port).unwrap_or(22),
            forwards,
            forward_x11: cfg.forward_x11 == Some(true),
            gateway_ports: cfg.gateway_ports == Some(true),
            timing: {
                let d = Timing::default();
                Timing {
                    connect_timeout: cfg.connect_timeout.unwrap_or(d.connect_timeout),
                    alive_interval: cfg.server_alive_interval.unwrap_or(d.alive_interval),
                    alive_max: cfg.server_alive_count_max.unwrap_or(d.alive_max),
                }
            },
            tag: cfg.tag,
            typed: typed.to_owned(),
            alias,
            hostname,
            user,
            key_files,
            jumps: Vec::new(),
            proxy_command: None,
            proxy_server: None,
        })
    }

    /// The login (user, key files, certificates, agent) as ssh_config and
    /// the named credentials give it now, for a reconnect or a split: a
    /// credential changed since the first login counts. A user or port
    /// typed in the address still wins; the rest of the target stays. An
    /// error when a ProxyCommand cannot be filled in again (the way there
    /// no longer resolves): it is not run with the old user.
    pub fn refresh_login(&mut self, env: &Env) -> Result<(), String> {
        if let Some(fresh) = Self::resolve_host(&self.typed, env) {
            self.user = fresh.user;
            self.key_files = fresh.key_files;
            self.certificates = fresh.certificates;
            self.identities_only = fresh.identities_only;
            self.agent = fresh.agent;
        }
        for j in &mut self.jumps {
            j.refresh_login(env)?;
        }
        // A ProxyCommand's %r was filled in with the old user: take it as
        // the config now gives it, filled in for the new one, still aimed
        // at the host and port this connection kept. One taken out of the
        // config since is not run again with the old user.
        if self.proxy_command.is_some() {
            // The way there must still resolve: a loop is refused.
            Self::resolve_route(&self.typed, env)?;
            // The command is the first jump host's when there are jump
            // hosts (it is reached through it), else this host's own.
            let owner = self.jumps.first().unwrap_or(self);
            self.proxy_command = owner.config_proxy_command(env);
        }
        Ok(())
    }

    /// This host's ProxyCommand as the config now gives it, filled in with
    /// the host, port and user this target has.
    fn config_proxy_command(&self, env: &Env) -> Option<ProxyCommand> {
        let includes = ssh_config::DirIncludes {
            home: env.home.clone(),
        };
        let typed_user = ssh_config::parse_destination(&self.typed).and_then(|(u, _, _)| u);
        let ctx = ssh_config::MatchContext {
            local_user: &env.local_user,
            user: typed_user.as_deref(),
        };
        match ssh_config::resolve_for(&env.config, &self.alias, &includes, &ctx).proxy {
            Some(ssh_config::Proxy::Command(argv)) => {
                ssh_config::proxy_command(&argv, &self.hostname, self.port, &self.user, &self.alias)
                    .map(|(program, args)| ProxyCommand {
                        line: argv.join(" "),
                        program,
                        args,
                    })
            }
            _ => None,
        }
    }

    /// What the shell's channel asks for. Jump hosts open no shell.
    pub fn shell_options(&self) -> ShellOptions {
        ShellOptions {
            env: self.env.clone(),
            command: self.command.clone(),
            pty: self.pty,
            agent: self.forward_agent,
            mosh: self.mosh.clone(),
        }
    }

    /// The name and port the host key is looked up and kept under: the
    /// `HostKeyAlias` (without a port, as in OpenSSH), else the host.
    pub fn key_host(&self) -> (&str, u16) {
        match &self.host_key_alias {
            Some(alias) => (alias, 22),
            None => (&self.hostname, self.port),
        }
    }

    /// Whether `other` logs in to the same host, port and user, the same
    /// way.
    pub fn same_login(&self, other: &Target) -> bool {
        self.hostname.eq_ignore_ascii_case(&other.hostname)
            && self.port == other.port
            && self.user == other.user
            && self.route_key() == other.route_key()
            && self.mosh.is_none()
            && other.mosh.is_none()
            && self.sftp_only == other.sftp_only
            && self.tunnel_only == other.tunnel_only
    }

    /// Whether the login asks for no shell: file transfer or forwards
    /// only.
    pub fn no_shell(&self) -> bool {
        self.sftp_only || self.tunnel_only
    }

    /// The way there, for the log and for telling routes apart: the
    /// proxy or command, then the jump hosts' labels.
    pub fn route(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .proxy_command
            .iter()
            .map(|c| format!("command {}", c.line))
            .chain(self.proxy_server.iter().map(|p| format!("proxy {p}")))
            .collect();
        out.extend(self.jumps.iter().map(Target::label));
        out
    }

    /// The way there as it resolves: [`Self::route`] and each jump
    /// host's user, machine and port, so a jump host whose `HostName`
    /// changed is another route even under the same name.
    pub fn route_key(&self) -> Vec<String> {
        let mut out = self.route();
        for j in &self.jumps {
            out.push(format!(
                "{}@{}:{}",
                j.user,
                j.hostname.to_ascii_lowercase(),
                j.port
            ));
            out.extend(j.route());
        }
        out
    }

    /// `user@host` or `user@host:port`, for titles and the log.
    pub fn label(&self) -> String {
        if self.port == 22 {
            format!("{}@{}", self.user, self.alias)
        } else {
            format!("{}@{}:{}", self.user, self.alias, self.port)
        }
    }
}

/// What the window must do.
#[derive(Debug)]
pub enum Effect {
    /// Send to the worker.
    Send(Message),
    /// Show local text (prompts, notes) in the terminal; never logged.
    Show(String),
    /// Bytes from the host: feed the terminal and the log.
    Output(Vec<u8>),
    /// This side's echo of typed input (WinRM edits lines locally): the
    /// terminal and the log, but not output watches or scripts, which
    /// wait for what the host sends.
    Echo(Vec<u8>),
    /// Hand a job to the signing broker.
    Broker(Job),
    /// Logged in: the shell is open.
    Connected,
    /// Get the login password from the password source of the host
    /// [`SshSession::login_target`] names, then call
    /// [`SshSession::password_fetched`].
    FetchPassword,
    /// The password typed for this login worked: keep it in the Windows
    /// Credential Manager for `user` at `host`:`port`. One string;
    /// `Secrets` keeps it out of `Debug`.
    StorePassword {
        user: String,
        host: String,
        port: u16,
        password: Secrets,
    },
    /// Relay stream `channel` between the worker of connection `from`
    /// (a jump host's, which opens it) and that of `to` (the next hop's,
    /// whose SSH connection runs over it), before the messages that open
    /// it are sent.
    Tunnel {
        from: ChannelId,
        to: ChannelId,
        channel: ChannelId,
    },
    /// Run `command` and relay its input and output as stream `tunnel` of
    /// the worker of connection `connection`, whose SSH connection runs
    /// over it. Without that, close the stream: the login then ends.
    ProxyCommand {
        connection: ChannelId,
        tunnel: ChannelId,
        command: ProxyCommand,
    },
    /// The proxy took the password typed for it: keep it in the Windows
    /// Credential Manager for `proxy`'s user at its host and port.
    StoreProxyPassword {
        proxy: ProxyServer,
        password: Secrets,
    },
    /// The proxy refused the password kept for it: forget it, so the next
    /// connection asks.
    ForgetProxyPassword { proxy: ProxyServer },
    /// The connection is gone.
    Ended,
    /// The connection dropped (or a reconnect could not reach the host):
    /// try again after a pause. [`Effect::Ended`] follows.
    Reconnect,
    /// A shell opened on another tab's connection was refused before it
    /// started (tinysshd, say, takes one session per connection): log in
    /// on a connection of this pane's own instead. Nothing follows.
    LoginAlone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Connecting,
    /// The host key changed: nothing more happens until the user replaces
    /// the key or connects elsewhere.
    Blocked,
    Connected,
    Ended,
}

/// The SSHFP records the worker found for the host, or why it found none.
#[derive(Debug, Clone)]
struct DnsAnswer {
    records: Vec<SshfpRecord>,
    /// The DNS server validated the answer with DNSSEC (the AD bit).
    authenticated: bool,
    server: String,
    error: String,
}

/// What DNS says about the offered key, ready to show.
struct DnsCheck {
    verdict: Verdict,
    /// The answer was DNSSEC-validated.
    secure: bool,
    /// One line for the user.
    text: String,
}

/// What a finished local prompt is for.
enum Purpose {
    TrustHostKey {
        key: Vec<u8>,
    },
    /// One field of a server prompt; earlier answers are kept.
    /// `password` marks the login password.
    Answer {
        fields: Vec<PromptField>,
        answers: Secrets,
        password: bool,
    },
    Passphrase {
        identity: Identity,
        data: Vec<u8>,
        flags: u32,
    },
    /// The password of the proxy the connection goes through, asked
    /// before connecting.
    ProxyPassword,
}

struct LocalPrompt {
    echo: bool,
    text: Zeroizing<String>,
    purpose: Purpose,
}

/// One connection, from the UI's side.
pub struct SshSession {
    pub channel: ChannelId,
    /// The channel that made the SSH connection this shell runs on: its own
    /// for a fresh login, another tab's for a shell opened on it.
    pub connection: ChannelId,
    pub target: Target,
    known_hosts: PathBuf,
    state: State,
    prompt: Option<LocalPrompt>,
    identities: Vec<Identity>,
    /// The sign request waiting for the broker.
    signing: Option<(Identity, Vec<u8>, u32)>,
    passphrase_tries: u8,
    /// The key that blocked the connection, for "Replace host key".
    changed_key: Option<Vec<u8>>,
    /// The DNS servers SSHFP lookups go to; `None`: this PC's.
    pub dns_servers: Option<Vec<std::net::SocketAddr>>,
    /// What DNS said about the host key (`VerifyHostKeyDNS`).
    sshfp: Option<DnsAnswer>,
    pub exit_code: Option<u32>,
    /// X11 forwarding for the shell, when the host has it on.
    pub x11: Option<X11Auth>,
    /// Also offer the legacy algorithms (`LegacyAlgorithms yes`).
    pub legacy: bool,
    /// The connection negotiated one of the legacy algorithms.
    legacy_in_use: bool,
    /// The host's profile names a password source to try first.
    pub password_source: bool,
    /// Keep a typed password that worked (the Windows Credential Manager).
    pub remember_password: bool,
    /// A security rule allows keys, the agent or a security key only: a
    /// password prompt ends the login.
    pub keys_only: bool,
    /// The host key the server showed: its type and SHA-256 fingerprint,
    /// for the inventory.
    pub host_key_seen: Option<(String, String)>,
    /// The server refused a second session on this login's connection (or
    /// on the one this pane first tried to share): no new tab shares it.
    pub solo: bool,
    /// The kind of the server prompt being answered.
    prompt_kind: Option<PromptKind>,
    /// The source was asked once; a second password prompt is typed.
    source_tried: bool,
    /// The source gave the password just sent.
    source_used: bool,
    /// The password prompt waiting for the source, and the fields after it.
    fetching: Option<(PromptField, Vec<PromptField>)>,
    /// The password typed for this login, to keep once it worked.
    typed_password: Option<Zeroizing<String>>,
    /// Where this login is, for checking that the worker asks in turn.
    login: Login,
    /// Connect again on its own when the connection drops.
    pub auto_reconnect: bool,
    /// This session is a reconnect after a drop: failing to reach the
    /// host tries again too.
    pub retrying: bool,
    /// The worker said the connection broke under the open shell.
    lost: bool,
    /// The jump hosts on the way, first first, each logging in with a
    /// session and a worker of its own.
    hops: Vec<Hop>,
    /// The stream this login's connection runs over, instead of TCP: the
    /// previous hop's, or a `ProxyCommand`'s.
    tunnel: Option<ChannelId>,
    /// The `ProxyCommand` this login's stream comes from.
    proxy: Option<ProxyCommand>,
    /// The SOCKS 5 or HTTP proxy this login's TCP connection goes
    /// through: the first login's, with or without jump hosts.
    proxy_server: Option<ProxyServer>,
    /// Its password, when it has a user: kept in the Windows Credential
    /// Manager ([`SshSession::set_proxy_password`]) or typed.
    proxy_password: Option<Zeroizing<String>>,
    /// The proxy password was typed for this login, so it is kept once
    /// the proxy took it.
    proxy_typed: bool,
    /// A jump host's login: no shell, only the next hop's stream.
    jump: bool,
    /// The pane's size, for a login that starts after its jump hosts'.
    size: Cell<(u16, u16)>,
    /// The pane's text area in pixels (0 x 0 unknown), for the pty.
    pixels: Cell<(u16, u16)>,
    /// The end of a login whose stream the jump host before it has not
    /// yet said is gone: held until it says why, so the reason shows
    /// first. The two workers' messages come in any order.
    held: Option<Message>,
    /// The host key this login was trusted with because the first
    /// known_hosts file holds it (or it was just added there): the only
    /// case in which UpdateHostKeys changes that file.
    pinned_key: Option<Vec<u8>>,
    /// UpdateHostKeys waiting for the server's proof.
    host_keys: Option<ProvingKeys>,
    /// The server's list of host keys, when it came before the shell
    /// opened: looked at once the login is done.
    early_host_keys: Option<Vec<Vec<u8>>>,
}

/// UpdateHostKeys waiting for the server's proof.
#[derive(Debug)]
struct ProvingKeys {
    /// Every key the server listed.
    announced: Vec<Vec<u8>>,
    /// The new ones sent to be proven.
    asked: Vec<Vec<u8>>,
    /// The known_hosts file as it was when the proof was asked for: the
    /// update is worked out from it, so a file changed meanwhile is left
    /// alone.
    seen: String,
}

/// A jump host on the way to the target: its login, and the stream its
/// worker opens to the next hop once logged in.
struct Hop {
    session: SshSession,
    tunnel: ChannelId,
    /// The jump host's worker said the stream ended.
    tunnel_ended: bool,
}

/// How far a login has come. The worker may only ask for what the honest
/// order needs: one host key verdict, then keys, signatures and prompts,
/// and nothing of the kind once the shell is open or on a shell opened on
/// an existing connection. A worker that asks out of turn is treated as
/// compromised and the connection is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Login {
    /// This session sent [`Message::Connect`]: it logs in itself.
    started: bool,
    /// The worker asked about the host key (or certificate).
    host_asked: bool,
    /// The host key was trusted.
    host_trusted: bool,
    /// The worker said whether the proxy took its login.
    proxy_told: bool,
    /// The proxy refused the login.
    proxy_refused: bool,
    /// Signatures asked for so far.
    signatures: u32,
    /// Kerberos steps asked for so far.
    gss_steps: u32,
    /// The worker sent the SSHFP records.
    sshfp_told: bool,
    /// The worker passed on the server's list of host keys.
    host_keys_told: bool,
    /// The login worked.
    done: bool,
}

/// Signatures one login may ask for: one per key tried, with room for
/// partial-success logins that need several. OpenSSH tries at most a few
/// dozen keys before the server's MaxAuthTries ends it anyway.
const MAX_SIGNATURES: u32 = 32;

/// Kerberos steps one login may ask for: Kerberos takes one or two.
const MAX_GSS_STEPS: u32 = 8;

/// Questions in one prompt. OpenSSH's sshd sends one or two; PAM stacks a
/// few more.
const MAX_PROMPT_FIELDS: usize = 16;

impl std::fmt::Debug for SshSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshSession")
            .field("channel", &self.channel)
            .field("target", &self.target)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// A prompt that asks for the login password: the `password` method, or
/// a keyboard-interactive round whose only question is a hidden
/// "Password:" (PAM's way).
fn is_password_prompt(kind: PromptKind, fields: &[PromptField]) -> bool {
    match (kind, fields) {
        (PromptKind::Password, [_]) => true,
        (PromptKind::KeyboardInteractive, [f]) => !f.echo && is_password_label(&f.text),
        _ => false,
    }
}

/// Whether a server prompt asks for a password among its fields, with
/// others or alone: what a keys-only login refuses. A one-time code is
/// not a password.
fn asks_any_password(kind: PromptKind, fields: &[PromptField]) -> bool {
    match kind {
        PromptKind::Password => true,
        PromptKind::KeyboardInteractive => {
            fields.iter().any(|f| !f.echo && is_password_label(&f.text))
        }
    }
}

/// Whether a hidden field's label asks for a password, and not for a
/// one-time code that some servers also call one ("One-time password",
/// "OTP password", "token password"). Only the word or words right
/// before "password" count, so a user or host name in the label
/// ("(admin@token-host) Password:") makes it no less a password.
fn is_password_label(label: &str) -> bool {
    let l = label.to_ascii_lowercase();
    let Some(at) = l.rfind("password") else {
        return false;
    };
    let before = l[..at].trim_end();
    ![
        "one-time",
        "one time",
        "onetime",
        "otp",
        "token",
        "verification",
        "authenticator",
    ]
    .iter()
    .any(|code| {
        before.strip_suffix(code).is_some_and(|rest| {
            !rest
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || matches!(c, '@' | '-' | '.' | '_'))
        })
    })
}

/// The key files in `~/.ssh` tried, in order, when the config names
/// none, as OpenSSH does.
pub const DEFAULT_KEYS: [&str; 4] = ["id_ed25519", "id_ecdsa", "id_ecdsa_sk", "id_ed25519_sk"];

/// Server-supplied text made safe to show: printable characters, tabs and
/// line breaks only, so a banner cannot send escape sequences to the
/// terminal (OpenSSH filters the same way).
pub fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\r\n"),
            '\t' => out.push(c),
            c if shown(c) => out.push(c),
            _ => {}
        }
    }
    out
}

/// Whether [`sanitize`] keeps a character within a line: no control
/// characters, and no bidirectional overrides, which could disguise the
/// text.
fn shown(c: char) -> bool {
    !c.is_control() && !matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// One line of text made safe to show, as [`sanitize`] does but with no
/// line breaks or tabs: for names put into a dialog.
pub fn sanitize_line(text: &str) -> String {
    text.chars().filter(|&c| shown(c)).collect()
}

fn dim(text: &str) -> String {
    format!("{DIM}{text}{RESET}\r\n")
}

/// `ECDSA SHA256:..., RSA SHA256:...` for a list of host keys.
fn describe_keys(keys: &[Vec<u8>]) -> String {
    keys.iter()
        .map(|k| match hostkey::describe(k) {
            Some(d) => format!("{} {}", d.kind, d.fingerprint),
            None => "a key FeroSSH cannot read".to_owned(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

impl SshSession {
    pub fn new(channel: ChannelId, target: Target, known_hosts: PathBuf) -> Self {
        Self {
            channel,
            connection: channel,
            target,
            known_hosts,
            state: State::Connecting,
            prompt: None,
            identities: Vec::new(),
            signing: None,
            passphrase_tries: 0,
            changed_key: None,
            dns_servers: None,
            sshfp: None,
            exit_code: None,
            x11: None,
            legacy: false,
            legacy_in_use: false,
            password_source: false,
            remember_password: false,
            keys_only: false,
            host_key_seen: None,
            solo: false,
            prompt_kind: None,
            source_tried: false,
            source_used: false,
            fetching: None,
            typed_password: None,
            login: Login::default(),
            auto_reconnect: false,
            retrying: false,
            lost: false,
            hops: Vec::new(),
            tunnel: None,
            proxy: None,
            proxy_server: None,
            proxy_password: None,
            proxy_typed: false,
            jump: false,
            size: Cell::new((80, 24)),
            pixels: Cell::new((0, 0)),
            held: None,
            pinned_key: None,
            host_keys: None,
            early_host_keys: None,
        }
    }

    /// Sets up the logins on the way to the target from its jump hosts
    /// and `ProxyCommand`, with channel ids from `next`: each jump host
    /// logs in on a channel (and so in a worker) of its own.
    pub fn with_route(mut self, next: &mut dyn FnMut() -> ChannelId) -> Self {
        for target in self.target.jumps.clone() {
            let mut session = SshSession::new(next(), target, self.known_hosts.clone());
            session.jump = true;
            session.tunnel = self.hops.last().map(|h| h.tunnel);
            self.hops.push(Hop {
                session,
                tunnel: next(),
                tunnel_ended: false,
            });
        }
        self.tunnel = self.hops.last().map(|h| h.tunnel);
        if let Some(command) = self.target.proxy_command.clone() {
            let tunnel = Some(next());
            let first = match self.hops.first_mut() {
                Some(h) => &mut h.session,
                None => &mut self,
            };
            first.proxy = Some(command);
            first.tunnel = tunnel;
        }
        if let Some(server) = self.target.proxy_server.clone() {
            match self.hops.first_mut() {
                Some(h) => h.session.proxy_server = Some(server),
                None => self.proxy_server = Some(server),
            }
        }
        self
    }

    /// The proxy the connection goes through and the user to log in to
    /// it as, when it has one: for looking up its kept password.
    pub fn proxy_login(&self) -> Option<&ProxyServer> {
        let first = self.hops.first().map_or(self, |h| &h.session);
        first.proxy_server.as_ref().filter(|p| p.user.is_some())
    }

    /// The proxy's password, from the Windows Credential Manager: not
    /// asked for then, and forgotten if the proxy refuses it.
    pub fn set_proxy_password(&mut self, password: Zeroizing<String>) {
        let first = match self.hops.first_mut() {
            Some(h) => &mut h.session,
            None => self,
        };
        first.proxy_password = Some(password);
        first.proxy_typed = false;
    }

    /// The jump hosts' logins, to give them their profiles' settings.
    pub fn hops_mut(&mut self) -> impl Iterator<Item = &mut SshSession> {
        self.hops.iter_mut().map(|h| &mut h.session)
    }

    /// The connections of the jump hosts' logins, each needing a worker.
    pub fn hop_connections(&self) -> Vec<ChannelId> {
        self.hops.iter().map(|h| h.session.channel).collect()
    }

    /// Whether `channel` is this session's: its shell, a jump host's
    /// login, or a jump host's stream to the next hop.
    pub fn owns(&self, channel: ChannelId) -> bool {
        channel == self.channel
            || self
                .hops
                .iter()
                .any(|h| h.session.channel == channel || h.tunnel == channel)
    }

    /// The connection whose worker sends and receives the messages of
    /// `channel`; `None` for a channel not this session's.
    pub fn worker_for(&self, channel: Option<ChannelId>) -> Option<ChannelId> {
        let channel = channel?;
        if channel == self.channel {
            return Some(self.connection);
        }
        self.hops
            .iter()
            .find(|h| h.session.channel == channel || h.tunnel == channel)
            .map(|h| h.session.channel)
    }

    /// The login that runs in the worker of `connection`, if one does.
    pub fn login_on(&self, connection: ChannelId) -> Option<ChannelId> {
        if connection == self.connection {
            return Some(self.channel);
        }
        self.hops
            .iter()
            .find(|h| h.session.channel == connection)
            .map(|h| h.session.channel)
    }

    /// The jump host logging in now, while one is.
    fn active_hop(&self) -> Option<usize> {
        if self.state != State::Connecting {
            return None;
        }
        self.hops
            .iter()
            .position(|h| h.session.state != State::Connected)
    }

    /// The host whose login asks the questions now: a jump host's, or
    /// this one's. Its profile picks the password source.
    pub fn login_target(&self) -> &Target {
        match self.active_hop().and_then(|i| self.hops.get(i)) {
            Some(h) => &h.session.target,
            None => &self.target,
        }
    }

    /// The jump host whose changed host key stopped the login, else this
    /// session.
    fn blocked(&self) -> &SshSession {
        self.hops
            .iter()
            .map(|h| &h.session)
            .find(|s| s.state == State::Blocked)
            .unwrap_or(self)
    }

    /// The host whose changed host key blocked the connection.
    pub fn blocked_host(&self) -> &str {
        &self.blocked().target.hostname
    }

    /// Marks this login, and its jump hosts', as a reconnect after a
    /// drop.
    pub fn set_retrying(&mut self) {
        self.retrying = true;
        for h in &mut self.hops {
            h.session.retrying = true;
        }
    }

    /// Whether the connection uses one of the opt-in legacy algorithms,
    /// which the tab's badge shows.
    pub fn legacy_in_use(&self) -> bool {
        self.legacy_in_use && self.state == State::Connected
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn prompt_active(&self) -> bool {
        match self.active_hop().and_then(|i| self.hops.get(i)) {
            Some(h) => h.session.prompt_active(),
            None => self.prompt.is_some(),
        }
    }

    /// What the open prompt asks for, in a few words ("a password"), as
    /// a snippet run on picked hosts reports it.
    pub fn prompt_asks(&self) -> Option<&'static str> {
        if let Some(h) = self.active_hop().and_then(|i| self.hops.get(i)) {
            return h.session.prompt_asks();
        }
        Some(match &self.prompt.as_ref()?.purpose {
            Purpose::TrustHostKey { .. } => "an unknown host key",
            Purpose::Answer { password: true, .. } => "a password",
            Purpose::Answer { .. } => "an answer",
            Purpose::Passphrase { .. } => "a key passphrase",
            Purpose::ProxyPassword => "a proxy password",
        })
    }

    /// The host key that blocked the connection, if one did: this host's
    /// or a jump host's.
    pub fn changed_key(&self) -> Option<&[u8]> {
        self.blocked().changed_key.as_deref()
    }

    /// The known_hosts files to read: `UserKnownHostsFile`'s, else the
    /// usual one.
    fn known_files(&self) -> Vec<PathBuf> {
        match &self.target.known_hosts_files {
            Some(files) => files.clone(),
            None => vec![self.known_hosts.clone()],
        }
    }

    /// The known_hosts file new keys go to; `None` for
    /// `UserKnownHostsFile none`.
    fn known_file(&self) -> Option<PathBuf> {
        self.known_files().into_iter().next()
    }

    /// What the known_hosts files say. A missing file adds nothing, but
    /// one that cannot be read is an error: taken as empty, it would turn
    /// every pinned key into an unknown one that is merely asked about
    /// (or, with accept-new, trusted). The error names the file.
    fn known(&self) -> Result<KnownHosts, String> {
        let mut text = String::new();
        for f in &self.known_files() {
            if let Some(why) = self.on_share(f) {
                return Err(format!("{} ({why})", f.display()));
            }
            let t = known_hosts::read(f).map_err(|e| format!("{} ({e})", f.display()))?;
            text.push_str(&t);
            text.push('\n');
        }
        Ok(KnownHosts::parse(&text))
    }

    /// Why a `UserKnownHostsFile` path is never opened: on a network
    /// share (`\\server\share\...`), opening it makes Windows log in to
    /// that server with the user's Windows account, as for key files. The
    /// usual file, under the user's own profile, is not checked.
    fn on_share(&self, file: &std::path::Path) -> Option<&'static str> {
        let configured = self
            .target
            .known_hosts_files
            .as_ref()
            .is_some_and(|files| files.iter().any(|f| f == file));
        (configured && ferossh_auth::keyfile::is_network_path(file)).then_some(
            "it is on a network share, which FeroSSH does not open: Windows would log in \
             to that server with your Windows account. Copy it to this PC, or use a \
             mapped drive letter",
        )
    }

    /// Refuses the host key because known_hosts could not be read.
    fn unreadable_known_hosts(&mut self, why: &str) -> Vec<Effect> {
        vec![
            Effect::Show(sanitize(&format!(
                "{RED}FeroSSH could not read the known_hosts file {why}, so it cannot tell \
                 whether this is the host key you trusted. Not connecting. Fix the file's \
                 permissions, or move it aside to start a new one.{RESET}\r\n"
            ))),
            self.verdict(false),
        ]
    }

    /// Trusts a new host key: adds it to known_hosts, or says why it is
    /// trusted for this connection only.
    fn trust_new_key(&mut self, key: &[u8]) -> Vec<Effect> {
        let (host, port) = self.target.key_host();
        let (host, port) = (host.to_owned(), port);
        let mut effects = Vec::new();
        match self.known_file() {
            Some(file) if self.on_share(&file).is_some() => {
                effects.push(Effect::Show(dim(&sanitize(&format!(
                    "Not saving the key to {}: it is on a network share. Trusting it for \
                     this connection only.",
                    file.display()
                )))));
            }
            Some(file) => match known_hosts::add(&file, &host, port, key) {
                Ok(()) => {
                    self.pinned_key = Some(key.to_vec());
                    effects.push(Effect::Show(dim(&sanitize(&format!(
                        "Added {host} to {}.",
                        file.display()
                    )))));
                }
                Err(e) => effects.push(Effect::Show(dim(&sanitize(&format!(
                    "Could not save the key to {} ({e}); trusting it for this \
                     connection only.",
                    file.display()
                ))))),
            },
            None => effects.push(Effect::Show(dim(
                "UserKnownHostsFile is none: trusting the key for this connection only.",
            ))),
        }
        effects.push(self.verdict(true));
        effects
    }

    /// Starts connecting with a pane of `cols` x `rows`: the first jump
    /// host's login, or this one.
    pub fn start(&mut self, cols: u16, rows: u16) -> Vec<Effect> {
        self.size.set((cols, rows));
        let Some(first) = self.hops.first_mut() else {
            return self.begin(None);
        };
        let route: Vec<String> = self.target.jumps.iter().map(Target::label).collect();
        let mut effects = vec![Effect::Show(dim(&sanitize(&format!(
            "Connecting to {} through {}...",
            self.target.label(),
            route.join(", then ")
        ))))];
        effects.extend(first.session.begin(None));
        effects
    }

    /// Starts this login; `via` names the jump host its stream comes from.
    fn begin(&mut self, via: Option<&str>) -> Vec<Effect> {
        let t = &self.target;
        let mut text = format!(
            "Connecting to {}{}",
            if self.jump { "jump host " } else { "" },
            t.label()
        );
        if t.hostname != t.alias {
            text.push_str(&format!(" ({})", t.hostname));
        }
        match (via, &self.proxy, &self.proxy_server) {
            (Some(hop), _, _) => text.push_str(&format!(" through {hop}")),
            (None, Some(c), _) => text.push_str(&format!(" through the command {}", c.program)),
            (None, None, Some(p)) => text.push_str(&format!(" through the proxy {p}")),
            (None, None, None) => {}
        }
        text.push_str("...");
        self.login = Login {
            started: true,
            ..Login::default()
        };
        self.sshfp = None;
        self.pinned_key = None;
        self.host_keys = None;
        self.early_host_keys = None;
        let mut effects = vec![Effect::Show(dim(&sanitize(&text)))];
        if let (Some(command), Some(tunnel)) = (&self.proxy, self.tunnel) {
            effects.push(Effect::ProxyCommand {
                connection: self.channel,
                tunnel,
                command: command.clone(),
            });
        }
        let ask = self.tunnel.is_none()
            && self.proxy_password.is_none()
            && self.proxy_server.as_ref().is_some_and(|p| p.user.is_some());
        if let (true, Some(p)) = (ask, &self.proxy_server) {
            let user = p.user.clone().unwrap_or_default();
            let at = ProxyServer {
                user: None,
                ..p.clone()
            };
            effects.push(Effect::Show(sanitize(&format!(
                "Password for {user} on the proxy {at}: "
            ))));
            self.prompt = Some(LocalPrompt {
                echo: false,
                text: Zeroizing::new(String::new()),
                purpose: Purpose::ProxyPassword,
            });
            return effects;
        }
        effects.extend(self.connect_messages());
        effects
    }

    /// [`Self::connect_message`], then the pane's size in pixels when it
    /// is known: the worker takes it for the pty it asks for after the
    /// login, so programs on the host can size pictures.
    fn connect_messages(&self) -> Vec<Effect> {
        let mut effects = vec![self.connect_message()];
        effects.extend(self.pixel_size());
        effects
    }

    /// A [`Message::Resize`] with the pane's pixel size, when it is known
    /// and this login opens a shell.
    fn pixel_size(&self) -> Option<Effect> {
        let (cols, rows) = self.size.get();
        let (width, height) = self.pixels.get();
        (!self.jump && width > 0 && height > 0).then(|| {
            Effect::Send(Message::Resize {
                channel: self.channel,
                cols,
                rows,
                width,
                height,
            })
        })
    }

    /// Sets the pane's text area in pixels, for the next login.
    pub fn set_pixels(&self, width: u16, height: u16) {
        self.pixels.set((width, height));
    }

    /// The [`Message::Connect`] that starts this login.
    fn connect_message(&self) -> Effect {
        let t = &self.target;
        let (key_host, key_port) = t.key_host();
        // Only the order of the host key types asked for: a file that
        // cannot be read refuses the key once it arrives.
        let known = self.known().unwrap_or_default();
        let mut host_key_algs = known.key_types(key_host, key_port);
        if known.has_authority(key_host, key_port) {
            host_key_algs.push(crypto_policy::CERT_AUTHORITY.to_owned());
        }
        let (cols, rows) = self.size.get();
        // A tunnelled login has its stream already; the proxy is the
        // first login's way to its host.
        let proxy = match (&self.proxy_server, self.tunnel) {
            (Some(p), None) => Some(ferossh_ipc::ProxyServer {
                kind: match p.kind {
                    ProxyKind::Socks5 => ferossh_ipc::ProxyKind::Socks5,
                    ProxyKind::Http => ferossh_ipc::ProxyKind::Http,
                },
                host: p.host.clone(),
                port: p.port,
                user: p.user.clone().unwrap_or_default(),
                password: match (&p.user, &self.proxy_password) {
                    (Some(_), Some(pw)) => Secrets(vec![pw.to_string()]),
                    _ => Secrets::default(),
                },
            }),
            _ => None,
        };
        Effect::Send(Message::Connect {
            channel: self.channel,
            host: t.hostname.clone(),
            port: t.port,
            user: t.user.clone(),
            cols,
            rows,
            host_key_algs,
            x11: if self.jump { None } else { self.x11.clone() },
            legacy: self.legacy,
            timing: t.timing,
            tunnel: self.tunnel,
            shell: !self.jump && !t.no_shell(),
            options: if self.jump {
                ShellOptions::default()
            } else {
                t.shell_options()
            },
            family: t.family,
            gssapi: t.gssapi,
            proxy,
            sshfp: self.wants_sshfp().then(|| {
                self.dns_servers
                    .clone()
                    .unwrap_or_else(crate::dns_servers::system)
            }),
        })
    }

    /// Whether the host key is to be checked in DNS too: `VerifyHostKeyDNS`
    /// is on and the host is a DNS name (not an IP address).
    fn wants_sshfp(&self) -> bool {
        self.target.verify_dns != VerifyHostKeyDns::No
            && ferossh_worker::dns::wire_name(&self.target.hostname).is_some()
    }

    /// What the SSHFP records say about `key`; `None` when DNS was not
    /// asked.
    fn dns_check(&self, key: &[u8], kind: &str) -> Option<DnsCheck> {
        if !self.wants_sshfp() {
            return None;
        }
        let host = sanitize_line(&self.target.hostname);
        let Some(answer) = &self.sshfp else {
            return Some(DnsCheck {
                verdict: Verdict::NotListed,
                secure: false,
                text: format!("No answer from the SSHFP lookup for {host}."),
            });
        };
        if !answer.error.is_empty() {
            return Some(DnsCheck {
                verdict: Verdict::NotListed,
                secure: false,
                text: sanitize_line(&format!(
                    "Could not look up SSHFP records for {host} ({}).",
                    answer.error
                )),
            });
        }
        let records: Vec<(u8, u8, &[u8])> = answer
            .records
            .iter()
            .map(|r| (r.algorithm, r.fp_type, r.digest.as_slice()))
            .collect();
        let verdict = sshfp::check(key, &records);
        let secure = answer.authenticated;
        let server = sanitize_line(&answer.server);
        let text = match (verdict, secure) {
            (Verdict::Match, true) => format!(
                "The key matches a DNSSEC-validated SSHFP record for {host} (DNS server {server})."
            ),
            (Verdict::Match, false) => format!(
                "The key matches an SSHFP record for {host} in DNS, but DNS server {server} did \
                 not validate it with DNSSEC, so that alone proves nothing."
            ),
            (Verdict::Mismatch, _) => format!(
                "WARNING: DNS has {}SSHFP records for {host} that do not match this key.",
                if secure { "DNSSEC-validated " } else { "" }
            ),
            (Verdict::NotListed, _) => {
                format!("DNS has no SSHFP record for the {kind} key of {host}.")
            }
        };
        Some(DnsCheck {
            verdict,
            secure,
            text,
        })
    }

    /// What became of jump host `i`'s login: once in, its worker opens
    /// the stream to the next hop and the next hop logs in over it; if it
    /// fails, the whole connection does.
    fn after_hop(&mut self, i: usize, effects: Vec<Effect>) -> Vec<Effect> {
        let mut out = Vec::new();
        for effect in effects {
            match effect {
                Effect::Connected => out.extend(self.next_hop(i)),
                // Whether to try again is the whole route's call.
                Effect::Reconnect => {}
                Effect::Ended => {
                    // No word on its stream is coming any more.
                    if let Some(h) = self.hops.get_mut(i) {
                        h.tunnel_ended = true;
                    }
                    out.extend(self.hop_ended(i));
                    out.extend(self.release());
                }
                other => out.push(other),
            }
        }
        out
    }

    /// Jump host `i` is logged in: opens its stream to the next hop and
    /// starts that hop's login over it.
    fn next_hop(&mut self, i: usize) -> Vec<Effect> {
        let Some(hop) = self.hops.get(i) else {
            return Vec::new();
        };
        let (from, tunnel) = (hop.session.channel, hop.tunnel);
        let via = hop.session.target.label();
        let next = match self.hops.get_mut(i + 1) {
            Some(h) => &mut h.session,
            None => &mut *self,
        };
        let open = Message::ForwardOpen {
            channel: tunnel,
            connection: from,
            target: Some(ferossh_ipc::ForwardTarget::Tcp(
                next.target.hostname.clone(),
                next.target.port,
            )),
            origin_host: "127.0.0.1".into(),
            origin_port: 0,
            // The stream holds the jump host's connection for as long as
            // the next hop uses it.
            keep: true,
        };
        let mut effects = vec![
            Effect::Tunnel {
                from,
                to: next.channel,
                channel: tunnel,
            },
            Effect::Send(open),
        ];
        effects.extend(next.begin(Some(&via)));
        effects
    }

    /// Jump host `i`'s login ended: before the target is in, that ends
    /// the connection.
    fn hop_ended(&mut self, i: usize) -> Vec<Effect> {
        if self.state != State::Connecting {
            return Vec::new();
        }
        let blocked = self
            .hops
            .get(i)
            .is_some_and(|h| h.session.state == State::Blocked);
        // A reconnect whose jump host is not reachable yet tries again.
        let unreachable = self.retrying
            && !blocked
            && self
                .hops
                .get(i)
                .is_some_and(|h| !h.session.login.host_asked);
        let mut effects = Vec::new();
        // The blocked one stays so, for Replace host key.
        for h in &mut self.hops {
            if matches!(h.session.state, State::Connecting | State::Connected) {
                effects.extend(h.session.close());
            }
        }
        if self.login.started {
            effects.push(Effect::Send(Message::Close {
                channel: self.channel,
            }));
        }
        self.prompt = None;
        self.state = if blocked {
            State::Blocked
        } else {
            State::Ended
        };
        if unreachable {
            effects.push(Effect::Reconnect);
        }
        effects.push(Effect::Ended);
        effects
    }

    /// A message about jump host `i`'s stream to the next hop.
    fn on_tunnel(&mut self, i: usize, msg: Message) -> Vec<Effect> {
        let Message::Disconnected { reason, .. } = msg else {
            return Vec::new();
        };
        if let Some(h) = self.hops.get_mut(i) {
            h.tunnel_ended = true;
        }
        let mut effects = self.tunnel_failed(i, &reason);
        // The relay closes the next hop's end of the stream too, but that
        // Close can reach its worker ahead of the Connect that opens the
        // end, which then waits for bytes for ever. Ending that login by
        // its own channel, sent after the Connect, cannot be overtaken.
        let next = match self.hops.get(i + 1) {
            Some(h) => (h.session.channel, h.session.login),
            None => (self.channel, self.login),
        };
        if self.held.is_none() && self.state == State::Connecting && next.1.started && !next.1.done
        {
            effects.push(Effect::Send(Message::Close { channel: next.0 }));
        }
        effects.extend(self.release());
        effects
    }

    /// The end [`Self::held`], now that its reason has shown.
    fn release(&mut self) -> Vec<Effect> {
        match self.held.take() {
            Some(msg) => self.on_worker(msg),
            None => Vec::new(),
        }
    }

    /// Whether `msg` ends the login of hop `n` (the target after the
    /// jump hosts) before it got in, while the jump host before it has
    /// not yet said why its stream ended.
    fn holds(&self, n: usize, msg: &Message) -> bool {
        let login = match self.hops.get(n) {
            Some(h) => h.session.login,
            None => self.login,
        };
        matches!(msg, Message::Disconnected { .. })
            && login.started
            && !login.done
            && n.checked_sub(1)
                .and_then(|i| self.hops.get(i))
                .is_some_and(|h| !h.tunnel_ended)
    }

    fn tunnel_failed(&self, i: usize, reason: &str) -> Vec<Effect> {
        let Some(hop) = self.hops.get(i) else {
            return Vec::new();
        };
        let next_in = match self.hops.get(i + 1) {
            Some(h) => h.session.login.done,
            None => self.login.done,
        };
        if reason.is_empty() || next_in || self.state != State::Connecting {
            return Vec::new();
        }
        vec![Effect::Show(format!(
            "{RED}{}{RESET}\r\n",
            sanitize(&format!(
                "The jump host {} could not reach {reason}",
                hop.session.target.label()
            ))
        ))]
    }

    /// Opens a shell on the connection `connection` made, as another
    /// channel: no new login.
    pub fn start_on(&mut self, connection: ChannelId, cols: u16, rows: u16) -> Vec<Effect> {
        self.connection = connection;
        self.size.set((cols, rows));
        let mut effects = vec![
            Effect::Show(dim(&format!(
                "Opening a new shell on the connection to {}...",
                self.target.label()
            ))),
            Effect::Send(Message::OpenChannel {
                channel: self.channel,
                connection,
                cols,
                rows,
                x11: self.x11.clone(),
                options: self.target.shell_options(),
            }),
        ];
        effects.extend(self.pixel_size());
        effects
    }

    /// Whether this shell was opened on another tab's connection rather
    /// than by a login of its own.
    pub fn shares_a_connection(&self) -> bool {
        self.connection != self.channel
    }

    /// Whether a new tab for `target` can share this session's connection:
    /// same host, port and user, and logged in.
    pub fn can_share(&self, target: &Target) -> bool {
        self.state == State::Connected
            // The server takes one session per connection.
            && !self.solo
            && self.target.hostname.eq_ignore_ascii_case(&target.hostname)
            && self.target.port == target.port
            && self.target.user == target.user
            // The host key, and the RDP certificates behind it, are kept
            // under the HostKeyAlias: panes with another one get their own
            // connection, so every pane on one names the same entries.
            && self.target.host_key_alias.as_deref().map(str::to_ascii_lowercase)
                == target.host_key_alias.as_deref().map(str::to_ascii_lowercase)
            // Agent requests on a connection go to one agent, asked about
            // under one setting: panes that differ get their own.
            && self.target.forward_agent == target.forward_agent
            && (!target.forward_agent || self.target.agent == target.agent)
            // The same name through other jump hosts can be another host.
            && self.target.route_key() == target.route_key()
            // A Mosh session is its connection's only shell.
            && self.target.mosh.is_none()
            && target.mosh.is_none()
            // No shell opens on an SFTP-only or tunnel-only login, and
            // such a tab logs in on its own so a shell's end does not take
            // it along.
            && !self.target.no_shell()
            && !target.no_shell()
            // A shared connection starts no forwards of its own: share only
            // one that already has all of them, so forwards from `-L`/`-R`/
            // `-D` or changed mid-session survive a reconnect.
            && target
                .forwards
                .iter()
                .all(|f| self.target.forwards.contains(f))
    }

    /// Typed or pasted bytes for the host, once connected.
    pub fn input(&self, bytes: &[u8]) -> Vec<Effect> {
        // An SFTP-only or tunnel-only login has no shell to type into.
        if self.state != State::Connected || self.target.no_shell() {
            return Vec::new();
        }
        bytes
            .chunks(MAX_DATA_CHUNK)
            .map(|c| {
                Effect::Send(Message::Data {
                    channel: self.channel,
                    bytes: c.to_vec(),
                })
            })
            .collect()
    }

    /// The pane is now `cols` x `rows`, `width` x `height` pixels of text
    /// area (0 x 0 when unknown).
    pub fn resize(&self, cols: u16, rows: u16, (width, height): (u16, u16)) -> Option<Effect> {
        self.size.set((cols, rows));
        self.pixels.set((width, height));
        matches!(self.state, State::Connecting | State::Connected).then(|| {
            Effect::Send(Message::Resize {
                channel: self.channel,
                cols,
                rows,
                width,
                height,
            })
        })
    }

    /// Ends the connection from this side. The jump hosts' logins close
    /// too; their streams to the next hop keep their connections for as
    /// long as another tab still uses this one.
    pub fn close(&mut self) -> Vec<Effect> {
        self.prompt = None;
        self.held = None;
        // A proof still on its way changes nothing once the tab let go.
        self.host_keys = None;
        self.early_host_keys = None;
        let mut effects = Vec::new();
        for h in &mut self.hops {
            effects.extend(h.session.close());
        }
        if self.state == State::Ended {
            return effects;
        }
        self.state = State::Ended;
        effects.push(Effect::Send(Message::Close {
            channel: self.channel,
        }));
        effects
    }

    /// Why `msg` is not something the worker may send now, if it is not.
    fn out_of_turn(&self, msg: &Message) -> Option<&'static str> {
        let login = self.login;
        let logging_in = login.started && self.state == State::Connecting;
        match msg {
            Message::ProxyAuth { .. } => {
                if !logging_in || self.proxy_login_here().is_none() {
                    Some("a proxy login this connection does not use")
                } else if login.proxy_told || login.host_asked {
                    Some("a proxy login out of turn")
                } else {
                    None
                }
            }
            Message::Sshfp { .. } => {
                if !logging_in {
                    Some("a DNS answer outside a login")
                } else if !self.wants_sshfp() {
                    Some("a DNS answer this connection did not ask for")
                } else if login.host_asked || login.sshfp_told {
                    Some("a DNS answer out of turn")
                } else {
                    None
                }
            }
            Message::HostKey { .. } | Message::HostCert { .. } => {
                if !logging_in {
                    Some("a host key check outside a login")
                } else if login.host_asked {
                    Some("a second host key check")
                } else {
                    None
                }
            }
            Message::HostKeysAnnounced { .. } => {
                if !login.started || !login.host_trusted {
                    Some("a list of host keys outside a login")
                } else if login.host_keys_told {
                    Some("a second list of host keys")
                } else {
                    None
                }
            }
            Message::HostKeysProven { keys, .. } => match &self.host_keys {
                Some(p) if p.asked == *keys => None,
                _ => Some("a host key proof it was not asked for"),
            },
            Message::GssapiStep { .. } if !self.target.gssapi => {
                Some("a Kerberos login this connection does not use")
            }
            Message::GssapiStep { .. } if login.gss_steps >= MAX_GSS_STEPS => {
                Some("too many Kerberos steps")
            }
            Message::Banner { .. }
            | Message::IdentitiesRequest { .. }
            | Message::SignRequest { .. }
            | Message::GssapiStep { .. }
            | Message::Prompt { .. } => {
                if !logging_in {
                    Some("a login step outside a login")
                } else if !login.host_trusted {
                    Some("a login step before the host key was trusted")
                } else if matches!(msg, Message::SignRequest { .. })
                    && login.signatures >= MAX_SIGNATURES
                {
                    Some("too many signatures")
                } else if matches!(msg, Message::Prompt { fields, .. } if fields.len() > MAX_PROMPT_FIELDS)
                {
                    Some("a prompt with too many questions")
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// A message from a worker: this login's, a jump host's login's, or
    /// about a jump host's stream to the next hop. The caller checks that
    /// it came from [`Self::worker_for`] its channel.
    pub fn on_worker(&mut self, msg: Message) -> Vec<Effect> {
        let channel = msg.channel();
        if let Some(i) = self
            .hops
            .iter()
            .position(|h| Some(h.session.channel) == channel)
        {
            if self.holds(i, &msg) {
                self.held = Some(msg);
                return Vec::new();
            }
            let effects = self.hops.get_mut(i).map(|h| h.session.on_worker(msg));
            return self.after_hop(i, effects.unwrap_or_default());
        }
        if let Some(i) = self.hops.iter().position(|h| Some(h.tunnel) == channel) {
            return self.on_tunnel(i, msg);
        }
        if channel != Some(self.channel) {
            return Vec::new();
        }
        if self.holds(self.hops.len(), &msg) {
            self.held = Some(msg);
            return Vec::new();
        }
        self.on_own(msg)
    }

    fn on_own(&mut self, msg: Message) -> Vec<Effect> {
        // Host keys still on their way when the connection ended.
        if self.state == State::Ended
            && matches!(
                msg,
                Message::HostKeysAnnounced { .. } | Message::HostKeysProven { .. }
            )
        {
            return Vec::new();
        }
        if let Some(what) = self.out_of_turn(&msg) {
            let mut effects = vec![Effect::Show(format!(
                "\r\n{RED}The SSH worker asked for {what}. That is not how a login goes, so \
                 FeroSSH closed the connection.{RESET}\r\n"
            ))];
            effects.extend(self.close());
            effects.push(Effect::Ended);
            return effects;
        }
        match msg {
            Message::ProxyAuth { accepted, .. } => {
                self.login.proxy_told = true;
                self.on_proxy_auth(accepted)
            }
            Message::Sshfp {
                records,
                authenticated,
                server,
                error,
                ..
            } => {
                self.login.sshfp_told = true;
                self.sshfp = Some(DnsAnswer {
                    records,
                    authenticated,
                    server,
                    error,
                });
                Vec::new()
            }
            Message::HostKey { key, .. } => {
                self.login.host_asked = true;
                self.on_host_key(key)
            }
            Message::HostCert {
                ca,
                key,
                principals,
                valid_after,
                valid_before,
                key_id,
                serial,
                ..
            } => {
                self.login.host_asked = true;
                let cert = HostCert {
                    ca,
                    key,
                    principals,
                    valid: (valid_after, valid_before),
                    key_id,
                    serial,
                };
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                self.on_host_cert(&cert, now)
            }
            Message::HostKeysAnnounced { keys, .. } => {
                self.login.host_keys_told = true;
                // Nothing changes before the login is done: a list that
                // came while the shell opened waits for it.
                if self.state == State::Connected {
                    self.on_host_keys(keys)
                } else {
                    self.early_host_keys = Some(keys);
                    Vec::new()
                }
            }
            Message::HostKeysProven { keys, error, .. } => self.on_host_keys_proven(&keys, &error),
            Message::Banner { text, .. } => vec![Effect::Show(sanitize(&text))],
            Message::Notice { text, .. } => vec![Effect::Show(dim(&sanitize(&text)))],
            Message::IdentitiesRequest { .. } => vec![Effect::Broker(Job::Identities(KeyChoice {
                files: self.target.key_files.clone(),
                certificates: self.target.certificates.clone(),
                agent: self.target.agent.clone(),
                identities_only: self.target.identities_only,
            }))],
            Message::SignRequest { key, data, .. } => {
                self.login.signatures += 1;
                self.on_sign_request(&key, data)
            }
            Message::GssapiStep {
                first,
                token,
                mic_data,
                ..
            } => {
                self.login.gss_steps += 1;
                self.on_gssapi_step(first, token, mic_data)
            }
            Message::Prompt {
                kind,
                name,
                instructions,
                fields,
                ..
            } => self.on_prompt(kind, &name, &instructions, fields),
            Message::Connected {
                kex,
                cipher,
                host_key,
                ..
            } => {
                self.state = State::Connected;
                self.login.done = true;
                let text = if self.jump {
                    format!(
                        "Logged in to jump host {} ({kex}, {cipher}, {host_key} host key).",
                        self.target.label()
                    )
                } else {
                    format!("Connected ({kex}, {cipher}, {host_key} host key).")
                };
                let mut effects = vec![Effect::Show(dim(&sanitize(&text)))];
                let old: Vec<&str> = [&kex, &cipher, &host_key]
                    .into_iter()
                    .map(String::as_str)
                    .filter(|n| crypto_policy::is_legacy(n))
                    .collect();
                self.legacy_in_use = !old.is_empty();
                if self.legacy_in_use {
                    let text = format!(
                        "Using legacy algorithms ({}), allowed by LegacyAlgorithms in this \
                         host's profile.",
                        old.join(", ")
                    );
                    effects.push(Effect::Show(format!(
                        "{AMBER}{}{RESET}\r\n",
                        sanitize(&text)
                    )));
                }
                if let Some(password) = self.typed_password.take() {
                    effects.push(Effect::StorePassword {
                        user: self.target.user.clone(),
                        host: self.target.hostname.clone(),
                        port: self.target.port,
                        password: Secrets(vec![password.to_string()]),
                    });
                }
                if let Some(keys) = self.early_host_keys.take() {
                    effects.extend(self.on_host_keys(keys));
                }
                effects.push(Effect::Connected);
                effects
            }
            Message::Data { bytes, .. } => vec![Effect::Output(bytes)],
            Message::ExitStatus { code, .. } => {
                self.exit_code = Some(code);
                Vec::new()
            }
            Message::Lost { .. } => {
                // A jump host's loss is its route's: the target's own
                // login reports it.
                self.lost = self.state == State::Connected && !self.jump;
                Vec::new()
            }
            Message::Disconnected { reason, .. } => {
                self.prompt = None;
                self.host_keys = None;
                self.early_host_keys = None;
                let was = self.state;
                let was_blocked = self.state == State::Blocked;
                self.state = if was_blocked {
                    State::Blocked
                } else {
                    State::Ended
                };
                if was_blocked {
                    // The warning stays on screen; nothing to add.
                    return vec![Effect::Ended];
                }
                // A shell asked for on another tab's connection that never
                // opened: the server takes no more sessions on it, or the
                // connection went away meanwhile. Either way a login of
                // this pane's own gets a shell.
                if was == State::Connecting && self.shares_a_connection() && !self.jump {
                    self.solo = true;
                    return vec![
                        Effect::Show(dim(
                            "The server would not open another shell on this connection. \
                             Logging in on a new connection...",
                        )),
                        Effect::LoginAlone,
                    ];
                }
                let mut text = sanitize(&reason);
                if self.jump {
                    text = format!("Jump host {}: {text}", sanitize(&self.target.label()));
                }
                // A drop under an open shell, or a reconnect that did not
                // get as far as the host key (the network or the host is
                // still down): try again. A login that failed, a host key
                // that changed or a shell that exited stays ended.
                let dropped = self.lost && was == State::Connected && self.auto_reconnect;
                let unreachable = self.retrying
                    && was == State::Connecting
                    && !self.login.host_asked
                    && !self.login.proxy_refused;
                if dropped || unreachable {
                    return vec![
                        Effect::Show(format!("\r\n{DIM}[{text}]{RESET}\r\n")),
                        Effect::Reconnect,
                        Effect::Ended,
                    ];
                }
                if let Some(code) = self.exit_code {
                    text = format!("{text} The shell exited with code {code}.");
                }
                vec![
                    Effect::Show(format!(
                        "\r\n{DIM}[{text} Press Enter to reconnect.]{RESET}\r\n"
                    )),
                    Effect::Ended,
                ]
            }
            // UI-to-worker messages never come this way.
            _ => Vec::new(),
        }
    }

    /// This login's proxy with a user, if it goes through one.
    fn proxy_login_here(&self) -> Option<&ProxyServer> {
        if self.tunnel.is_some() {
            return None;
        }
        self.proxy_server.as_ref().filter(|p| p.user.is_some())
    }

    /// The proxy took the password (keep it if it was typed) or refused
    /// it (forget it if it was kept, so the next connection asks).
    fn on_proxy_auth(&mut self, accepted: bool) -> Vec<Effect> {
        let Some(proxy) = self.proxy_login_here().cloned() else {
            return Vec::new();
        };
        let typed = std::mem::take(&mut self.proxy_typed);
        let password = self.proxy_password.take();
        match (accepted, typed, password) {
            (true, true, Some(password)) => vec![Effect::StoreProxyPassword {
                proxy,
                password: Secrets(vec![password.to_string()]),
            }],
            (false, typed, _) => {
                self.login.proxy_refused = true;
                if typed {
                    Vec::new()
                } else {
                    vec![
                        Effect::Show(dim(
                            "The proxy refused the password kept for it in the Windows \
                             Credential Manager; FeroSSH forgot it and asks next time.",
                        )),
                        Effect::ForgetProxyPassword { proxy },
                    ]
                }
            }
            _ => Vec::new(),
        }
    }

    fn verdict(&mut self, accept: bool) -> Effect {
        self.login.host_trusted = accept;
        Effect::Send(Message::HostKeyVerdict {
            channel: self.channel,
            accept,
        })
    }

    /// A host certificate the worker checked the CA signature of: trusted
    /// when known_hosts names its CA for this host, the hostname is one of
    /// its principals, it is valid now and nothing in it is revoked. There
    /// is no prompt either way, as in OpenSSH.
    fn on_host_cert(&mut self, cert: &HostCert, now: u64) -> Vec<Effect> {
        let (host, port) = self.target.key_host();
        let (host, port) = (host.to_owned(), port);
        let (Some(ca), Some(key)) = (hostkey::describe(&cert.ca), hostkey::describe(&cert.key))
        else {
            return vec![self.verdict(false)];
        };
        self.host_key_seen = Some((format!("{} cert", key.kind), key.fingerprint.clone()));
        let known = match self.known() {
            Ok(k) => k,
            Err(why) => return self.unreadable_known_hosts(&why),
        };
        let problem = if known.is_revoked(&cert.ca) {
            Some(format!(
                "its CA key {} is marked as revoked",
                ca.fingerprint
            ))
        } else if known.is_revoked(&cert.key) {
            Some(format!(
                "its host key {} is marked as revoked",
                key.fingerprint
            ))
        } else if !known.is_authority_for(&host, port, &cert.ca) {
            Some(format!(
                "it is signed by CA {} {}, which no @cert-authority line in known_hosts \
                 trusts for {host}",
                ca.kind, ca.fingerprint
            ))
        } else if !cert
            .principals
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&host))
        {
            Some(format!(
                "it is not issued for {host} (it names {})",
                if cert.principals.is_empty() {
                    "no hosts".to_owned()
                } else {
                    cert.principals.join(", ")
                }
            ))
        } else if now < cert.valid.0 {
            Some("it is not valid yet".to_owned())
        } else if now >= cert.valid.1 {
            Some("it has expired".to_owned())
        } else {
            None
        };
        match problem {
            Some(why) => vec![
                Effect::Show(sanitize(&format!(
                    "{RED}The host certificate offered by {host} is not accepted: {why}. \
                     Not connecting.{RESET}\r\n"
                ))),
                self.verdict(false),
            ],
            None => vec![
                Effect::Show(dim(&sanitize(&format!(
                    "Host certificate \"{}\" (serial {}) for {} key {}, signed by trusted CA {}.",
                    cert.key_id, cert.serial, key.kind, key.fingerprint, ca.fingerprint
                )))),
                self.verdict(true),
            ],
        }
    }

    fn on_host_key(&mut self, key: Vec<u8>) -> Vec<Effect> {
        let (host, port) = self.target.key_host();
        let (host, port) = (host.to_owned(), port);
        let Some(desc) = hostkey::describe(&key) else {
            return vec![self.verdict(false)];
        };
        self.host_key_seen = Some((desc.kind.clone(), desc.fingerprint.clone()));
        let known = match self.known() {
            Ok(k) => k,
            Err(why) => return self.unreadable_known_hosts(&why),
        };
        let dns = self.dns_check(&key, &desc.kind);
        let dns_line = |colour: &str| -> Option<Effect> {
            let d = dns.as_ref()?;
            let c = if d.verdict == Verdict::Mismatch {
                RED
            } else {
                colour
            };
            Some(Effect::Show(format!("{c}{}{RESET}\r\n", d.text)))
        };
        let mismatch = dns.as_ref().is_some_and(|d| d.verdict == Verdict::Mismatch);
        match known.check(&host, port, &key) {
            Status::Trusted => {
                // UpdateHostKeys only for a key the file it writes holds.
                self.pinned_key = self
                    .known_file()
                    .and_then(|f| known_hosts::read(&f).ok())
                    .is_some_and(|t| {
                        KnownHosts::parse(&t).check(&host, port, &key) == Status::Trusted
                    })
                    .then(|| key.clone());
                // known_hosts wins; a record that disagrees is said.
                let mut effects: Vec<Effect> =
                    dns_line(DIM).filter(|_| mismatch).into_iter().collect();
                effects.push(self.verdict(true));
                effects
            }
            Status::Revoked => vec![
                Effect::Show(format!(
                    "{RED}The {} host key {} offered by {host} is marked as revoked in \
                     known_hosts. Not connecting.{RESET}\r\n",
                    desc.kind, desc.fingerprint
                )),
                self.verdict(false),
            ],
            Status::Changed { lines } => {
                let mut effects =
                    self.block_changed_key(key, &host, &desc, "a different key", &lines);
                if let Some(e) = dns_line(BOLD) {
                    effects.insert(1, e);
                }
                effects
            }
            Status::TypeChanged { types, lines } => {
                let held = format!("only a {} key", types.join(" and a "));
                let mut effects = self.block_changed_key(key, &host, &desc, &held, &lines);
                if let Some(e) = dns_line(BOLD) {
                    effects.insert(1, e);
                }
                effects
            }
            Status::Unknown => {
                // VerifyHostKeyDNS yes: a DNSSEC-validated record vouches
                // for a new key, as in OpenSSH. It is not saved, so DNS
                // is asked again next time.
                if self.target.verify_dns == VerifyHostKeyDns::Yes
                    && let Some(d) = dns
                        .as_ref()
                        .filter(|d| d.verdict == Verdict::Match && d.secure)
                {
                    let text = format!(
                        "{} Trusting the {} key {} without asking (VerifyHostKeyDNS yes); \
                         it is not added to known_hosts.",
                        d.text, desc.kind, desc.fingerprint
                    );
                    return vec![Effect::Show(dim(&sanitize(&text))), self.verdict(true)];
                }
                match self.target.strict {
                    StrictHostKeyChecking::Yes => {
                        let mut effects: Vec<Effect> = dns_line(DIM).into_iter().collect();
                        effects.push(Effect::Show(sanitize(&format!(
                            "{RED}{host} is not in known_hosts and StrictHostKeyChecking \
                             is yes, so FeroSSH did not connect. Its {} key fingerprint is \
                             {}.{RESET}\r\n",
                            desc.kind, desc.fingerprint
                        ))));
                        effects.push(self.verdict(false));
                        return effects;
                    }
                    // Only for a host known_hosts has nothing on: one
                    // listed with another key type is blocked above. A
                    // key DNS contradicts is asked about instead.
                    StrictHostKeyChecking::AcceptNew if !mismatch => {
                        let mut effects: Vec<Effect> = dns_line(DIM).into_iter().collect();
                        effects.push(Effect::Show(dim(&sanitize(&format!(
                            "Trusting the new {} key {} of {host} without asking \
                             (StrictHostKeyChecking accept-new).",
                            desc.kind, desc.fingerprint
                        )))));
                        effects.extend(self.trust_new_key(&key));
                        return effects;
                    }
                    _ => {}
                }
                let mut text = format!(
                    "The authenticity of host {}{BOLD}{host}{RESET} can't be established.\r\n",
                    if port == 22 {
                        String::new()
                    } else {
                        format!("port {port} on ")
                    }
                );
                text.push_str(&format!(
                    "{} key fingerprint is {BOLD}{}{RESET}\r\n{}\r\n",
                    desc.kind,
                    desc.fingerprint,
                    desc.randomart.replace('\n', "\r\n"),
                ));
                if let Some(d) = &dns {
                    let c = if mismatch { RED } else { BOLD };
                    text.push_str(&format!("{c}{}{RESET}\r\n", d.text));
                }
                text.push_str(&format!(
                    "Type {BOLD}yes{RESET} to trust this key and connect: "
                ));
                self.prompt = Some(LocalPrompt {
                    echo: true,
                    text: Zeroizing::new(String::new()),
                    purpose: Purpose::TrustHostKey { key },
                });
                vec![Effect::Show(text)]
            }
        }
    }

    /// UpdateHostKeys: the server listed all its host keys after the
    /// login. Keys the first known_hosts file lacks are added once the
    /// server proved it holds them; keys it no longer has go. Only for a
    /// login trusted through that file, with lines that name this host
    /// alone, and never over a Mosh session (whose worker no longer reads
    /// the login channel). Anything else leaves the file alone, without a
    /// word, as OpenSSH does.
    ///
    /// The worker checks the proof, as it checks the key exchange: a
    /// worker that lied could make this file trust keys for this host
    /// only, which the server it is logged in to could do as well.
    fn on_host_keys(&mut self, announced: Vec<Vec<u8>>) -> Vec<Effect> {
        let (host, port) = self.target.key_host();
        let (host, port) = (host.to_owned(), port);
        if self.target.update_host_keys == UpdateHostKeys::No || self.target.mosh.is_some() {
            return Vec::new();
        }
        let (Some(used), Some(file)) = (self.pinned_key.clone(), self.known_file()) else {
            return Vec::new();
        };
        if self.on_share(&file).is_some() || self.listed_elsewhere(&file, &host, port) {
            return Vec::new();
        }
        // Only keys FeroSSH reads (the worker already left out weak ones),
        // and none that a known_hosts file marks @revoked: such a key is
        // treated as not offered, so it is never added.
        let Ok(known) = self.known() else {
            return Vec::new();
        };
        let announced: Vec<Vec<u8>> = announced
            .into_iter()
            .filter(|k| hostkey::describe(k).is_some() && !known.is_revoked(k))
            .collect();
        let Ok(text) = known_hosts::read(&file) else {
            return Vec::new();
        };
        let Ok(changes) = known_hosts::plan_host_keys(&text, &host, port, &used, &announced) else {
            return Vec::new();
        };
        if changes.is_empty() {
            return Vec::new();
        }
        if self.target.update_host_keys == UpdateHostKeys::Ask {
            let text = format!(
                "{host} has new host keys ({}){}. UpdateHostKeys is ask, which FeroSSH \
                 does not ask about in a running session, so known_hosts was left as \
                 it is.",
                describe_keys(&changes.add),
                if changes.remove.is_empty() {
                    String::new()
                } else {
                    format!(" and no longer has {}", describe_keys(&changes.remove))
                }
            );
            return vec![Effect::Show(dim(&sanitize(&text)))];
        }
        if changes.add.is_empty() {
            return self.update_host_keys(&announced, &[], &text);
        }
        self.host_keys = Some(ProvingKeys {
            announced,
            asked: changes.add.clone(),
            seen: text,
        });
        vec![Effect::Send(Message::HostKeysProve {
            channel: self.channel,
            keys: changes.add,
        })]
    }

    /// The server's answer to the proof UpdateHostKeys asked for.
    fn on_host_keys_proven(&mut self, keys: &[Vec<u8>], error: &str) -> Vec<Effect> {
        let Some(ProvingKeys {
            announced, seen, ..
        }) = self.host_keys.take()
        else {
            return Vec::new();
        };
        if !error.is_empty() {
            let (host, _) = self.target.key_host();
            let text = format!(
                "{host} listed new host keys but did not prove it holds them ({error}); \
                 known_hosts was left as it is."
            );
            return vec![Effect::Show(dim(&sanitize(&text)))];
        }
        self.update_host_keys(&announced, keys, &seen)
    }

    /// Writes UpdateHostKeys' changes, worked out from the first
    /// known_hosts file as it read `seen`, and says what changed. What
    /// made the update allowed is checked again: the other files may have
    /// changed while the server proved its keys.
    fn update_host_keys(
        &mut self,
        announced: &[Vec<u8>],
        proven: &[Vec<u8>],
        seen: &str,
    ) -> Vec<Effect> {
        let (host, port) = self.target.key_host();
        let (host, port) = (host.to_owned(), port);
        let (Some(used), Some(file)) = (self.pinned_key.clone(), self.known_file()) else {
            return Vec::new();
        };
        // Neither the key the login used nor a new one may have been
        // revoked meanwhile.
        let revoked = self.known().map_or(true, |k| {
            k.is_revoked(&used) || proven.iter().any(|key| k.is_revoked(key))
        });
        if self.on_share(&file).is_some() || self.listed_elsewhere(&file, &host, port) || revoked {
            return Vec::new();
        }
        let text =
            match known_hosts::update_host_keys(&file, seen, &host, port, &used, announced, proven)
            {
                Ok(done) if done.is_empty() => return Vec::new(),
                Ok(done) => {
                    let mut parts = Vec::new();
                    if !done.add.is_empty() {
                        parts.push(format!("learned {}", describe_keys(&done.add)));
                    }
                    if !done.remove.is_empty() {
                        parts.push(format!(
                            "removed {}, which it no longer has",
                            describe_keys(&done.remove)
                        ));
                    }
                    format!(
                        "Updated the host keys of {host} in {} (UpdateHostKeys): {}.",
                        file.display(),
                        parts.join("; ")
                    )
                }
                Err(e) => format!(
                    "Could not update the host keys of {host} in {} ({e}).",
                    file.display()
                ),
            };
        vec![Effect::Show(dim(&sanitize(&text)))]
    }

    /// Whether a known_hosts file read besides `first` holds keys for the
    /// host: then UpdateHostKeys leaves everything alone, as OpenSSH does,
    /// since a key it removed from `first` would still be trusted there.
    fn listed_elsewhere(&self, first: &std::path::Path, host: &str, port: u16) -> bool {
        let real = |p: &std::path::Path| std::fs::canonicalize(p).ok();
        let first_real = real(first);
        self.known_files().iter().any(|f| {
            if f == first || (first_real.is_some() && real(f) == first_real) {
                return false;
            }
            if self.on_share(f).is_some() {
                return true;
            }
            match known_hosts::read(f) {
                Ok(t) => !KnownHosts::parse(&t).key_types(host, port).is_empty(),
                Err(_) => true,
            }
        })
    }

    /// Blocks a host key that differs from what known_hosts holds for the
    /// host (`held`, on `lines`): the full-window warning, no prompt.
    /// Session > Replace host key is the only way on.
    fn block_changed_key(
        &mut self,
        key: Vec<u8>,
        host: &str,
        desc: &hostkey::KeyDescription,
        held: &str,
        lines: &[usize],
    ) -> Vec<Effect> {
        self.state = State::Blocked;
        self.changed_key = Some(key);
        let lines: Vec<String> = lines.iter().map(usize::to_string).collect();
        let text = format!(
            "\x1b[0m\x1b[2J\x1b[H\x1b[1;37;41m{:^60}\x1b[0m\r\n\r\n\
             {BOLD}The host key of {host} has changed.{RESET}\r\n\r\n\
             Someone could be intercepting the connection (a man-in-the-middle \
             attack), or the server was reinstalled or its key replaced.\r\n\r\n\
             The key it offers now:\r\n    {} {} {}\r\n\r\n\
             known_hosts ({}) holds {held} on line {}.\r\n\r\n\
             FeroSSH did not connect. If you know why the key changed, check the \
             new fingerprint with the server's administrator, then use \
             Session > Replace host key.\r\n",
            "WARNING: HOST KEY CHANGED",
            desc.kind,
            desc.bits,
            desc.fingerprint,
            self.known_files()
                .iter()
                .map(|f| f.display().to_string())
                .collect::<Vec<_>>()
                .join(", "),
            lines.join(", "),
        );
        vec![Effect::Show(text), self.verdict(false)]
    }

    /// After the user confirmed twice: store the key that blocked the
    /// connection, this host's or a jump host's. The caller then
    /// reconnects.
    pub fn replace_host_key(&mut self) -> std::io::Result<()> {
        if let Some(h) = self
            .hops
            .iter_mut()
            .find(|h| h.session.state == State::Blocked)
        {
            return h.session.replace_host_key();
        }
        let Some(key) = self.changed_key.as_deref() else {
            return Ok(());
        };
        let files = self.known_files();
        let Some((first, others)) = files.split_first() else {
            return Ok(());
        };
        if let Some(why) = files.iter().find_map(|f| self.on_share(f)) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                why,
            ));
        }
        let (host, port) = self.target.key_host();
        // The new key is written first, so a failed step never leaves the
        // host with no pin at all (which `accept-new` would then fill
        // without asking). Then the old key goes from every other file
        // that is read, or it would still be trusted; a file that is the
        // first one under another name is left alone, or its new key
        // would go too. The offered key is kept until all of this
        // succeeds, so a failed attempt can be tried again.
        known_hosts::replace(first, host, port, key)?;
        let real = |p: &std::path::Path| std::fs::canonicalize(p).ok();
        let first_real = real(first);
        for file in others {
            if file == first || (first_real.is_some() && real(file) == first_real) {
                continue;
            }
            known_hosts::forget(file, host, port)?;
        }
        self.changed_key = None;
        Ok(())
    }

    pub fn on_broker(&mut self, reply: Reply) -> Vec<Effect> {
        if self.state == State::Ended {
            return Vec::new();
        }
        if let Some(i) = self.active_hop() {
            let effects = self.hops.get_mut(i).map(|h| h.session.on_broker(reply));
            return self.after_hop(i, effects.unwrap_or_default());
        }
        match reply {
            Reply::Identities { keys, notes } => {
                let mut effects: Vec<Effect> = notes
                    .iter()
                    .map(|n| Effect::Show(dim(&sanitize(n))))
                    .collect();
                let blobs = keys.iter().map(|k| k.public.clone()).collect();
                self.identities = keys;
                effects.push(Effect::Send(Message::Identities {
                    channel: self.channel,
                    keys: blobs,
                }));
                effects
            }
            Reply::Signed(Ok(signature)) => {
                self.signing = None;
                vec![self.signature(signature)]
            }
            Reply::Signed(Err(SignError::NeedsPassphrase)) => self.ask_passphrase(false),
            Reply::Signed(Err(SignError::WrongPassphrase)) => self.ask_passphrase(true),
            Reply::Signed(Err(SignError::Failed(e))) => {
                self.signing = None;
                vec![
                    Effect::Show(dim(&format!("Signing failed: {}", sanitize(&e)))),
                    self.signature(Vec::new()),
                ]
            }
            Reply::Gssapi { login, .. } if login != self.channel => Vec::new(),
            Reply::Gssapi {
                result: Ok(GssOutput::Continue(token)),
                ..
            } => vec![self.gssapi_reply(GssReply::Continue(token))],
            Reply::Gssapi {
                result: Ok(GssOutput::Complete { token, mic }),
                ..
            } => vec![self.gssapi_reply(GssReply::Complete { token, mic })],
            Reply::Gssapi { result: Err(e), .. } => vec![
                Effect::Show(dim(&format!(
                    "No Kerberos login: {}. Trying other ways.",
                    sanitize(e.trim_end_matches('.'))
                ))),
                self.gssapi_reply(GssReply::Failed),
            ],
            // A WinRM session's; never an SSH login's.
            Reply::Sspi { .. } => Vec::new(),
        }
    }

    fn gssapi_reply(&self, reply: GssReply) -> Effect {
        Effect::Send(Message::GssapiReply {
            channel: self.channel,
            reply,
        })
    }

    /// The name in the server's Kerberos service principal,
    /// `host/<name>`.
    fn gssapi_host(&self) -> &str {
        self.target
            .gssapi_host
            .as_deref()
            .unwrap_or(&self.target.hostname)
    }

    /// A Kerberos step: checked like a signature request, then run on the
    /// broker thread, which holds the security context.
    fn on_gssapi_step(&mut self, first: bool, token: Vec<u8>, mic_data: Vec<u8>) -> Vec<Effect> {
        if let Err(why) = gss::check_mic_data(&mic_data, &self.target.user) {
            return vec![
                Effect::Show(format!(
                    "{RED}The SSH worker asked for a Kerberos step that is not a login to {} \
                     ({why}); refused.{RESET}\r\n",
                    sanitize(&self.target.hostname)
                )),
                self.gssapi_reply(GssReply::Failed),
            ];
        }
        let host = self.gssapi_host().to_owned();
        // A name that could change the service principal's form (`/`,
        // `@`) gets no ticket.
        if !ssh_config::valid_gss_host(&host) {
            return vec![
                Effect::Show(dim(&format!(
                    "No Kerberos login: {} is not a name a Kerberos service has. Trying other ways.",
                    sanitize(&host)
                ))),
                self.gssapi_reply(GssReply::Failed),
            ];
        }
        let mut effects = Vec::new();
        if first {
            let deleg = if self.target.gssapi_delegate {
                ", passing on your ticket"
            } else {
                ""
            };
            effects.push(Effect::Show(dim(&sanitize(&format!(
                "Logging in to {} with Kerberos (host/{host}){deleg}.",
                self.target.hostname
            )))));
        }
        effects.push(Effect::Broker(Job::Gssapi(GssStepJob {
            login: self.channel,
            host,
            delegate: self.target.gssapi_delegate,
            first,
            token,
            mic_data,
        })));
        effects
    }

    fn signature(&self, signature: Vec<u8>) -> Effect {
        Effect::Send(Message::Signature {
            channel: self.channel,
            signature,
        })
    }

    fn on_sign_request(&mut self, key: &[u8], data: Vec<u8>) -> Vec<Effect> {
        let Some(identity) = self.identities.iter().find(|i| i.public == key).cloned() else {
            return vec![self.signature(Vec::new())];
        };
        let flags = match userauth::check(&data, &self.target.user, key) {
            Ok(target) => target.flags,
            Err(why) => {
                return vec![
                    Effect::Show(format!(
                        "{RED}The SSH worker asked for a signature that is not a login to \
                         {} ({why}); refused.{RESET}\r\n",
                        self.target.hostname
                    )),
                    self.signature(Vec::new()),
                ];
            }
        };
        // Name the host and key, so a surprise request is visible.
        let what = if userauth::is_certificate(key) {
            hostkey::describe_certificate(key)
                .map(|d| format!("{} certificate for key {}", d.kind, d.fingerprint))
        } else {
            hostkey::describe(key).map(|d| format!("{} key {}", d.kind, d.fingerprint))
        }
        .unwrap_or_else(|| "key".into());
        let from = match &identity.source {
            Source::Agent(a) if !identity.comment.is_empty() => {
                format!("{}, {}", a.label(), identity.comment)
            }
            _ => identity.origin(),
        };
        let note = dim(&sanitize(&format!(
            "Signing in to {} with {what} ({from}).",
            self.target.hostname
        )));
        self.passphrase_tries = 0;
        self.signing = Some((identity.clone(), data.clone(), flags));
        let mut effects = vec![Effect::Show(note)];
        if userauth::key_type(key).is_some_and(|t| t.starts_with("sk-")) {
            effects.push(Effect::Show(dim(
                "Touch your security key, or confirm with Windows Hello.",
            )));
        }
        effects.push(Effect::Broker(Job::Sign {
            identity,
            data,
            flags,
            passphrase: None,
            agent: self.target.agent.clone(),
        }));
        effects
    }

    fn ask_passphrase(&mut self, wrong: bool) -> Vec<Effect> {
        let Some((identity, data, flags)) = self.signing.take() else {
            return Vec::new();
        };
        let mut effects = Vec::new();
        if wrong {
            self.passphrase_tries += 1;
            if self.passphrase_tries >= PASSPHRASE_TRIES {
                effects.push(Effect::Show(dim(
                    "Too many wrong passphrases; skipping the key.",
                )));
                effects.push(self.signature(Vec::new()));
                return effects;
            }
            effects.push(Effect::Show(dim("Wrong passphrase.")));
        }
        effects.push(Effect::Show(format!(
            "Passphrase for key {} (empty skips it): ",
            sanitize(&identity.origin())
        )));
        self.prompt = Some(LocalPrompt {
            echo: false,
            text: Zeroizing::new(String::new()),
            purpose: Purpose::Passphrase {
                identity,
                data,
                flags,
            },
        });
        effects
    }

    fn on_prompt(
        &mut self,
        kind: PromptKind,
        name: &str,
        instructions: &str,
        fields: Vec<PromptField>,
    ) -> Vec<Effect> {
        let mut effects = Vec::new();
        self.prompt_kind = Some(kind);
        let asks_password = is_password_prompt(kind, &fields);
        if self.keys_only && asks_any_password(kind, &fields) {
            effects.push(Effect::Show(format!(
                "\x1b[0;31mA security rule allows only a key, the agent or a security key \
                 for {}: no password. Not logged in.\x1b[0m\r\n",
                sanitize_line(&self.target.alias)
            )));
            effects.extend(self.close());
            return effects;
        }
        if asks_password && self.source_used {
            self.source_used = false;
            effects.push(Effect::Show(dim(
                "The password from the password source did not work; type it.",
            )));
        }
        if kind == PromptKind::KeyboardInteractive {
            for text in [name, instructions] {
                let text = sanitize(text.trim_end());
                if !text.is_empty() {
                    effects.push(Effect::Show(format!("{text}\r\n")));
                }
            }
        }
        if asks_password && self.password_source && !self.source_tried {
            self.source_tried = true;
            let mut fields = fields;
            let field = fields.remove(0);
            self.fetching = Some((field, fields));
            effects.push(Effect::FetchPassword);
            return effects;
        }
        effects.extend(self.next_field(fields, Secrets::default()));
        effects
    }

    /// Whether the session waits for its password source.
    pub fn fetching_password(&self) -> bool {
        match self.active_hop().and_then(|i| self.hops.get(i)) {
            Some(h) => h.session.fetching_password(),
            None => self.fetching.is_some(),
        }
    }

    /// The password source answered: `Ok` sends the password, `Err` says
    /// why not and asks for it at the prompt instead. `from` names the
    /// source for the note.
    pub fn password_fetched(
        &mut self,
        result: Result<Zeroizing<String>, String>,
        from: &str,
    ) -> Vec<Effect> {
        if let Some(i) = self.active_hop() {
            let effects = self
                .hops
                .get_mut(i)
                .map(|h| h.session.password_fetched(result, from));
            return self.after_hop(i, effects.unwrap_or_default());
        }
        let Some((field, rest)) = self.fetching.take() else {
            return Vec::new();
        };
        match result {
            Ok(password) => {
                self.source_used = true;
                let mut effects = vec![Effect::Show(dim(&format!(
                    "Password from {}.",
                    sanitize(from)
                )))];
                let answers = Secrets(vec![password.to_string()]);
                effects.extend(self.next_field(rest, answers));
                effects
            }
            Err(why) => {
                let mut effects = vec![Effect::Show(dim(&sanitize(&why)))];
                let mut fields = vec![field];
                fields.extend(rest);
                effects.extend(self.next_field(fields, Secrets::default()));
                effects
            }
        }
    }

    /// Asks the next server question, or sends the answers when none is
    /// left.
    fn next_field(&mut self, mut fields: Vec<PromptField>, answers: Secrets) -> Vec<Effect> {
        if fields.is_empty() {
            return vec![Effect::Send(Message::Answers {
                channel: self.channel,
                answers,
            })];
        }
        let password = answers.0.is_empty()
            && self
                .prompt_kind
                .is_some_and(|k| is_password_prompt(k, &fields));
        let field = fields.remove(0);
        let echo = field.echo;
        self.prompt = Some(LocalPrompt {
            echo,
            text: Zeroizing::new(String::new()),
            purpose: Purpose::Answer {
                fields,
                answers,
                password,
            },
        });
        vec![Effect::Show(sanitize(&field.text))]
    }

    /// Text pasted while a prompt is open: line breaks and control
    /// characters are dropped.
    pub fn prompt_paste(&mut self, text: &str) -> Vec<Effect> {
        if let Some(i) = self.active_hop() {
            let effects = self.hops.get_mut(i).map(|h| h.session.prompt_paste(text));
            return self.after_hop(i, effects.unwrap_or_default());
        }
        let Some(p) = &mut self.prompt else {
            return Vec::new();
        };
        let clean: String = text.chars().filter(|c| !c.is_control()).collect();
        p.text.push_str(&clean);
        if p.echo {
            vec![Effect::Show(clean)]
        } else {
            Vec::new()
        }
    }

    /// Keys typed while a prompt is open, as the terminal encoded them.
    pub fn prompt_input(&mut self, bytes: &[u8]) -> Vec<Effect> {
        if let Some(i) = self.active_hop() {
            let effects = self.hops.get_mut(i).map(|h| h.session.prompt_input(bytes));
            return self.after_hop(i, effects.unwrap_or_default());
        }
        let Some(p) = &mut self.prompt else {
            return Vec::new();
        };
        match bytes {
            b"\r" | b"\n" | b"\r\n" => {
                let Some(prompt) = self.prompt.take() else {
                    return Vec::new();
                };
                let mut effects = vec![Effect::Show("\r\n".into())];
                effects.extend(self.submit(prompt));
                effects
            }
            // Ctrl+C or Escape: give up on the connection.
            [0x03] | [0x1b] => {
                let mut effects = vec![Effect::Show(dim("^C"))];
                effects.extend(self.close());
                effects.push(Effect::Show(dim("[Cancelled. Press Enter to reconnect.]")));
                effects.push(Effect::Ended);
                effects
            }
            [0x7f] | [0x08] => {
                if p.text.pop().is_some() && p.echo {
                    vec![Effect::Show("\x08 \x08".into())]
                } else {
                    Vec::new()
                }
            }
            // Ctrl+U clears the line.
            [0x15] => {
                let n = p.text.chars().count();
                p.text.clear();
                if p.echo {
                    vec![Effect::Show("\x08 \x08".repeat(n))]
                } else {
                    Vec::new()
                }
            }
            // Arrows and other keys that send sequences.
            [0x1b, ..] => Vec::new(),
            _ => {
                let typed: String = String::from_utf8_lossy(bytes)
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect();
                p.text.push_str(&typed);
                if p.echo {
                    vec![Effect::Show(typed)]
                } else {
                    Vec::new()
                }
            }
        }
    }

    fn submit(&mut self, prompt: LocalPrompt) -> Vec<Effect> {
        let LocalPrompt { text, purpose, .. } = prompt;
        match purpose {
            Purpose::ProxyPassword => {
                self.proxy_password = Some(text);
                self.proxy_typed = true;
                self.connect_messages()
            }
            Purpose::TrustHostKey { key } => {
                if text.trim() != "yes" {
                    return vec![
                        Effect::Show(dim("Host key not trusted.")),
                        self.verdict(false),
                    ];
                }
                self.trust_new_key(&key)
            }
            Purpose::Answer {
                fields,
                mut answers,
                password,
            } => {
                if password && self.remember_password && !text.is_empty() {
                    self.typed_password = Some(text.clone());
                }
                answers.0.push(text.to_string());
                self.next_field(fields, answers)
            }
            Purpose::Passphrase {
                identity,
                data,
                flags,
            } => {
                if text.is_empty() {
                    return vec![self.signature(Vec::new())];
                }
                self.signing = Some((identity.clone(), data.clone(), flags));
                vec![Effect::Broker(Job::Sign {
                    identity,
                    data,
                    flags,
                    passphrase: Some(text),
                    agent: self.target.agent.clone(),
                })]
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    fn env(dir: &std::path::Path) -> Env {
        Env {
            home: dir.to_owned(),
            local_user: "me".into(),
            vars: Vec::new(),
            config: "Host prod\n  HostName prod.example.org\n  User admin\n  Port 2200\n".into(),
        }
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ferossh-ui-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn ed25519_blob() -> Vec<u8> {
        russh::keys::PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINX+3J1AiintwNo3NPzRD4dq1fDjyMII0jItKqKOYfxb",
        )
        .unwrap()
        .to_bytes()
        .unwrap()
    }

    fn shown(effects: &[Effect]) -> String {
        effects
            .iter()
            .filter_map(|e| match e {
                Effect::Show(s) => Some(s.as_str()),
                _ => None,
            })
            .collect()
    }

    fn sent(effects: &[Effect]) -> Vec<&Message> {
        effects
            .iter()
            .filter_map(|e| match e {
                Effect::Send(m) => Some(m),
                _ => None,
            })
            .collect()
    }

    /// Starts `s` and trusts the host key, as a login does first.
    fn trusted(s: &mut SshSession) {
        s.start(80, 24);
        let mut fx = s.on_worker(Message::HostKey {
            channel: s.channel,
            key: ed25519_blob(),
        });
        if s.prompt_active() {
            s.prompt_input(b"yes");
            fx = s.prompt_input(b"\r");
        }
        assert!(
            matches!(
                sent(&fx)[..],
                [Message::HostKeyVerdict { accept: true, .. }]
            ),
            "{fx:?}"
        );
    }

    fn connected(s: &mut SshSession) {
        trusted(s);
        s.on_worker(Message::Connected {
            channel: s.channel,
            kex: "mlkem768x25519-sha256".into(),
            cipher: "aes256-gcm@openssh.com".into(),
            host_key: "ssh-ed25519".into(),
        });
        assert_eq!(s.state(), State::Connected);
    }

    fn ecdsa_blob() -> Vec<u8> {
        russh::keys::PublicKey::from_openssh(
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHwlcn5XYT/pMvb5rgkEVVrF/260tlW/09z+qlgSwfaOlfFujOT1CfYzo06rvRcea9hD9XkRbrU0l/5s2nRt/mg=",
        )
        .unwrap()
        .to_bytes()
        .unwrap()
    }

    fn other_ed25519_blob() -> Vec<u8> {
        russh::keys::PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBFGIGauNdZoAvu2xZFwYN1sspsdCA6C3QeaVGKer61w",
        )
        .unwrap()
        .to_bytes()
        .unwrap()
    }

    fn reconnects(fx: &[Effect]) -> bool {
        fx.iter().any(|e| matches!(e, Effect::Reconnect))
    }

    fn gone(s: &mut SshSession, reason: &str) -> Vec<Effect> {
        s.on_worker(Message::Disconnected {
            channel: s.channel,
            reason: reason.into(),
        })
    }

    #[test]
    fn a_tunnel_only_login_asks_for_no_shell() {
        let dir = temp("tunnel-only");
        let mut e = env(&dir);
        e.config = "Host db\n  HostName db.lan\n  SessionType none\n  \
                    LocalForward 5432 localhost:5432\n"
            .into();
        let t = Target::resolve("db", &e).unwrap();
        assert!(t.tunnel_only && t.no_shell() && !t.sftp_only);
        assert_eq!(t.forwards.len(), 1);
        let mut plain = Target::resolve("db.lan", &e).unwrap();
        assert!(!plain.tunnel_only);
        plain.alias = t.alias.clone();
        let shell = SshSession::new(2, plain, e.known_hosts());
        let mut s = SshSession::new(1, t, e.known_hosts());
        s.auto_reconnect = true;
        let fx = s.start(80, 24);
        assert!(
            matches!(&sent(&fx)[..], [Message::Connect { shell: false, .. }]),
            "{fx:?}"
        );
        assert!(!shell.can_share(&s.target));
        assert!(!s.can_share(&shell.target));
        assert!(!s.target.same_login(&shell.target));
        connected(&mut s);
        assert!(s.input(b"ls\r").is_empty(), "no shell to type into");
        s.on_worker(Message::Lost { channel: 1 });
        assert!(reconnects(&gone(&mut s, "The connection was lost.")));
    }

    #[test]
    fn an_sftp_only_login_asks_for_no_shell() {
        let dir = temp("sftp-only");
        let e = env(&dir);
        let mut t = Target::resolve("host", &e).unwrap();
        t.sftp_only = true;
        let shell = SshSession::new(2, Target::resolve("host", &e).unwrap(), e.known_hosts());
        let mut s = SshSession::new(1, t, e.known_hosts());
        s.auto_reconnect = true;
        let fx = s.start(80, 24);
        assert!(
            matches!(&sent(&fx)[..], [Message::Connect { shell: false, .. }]),
            "{fx:?}"
        );
        // Neither way round does it share a shell's connection.
        assert!(!shell.can_share(&s.target));
        assert!(!s.can_share(&shell.target));
        assert!(!s.target.same_login(&shell.target));
        connected(&mut s);
        assert!(s.input(b"ls\r").is_empty(), "no shell to type into");
        // The network went: log in again, as for a shell.
        s.on_worker(Message::Lost { channel: 1 });
        assert!(reconnects(&gone(&mut s, "The connection was lost.")));
    }

    #[test]
    fn a_dropped_connection_reconnects_and_an_exit_does_not() {
        let dir = temp("reconnect");
        let e = env(&dir);
        let session = |auto: bool| {
            let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
            s.auto_reconnect = auto;
            s
        };

        // Lost under the open shell: reconnect, and say nothing of Enter.
        let mut s = session(true);
        connected(&mut s);
        s.on_worker(Message::Lost { channel: 1 });
        let fx = gone(&mut s, "Keepalive timeout.");
        assert!(reconnects(&fx));
        assert!(matches!(fx[..], [_, Effect::Reconnect, Effect::Ended]));
        assert!(!shown(&fx).contains("Press Enter"));

        // Turned off: the old "Press Enter".
        let mut s = session(false);
        connected(&mut s);
        s.on_worker(Message::Lost { channel: 1 });
        let fx = gone(&mut s, "Keepalive timeout.");
        assert!(!reconnects(&fx));
        assert!(shown(&fx).contains("Press Enter to reconnect"));

        // The shell exited (exit, logout): no Lost from the worker.
        let mut s = session(true);
        connected(&mut s);
        s.on_worker(Message::ExitStatus {
            channel: 1,
            code: 0,
        });
        let fx = gone(&mut s, "Connection closed.");
        assert!(!reconnects(&fx));
        assert!(shown(&fx).contains("exited with code 0"));

        // A Lost before the shell opened counts for nothing.
        let mut s = session(true);
        trusted(&mut s);
        s.on_worker(Message::Lost { channel: 1 });
        assert!(!reconnects(&gone(&mut s, "Authentication failed.")));

        // Closed from this side (Disconnect, closing the tab).
        let mut s = session(true);
        connected(&mut s);
        s.close();
        s.on_worker(Message::Lost { channel: 1 });
        assert!(!reconnects(&gone(&mut s, "Cancelled.")));
    }

    #[test]
    fn a_reconnect_retries_only_while_the_host_is_unreachable() {
        let dir = temp("retry");
        let e = env(&dir);
        let session = || {
            let mut s = SshSession::new(2, Target::resolve("host", &e).unwrap(), e.known_hosts());
            s.auto_reconnect = true;
            s.retrying = true;
            s
        };
        // Refused or timed out before the host key: try again.
        let mut s = session();
        s.start(80, 24);
        let fx = gone(&mut s, "Could not connect to host: refused.");
        assert!(reconnects(&fx));
        // The host answered, but the login failed: stop.
        let mut s = session();
        trusted(&mut s);
        assert!(!reconnects(&gone(&mut s, "Permission denied.")));
        // A first connect (not a reconnect) that fails: stop.
        let mut s = session();
        s.retrying = false;
        s.start(80, 24);
        assert!(!reconnects(&gone(&mut s, "Timed out connecting to host.")));
    }

    #[test]
    fn resolves_targets() {
        let dir = temp("resolve");
        let e = env(&dir);
        let t = Target::resolve("prod", &e).unwrap();
        assert_eq!(
            (t.hostname.as_str(), t.user.as_str(), t.port),
            ("prod.example.org", "admin", 2200)
        );
        assert_eq!(t.key_files.len(), 4);
        assert!(t.key_files[3].path.ends_with("id_ed25519_sk"));
        assert!(!t.key_files[0].explicit);
        let t = Target::resolve("root@other:23", &e).unwrap();
        assert_eq!(t.label(), "root@other:23");
        assert!(Target::resolve("bad host", &e).is_none());
    }

    const CA: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHBotJ7Eq4j3xY4L22Rdv6r113TCdKlCUcMe9icH6KGY";

    fn ca_blob() -> Vec<u8> {
        russh::keys::PublicKey::from_openssh(CA)
            .unwrap()
            .to_bytes()
            .unwrap()
    }

    #[test]
    fn host_certificates_need_a_trusted_ca_principal_and_validity() {
        let dir = temp("cert");
        let e = env(&dir);
        std::fs::create_dir_all(dir.join(".ssh")).unwrap();
        let known = |text: &str| std::fs::write(e.known_hosts(), text).unwrap();
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        // No CA: no certificates asked for.
        let fx = s.start(80, 24);
        assert!(
            matches!(&sent(&fx)[..], [Message::Connect { host_key_algs, .. }] if host_key_algs.is_empty())
        );
        known(&format!("@cert-authority *.lab,host {CA}\n"));
        let fx = s.start(80, 24);
        assert!(
            matches!(&sent(&fx)[..], [Message::Connect { host_key_algs, .. }]
            if host_key_algs == &[crypto_policy::CERT_AUTHORITY])
        );

        let cert = |principals: &[&str], valid: (u64, u64)| HostCert {
            ca: ca_blob(),
            key: ed25519_blob(),
            principals: principals.iter().map(|p| (*p).to_owned()).collect(),
            valid,
            key_id: "host-2026".into(),
            serial: 9,
        };
        let verdict = |fx: &[Effect]| match sent(fx)[..] {
            [Message::HostKeyVerdict { accept, .. }] => *accept,
            _ => panic!("no verdict"),
        };
        let fx = s.on_host_cert(&cert(&["HOST"], (100, 200)), 150);
        assert!(verdict(&fx), "{}", shown(&fx));
        assert!(shown(&fx).contains("\"host-2026\" (serial 9)"));
        for (c, now, why) in [
            (
                cert(&["other"], (100, 200)),
                150,
                "not issued for host (it names other)",
            ),
            (cert(&[], (100, 200)), 150, "names no hosts"),
            (cert(&["host"], (100, 200)), 99, "not valid yet"),
            (cert(&["host"], (100, 200)), 200, "expired"),
        ] {
            let fx = s.on_host_cert(&c, now);
            assert!(!verdict(&fx));
            assert!(shown(&fx).contains(why), "{}", shown(&fx));
        }
        // Not this host's CA, or revoked.
        known(&format!("@cert-authority *.lab {CA}\n"));
        let fx = s.on_host_cert(&cert(&["host"], (100, 200)), 150);
        assert!(!verdict(&fx));
        assert!(
            shown(&fx).contains("no @cert-authority line"),
            "{}",
            shown(&fx)
        );
        known(&format!("@cert-authority host {CA}\n@revoked * {CA}\n"));
        let fx = s.on_host_cert(&cert(&["host"], (100, 200)), 150);
        assert!(!verdict(&fx));
        assert!(shown(&fx).contains("CA key SHA256:"), "{}", shown(&fx));
        // A CA line is no plain host key: known_hosts stays as it was.
        assert_eq!(
            KnownHosts::load(&e.known_hosts())
                .unwrap()
                .check("host", 22, &ca_blob()),
            Status::Revoked
        );
    }

    #[test]
    fn legacy_algorithms_are_asked_for_and_flagged() {
        let dir = temp("legacy");
        let e = env(&dir);
        let mut s = SshSession::new(1, Target::resolve("prod", &e).unwrap(), e.known_hosts());
        let fx = s.start(80, 24);
        assert!(matches!(
            sent(&fx)[..],
            [Message::Connect { legacy: false, .. }]
        ));
        s.legacy = true;
        let fx = s.start(80, 24);
        assert!(matches!(
            sent(&fx)[..],
            [Message::Connect { legacy: true, .. }]
        ));

        let connected = |kex: &str, cipher: &str| Message::Connected {
            channel: 1,
            kex: kex.into(),
            cipher: cipher.into(),
            host_key: "ssh-ed25519".into(),
        };
        // Offered but not needed: no badge.
        let fx = s.on_worker(connected("curve25519-sha256", "aes256-gcm@openssh.com"));
        assert!(!s.legacy_in_use());
        assert!(!shown(&fx).contains("legacy"));
        let fx = s.on_worker(connected("ecdh-sha2-nistp256", "aes256-ctr"));
        assert!(s.legacy_in_use());
        assert!(
            shown(&fx).contains("Using legacy algorithms (ecdh-sha2-nistp256, aes256-ctr)"),
            "{}",
            shown(&fx)
        );
    }

    #[test]
    fn second_tab_shares_a_logged_in_connection() {
        let dir = temp("share");
        let e = env(&dir);
        let mut first = SshSession::new(1, Target::resolve("prod", &e).unwrap(), e.known_hosts());
        first.start(80, 24);
        // Same host, port and user, under another spelling.
        let same = Target::resolve("admin@PROD.example.org:2200", &e).unwrap();
        assert!(!first.can_share(&same), "not logged in yet");
        first.on_worker(Message::Connected {
            channel: 1,
            kex: "k".into(),
            cipher: "c".into(),
            host_key: "h".into(),
        });
        assert!(first.can_share(&same));
        assert!(!first.can_share(&Target::resolve("root@prod.example.org:2200", &e).unwrap()));
        assert!(!first.can_share(&Target::resolve("admin@prod.example.org", &e).unwrap()));
        let mut aliased = same.clone();
        aliased.host_key_alias = Some("production".into());
        assert!(!first.can_share(&aliased), "another HostKeyAlias");
        // A forward the connection does not run would never start on a
        // shared one (a reconnect of a `-L` tab, say).
        let mut forwarding = same.clone();
        Extras {
            no_shell: false,
            forwards: vec![
                ferossh_config::forward::parse_config(
                    ferossh_config::forward::ForwardKind::Local,
                    &["8080:web:80".to_owned()],
                )
                .unwrap(),
            ],
        }
        .apply(&mut forwarding);
        assert!(!first.can_share(&forwarding), "a forward of its own");

        let mut second = SshSession::new(2, same, e.known_hosts());
        let fx = second.start_on(first.connection, 100, 30);
        assert_eq!(
            sent(&fx),
            vec![&Message::OpenChannel {
                channel: 2,
                connection: 1,
                cols: 100,
                rows: 30,
                x11: None,
                options: ShellOptions::default(),
            }]
        );
        assert_eq!(second.connection, 1);
        assert!(shown(&fx).contains("new shell"));
    }

    #[test]
    fn a_refused_shared_shell_logs_in_alone() {
        let dir = temp("alone");
        let e = env(&dir);
        let mut first = SshSession::new(1, Target::resolve("prod", &e).unwrap(), e.known_hosts());
        first.start(80, 24);
        first.on_worker(Message::Connected {
            channel: 1,
            kex: "k".into(),
            cipher: "c".into(),
            host_key: "h".into(),
        });
        let target = first.target.clone();
        let mut second = SshSession::new(2, target.clone(), e.known_hosts());
        second.start_on(1, 80, 24);
        // tinysshd takes one session per connection.
        let fx = second.on_worker(Message::Disconnected {
            channel: 2,
            reason: "The server refused another session on this connection.".into(),
        });
        assert!(matches!(fx[..], [Effect::Show(_), Effect::LoginAlone]));
        assert!(shown(&fx).contains("new connection"));
        assert!(second.solo);
        // The connection takes no more shells.
        first.solo = true;
        assert!(!first.can_share(&target));

        // A shell that opened and later ended is not retried that way.
        let mut third = SshSession::new(3, target, e.known_hosts());
        third.start_on(1, 80, 24);
        third.on_worker(Message::Connected {
            channel: 3,
            kex: "k".into(),
            cipher: "c".into(),
            host_key: "h".into(),
        });
        let fx = third.on_worker(Message::Disconnected {
            channel: 3,
            reason: "The shell closed; the connection stays open for the other tabs.".into(),
        });
        assert!(!fx.iter().any(|f| matches!(f, Effect::LoginAlone)));
        // Nor is a login of its own.
        let fx = first.on_worker(Message::Disconnected {
            channel: 1,
            reason: "Connection closed.".into(),
        });
        assert!(!fx.iter().any(|f| matches!(f, Effect::LoginAlone)));
    }

    #[test]
    fn new_host_key_needs_yes_and_is_saved() {
        let dir = temp("newkey");
        let e = env(&dir);
        let target = Target::resolve("host", &e).unwrap();
        let mut s = SshSession::new(1, target, e.known_hosts());
        let fx = s.start(80, 24);
        assert!(matches!(sent(&fx)[..], [Message::Connect { .. }]));

        let fx = s.on_worker(Message::HostKey {
            channel: 1,
            key: ed25519_blob(),
        });
        assert!(sent(&fx).is_empty());
        assert!(shown(&fx).contains("SHA256:vWYvpuNm8Qqc7Z0RA0GFQtnBKGWwNkzadS6MX5uwbZ4"));
        assert!(s.prompt_active());
        assert_eq!(s.prompt_asks(), Some("an unknown host key"));
        s.prompt_input(b"y");
        s.prompt_input(b"e");
        s.prompt_input(b"s");
        let fx = s.prompt_input(b"\r");
        assert_eq!(
            sent(&fx),
            vec![&Message::HostKeyVerdict {
                channel: 1,
                accept: true
            }]
        );
        let kh = KnownHosts::load(&e.known_hosts()).unwrap();
        assert_eq!(kh.check("host", 22, &ed25519_blob()), Status::Trusted);

        // The next connection trusts it without asking.
        let mut s2 = SshSession::new(2, Target::resolve("host", &e).unwrap(), e.known_hosts());
        s2.start(80, 24);
        let fx = s2.on_worker(Message::HostKey {
            channel: 2,
            key: ed25519_blob(),
        });
        assert_eq!(
            sent(&fx),
            vec![&Message::HostKeyVerdict {
                channel: 2,
                accept: true
            }]
        );
    }

    /// A session for `host.example` with these extra config lines, its
    /// DNS lookups going to a server that is never asked.
    fn dns_session(dir: &std::path::Path, lines: &str) -> SshSession {
        let mut e = env(dir);
        e.config = format!("Host host.example\n{lines}");
        let mut s = SshSession::new(
            1,
            Target::resolve("host.example", &e).unwrap(),
            e.known_hosts(),
        );
        s.dns_servers = Some(vec!["192.0.2.53:53".parse().unwrap()]);
        s
    }

    fn sshfp_of(key: &[u8], authenticated: bool) -> Message {
        Message::Sshfp {
            channel: 1,
            records: vec![SshfpRecord {
                algorithm: 4,
                fp_type: 2,
                digest: russh::keys::PublicKey::from_bytes(key)
                    .unwrap()
                    .fingerprint(russh::keys::HashAlg::Sha256)
                    .as_bytes()
                    .to_vec(),
            }],
            authenticated,
            server: "192.0.2.53:53".into(),
            error: String::new(),
        }
    }

    fn verdict_of(fx: &[Effect]) -> Option<bool> {
        sent(fx).iter().find_map(|m| match m {
            Message::HostKeyVerdict { accept, .. } => Some(*accept),
            _ => None,
        })
    }

    #[test]
    fn update_host_keys_learns_proven_keys_and_drops_old_ones() {
        let dir = temp("hostkeys");
        let e = env(&dir);
        let old = other_ed25519_blob();
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        connected(&mut s);
        // An old key of the host's, gone from the server since.
        let kh = e.known_hosts();
        let text = std::fs::read_to_string(&kh).unwrap();
        let old_line = known_hosts::hashed_line("host", 22, &old).unwrap();
        std::fs::write(&kh, format!("{text}{old_line}\n")).unwrap();
        let fx = s.on_worker(Message::HostKeysAnnounced {
            channel: 1,
            keys: vec![ed25519_blob(), ecdsa_blob()],
        });
        assert_eq!(
            sent(&fx),
            vec![&Message::HostKeysProve {
                channel: 1,
                keys: vec![ecdsa_blob()],
            }]
        );
        // Nothing changes before the proof.
        let kh_text = std::fs::read_to_string(&kh).unwrap();
        assert!(!matches!(
            KnownHosts::parse(&kh_text).check("host", 22, &ecdsa_blob()),
            Status::Trusted
        ));
        let fx = s.on_worker(Message::HostKeysProven {
            channel: 1,
            keys: vec![ecdsa_blob()],
            error: String::new(),
        });
        let said = shown(&fx);
        assert!(said.contains("learned ECDSA SHA256:"), "{said}");
        assert!(said.contains("removed ED25519 SHA256:"), "{said}");
        let after = KnownHosts::parse(&std::fs::read_to_string(&kh).unwrap());
        assert_eq!(after.check("host", 22, &ecdsa_blob()), Status::Trusted);
        assert_eq!(after.check("host", 22, &ed25519_blob()), Status::Trusted);
        assert!(!matches!(after.check("host", 22, &old), Status::Trusted));
        // A second list, or a proof nobody asked for, closes the
        // connection: an honest worker sends neither.
        let fx = s.on_worker(Message::HostKeysProven {
            channel: 1,
            keys: vec![ecdsa_blob()],
            error: String::new(),
        });
        assert!(fx.iter().any(|e| matches!(e, Effect::Ended)));
    }

    #[test]
    fn update_host_keys_needs_proof_and_a_known_hosts_pin() {
        let dir = temp("hostkeys-refused");
        let e = env(&dir);
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        connected(&mut s);
        s.on_worker(Message::HostKeysAnnounced {
            channel: 1,
            keys: vec![ed25519_blob(), ecdsa_blob()],
        });
        let fx = s.on_worker(Message::HostKeysProven {
            channel: 1,
            keys: vec![ecdsa_blob()],
            error: "the server refused to prove it holds them".into(),
        });
        assert!(shown(&fx).contains("did not prove"));
        let kh = KnownHosts::load(&e.known_hosts()).unwrap();
        assert!(!matches!(
            kh.check("host", 22, &ecdsa_blob()),
            Status::Trusted
        ));

        // UpdateHostKeys no: nothing is asked.
        let mut e = env(&temp("hostkeys-off"));
        e.config.push_str("Host *\n  UpdateHostKeys no\n");
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        connected(&mut s);
        let fx = s.on_worker(Message::HostKeysAnnounced {
            channel: 1,
            keys: vec![ed25519_blob(), ecdsa_blob()],
        });
        assert!(fx.is_empty());

        // Trusted for this connection only (UserKnownHostsFile none):
        // there is no file to update.
        let mut e = env(&temp("hostkeys-none"));
        e.config.push_str("Host *\n  UserKnownHostsFile none\n");
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        connected(&mut s);
        let fx = s.on_worker(Message::HostKeysAnnounced {
            channel: 1,
            keys: vec![ed25519_blob(), ecdsa_blob()],
        });
        assert!(fx.is_empty());

        // UpdateHostKeys ask: says what is new, changes nothing.
        let mut e = env(&temp("hostkeys-ask"));
        e.config.push_str("Host *\n  UpdateHostKeys ask\n");
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        connected(&mut s);
        let fx = s.on_worker(Message::HostKeysAnnounced {
            channel: 1,
            keys: vec![ed25519_blob(), ecdsa_blob()],
        });
        assert!(sent(&fx).is_empty());
        assert!(shown(&fx).contains("UpdateHostKeys is ask"));
    }

    #[test]
    fn update_host_keys_waits_for_the_login_and_a_still_file() {
        // A list that comes while the shell opens waits for Connected.
        let dir = temp("hostkeys-wait");
        let e = env(&dir);
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        trusted(&mut s);
        let fx = s.on_worker(Message::HostKeysAnnounced {
            channel: 1,
            keys: vec![ed25519_blob(), ecdsa_blob()],
        });
        assert!(fx.is_empty());
        let fx = s.on_worker(Message::Connected {
            channel: 1,
            kex: "mlkem768x25519-sha256".into(),
            cipher: "aes256-gcm@openssh.com".into(),
            host_key: "ssh-ed25519".into(),
        });
        assert!(sent(&fx).iter().any(|m| matches!(
            m,
            Message::HostKeysProve { keys, .. } if *keys == vec![ecdsa_blob()]
        )));
        // known_hosts changed while the server proved: left alone.
        let kh = e.known_hosts();
        let edited = format!("{}# edited\n", std::fs::read_to_string(&kh).unwrap());
        std::fs::write(&kh, &edited).unwrap();
        let fx = s.on_worker(Message::HostKeysProven {
            channel: 1,
            keys: vec![ecdsa_blob()],
            error: String::new(),
        });
        assert!(shown(&fx).contains("changed while"));
        assert_eq!(std::fs::read_to_string(&kh).unwrap(), edited);

        // A proof that comes after the tab closed changes nothing.
        let dir = temp("hostkeys-closed");
        let e = env(&dir);
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        connected(&mut s);
        s.on_worker(Message::HostKeysAnnounced {
            channel: 1,
            keys: vec![ed25519_blob(), ecdsa_blob()],
        });
        s.close();
        let fx = s.on_worker(Message::HostKeysProven {
            channel: 1,
            keys: vec![ecdsa_blob()],
            error: String::new(),
        });
        assert!(fx.is_empty());
        let kh = KnownHosts::load(&e.known_hosts()).unwrap();
        assert!(!matches!(
            kh.check("host", 22, &ecdsa_blob()),
            Status::Trusted
        ));

        // A key revoked in another known_hosts file is never added.
        let dir = temp("hostkeys-revoked");
        let mut e = env(&dir);
        let other = dir.join("revoked_hosts");
        let ecdsa = russh::keys::PublicKey::from_bytes(&ecdsa_blob())
            .unwrap()
            .to_openssh()
            .unwrap();
        std::fs::write(&other, format!("@revoked * {ecdsa}\n")).unwrap();
        e.config.push_str(&format!(
            "Host *\n  UserKnownHostsFile {} {}\n",
            e.known_hosts().display(),
            other.display()
        ));
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        connected(&mut s);
        let fx = s.on_worker(Message::HostKeysAnnounced {
            channel: 1,
            keys: vec![ed25519_blob(), ecdsa_blob()],
        });
        assert!(sent(&fx).is_empty());
    }

    #[test]
    fn host_keys_before_the_host_key_close_the_connection() {
        let dir = temp("hostkeys-early");
        let e = env(&dir);
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        s.start(80, 24);
        let fx = s.on_worker(Message::HostKeysAnnounced {
            channel: 1,
            keys: vec![ecdsa_blob()],
        });
        assert!(shown(&fx).contains("list of host keys outside a login"));
    }

    #[test]
    fn verify_host_key_dns_asks_dns_only_when_on() {
        let dir = temp("dns-on");
        let mut s = dns_session(&dir, "  VerifyHostKeyDNS ask\n");
        let fx = s.start(80, 24);
        assert!(matches!(
            sent(&fx)[..],
            [Message::Connect { sshfp: Some(servers), .. }] if servers.len() == 1
        ));
        let mut s = dns_session(&dir, "");
        let fx = s.start(80, 24);
        assert!(matches!(
            sent(&fx)[..],
            [Message::Connect { sshfp: None, .. }]
        ));
        // An IP address is never looked up.
        let mut e = env(&dir);
        e.config = "Host *\n  VerifyHostKeyDNS yes\n".into();
        let mut s = SshSession::new(1, Target::resolve("10.0.0.1", &e).unwrap(), e.known_hosts());
        let fx = s.start(80, 24);
        assert!(matches!(
            sent(&fx)[..],
            [Message::Connect { sshfp: None, .. }]
        ));
        // Records it did not ask for end the connection.
        let fx = s.on_worker(sshfp_of(&ed25519_blob(), true));
        assert!(shown(&fx).contains("did not ask for"), "{}", shown(&fx));
    }

    #[test]
    fn a_validated_sshfp_match_trusts_a_new_key_with_yes() {
        let dir = temp("dns-yes");
        let mut s = dns_session(&dir, "  VerifyHostKeyDNS yes\n");
        s.start(80, 24);
        assert!(s.on_worker(sshfp_of(&ed25519_blob(), true)).is_empty());
        let fx = s.on_worker(Message::HostKey {
            channel: 1,
            key: ed25519_blob(),
        });
        assert_eq!(verdict_of(&fx), Some(true), "{}", shown(&fx));
        assert!(shown(&fx).contains("DNSSEC-validated"));
        // Not saved: DNS is asked again next time.
        assert!(!s.known_hosts.exists());
        // A second answer is out of turn.
        let fx = s.on_worker(sshfp_of(&ed25519_blob(), true));
        assert!(shown(&fx).contains("out of turn") || shown(&fx).contains("outside a login"));
    }

    #[test]
    fn unvalidated_or_ask_mode_matches_still_ask() {
        let dir = temp("dns-ask");
        for (lines, secure) in [
            ("  VerifyHostKeyDNS yes\n", false),
            ("  VerifyHostKeyDNS ask\n", true),
        ] {
            let mut s = dns_session(&dir, lines);
            s.start(80, 24);
            s.on_worker(sshfp_of(&ed25519_blob(), secure));
            let fx = s.on_worker(Message::HostKey {
                channel: 1,
                key: ed25519_blob(),
            });
            assert_eq!(verdict_of(&fx), None, "{lines}");
            assert!(s.prompt_active());
            assert!(shown(&fx).contains("matches"), "{}", shown(&fx));
        }
    }

    #[test]
    fn an_sshfp_mismatch_warns_and_never_accepts_on_its_own() {
        let dir = temp("dns-mismatch");
        let other = russh::keys::PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBDDF3Y2l7oW7uX0x6RPEiQ+8+wE5i8jYXIp1zLn6W1x",
        )
        .unwrap()
        .to_bytes()
        .unwrap();
        // accept-new asks instead when DNS names another key.
        let mut s = dns_session(
            &dir,
            "  VerifyHostKeyDNS yes\n  StrictHostKeyChecking accept-new\n",
        );
        s.start(80, 24);
        s.on_worker(sshfp_of(&other, true));
        let fx = s.on_worker(Message::HostKey {
            channel: 1,
            key: ed25519_blob(),
        });
        assert_eq!(verdict_of(&fx), None);
        assert!(s.prompt_active());
        assert!(shown(&fx).contains("do not match"), "{}", shown(&fx));
        // A key known_hosts trusts still connects, with the warning.
        known_hosts::add(&s.known_hosts, "host.example", 22, &ed25519_blob()).unwrap();
        let mut s = dns_session(&dir, "  VerifyHostKeyDNS yes\n");
        s.start(80, 24);
        s.on_worker(sshfp_of(&other, true));
        let fx = s.on_worker(Message::HostKey {
            channel: 1,
            key: ed25519_blob(),
        });
        assert_eq!(verdict_of(&fx), Some(true));
        assert!(shown(&fx).contains("do not match"));
    }

    #[test]
    fn a_failed_lookup_is_said_and_asks_as_usual() {
        let dir = temp("dns-fail");
        let mut s = dns_session(
            &dir,
            "  VerifyHostKeyDNS yes\n  StrictHostKeyChecking yes\n",
        );
        s.start(80, 24);
        s.on_worker(Message::Sshfp {
            channel: 1,
            records: Vec::new(),
            authenticated: false,
            server: String::new(),
            error: "192.0.2.53:53: no answer".into(),
        });
        let fx = s.on_worker(Message::HostKey {
            channel: 1,
            key: ed25519_blob(),
        });
        assert_eq!(verdict_of(&fx), Some(false));
        assert!(shown(&fx).contains("Could not look up"), "{}", shown(&fx));
    }

    #[test]
    fn unreadable_known_hosts_refuses_instead_of_asking() {
        let dir = temp("unreadable");
        let mut e = env(&dir);
        // A folder where known_hosts should be: it cannot be read.
        e.config = format!(
            "Host host\n  StrictHostKeyChecking accept-new\n  UserKnownHostsFile \"{}\"\n",
            dir.display()
        );
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        s.start(80, 24);
        let fx = s.on_worker(Message::HostKey {
            channel: 1,
            key: ed25519_blob(),
        });
        assert_eq!(
            sent(&fx),
            vec![&Message::HostKeyVerdict {
                channel: 1,
                accept: false
            }]
        );
        assert!(
            shown(&fx).contains("could not read the known_hosts file"),
            "{}",
            shown(&fx)
        );
        assert!(s.prompt.is_none());
    }

    #[test]
    fn a_known_hosts_file_on_a_network_share_is_never_opened() {
        let dir = temp("unc");
        for share in [
            r"\\203.0.113.5\x\known_hosts",
            "//203.0.113.5/x/known_hosts",
        ] {
            let mut e = env(&dir);
            e.config = format!(
                "Host host\n  StrictHostKeyChecking accept-new\n  UserKnownHostsFile \"{}\" \"{}\"\n",
                e.known_hosts().display(),
                share
            );
            let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
            s.start(80, 24);
            let fx = s.on_worker(Message::HostKey {
                channel: 1,
                key: ed25519_blob(),
            });
            assert_eq!(
                sent(&fx),
                vec![&Message::HostKeyVerdict {
                    channel: 1,
                    accept: false
                }]
            );
            assert!(shown(&fx).contains("network share"), "{}", shown(&fx));
        }
    }

    #[test]
    fn known_hosts_written_as_utf16_still_pins() {
        let dir = temp("utf16");
        let e = env(&dir);
        let mut other = vec![0, 0, 0, 11];
        other.extend_from_slice(b"ssh-ed25519");
        other.extend_from_slice(&[0, 0, 0, 32]);
        other.extend_from_slice(&[7; 32]);
        known_hosts::add(&e.known_hosts(), "host", 22, &other).unwrap();
        // What PowerShell 5.1 leaves: the same text as UTF-16LE.
        let text = std::fs::read_to_string(e.known_hosts()).unwrap();
        let mut bytes = vec![0xFF, 0xFE];
        for u in text.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        std::fs::write(e.known_hosts(), bytes).unwrap();
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        s.start(80, 24);
        let fx = s.on_worker(Message::HostKey {
            channel: 1,
            key: ed25519_blob(),
        });
        assert!(shown(&fx).contains("HOST KEY CHANGED"), "{}", shown(&fx));
    }

    #[test]
    fn anything_but_yes_rejects() {
        let dir = temp("no");
        let e = env(&dir);
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        s.start(80, 24);
        s.on_worker(Message::HostKey {
            channel: 1,
            key: ed25519_blob(),
        });
        s.prompt_input(b"y");
        let fx = s.prompt_input(b"\r");
        assert_eq!(
            sent(&fx),
            vec![&Message::HostKeyVerdict {
                channel: 1,
                accept: false
            }]
        );
        assert!(!e.known_hosts().exists());
    }

    #[test]
    fn changed_key_blocks_and_can_be_replaced() {
        let dir = temp("changed");
        let e = env(&dir);
        let mut other = vec![0, 0, 0, 11];
        other.extend_from_slice(b"ssh-ed25519");
        other.extend_from_slice(&[0, 0, 0, 32]);
        other.extend_from_slice(&[7; 32]);
        known_hosts::add(&e.known_hosts(), "host", 22, &other).unwrap();

        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        s.start(80, 24);
        let fx = s.on_worker(Message::HostKey {
            channel: 1,
            key: ed25519_blob(),
        });
        assert!(shown(&fx).contains("HOST KEY CHANGED"));
        assert!(!shown(&fx).to_lowercase().contains("type yes"));
        assert_eq!(
            sent(&fx),
            vec![&Message::HostKeyVerdict {
                channel: 1,
                accept: false
            }]
        );
        assert_eq!(s.state(), State::Blocked);
        assert!(!s.prompt_active());

        s.replace_host_key().unwrap();
        let kh = KnownHosts::load(&e.known_hosts()).unwrap();
        assert_eq!(kh.check("host", 22, &ed25519_blob()), Status::Trusted);
        assert!(matches!(
            kh.check("host", 22, &other),
            Status::Changed { .. }
        ));
    }

    #[test]
    fn other_key_type_blocks_like_a_changed_key() {
        let dir = temp("keytype");
        let mut e = env(&dir);
        // Even accept-new does not take a key of another type.
        e.config = "Host host\n  StrictHostKeyChecking accept-new\n".into();
        let mut rsa = vec![0, 0, 0, 7];
        rsa.extend_from_slice(b"ssh-rsa");
        rsa.extend_from_slice(&[0, 0, 0, 3, 1, 0, 1, 0, 0, 0, 1, 9]);
        known_hosts::add(&e.known_hosts(), "host", 22, &rsa).unwrap();

        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        s.start(80, 24);
        let fx = s.on_worker(Message::HostKey {
            channel: 1,
            key: ed25519_blob(),
        });
        assert_eq!(
            sent(&fx),
            vec![&Message::HostKeyVerdict {
                channel: 1,
                accept: false
            }]
        );
        assert!(shown(&fx).contains("HOST KEY CHANGED"), "{}", shown(&fx));
        assert!(shown(&fx).contains("only a ssh-rsa key"), "{}", shown(&fx));
        assert_eq!(s.state(), State::Blocked);
        assert!(!s.prompt_active());

        // Replacing it drops the old type's line too.
        s.replace_host_key().unwrap();
        let kh = KnownHosts::load(&e.known_hosts()).unwrap();
        assert_eq!(kh.check("host", 22, &ed25519_blob()), Status::Trusted);
        assert_eq!(kh.key_types("host", 22), vec!["ssh-ed25519".to_owned()]);
    }

    #[test]
    fn replacing_a_key_forgets_it_in_every_known_hosts_file() {
        let dir = temp("keytype-files");
        let mut e = env(&dir);
        let (first, second) = (dir.join("first"), dir.join("second"));
        e.config = format!(
            "Host host\n  UserKnownHostsFile \"{}\" \"{}\"\n",
            first.display(),
            second.display()
        );
        let mut rsa = vec![0, 0, 0, 7];
        rsa.extend_from_slice(b"ssh-rsa");
        rsa.extend_from_slice(&[0, 0, 0, 3, 1, 0, 1, 0, 0, 0, 1, 9]);
        // The old key is pinned in the second file only.
        known_hosts::add(&second, "host", 22, &rsa).unwrap();
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        s.start(80, 24);
        s.on_worker(Message::HostKey {
            channel: 1,
            key: ed25519_blob(),
        });
        assert_eq!(s.state(), State::Blocked);
        s.replace_host_key().unwrap();
        let both = |path: &std::path::Path| std::fs::read_to_string(path).unwrap_or_default();
        let kh = KnownHosts::parse(&format!("{}\n{}", both(&first), both(&second)));
        assert_eq!(kh.check("host", 22, &ed25519_blob()), Status::Trusted);
        assert!(!matches!(kh.check("host", 22, &rsa), Status::Trusted));
        assert_eq!(kh.key_types("host", 22), vec!["ssh-ed25519".to_owned()]);
    }

    #[test]
    fn a_failed_replacement_keeps_a_pin_and_the_offered_key() {
        let dir = temp("keytype-fail");
        let mut e = env(&dir);
        let (first, second) = (dir.join("first"), dir.join("second"));
        e.config = format!(
            "Host host\n  UserKnownHostsFile \"{}\" \"{}\"\n",
            first.display(),
            second.display()
        );
        let mut rsa = vec![0, 0, 0, 7];
        rsa.extend_from_slice(b"ssh-rsa");
        rsa.extend_from_slice(&[0, 0, 0, 3, 1, 0, 1, 0, 0, 0, 1, 9]);
        // The old key is pinned in the second file only.
        known_hosts::add(&second, "host", 22, &rsa).unwrap();
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        s.start(80, 24);
        s.on_worker(Message::HostKey {
            channel: 1,
            key: ed25519_blob(),
        });
        assert_eq!(s.state(), State::Blocked);
        // The second file cannot be rewritten now: it is a folder.
        std::fs::remove_file(&second).unwrap();
        std::fs::create_dir(&second).unwrap();
        assert!(s.replace_host_key().is_err());
        // Still blocked with the offered key, so the caller does not
        // reconnect and the user can try again.
        assert_eq!(s.state(), State::Blocked);
        assert_eq!(s.changed_key(), Some(&ed25519_blob()[..]));
        // And the host still has a pin: the new key went in first.
        let kh = KnownHosts::parse(&std::fs::read_to_string(&first).unwrap());
        assert_eq!(kh.check("host", 22, &ed25519_blob()), Status::Trusted);
        // Once the file can be written again, the retry finishes the job.
        std::fs::remove_dir(&second).unwrap();
        known_hosts::add(&second, "host", 22, &rsa).unwrap();
        s.replace_host_key().unwrap();
        assert_eq!(s.changed_key(), None);
        let kh = KnownHosts::parse(&std::fs::read_to_string(&second).unwrap());
        assert!(!matches!(kh.check("host", 22, &rsa), Status::Trusted));
    }

    #[test]
    fn replacing_a_key_keeps_it_when_a_file_is_listed_twice() {
        let dir = temp("keytype-alias");
        let mut e = env(&dir);
        let first = dir.join("first");
        let alias = dir.join(".").join("first");
        e.config = format!(
            "Host host\n  UserKnownHostsFile \"{}\" \"{}\"\n",
            first.display(),
            alias.display()
        );
        let mut rsa = vec![0, 0, 0, 7];
        rsa.extend_from_slice(b"ssh-rsa");
        rsa.extend_from_slice(&[0, 0, 0, 3, 1, 0, 1, 0, 0, 0, 1, 9]);
        known_hosts::add(&first, "host", 22, &rsa).unwrap();
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        s.start(80, 24);
        s.on_worker(Message::HostKey {
            channel: 1,
            key: ed25519_blob(),
        });
        assert_eq!(s.state(), State::Blocked);
        s.replace_host_key().unwrap();
        let kh = KnownHosts::parse(&std::fs::read_to_string(&first).unwrap());
        assert_eq!(kh.check("host", 22, &ed25519_blob()), Status::Trusted);
        assert!(!matches!(kh.check("host", 22, &rsa), Status::Trusted));
    }

    /// A session to "inner" through "bastion", then "edge" (as
    /// `ProxyJump bastion,edge`), with channel ids 2 to 5 for the hops.
    fn chain(e: &Env) -> SshSession {
        let mut next = 1;
        SshSession::new(
            1,
            Target::resolve_route("inner", e).unwrap(),
            e.known_hosts(),
        )
        .with_route(&mut || {
            next += 1;
            next
        })
    }

    fn jump_env(dir: &std::path::Path) -> Env {
        Env {
            config: "Host inner\n  HostName 10.0.0.5\n  ProxyJump bastion,edge\n\
                     Host bastion\n  HostName bastion.example.org\n  User jump\n  Port 2222\n\
                     Host edge\n  ProxyJump nested\n"
                .into(),
            ..env(dir)
        }
    }

    /// Lets hop login `channel` in: host key trusted, logged in.
    fn hop_in(s: &mut SshSession, channel: ChannelId) -> Vec<Effect> {
        s.on_worker(Message::HostKey {
            channel,
            key: ed25519_blob(),
        });
        s.prompt_input(b"yes");
        let fx = s.prompt_input(b"\r");
        assert!(sent(&fx).contains(&&Message::HostKeyVerdict {
            channel,
            accept: true
        }));
        s.on_worker(Message::Connected {
            channel,
            kex: "k".into(),
            cipher: "c".into(),
            host_key: "ssh-ed25519".into(),
        })
    }

    #[test]
    fn resolves_jump_hosts_in_order_without_their_later_ones_own() {
        let dir = temp("route");
        let e = jump_env(&dir);
        let t = Target::resolve_route("inner", &e).unwrap();
        let hops: Vec<String> = t.jumps.iter().map(Target::label).collect();
        // Only the first jump host's own ProxyJump applies, as in OpenSSH.
        assert_eq!(hops, ["jump@bastion:2222", "me@edge"]);
        assert!(t.jumps.iter().all(|j| j.jumps.is_empty()));
        assert_eq!(t.jumps[0].hostname, "bastion.example.org");

        let e = Env {
            config: "Host a\n  ProxyJump b\nHost b\n  ProxyJump a\n".into(),
            ..env(&dir)
        };
        let err = Target::resolve_route("a", &e).unwrap_err();
        assert!(err.contains("loop"), "{err}");
        let e = Env {
            config: "Host a\n  ProxyCommand corkscrew proxy 3128 %h %p\n\
                     Host b\n  ProxyCommand nc -X connect -x proxy:3128 %h %p\n"
                .into(),
            ..env(&dir)
        };
        let t = Target::resolve_route("a", &e).unwrap();
        let c = t.proxy_command.unwrap();
        assert_eq!(c.program, "corkscrew");
        assert_eq!(c.args, ["proxy", "3128", "a", "22"]);
        assert_eq!(c.line, "corkscrew proxy 3128 %h %p");
        // A proxy tool's usual command runs built in: no program.
        let t = Target::resolve_route("b", &e).unwrap();
        assert!(t.proxy_command.is_none());
        assert_eq!(t.proxy_server.unwrap().to_string(), "http://proxy:3128");
    }

    #[test]
    fn jump_hosts_log_in_one_after_another_each_in_its_own_worker() {
        let dir = temp("chain");
        let e = jump_env(&dir);
        let mut s = chain(&e);
        assert_eq!(s.hop_connections(), [2, 4]);
        let fx = s.start(100, 30);
        // The first jump host first: no shell, no tunnel, its own worker.
        let [
            Message::Connect {
                channel: 2,
                host,
                tunnel: None,
                shell: false,
                ..
            },
        ] = &sent(&fx)[..]
        else {
            panic!("not what the login does next");
        };
        assert_eq!(host, "bastion.example.org");
        assert_eq!(s.worker_for(Some(2)), Some(2));
        assert_eq!(s.worker_for(Some(1)), Some(1));
        assert_eq!(s.worker_for(Some(99)), None);
        assert!(s.owns(3) && !s.owns(6));

        // Bastion in: its worker opens a stream to edge, which logs in
        // over it in a worker of its own.
        let fx = hop_in(&mut s, 2);
        assert!(shown(&fx).contains("Logged in to jump host jump@bastion:2222"));
        assert!(fx.iter().any(|f| matches!(
            f,
            Effect::Tunnel {
                from: 2,
                to: 4,
                channel: 3
            }
        )));
        let msgs = sent(&fx);
        assert!(
            matches!(
                msgs[..],
                [
                    Message::ForwardOpen {
                        channel: 3,
                        connection: 2,
                        target: Some(ferossh_ipc::ForwardTarget::Tcp(h, 22)),
                        keep: true,
                        ..
                    },
                    Message::Connect {
                        channel: 4,
                        tunnel: Some(3),
                        shell: false,
                        ..
                    }
                ] if h == "edge"
            ),
            "{msgs:?}"
        );
        assert_eq!(s.worker_for(Some(3)), Some(2));

        // Edge in: the target logs in over edge's stream, with a shell
        // of the pane's size.
        let fx = hop_in(&mut s, 4);
        let msgs = sent(&fx);
        assert!(
            matches!(
                msgs[..],
                [
                    Message::ForwardOpen { channel: 5, connection: 4, target: Some(ferossh_ipc::ForwardTarget::Tcp(h, 22)), .. },
                    Message::Connect { channel: 1, tunnel: Some(5), shell: true, cols: 100, rows: 30, .. }
                ] if h == "10.0.0.5"
            ),
            "{msgs:?}"
        );
        assert_eq!(s.state(), State::Connecting);
        assert!(!fx.iter().any(|f| matches!(f, Effect::Connected)));

        // The target's own login, then the shell.
        hop_in(&mut s, 1);
        assert_eq!(s.state(), State::Connected);
        // Closing closes every login on the way.
        let closes: Vec<ChannelId> = sent(&s.close())
            .iter()
            .filter_map(|m| match m {
                Message::Close { channel } => Some(*channel),
                _ => None,
            })
            .collect();
        assert_eq!(closes, [2, 4, 1]);
    }

    #[test]
    fn a_failed_jump_host_ends_the_connection_and_says_why() {
        let dir = temp("chain-fail");
        let e = jump_env(&dir);
        let mut s = chain(&e);
        s.start(80, 24);
        hop_in(&mut s, 2);
        // Bastion cannot reach edge.
        let fx = s.on_worker(Message::Disconnected {
            channel: 3,
            reason: "edge:22: the server could not connect (ConnectFailed).".into(),
        });
        assert!(shown(&fx).contains("The jump host jump@bastion:2222 could not reach edge:22"));
        // Edge's login is ended by its own channel, not only by the relay.
        assert!(sent(&fx).contains(&&Message::Close { channel: 4 }));
        assert_eq!(s.state(), State::Connecting);
        // Edge's login then fails, and with it the connection.
        let fx = s.on_worker(Message::Disconnected {
            channel: 4,
            reason: "The server closed the connection without saying why.".into(),
        });
        assert!(shown(&fx).contains("Jump host me@edge:"));
        assert!(matches!(fx.last(), Some(Effect::Ended)));
        assert!(sent(&fx).contains(&&Message::Close { channel: 2 }));
        assert_eq!(s.state(), State::Ended);

        // The two workers may say it the other way round: the reason
        // still shows first.
        let dir = temp("chain-fail-order");
        let e = jump_env(&dir);
        let mut s = chain(&e);
        s.start(80, 24);
        hop_in(&mut s, 2);
        let fx = s.on_worker(Message::Disconnected {
            channel: 4,
            reason: String::new(),
        });
        assert!(fx.is_empty());
        assert_eq!(s.state(), State::Connecting);
        let fx = s.on_worker(Message::Disconnected {
            channel: 3,
            reason: "edge:22: the server could not connect (ConnectFailed).".into(),
        });
        let text = shown(&fx);
        let why = text.find("could not reach edge:22").unwrap();
        assert!(why < text.find("Jump host me@edge").unwrap(), "{text}");
        assert!(matches!(fx.last(), Some(Effect::Ended)));
        assert_eq!(s.state(), State::Ended);
    }

    #[test]
    fn a_changed_jump_host_key_blocks_and_can_be_replaced() {
        let dir = temp("chain-changed");
        let e = jump_env(&dir);
        let mut other = vec![0, 0, 0, 11];
        other.extend_from_slice(b"ssh-ed25519");
        other.extend_from_slice(&[0, 0, 0, 32]);
        other.extend_from_slice(&[7; 32]);
        known_hosts::add(&e.known_hosts(), "bastion.example.org", 2222, &other).unwrap();
        let mut s = chain(&e);
        s.start(80, 24);
        let fx = s.on_worker(Message::HostKey {
            channel: 2,
            key: ed25519_blob(),
        });
        assert!(shown(&fx).contains("HOST KEY CHANGED"));
        let fx = s.on_worker(Message::Disconnected {
            channel: 2,
            reason: "Host key not accepted.".into(),
        });
        assert!(matches!(fx.last(), Some(Effect::Ended)));
        assert_eq!(s.state(), State::Blocked);
        assert_eq!(s.blocked_host(), "bastion.example.org");
        assert_eq!(s.changed_key(), Some(&ed25519_blob()[..]));
        s.replace_host_key().unwrap();
        let kh = KnownHosts::load(&e.known_hosts()).unwrap();
        assert_eq!(
            kh.check("bastion.example.org", 2222, &ed25519_blob()),
            Status::Trusted
        );
    }

    #[test]
    fn the_target_may_not_speak_before_its_jump_hosts_are_in() {
        let dir = temp("chain-turns");
        let e = jump_env(&dir);
        let mut s = chain(&e);
        s.start(80, 24);
        let fx = s.on_worker(Message::HostKey {
            channel: 1,
            key: ed25519_blob(),
        });
        assert!(shown(&fx).contains("not how a login goes"));
        assert!(sent(&fx).contains(&&Message::Close { channel: 2 }));
        assert_eq!(s.state(), State::Ended);
    }

    #[test]
    fn a_route_reconnects_after_a_drop_and_while_a_jump_host_is_down() {
        let dir = temp("chain-reconnect");
        let e = jump_env(&dir);
        // Logged in through both jump hosts, then the route breaks.
        let mut s = chain(&e);
        s.auto_reconnect = true;
        s.start(80, 24);
        hop_in(&mut s, 2);
        hop_in(&mut s, 4);
        hop_in(&mut s, 1);
        assert_eq!(s.state(), State::Connected);
        s.on_worker(Message::Lost { channel: 1 });
        let fx = gone(&mut s, "The connection was lost.");
        assert!(reconnects(&fx));

        // The reconnect cannot reach the first jump host yet: try again,
        // once, without "Press Enter".
        let mut s = chain(&e);
        s.auto_reconnect = true;
        s.start(80, 24);
        s.set_retrying();
        let fx = s.on_worker(Message::Disconnected {
            channel: 2,
            reason: "Timed out connecting to bastion.example.org.".into(),
        });
        let n = fx.iter().filter(|f| matches!(f, Effect::Reconnect)).count();
        assert_eq!(n, 1);
        assert!(!shown(&fx).contains("Press Enter"));
        assert_eq!(s.state(), State::Ended);

        // A jump host that refuses the login stops it.
        let mut s = chain(&e);
        s.start(80, 24);
        s.set_retrying();
        s.on_worker(Message::HostKey {
            channel: 2,
            key: ed25519_blob(),
        });
        let fx = s.on_worker(Message::Disconnected {
            channel: 2,
            reason: "Permission denied.".into(),
        });
        assert!(!reconnects(&fx));
    }

    #[test]
    fn the_same_name_through_other_jump_hosts_is_another_connection() {
        let dir = temp("chain-share");
        let e = jump_env(&dir);
        let mut s = chain(&e);
        s.start(80, 24);
        hop_in(&mut s, 2);
        hop_in(&mut s, 4);
        hop_in(&mut s, 1);
        let same = Target::resolve_route("inner", &e).unwrap();
        assert!(s.can_share(&same));
        let direct = Target::resolve("10.0.0.5", &e).unwrap();
        assert!(!s.can_share(&direct));
    }

    #[test]
    fn a_proxy_command_carries_the_first_login() {
        let dir = temp("chain-command");
        let e = Env {
            config: "Host inner\n  ProxyJump bastion\nHost bastion\n  ProxyCommand nc %h %p\n"
                .into(),
            ..env(&dir)
        };
        let mut s = chain(&e);
        let fx = s.start(80, 24);
        let Some(Effect::ProxyCommand {
            connection: 2,
            tunnel,
            command,
        }) = fx.iter().find(|f| matches!(f, Effect::ProxyCommand { .. }))
        else {
            panic!("not what the login does next");
        };
        assert_eq!(command.args, ["bastion", "22"]);
        assert!(sent(&fx).iter().any(|m| matches!(m,
            Message::Connect { channel: 2, tunnel: Some(t), .. } if t == tunnel)));
    }

    fn proxy_sent(fx: &[Effect]) -> Option<ferossh_ipc::ProxyServer> {
        sent(fx).iter().find_map(|m| match m {
            Message::Connect { proxy, .. } => Some(proxy.clone()),
            _ => None,
        })?
    }

    #[test]
    fn a_jump_host_moved_elsewhere_is_another_route() {
        let dir = temp("route-key");
        let at = |bastion: &str| {
            let e = Env {
                config: format!(
                    "Host inner\n  ProxyJump bastion\nHost bastion\n  HostName {bastion}\n"
                ),
                ..env(&dir)
            };
            Target::resolve("inner", &e).unwrap()
        };
        let (a, b) = (at("10.0.0.1"), at("10.0.0.2"));
        assert_eq!(a.route(), b.route());
        assert_ne!(a.route_key(), b.route_key());
        assert!(!a.same_login(&b));
        assert_eq!(a.route_key(), at("10.0.0.1").route_key());
    }

    #[test]
    fn a_proxy_server_carries_the_first_login_and_its_password_is_asked_once() {
        let dir = temp("chain-proxy");
        let e = Env {
            config: "Host inner\n  ProxyJump bastion\n\
                     Host bastion\n  ProxyServer socks5://me@proxy.corp:1081\n"
                .into(),
            ..env(&dir)
        };
        let mut s = chain(&e);
        assert_eq!(
            s.target.route(),
            ["proxy socks5://me@proxy.corp:1081", "me@bastion"]
        );
        assert_eq!(s.proxy_login().map(|p| p.port), Some(1081));
        // The first login asks for the proxy's password before connecting.
        let fx = s.start(80, 24);
        assert!(shown(&fx).contains("through the proxy socks5://me@proxy.corp:1081"));
        assert!(shown(&fx).contains("Password for me on the proxy socks5://proxy.corp:1081: "));
        assert!(sent(&fx).is_empty());
        assert_eq!(s.prompt_asks(), Some("a proxy password"));
        assert!(s.prompt_input(b"pw").is_empty(), "no echo");
        let fx = s.prompt_input(b"\r");
        let p = proxy_sent(&fx).unwrap();
        assert_eq!(
            (p.kind, p.host.as_str(), p.port, p.user.as_str()),
            (ferossh_ipc::ProxyKind::Socks5, "proxy.corp", 1081, "me")
        );
        assert_eq!(p.password.0, ["pw"]);
        assert!(sent(&fx).iter().any(|m| matches!(
            m,
            Message::Connect {
                channel: 2,
                tunnel: None,
                ..
            }
        )));
        // Taken: kept, once.
        let fx = s.on_worker(Message::ProxyAuth {
            channel: 2,
            accepted: true,
        });
        assert!(
            matches!(&fx[..], [Effect::StoreProxyPassword { password, .. }]
            if password.0 == ["pw"])
        );
        // Only the first login goes through the proxy.
        let fx = hop_in(&mut s, 2);
        assert!(sent(&fx).iter().any(|m| matches!(
            m,
            Message::Connect {
                channel: 1,
                proxy: None,
                tunnel: Some(_),
                ..
            }
        )));
        // Saying it again is out of turn.
        let fx = s.on_worker(Message::ProxyAuth {
            channel: 1,
            accepted: true,
        });
        assert!(fx.iter().any(|f| matches!(f, Effect::Ended)));
    }

    #[test]
    fn a_kept_proxy_password_is_used_and_forgotten_when_refused() {
        let dir = temp("proxy-kept");
        let e = Env {
            config: "Host p\n  ProxyCommand nc -X connect -x proxy:3128 -P me %h %p\n".into(),
            ..env(&dir)
        };
        let target = Target::resolve_route("p", &e).unwrap();
        let mut s = SshSession::new(1, target, e.known_hosts()).with_route(&mut || 9);
        s.set_proxy_password(Zeroizing::new("old".into()));
        s.retrying = true;
        let fx = s.start(80, 24);
        let p = proxy_sent(&fx).unwrap();
        assert_eq!(p.kind, ferossh_ipc::ProxyKind::Http);
        assert_eq!(p.password.0, ["old"]);
        let fx = s.on_worker(Message::ProxyAuth {
            channel: 1,
            accepted: false,
        });
        assert!(
            fx.iter()
                .any(|f| matches!(f, Effect::ForgetProxyPassword { .. }))
        );
        // A refused login is no network trouble: no retry.
        let fx = s.on_worker(Message::Disconnected {
            channel: 1,
            reason: "The HTTP proxy refused the user name or password.".into(),
        });
        assert!(!reconnects(&fx));

        // Without a user nothing is asked, and a verdict is out of turn.
        let e = Env {
            config: "Host q\n  ProxyServer http://proxy\n".into(),
            ..env(&dir)
        };
        let target = Target::resolve_route("q", &e).unwrap();
        let mut s = SshSession::new(1, target, e.known_hosts()).with_route(&mut || 9);
        let fx = s.start(80, 24);
        let p = proxy_sent(&fx).unwrap();
        assert!(p.user.is_empty() && p.password.0.is_empty());
        let fx = s.on_worker(Message::ProxyAuth {
            channel: 1,
            accepted: true,
        });
        assert!(fx.iter().any(|f| matches!(f, Effect::Ended)));
    }

    #[test]
    fn prompts_collect_answers_in_order_without_echoing_secrets() {
        let dir = temp("prompt");
        let e = env(&dir);
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        trusted(&mut s);
        let fx = s.on_worker(Message::Prompt {
            channel: 1,
            kind: PromptKind::KeyboardInteractive,
            name: "\x1b[31mMFA".into(),
            instructions: String::new(),
            fields: vec![
                PromptField {
                    text: "Password: ".into(),
                    echo: false,
                },
                PromptField {
                    text: "Code: ".into(),
                    echo: true,
                },
            ],
        });
        let text = shown(&fx);
        assert!(text.contains("MFA") && !text.contains('\x1b'));
        assert!(s.prompt_input(b"hunter2").is_empty());
        s.prompt_input(&[0x7f]);
        s.prompt_input(b"2");
        let fx = s.prompt_input(b"\r");
        assert!(shown(&fx).contains("Code: "));
        assert_eq!(shown(&s.prompt_input(b"42")), "42");
        let fx = s.prompt_input(b"\r");
        match sent(&fx)[..] {
            [Message::Answers { answers, .. }] => {
                assert_eq!(answers.0, vec!["hunter2".to_owned(), "42".to_owned()]);
            }
            ref other => panic!("{other:?}"),
        }
    }

    fn password_prompt(channel: ChannelId) -> Message {
        Message::Prompt {
            channel,
            kind: PromptKind::Password,
            name: String::new(),
            instructions: String::new(),
            fields: vec![PromptField {
                text: "Password: ".into(),
                echo: false,
            }],
        }
    }

    fn answers(fx: &[Effect]) -> Vec<String> {
        match sent(fx)[..] {
            [Message::Answers { answers, .. }] => answers.0.clone(),
            ref other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_reconnect_picks_up_a_changed_login_but_keeps_a_typed_user() {
        let dir = temp("refresh");
        let mut e = env(&dir);
        let mut t = Target::resolve("prod", &e).unwrap();
        let mut typed = Target::resolve("root@prod", &e).unwrap();
        assert_eq!((t.user.as_str(), typed.user.as_str()), ("admin", "root"));
        // A credential now names another user and key.
        e.config = format!(
            "Match originalhost prod\n  User ops\n  IdentityFile ~/ops_key\n{}",
            e.config
        );
        t.port = 2201;
        t.refresh_login(&e).unwrap();
        typed.refresh_login(&e).unwrap();
        assert_eq!(t.user, "ops");
        assert!(t.key_files[0].path.ends_with("ops_key"));
        assert_eq!(t.port, 2201, "the rest of the target stays");
        assert_eq!(typed.user, "root");
    }

    #[test]
    fn a_reconnect_fills_in_a_proxy_command_for_the_new_user() {
        let dir = temp("refresh-proxy");
        let first = "Host web\n  User alice\n  ProxyCommand ssh -W %h:%p %r@gw\n";
        let mut e = Env {
            config: first.into(),
            ..env(&dir)
        };
        let mut t = Target::resolve("web", &e).unwrap();
        let args = |t: &Target| t.proxy_command.as_ref().unwrap().args.clone();
        assert!(args(&t).contains(&"alice@gw".to_owned()));
        e.config = format!("Match originalhost web\n  User bob\n{first}");
        t.refresh_login(&e).unwrap();
        assert_eq!(t.user, "bob");
        assert!(args(&t).contains(&"bob@gw".to_owned()), "{:?}", args(&t));
        // The ProxyCommand taken out of the config: not run with alice.
        e.config = "Match originalhost web\n  User carol\nHost web\n  User alice\n".into();
        t.refresh_login(&e).unwrap();
        assert_eq!(t.user, "carol");
        assert!(t.proxy_command.is_none());
        // The way there no longer resolves (web jumps through itself):
        // refused, rather than run with the old user.
        e.config = first.into();
        let mut t = Target::resolve("web", &e).unwrap();
        e.config = "Host web\n  User bob\n  ProxyJump web\n".into();
        assert!(t.refresh_login(&e).is_err());
    }

    #[test]
    fn a_refreshed_proxy_command_keeps_the_port_connected_to() {
        let dir = temp("refresh-proxy-port");
        let cfg = |port: u16| format!("Host web\n  Port {port}\n  ProxyCommand nc %h %p\n");
        let mut e = Env {
            config: cfg(2200),
            ..env(&dir)
        };
        let mut t = Target::resolve("web", &e).unwrap();
        e.config = cfg(2201);
        t.refresh_login(&e).unwrap();
        assert_eq!(t.port, 2200);
        let args = t.proxy_command.as_ref().unwrap().args.clone();
        assert!(args.contains(&"2200".to_owned()), "{args:?}");
        assert!(!args.contains(&"2201".to_owned()), "{args:?}");
        // The first jump host's command: its own port kept, too.
        let jcfg = |port: u16| {
            format!("Host web\n  ProxyJump gw\nHost gw\n  Port {port}\n  ProxyCommand nc %h %p\n")
        };
        e.config = jcfg(2300);
        let mut t = Target::resolve("web", &e).unwrap();
        e.config = jcfg(2301);
        t.refresh_login(&e).unwrap();
        let args = t.proxy_command.as_ref().unwrap().args.clone();
        assert!(args.contains(&"2300".to_owned()), "{args:?}");
    }

    #[test]
    fn keys_only_ends_the_login_at_a_password_prompt() {
        let dir = temp("keys-only");
        let e = env(&dir);
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        trusted(&mut s);
        s.keys_only = true;
        s.password_source = true;
        let fx = s.on_worker(password_prompt(1));
        assert!(shown(&fx).contains("only a key"));
        assert!(matches!(sent(&fx)[..], [Message::Close { channel: 1 }]));
        assert!(!s.prompt_active() && !s.fetching_password());
        // A one-time code is not a password: still asked.
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        trusted(&mut s);
        s.keys_only = true;
        let fx = s.on_worker(Message::Prompt {
            channel: 1,
            kind: PromptKind::KeyboardInteractive,
            name: String::new(),
            instructions: String::new(),
            fields: vec![PromptField {
                text: "Verification code: ".into(),
                echo: false,
            }],
        });
        assert!(shown(&fx).contains("Verification code"));
        assert!(s.prompt_active());
        // A password asked for beside a code: refused all the same.
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        trusted(&mut s);
        s.keys_only = true;
        let field = |text: &str| PromptField {
            text: text.into(),
            echo: false,
        };
        let fx = s.on_worker(Message::Prompt {
            channel: 1,
            kind: PromptKind::KeyboardInteractive,
            name: String::new(),
            instructions: String::new(),
            fields: vec![field("Password: "), field("Code: ")],
        });
        assert!(shown(&fx).contains("only a key"));
        assert!(matches!(sent(&fx)[..], [Message::Close { channel: 1 }]));
        assert!(!s.prompt_active());
        // A user name and a one-time password: a code, still asked.
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        trusted(&mut s);
        s.keys_only = true;
        let fx = s.on_worker(Message::Prompt {
            channel: 1,
            kind: PromptKind::KeyboardInteractive,
            name: String::new(),
            instructions: String::new(),
            fields: vec![
                PromptField {
                    text: "Username: ".into(),
                    echo: true,
                },
                field("One-time password: "),
            ],
        });
        assert!(!shown(&fx).contains("only a key"), "{}", shown(&fx));
        assert!(s.prompt_active());
    }

    #[test]
    fn only_the_words_before_password_make_it_a_code() {
        for code in [
            "One-time password: ",
            "OTP password:",
            "Token Password:",
            "Verification password:",
        ] {
            assert!(!is_password_label(code), "{code}");
        }
        for pw in [
            "Password: ",
            "(admin@token-host) Password:",
            "otp-user's password:",
            "Password for token:",
        ] {
            assert!(is_password_label(pw), "{pw}");
        }
        // A single hidden one-time password is a code: not fetched or kept.
        let one = |text: &str| PromptField {
            text: text.into(),
            echo: false,
        };
        assert!(!is_password_prompt(
            PromptKind::KeyboardInteractive,
            &[one("One-time password:")]
        ));
        assert!(is_password_prompt(
            PromptKind::KeyboardInteractive,
            &[one("Password:")]
        ));
    }

    #[test]
    fn a_password_source_answers_once_then_the_user_types() {
        let dir = temp("source");
        let e = env(&dir);
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        trusted(&mut s);
        s.password_source = true;
        let fx = s.on_worker(password_prompt(1));
        assert!(matches!(fx[..], [Effect::FetchPassword]), "{fx:?}");
        assert!(s.fetching_password() && !s.prompt_active());
        assert_eq!(s.prompt_asks(), None);
        let fx = s.password_fetched(Ok(Zeroizing::new("s3cret".into())), "1Password");
        assert!(shown(&fx).contains("Password from 1Password."));
        assert!(!shown(&fx).contains("s3cret"));
        assert_eq!(answers(&fx), ["s3cret"]);
        // Refused: the server asks again, and now the user types.
        let fx = s.on_worker(password_prompt(1));
        assert!(shown(&fx).contains("did not work"));
        assert!(s.prompt_active());
        assert_eq!(s.prompt_asks(), Some("a password"));
        s.prompt_input(b"typed");
        assert_eq!(answers(&s.prompt_input(b"\r")), ["typed"]);
    }

    #[test]
    fn a_failed_source_falls_back_to_the_prompt() {
        let dir = temp("source-fail");
        let e = env(&dir);
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        trusted(&mut s);
        s.password_source = true;
        // PAM's keyboard-interactive password counts too.
        let fx = s.on_worker(Message::Prompt {
            channel: 1,
            kind: PromptKind::KeyboardInteractive,
            name: String::new(),
            instructions: String::new(),
            fields: vec![PromptField {
                text: "(admin@host) Password: ".into(),
                echo: false,
            }],
        });
        assert!(matches!(fx[..], [Effect::FetchPassword]), "{fx:?}");
        let fx = s.password_fetched(Err("bw ended with code 1: locked".into()), "Bitwarden");
        assert!(shown(&fx).contains("locked") && shown(&fx).contains("Password:"));
        s.prompt_input(b"pw");
        assert_eq!(answers(&s.prompt_input(b"\r")), ["pw"]);
        // A one-time code is never taken from the source.
        let fx = s.on_worker(Message::Prompt {
            channel: 1,
            kind: PromptKind::KeyboardInteractive,
            name: String::new(),
            instructions: String::new(),
            fields: vec![PromptField {
                text: "Verification code: ".into(),
                echo: false,
            }],
        });
        assert!(!fx.iter().any(|e| matches!(e, Effect::FetchPassword)));
    }

    #[test]
    fn a_typed_password_is_kept_only_after_it_worked() {
        let dir = temp("remember");
        let e = env(&dir);
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        trusted(&mut s);
        s.password_source = true;
        s.remember_password = true;
        s.on_worker(password_prompt(1));
        s.password_fetched(Err("No saved password yet.".into()), "Windows");
        s.prompt_input(b"hunter2");
        s.prompt_input(b"\r");
        let fx = s.on_worker(Message::Connected {
            channel: 1,
            kex: "curve25519-sha256".into(),
            cipher: "chacha20-poly1305@openssh.com".into(),
            host_key: "ssh-ed25519".into(),
        });
        let stored: Vec<&str> = fx
            .iter()
            .filter_map(|e| match e {
                Effect::StorePassword { password, .. } => password.0.first().map(String::as_str),
                _ => None,
            })
            .collect();
        assert_eq!(stored, ["hunter2"]);
    }

    #[test]
    fn escape_cancels_the_connection() {
        let dir = temp("cancel");
        let e = env(&dir);
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        trusted(&mut s);
        s.on_worker(Message::Prompt {
            channel: 1,
            kind: PromptKind::Password,
            name: String::new(),
            instructions: String::new(),
            fields: vec![PromptField {
                text: "Password: ".into(),
                echo: false,
            }],
        });
        let fx = s.prompt_input(&[0x1b]);
        assert_eq!(sent(&fx), vec![&Message::Close { channel: 1 }]);
        assert_eq!(s.state(), State::Ended);
    }

    fn mic_data(user: &str) -> Vec<u8> {
        let mut d = Vec::new();
        for (i, part) in [
            &[7u8; 32][..],
            user.as_bytes(),
            b"ssh-connection",
            b"gssapi-with-mic",
        ]
        .iter()
        .enumerate()
        {
            d.extend_from_slice(&u32::try_from(part.len()).unwrap().to_be_bytes());
            d.extend_from_slice(part);
            if i == 0 {
                d.push(50);
            }
        }
        d
    }

    #[test]
    fn kerberos_follows_the_config_or_a_domain_logon() {
        let dir = temp("krb-target");
        let mut e = env(&dir);
        let t = Target::resolve("host", &e).unwrap();
        assert!(!t.gssapi && !t.gssapi_delegate && t.gssapi_host.is_none());
        e.vars = vec![("USERDNSDOMAIN".into(), "CORP.EXAMPLE".into())];
        assert!(Target::resolve("host", &e).unwrap().gssapi);
        e.config =
            "Host nokrb\n  GSSAPIAuthentication no\nHost gw\n  GSSAPIDelegateCredentials yes\n  \
                    GSSAPIServerIdentity sshgw.corp.example\n"
                .into();
        assert!(!Target::resolve("nokrb", &e).unwrap().gssapi);
        let t = Target::resolve("gw", &e).unwrap();
        assert!(t.gssapi && t.gssapi_delegate);
        assert_eq!(t.gssapi_host.as_deref(), Some("sshgw.corp.example"));
        e.vars.clear();
        e.config = "GSSAPIAuthentication yes\n".into();
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        let fx = s.start(80, 24);
        assert!(
            sent(&fx)
                .iter()
                .any(|m| matches!(m, Message::Connect { gssapi: true, .. }))
        );
    }

    #[test]
    fn kerberos_steps_are_checked_and_run_on_the_broker() {
        let dir = temp("krb-steps");
        let mut e = env(&dir);
        e.config =
            "Host db\n  HostName db.corp.example\n  User ops\n  GSSAPIAuthentication yes\n  \
                    GSSAPIServerIdentity sshgw.corp.example\n"
                .into();
        let mut s = SshSession::new(1, Target::resolve("db", &e).unwrap(), e.known_hosts());
        trusted(&mut s);
        // Another user's request is refused without asking the broker.
        let fx = s.on_worker(Message::GssapiStep {
            channel: 1,
            first: true,
            token: Vec::new(),
            mic_data: mic_data("root"),
        });
        assert!(!fx.iter().any(|e| matches!(e, Effect::Broker(_))));
        assert_eq!(
            sent(&fx),
            vec![&Message::GssapiReply {
                channel: 1,
                reply: GssReply::Failed
            }]
        );
        let fx = s.on_worker(Message::GssapiStep {
            channel: 1,
            first: true,
            token: Vec::new(),
            mic_data: mic_data("ops"),
        });
        let jobs: Vec<&GssStepJob> = fx
            .iter()
            .filter_map(|e| match e {
                Effect::Broker(Job::Gssapi(j)) => Some(j),
                _ => None,
            })
            .collect();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].host, "sshgw.corp.example");
        assert!(jobs[0].first && !jobs[0].delegate && jobs[0].login == 1);
        // Another login's reply is not this one's.
        let other = Reply::Gssapi {
            login: 9,
            result: Ok(GssOutput::Continue(vec![1, 2])),
        };
        assert!(s.on_broker(other).is_empty());
        let fx = s.on_broker(Reply::Gssapi {
            login: 1,
            result: Ok(GssOutput::Continue(vec![1, 2])),
        });
        assert_eq!(
            sent(&fx),
            vec![&Message::GssapiReply {
                channel: 1,
                reply: GssReply::Continue(vec![1, 2])
            }]
        );
        let fx = s.on_broker(Reply::Gssapi {
            login: 1,
            result: Err("no ticket".into()),
        });
        assert_eq!(
            sent(&fx),
            vec![&Message::GssapiReply {
                channel: 1,
                reply: GssReply::Failed
            }]
        );
    }

    #[test]
    fn a_host_name_that_is_no_service_name_gets_no_ticket() {
        let dir = temp("krb-name");
        let mut e = env(&dir);
        e.config =
            "Host odd\n  HostName evil/x@OTHER.REALM\n  User me\n  GSSAPIAuthentication yes\n"
                .into();
        let mut s = SshSession::new(1, Target::resolve("odd", &e).unwrap(), e.known_hosts());
        trusted(&mut s);
        let fx = s.on_worker(Message::GssapiStep {
            channel: 1,
            first: true,
            token: Vec::new(),
            mic_data: mic_data("me"),
        });
        assert!(!fx.iter().any(|e| matches!(e, Effect::Broker(_))));
        assert_eq!(
            sent(&fx),
            vec![&Message::GssapiReply {
                channel: 1,
                reply: GssReply::Failed
            }]
        );
    }

    #[test]
    fn a_kerberos_step_the_connection_does_not_use_ends_it() {
        let dir = temp("krb-off");
        let e = env(&dir);
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        trusted(&mut s);
        let fx = s.on_worker(Message::GssapiStep {
            channel: 1,
            first: true,
            token: Vec::new(),
            mic_data: mic_data("me"),
        });
        assert!(fx.iter().any(|e| matches!(e, Effect::Ended)));
        assert!(!fx.iter().any(|e| matches!(e, Effect::Broker(_))));
    }

    #[test]
    fn sign_requests_are_checked() {
        let dir = temp("sign");
        let e = env(&dir);
        let mut s = SshSession::new(1, Target::resolve("host", &e).unwrap(), e.known_hosts());
        trusted(&mut s);
        let key = ed25519_blob();
        // Unknown key: refused without asking the broker.
        let fx = s.on_worker(Message::SignRequest {
            channel: 1,
            key: key.clone(),
            data: b"x".to_vec(),
        });
        assert!(!fx.iter().any(|e| matches!(e, Effect::Broker(_))));
        s.on_broker(Reply::Identities {
            keys: vec![Identity {
                public: key.clone(),
                comment: "laptop".into(),
                source: Source::Agent(ferossh_auth::agent::AgentKind::OpenSsh),
            }],
            notes: vec![],
        });
        // Not a user-auth request: refused.
        let fx = s.on_worker(Message::SignRequest {
            channel: 1,
            key: key.clone(),
            data: b"please sign this document".to_vec(),
        });
        assert!(shown(&fx).contains("refused"));
        assert!(matches!(
            sent(&fx)[..],
            [Message::Signature { signature, .. }] if signature.is_empty()
        ));
    }

    #[test]
    fn a_worker_that_asks_out_of_turn_is_cut_off() {
        let dir = temp("turns");
        let e = env(&dir);
        let target = || Target::resolve("host", &e).unwrap();
        let closed = |fx: &[Effect]| {
            shown(fx).contains("not how a login goes")
                && sent(fx).contains(&&Message::Close { channel: 1 })
        };
        let sign = Message::SignRequest {
            channel: 1,
            key: ed25519_blob(),
            data: b"x".to_vec(),
        };

        // Before the host key: no prompts, keys or signatures.
        for msg in [
            password_prompt(1),
            sign.clone(),
            Message::IdentitiesRequest { channel: 1 },
        ] {
            let mut s = SshSession::new(1, target(), e.known_hosts());
            s.start(80, 24);
            let fx = s.on_worker(msg);
            assert!(closed(&fx), "{fx:?}");
            assert_eq!(s.state(), State::Ended);
        }

        // One host key per login.
        let mut s = SshSession::new(1, target(), e.known_hosts());
        trusted(&mut s);
        let fx = s.on_worker(Message::HostKey {
            channel: 1,
            key: ed25519_blob(),
        });
        assert!(closed(&fx));

        // Nothing of the kind once logged in.
        let mut s = SshSession::new(1, target(), e.known_hosts());
        trusted(&mut s);
        s.on_worker(Message::Connected {
            channel: 1,
            kex: "k".into(),
            cipher: "c".into(),
            host_key: "h".into(),
        });
        assert!(closed(&s.on_worker(password_prompt(1))));

        // A shell on an existing connection never logs in.
        let mut s = SshSession::new(1, target(), e.known_hosts());
        s.start_on(7, 80, 24);
        assert!(closed(&s.on_worker(Message::HostKey {
            channel: 1,
            key: ed25519_blob(),
        })));

        // Too many questions, or too many signatures.
        let mut s = SshSession::new(1, target(), e.known_hosts());
        trusted(&mut s);
        let fields = vec![
            PromptField {
                text: "?".into(),
                echo: true,
            };
            MAX_PROMPT_FIELDS + 1
        ];
        assert!(closed(&s.on_worker(Message::Prompt {
            channel: 1,
            kind: PromptKind::KeyboardInteractive,
            name: String::new(),
            instructions: String::new(),
            fields,
        })));
        let mut s = SshSession::new(1, target(), e.known_hosts());
        trusted(&mut s);
        for _ in 0..MAX_SIGNATURES {
            assert!(!closed(&s.on_worker(sign.clone())));
        }
        assert!(closed(&s.on_worker(sign)));
    }

    #[test]
    fn sanitizes_one_line() {
        assert_eq!(
            sanitize_line("lab\u{202E}cnv\u{2066}\n\t\x1b[1mx\u{2069}"),
            "labcnv[1mx"
        );
        assert_eq!(sanitize_line("vnc.lan"), "vnc.lan");
    }

    #[test]
    fn sanitizes_server_text() {
        assert_eq!(sanitize("a\x1b[2Jb\nc\u{202E}d\x07"), "a[2Jb\r\ncd");
    }
}
