//! An SSH client and server over russh, written for this project from the crate's published API documentation, so that the
//! interoperability driver can use it as a peer. The command line is shared with the other drivers here (see ../go/main.go).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::{Algorithm, Certificate, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{client, server, Channel, ChannelId, ChannelMsg, ChannelOpenFailure, Preferred};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::process::Command;

type Failure = Box<dyn std::error::Error + Send + Sync>;

#[derive(Default)]
struct Options {
    values: HashMap<String, Vec<String>>,
    operation: Vec<String>,
}

impl Options {
    fn parse(arguments: &[String]) -> Options {
        let mut options = Options::default();
        let mut next = 0;
        while next < arguments.len() && arguments[next].starts_with('-') {
            let name = arguments[next].clone();
            let flag = name == "-compress";
            let value = if flag { String::new() } else { arguments[next + 1].clone() };
            options.values.entry(name).or_default().push(value);
            next += if flag { 1 } else { 2 };
        }
        options.operation = arguments[next..].to_vec();
        options
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).and_then(|v| v.first()).map(String::as_str)
    }

    fn need(&self, name: &str) -> Result<&str, Failure> {
        self.get(name).ok_or_else(|| format!("missing {name}").into())
    }

    fn preferred(&self) -> Result<Preferred, Failure> {
        let mut preferred = if self.get("-compress").is_some() { Preferred::COMPRESSED } else { Preferred::DEFAULT };
        if let Some(name) = self.get("-kex") {
            let kex = russh::kex::Name::try_from(name).map_err(|_| format!("unsupported {name}"))?;
            preferred.kex = Cow::Owned(vec![kex]);
        }
        if let Some(name) = self.get("-cipher") {
            let cipher = russh::cipher::Name::try_from(name).map_err(|_| format!("unsupported {name}"))?;
            preferred.cipher = Cow::Owned(vec![cipher]);
        }
        if let Some(name) = self.get("-mac") {
            let mac = russh::mac::Name::try_from(name).map_err(|_| format!("unsupported {name}"))?;
            preferred.mac = Cow::Owned(vec![mac]);
        }
        if let Some(name) = self.get("-hostkeyalg") {
            let algorithm: Algorithm = name.parse().map_err(|_| format!("unsupported {name}"))?;
            preferred.key = Cow::Owned(vec![algorithm]);
        }
        Ok(preferred)
    }

    fn limits(&self) -> russh::Limits {
        let mut limits = russh::Limits::default();
        if let Some(bytes) = self.get("-rekey").and_then(|v| v.parse().ok()) {
            limits.rekey_write_limit = bytes;
            limits.rekey_read_limit = bytes;
        }
        limits
    }
}

fn hash_for(key: &PrivateKey) -> Option<HashAlg> {
    matches!(key.algorithm(), Algorithm::Rsa { .. }).then_some(HashAlg::Sha512)
}

/// Joins a channel to a local connection until both directions have ended.
async fn join<S, M>(mut socket: S, channel: Channel<M>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    M: From<(ChannelId, russh::ChannelMsg)> + Send + Sync + 'static,
{
    let mut stream = channel.into_stream();
    let _ = tokio::io::copy_bidirectional(&mut socket, &mut stream).await;
}

// ---------------------------------------------------------------- client

struct Client {
    fingerprint: String,
    forward_to: Option<String>,
    agent: Option<String>,
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let seen = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        if seen != self.fingerprint {
            eprintln!("russh driver: host key is {seen}");
        }
        Ok(seen == self.fingerprint)
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        if let Some(to) = self.forward_to.clone() {
            tokio::spawn(async move {
                if let Ok(socket) = TcpStream::connect(to).await {
                    join(socket, channel).await;
                }
            });
        }
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        channel: Channel<client::Msg>,
        _socket_path: &str,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        if let Some(to) = self.forward_to.clone() {
            tokio::spawn(async move {
                if let Ok(socket) = TcpStream::connect(to).await {
                    join(socket, channel).await;
                }
            });
        }
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        if let Some(path) = self.agent.clone() {
            tokio::spawn(async move {
                if let Ok(socket) = UnixStream::connect(path).await {
                    join(socket, channel).await;
                }
            });
        }
        Ok(())
    }
}

async fn authenticate(handle: &mut client::Handle<Client>, options: &Options) -> Result<(), Failure> {
    let user = options.need("-user")?;
    let done = match options.get("-auth").unwrap_or("publickey") {
        "password" => handle.authenticate_password(user, options.need("-password")?).await?.success(),
        "keyboard-interactive" => {
            let mut answer = handle.authenticate_keyboard_interactive_start(user, None::<String>).await?;
            loop {
                match answer {
                    client::KeyboardInteractiveAuthResponse::Success => break true,
                    client::KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                        let password = options.need("-password")?.to_string();
                        let responses = prompts.iter().map(|_| password.clone()).collect();
                        answer = handle.authenticate_keyboard_interactive_respond(responses).await?;
                    }
                    _ => break false,
                }
            }
        }
        _ => {
            let key = russh::keys::load_secret_key(options.need("-key")?, None)?;
            let hash = hash_for(&key);
            let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
            match options.get("-cert") {
                Some(path) => {
                    let certificate = russh::keys::load_openssh_certificate(path)?;
                    handle.authenticate_openssh_cert(user, key, certificate).await?.success()
                }
                None => handle.authenticate_publickey(user, key).await?.success(),
            }
        }
    };
    if done {
        Ok(())
    } else {
        Err("authentication failed".into())
    }
}

async fn connect(options: &Options) -> Result<client::Handle<Client>, Failure> {
    let mut config = client::Config::default();
    config.preferred = options.preferred()?;
    config.limits = options.limits();
    let config = Arc::new(config);
    let forward_to = match options.operation.first().map(String::as_str) {
        Some("remote") | Some("unix-remote") => options.operation.get(2).cloned(),
        _ => None,
    };
    let handler =
        Client { fingerprint: options.need("-hostkey")?.to_string(), forward_to, agent: options.get("-agent").map(str::to_string) };
    let mut handle = match options.get("-jump") {
        None => client::connect(config, options.need("-addr")?, handler).await?,
        Some(jump) => {
            let hop = Client { fingerprint: options.need("-jumphostkey")?.to_string(), forward_to: None, agent: None };
            let mut first = client::connect(config.clone(), jump, hop).await?;
            authenticate(&mut first, options).await?;
            let (host, port) = options.need("-addr")?.rsplit_once(':').ok_or("address")?;
            let channel = first.channel_open_direct_tcpip(host, port.parse::<u32>()?, "127.0.0.1", 0).await?;
            let handle = client::connect_stream(config, channel.into_stream(), handler).await?;
            // The first connection carries the second, so it lasts as long as the process.
            std::mem::forget(first);
            handle
        }
    };
    authenticate(&mut handle, options).await?;
    Ok(handle)
}

async fn until_input_ends() {
    let mut buffer = [0u8; 256];
    let mut input = tokio::io::stdin();
    while matches!(input.read(&mut buffer).await, Ok(n) if n > 0) {}
}

async fn run_client(options: &Options) -> Result<i32, Failure> {
    let handle = connect(options).await?;
    let operation = options.operation.first().ok_or("no operation")?.as_str();
    let first = options.operation.get(1).cloned().unwrap_or_default();
    let second = options.operation.get(2).cloned().unwrap_or_default();
    match operation {
        "local" | "unix-local" => {
            let listener = TcpListener::bind(&first).await?;
            println!("ready {}", listener.local_addr()?);
            let handle = Arc::new(handle);
            let unix = operation == "unix-local";
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    let handle = handle.clone();
                    let target = second.clone();
                    tokio::spawn(async move {
                        let channel = if unix {
                            handle.channel_open_direct_streamlocal(target).await
                        } else {
                            let (host, port) = target.rsplit_once(':').unwrap_or_default();
                            handle.channel_open_direct_tcpip(host, port.parse().unwrap_or(0), "127.0.0.1", 0).await
                        };
                        match channel {
                            Ok(channel) => join(socket, channel).await,
                            Err(error) => eprintln!("russh driver: {error}"),
                        }
                    });
                }
            });
            until_input_ends().await;
            Ok(0)
        }
        "remote" => {
            let (host, port) = first.rsplit_once(':').ok_or("address")?;
            let port: u32 = port.parse()?;
            let bound = handle.tcpip_forward(host, port).await?;
            println!("ready {host}:{}", if port == 0 { bound } else { port });
            until_input_ends().await;
            Ok(0)
        }
        "unix-remote" => {
            handle.streamlocal_forward(first.clone()).await?;
            println!("ready {first}");
            until_input_ends().await;
            Ok(0)
        }
        _ => {
            let channel = handle.channel_open_session().await?;
            if options.get("-agent").is_some() {
                channel.agent_forward(true).await?;
            }
            match operation {
                "exec" => channel.exec(true, first.as_bytes()).await?,
                "shell" => {
                    channel.request_pty(false, "xterm", 80, 24, 0, 0, &[]).await?;
                    channel.request_shell(true).await?;
                }
                "subsystem" => channel.request_subsystem(true, first).await?,
                _ => return Err(format!("unsupported operation {operation}").into()),
            }
            let (mut read, write) = channel.split();
            tokio::spawn(async move {
                let mut input = tokio::io::stdin();
                let mut writer = write.make_writer();
                let _ = tokio::io::copy(&mut input, &mut writer).await;
                let _ = write.eof().await;
                // Keep the write half until the process ends: dropping it must not close the channel.
                std::future::pending::<()>().await;
            });
            let mut status = if operation == "subsystem" { 0 } else { 255 };
            let mut output = tokio::io::stdout();
            let mut errors = tokio::io::stderr();
            while let Some(message) = read.wait().await {
                match message {
                    ChannelMsg::Data { data } => output.write_all(&data).await?,
                    ChannelMsg::ExtendedData { data, .. } => errors.write_all(&data).await?,
                    ChannelMsg::ExitStatus { exit_status } => status = exit_status as i32,
                    ChannelMsg::Close => break,
                    ChannelMsg::Failure => return Err("the server refused the request".into()),
                    _ => {}
                }
            }
            output.flush().await?;
            Ok(status)
        }
    }
}

// ---------------------------------------------------------------- server

struct Settings {
    authorized: String,
    user_ca: Option<String>,
    password: Option<String>,
}

struct Server {
    settings: Arc<Settings>,
    channels: HashMap<ChannelId, Channel<server::Msg>>,
    environment: HashMap<ChannelId, Vec<(String, String)>>,
    forwarding_agent: HashSet<ChannelId>,
}

impl Server {
    fn authorized(&self, key: &PublicKey) -> bool {
        let text = std::fs::read_to_string(&self.settings.authorized).unwrap_or_default();
        text.lines().filter_map(|line| PublicKey::from_openssh(line).ok()).any(|entry| entry.key_data() == key.key_data())
    }

    /// Runs a command for a session channel, with the channel as its standard streams.
    fn run(&mut self, id: ChannelId, mut command: Command, session: &mut server::Session) -> Result<(), russh::Error> {
        let Some(channel) = self.channels.remove(&id) else {
            session.channel_failure(id)?;
            return Ok(());
        };
        command.envs(self.environment.remove(&id).unwrap_or_default());
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        if self.forwarding_agent.remove(&id) {
            // Each connection to the socket becomes an agent channel back to the client.
            let path = std::env::temp_dir().join(format!("agent-{}-{}.sock", std::process::id(), u32::from(id)));
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path)?;
            command.env("SSH_AUTH_SOCK", &path);
            let handle = session.handle();
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    if let Ok(channel) = handle.channel_open_agent().await {
                        tokio::spawn(join(socket, channel));
                    }
                }
            });
        }
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(_) => {
                session.channel_failure(id)?;
                return Ok(());
            }
        };
        session.channel_success(id)?;
        let (mut read, write) = channel.split();
        let mut input = child.stdin.take().expect("piped");
        let mut output = child.stdout.take().expect("piped");
        let mut errors = child.stderr.take().expect("piped");
        tokio::spawn(async move {
            let mut reader = read.make_reader();
            let _ = tokio::io::copy(&mut reader, &mut input).await;
        });
        tokio::spawn(async move {
            let mut out = write.make_writer();
            let mut err = write.make_writer_ext(Some(1));
            let _ = tokio::join!(tokio::io::copy(&mut output, &mut out), tokio::io::copy(&mut errors, &mut err));
            let status = child.wait().await.ok().and_then(|s| s.code()).unwrap_or(255);
            let _ = write.exit_status(status as u32).await;
            let _ = write.eof().await;
            let _ = write.close().await;
        });
        Ok(())
    }
}

fn verdict(accept: bool) -> server::Auth {
    if accept {
        server::Auth::Accept
    } else {
        server::Auth::reject()
    }
}

fn shell(line: Option<&str>) -> Command {
    let mut command = Command::new("/bin/sh");
    if let Some(line) = line {
        command.arg("-c").arg(line);
    }
    command
}

impl server::Handler for Server {
    type Error = russh::Error;

    async fn auth_publickey(&mut self, _user: &str, key: server::VerifiedPublicKey<'_>) -> Result<server::Auth, Self::Error> {
        Ok(verdict(self.authorized(key.public_key)))
    }

    async fn auth_openssh_certificate(&mut self, user: &str, certificate: &Certificate) -> Result<server::Auth, Self::Error> {
        let trusted = self
            .settings
            .user_ca
            .as_deref()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .and_then(|line| PublicKey::from_openssh(line.trim()).ok())
            .is_some_and(|ca| certificate.signature_key() == ca.key_data());
        Ok(verdict(trusted && certificate.valid_principals().iter().any(|p| p == user)))
    }

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<server::Auth, Self::Error> {
        Ok(verdict(self.settings.password.as_deref() == Some(password)))
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<server::Auth, Self::Error> {
        let Some(mut answers) = response else {
            return Ok(server::Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: vec![("Password: ".into(), false)].into(),
            });
        };
        let answer = answers.next();
        let password = self.settings.password.as_deref();
        Ok(verdict(answer.zip(password).is_some_and(|(answer, password)| answer.as_ref() == password.as_bytes())))
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn agent_request(&mut self, channel: ChannelId, session: &mut server::Session) -> Result<bool, Self::Error> {
        self.forwarding_agent.insert(channel);
        session.channel_success(channel)?;
        Ok(true)
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        value: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        self.environment.entry(channel).or_default().push((name.to_string(), value.to_string()));
        session.channel_success(channel)
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _columns: u32,
        _rows: u32,
        _width: u32,
        _height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn exec_request(&mut self, channel: ChannelId, data: &[u8], session: &mut server::Session) -> Result<(), Self::Error> {
        let line = String::from_utf8_lossy(data).into_owned();
        self.run(channel, shell(Some(&line)), session)
    }

    async fn shell_request(&mut self, channel: ChannelId, session: &mut server::Session) -> Result<(), Self::Error> {
        self.run(channel, shell(None), session)
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if name == "echo" {
            self.run(channel, Command::new("cat"), session)
        } else {
            session.channel_failure(channel)
        }
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        host: &str,
        port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        match TcpStream::connect((host, port as u16)).await {
            Ok(socket) => {
                reply.accept().await;
                tokio::spawn(join(socket, channel));
            }
            Err(_) => reply.reject(ChannelOpenFailure::ConnectFailed).await,
        }
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        channel: Channel<server::Msg>,
        path: &str,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        match UnixStream::connect(path).await {
            Ok(socket) => {
                reply.accept().await;
                tokio::spawn(join(socket, channel));
            }
            Err(_) => reply.reject(ChannelOpenFailure::ConnectFailed).await,
        }
        Ok(())
    }

    async fn tcpip_forward(&mut self, address: &str, port: &mut u32, session: &mut server::Session) -> Result<bool, Self::Error> {
        let Ok(listener) = TcpListener::bind(("127.0.0.1", *port as u16)).await else {
            return Ok(false);
        };
        *port = listener.local_addr().map(|a| u32::from(a.port())).unwrap_or(*port);
        let (handle, address, bound) = (session.handle(), address.to_string(), *port);
        tokio::spawn(async move {
            while let Ok((socket, from)) = listener.accept().await {
                let opened = handle
                    .channel_open_forwarded_tcpip(address.clone(), bound, from.ip().to_string(), u32::from(from.port()))
                    .await;
                if let Ok(channel) = opened {
                    tokio::spawn(join(socket, channel));
                }
            }
        });
        Ok(true)
    }

    async fn streamlocal_forward(&mut self, path: &str, session: &mut server::Session) -> Result<bool, Self::Error> {
        let Ok(listener) = UnixListener::bind(path) else {
            return Ok(false);
        };
        let (handle, path) = (session.handle(), path.to_string());
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                if let Ok(channel) = handle.channel_open_forwarded_streamlocal(path.clone()).await {
                    tokio::spawn(join(socket, channel));
                }
            }
        });
        Ok(true)
    }
}

async fn run_server(options: &Options) -> Result<i32, Failure> {
    let mut keys = Vec::new();
    for path in options.values.get("-hostkey-file").into_iter().flatten() {
        keys.push(russh::keys::load_secret_key(path, None)?);
    }
    let mut config = server::Config::default();
    config.keys = keys;
    config.preferred = options.preferred()?;
    config.limits = options.limits();
    config.auth_rejection_time = Duration::from_millis(10);
    let config = Arc::new(config);
    let settings = Arc::new(Settings {
        authorized: options.need("-authorized")?.to_string(),
        user_ca: options.get("-userca").map(str::to_string),
        password: options.get("-password").map(str::to_string),
    });
    let listener = TcpListener::bind(options.need("-listen")?).await?;
    println!("listening {}", listener.local_addr()?.port());
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let handler = Server { settings: settings.clone(), channels: HashMap::new(), environment: HashMap::new(), forwarding_agent: HashSet::new() };
            let config = config.clone();
            tokio::spawn(async move {
                let result = match server::run_stream(config, socket, handler).await {
                    Ok(running) => running.await,
                    Err(error) => Err(error),
                };
                if let Err(error) = result {
                    eprintln!("russh driver: {error:?}");
                }
            });
        }
    });
    until_input_ends().await;
    Ok(0)
}

#[tokio::main]
async fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let mode = arguments.first().map(String::as_str).unwrap_or("");
    if mode == "version" {
        println!("russh 0.67.1");
        return;
    }
    let options = Options::parse(&arguments[arguments.len().min(1)..]);
    let result = match mode {
        "client" => run_client(&options).await,
        "server" => run_server(&options).await,
        _ => Err("usage: peer client|server|version ...".into()),
    };
    match result {
        // The runtime still holds a blocking read of standard input, so end the process rather than wait for it.
        Ok(status) => std::process::exit(status),
        Err(error) => {
            eprintln!("russh driver: {error}");
            std::process::exit(255);
        }
    }
}
