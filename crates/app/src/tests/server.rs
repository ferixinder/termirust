//! A small SSH server that sends back what it receives.

use std::sync::{Arc, Mutex};

use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session};
use russh::{Channel, ChannelId, Pty};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;

pub const USER: &str = "tester";
pub const PASSWORD: &str = "correct horse";

pub struct Server {
    pub port: u16,
    /// As in the known hosts.
    pub key: String,
    /// Everything typed into its shells.
    pub typed: Arc<Mutex<Vec<u8>>>,
    _runtime: Runtime,
}

impl Server {
    pub fn start() -> Self {
        Self::configured(0, Echo::On)
    }

    pub fn configured(mosh_port: u16, echo: Echo) -> Self {
        Self::with_id(mosh_port, echo, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13")
    }

    pub fn with_id(mosh_port: u16, echo: Echo, id: &'static str) -> Self {
        let runtime = Runtime::new().expect("runtime");
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
        let public = key.public_key().to_openssh().expect("public key");
        let public = public.split(' ').take(2).collect::<Vec<_>>().join(" ");
        let mut config = server::Config::default();
        config.server_id = russh::SshId::Standard(id.into());
        // Never ask the developer's SSH agent for identities.
        config.methods = russh::MethodSet::from(&[russh::MethodKind::Password][..]);
        if echo == Echo::Install {
            config.methods = russh::MethodSet::from(
                &[russh::MethodKind::Password, russh::MethodKind::PublicKey][..],
            );
        }
        config.keys = vec![key];
        let config = Arc::new(config);
        let typed = Arc::new(Mutex::new(Vec::new()));
        let listener = runtime
            .block_on(TcpListener::bind("127.0.0.1:0"))
            .expect("listener");
        let port = listener.local_addr().expect("address").port();
        let shared = typed.clone();
        runtime.spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let handler = Handler {
                    typed: shared.clone(),
                    line: Vec::new(),
                    mosh_port,
                    echo,
                };
                let config = config.clone();
                tokio::spawn(async move {
                    if let Ok((_, session)) = server::start_stream(config, socket, handler).await {
                        let _ = session.await;
                    }
                });
            }
        });
        Self {
            port,
            key: public,
            typed,
            _runtime: runtime,
        }
    }

    pub fn typed(&self) -> String {
        String::from_utf8_lossy(&self.typed.lock().expect("lock")).into_owned()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Echo {
    Install,
    Links,
    On,
    Off,
    /// Hides the cursor from the first key until `stat` was typed, as shells do while drawing.
    CursorHidden,
}

struct Handler {
    echo: Echo,
    mosh_port: u16,
    typed: Arc<Mutex<Vec<u8>>>,
    /// The same for this connection only.
    line: Vec<u8>,
}

impl server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        verified: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let line = verified.public_key.to_openssh().expect("public");
        let mut typed = self.typed.lock().expect("lock");
        if self.echo == Echo::Install
            && user == USER
            && String::from_utf8_lossy(&typed).contains(&line)
        {
            typed.extend(b"verified");
            return Ok(Auth::Accept);
        }
        Ok(Auth::reject())
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        Ok(if user == USER && password == PASSWORD {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    /// Every forwarded connection ends at an echo service.
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _: &str,
        _: u32,
        _: &str,
        _: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(channel.into_stream());
            let _ = tokio::io::copy(&mut reader, &mut writer).await;
        });
        Ok(())
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)?;
        self.typed.lock().expect("lock").extend(command);
        if self.echo == Echo::Install && command.starts_with(b"sh -c ") {
            return Ok(());
        }
        if command == b"batch-test" {
            session.data(id, b"\x1b[31mhello\x1b[0m".to_vec())?;
            if self.mosh_port == 0 {
                for _ in 0..17 {
                    session.data(id, vec![b'x'; 16384])?;
                }
            }
            session.exit_status_request(id, u32::from(self.mosh_port))?;
        } else if command == b"batch-wait" {
            session.data(id, b"partial".to_vec())?;
            return Ok(());
        } else if command == b"cat /etc/os-release 2>/dev/null || uname -s" {
            session.data(id, b"ID=debian\n".to_vec())?;
            session.exit_status_request(id, 0)?;
        } else if command.ends_with(b"LC_ALL=C.UTF-8") && self.mosh_port != 0 {
            let reply = format!("MOSH CONNECT {} AAAAAAAAAAAAAAAAAAAAAA\n", self.mosh_port);
            session.data(id, reply.into_bytes())?;
            session.exit_status_request(id, 0)?;
        } else {
            session.exit_status_request(id, 1)?;
        }
        session.close(id)
    }

    async fn shell_request(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)
    }

    async fn data(
        &mut self,
        id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.typed.lock().expect("lock").extend(data);
        self.line.extend(data);
        match self.echo {
            Echo::Install => {
                if self.line.ends_with(b"\n") {
                    session.data(id, b"added\n".to_vec())?;
                    session.exit_status_request(id, 0)?;
                    session.eof(id)?;
                    session.close(id)?;
                }
            }
            Echo::Links => {
                let output = concat!(
                    "file:///x https://a@b https://ok.test ",
                    "\x1b]8;;https://a@b\x07X",
                    "\x1b]8;;https://e\nvil\x07Y",
                    "\x1b]8;;https://real.test\x07Z\x1b]8;;\x07"
                );
                session.data(id, output.as_bytes().to_vec())?;
            }
            Echo::On => session.data(id, data.to_vec())?,
            Echo::Off => {}
            Echo::CursorHidden => {
                session.data(id, [b"\x1b[?25l", data].concat())?;
                if self.line.ends_with(b"stat") {
                    session.data(id, b"\x1b[?25h".to_vec())?;
                }
            }
        }
        if self.line.ends_with(b"exit\r") {
            session.exit_status_request(id, 0)?;
            session.close(id)?;
        } else if self.line.ends_with(b"crash\r") {
            return Err(russh::Error::Disconnect);
        }
        Ok(())
    }
}
