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
    /// Everything typed into its shells.
    pub typed: Arc<Mutex<Vec<u8>>>,
    _runtime: Runtime,
}

impl Server {
    pub fn start() -> Self {
        let runtime = Runtime::new().expect("runtime");
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("host key");
        let mut config = server::Config::default();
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
            typed,
            _runtime: runtime,
        }
    }

    pub fn typed(&self) -> String {
        String::from_utf8_lossy(&self.typed.lock().expect("lock")).into_owned()
    }
}

struct Handler {
    typed: Arc<Mutex<Vec<u8>>>,
}

impl server::Handler for Handler {
    type Error = russh::Error;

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
        session.data(id, data.to_vec())?;
        let mut typed = self.typed.lock().expect("lock");
        typed.extend(data);
        if typed.ends_with(b"exit\r") {
            session.exit_status_request(id, 0)?;
            session.close(id)?;
        } else if typed.ends_with(b"crash\r") {
            return Err(russh::Error::Disconnect);
        }
        Ok(())
    }
}
