use std::net::IpAddr;
use std::pin::Pin;
use std::process::Stdio;
use std::task::{Context, Poll};

use base64::{Engine, engine::general_purpose::STANDARD};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, lookup_host};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use zeroize::Zeroizing;

use crate::{Endpoint, Error, Proxy, ProxyCredentials};

pub(crate) trait Transport: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Transport for T {}
pub(crate) type Stream = Box<dyn Transport>;

pub(crate) async fn tcp(endpoint: &Endpoint) -> Result<TcpStream, Error> {
    let addresses: Vec<_> = lookup_host((endpoint.host.as_str(), endpoint.port))
        .await
        .map_err(|_| Error::Dns)?
        .collect();
    if addresses.is_empty() {
        return Err(Error::Dns);
    }
    let socket = TcpStream::connect(addresses.as_slice())
        .await
        .map_err(|_| Error::Connect)?;
    socket.set_nodelay(true).map_err(|_| Error::Connect)?;
    Ok(socket)
}

pub(crate) async fn open(proxy: Option<Proxy>, endpoint: &Endpoint) -> Result<Stream, Error> {
    match proxy {
        None => Ok(Box::new(tcp(endpoint).await?)),
        Some(Proxy::Socks5 {
            endpoint: proxy,
            credentials,
        }) => {
            let mut socket = tcp(&proxy).await?;
            socks5(&mut socket, endpoint, credentials.as_ref())
                .await
                .map_err(|_| Error::Proxy)?;
            Ok(Box::new(socket))
        }
        Some(Proxy::HttpConnect {
            endpoint: proxy,
            credentials,
        }) => {
            let mut socket = tcp(&proxy).await?;
            http_connect(&mut socket, endpoint, credentials.as_ref()).await?;
            Ok(Box::new(socket))
        }
        Some(Proxy::Command { program, args }) => {
            // Windows may route batch files through cmd.exe even via Command.
            if cfg!(windows)
                && !program
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
            {
                return Err(Error::Proxy);
            }
            let args = args
                .iter()
                .map(|arg| expand(arg, endpoint))
                .collect::<Result<Vec<_>, _>>()?;
            let mut command = Command::new(program);
            // CREATE_NO_WINDOW: an app without a console would otherwise open one.
            #[cfg(windows)]
            command.creation_flags(0x0800_0000);
            let mut child = command
                .args(args)
                .kill_on_drop(true)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|_| Error::Proxy)?;
            let stdin = child.stdin.take().ok_or(Error::Proxy)?;
            let stdout = child.stdout.take().ok_or(Error::Proxy)?;
            Ok(Box::new(CommandIo {
                stdin: Some(stdin),
                stdout,
                _child: child,
            }))
        }
    }
}

struct CommandIo {
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    _child: Child,
}

impl AsyncRead for CommandIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, bytes)
    }
}

impl AsyncWrite for CommandIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let stdin = self.stdin.as_mut().ok_or(std::io::ErrorKind::BrokenPipe)?;
        Pin::new(stdin).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut self.stdin {
            Some(stdin) => Pin::new(stdin).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        self.stdin.take();
        Poll::Ready(Ok(()))
    }
}

fn expand(template: &str, endpoint: &Endpoint) -> Result<String, Error> {
    let mut expanded = String::new();
    let mut chars = template.chars();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            expanded.push(ch);
            continue;
        }
        match chars.next() {
            Some('h') => {
                // A restricted host token is safe even when the user explicitly
                // configures a shell as the executable.
                if endpoint.host.starts_with('-')
                    || endpoint.host.is_empty()
                    || !endpoint.host.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':')
                    })
                {
                    return Err(Error::Proxy);
                }
                expanded.push_str(&endpoint.host);
            }
            Some('p') => expanded.push_str(&endpoint.port.to_string()),
            Some('%') => expanded.push('%'),
            _ => return Err(Error::Proxy),
        }
    }
    Ok(expanded)
}

async fn socks5(
    stream: &mut TcpStream,
    endpoint: &Endpoint,
    credentials: Option<&ProxyCredentials>,
) -> std::io::Result<()> {
    let method = if credentials.is_some() { 2 } else { 0 };
    stream.write_all(&[5, 1, method]).await?;
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).await?;
    if reply != [5, method] {
        return Err(invalid());
    }
    if let Some(credentials) = credentials {
        let username = credentials.username.expose().as_bytes();
        let password = credentials.password.expose().as_bytes();
        let mut request = Zeroizing::new(Vec::with_capacity(513));
        request.push(1);
        append_string(&mut request, username)?;
        append_string(&mut request, password)?;
        stream.write_all(&request).await?;
        stream.read_exact(&mut reply).await?;
        if reply != [1, 0] {
            return Err(invalid());
        }
    }
    let mut request = vec![5, 1, 0];
    match endpoint.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend(ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend(ip.octets());
        }
        Err(_) => {
            request.push(3);
            append_string(&mut request, endpoint.host.as_bytes())?;
        }
    }
    request.extend(endpoint.port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    if header[..3] != [5, 0, 0] {
        return Err(invalid());
    }
    read_socks_address(stream, header[3]).await?;
    Ok(())
}

fn append_string(buffer: &mut Vec<u8>, bytes: &[u8]) -> std::io::Result<()> {
    if bytes.is_empty() {
        return Err(invalid());
    }
    buffer.push(u8::try_from(bytes.len()).map_err(|_| invalid())?);
    buffer.extend_from_slice(bytes);
    Ok(())
}

fn invalid() -> std::io::Error {
    std::io::ErrorKind::InvalidData.into()
}

pub(crate) async fn read_socks_address(
    stream: &mut TcpStream,
    kind: u8,
) -> std::io::Result<Endpoint> {
    let host = match kind {
        1 => std::net::Ipv4Addr::from(stream.read_u32().await?).to_string(),
        4 => std::net::Ipv6Addr::from(stream.read_u128().await?).to_string(),
        3 => {
            let mut bytes = vec![0; stream.read_u8().await?.into()];
            stream.read_exact(&mut bytes).await?;
            let host = String::from_utf8(bytes).map_err(|_| invalid())?;
            if host.is_empty() || host.bytes().any(|b| b.is_ascii_control()) {
                return Err(invalid());
            }
            host
        }
        _ => return Err(invalid()),
    };
    Ok(Endpoint {
        host,
        port: stream.read_u16().await?,
    })
}

async fn http_connect(
    socket: &mut TcpStream,
    endpoint: &Endpoint,
    credentials: Option<&ProxyCredentials>,
) -> Result<(), Error> {
    let host = &endpoint.host;
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
    {
        return Err(Error::Proxy);
    }
    let authority = if host.contains(':') {
        format!("[{host}]:{}", endpoint.port)
    } else {
        format!("{host}:{}", endpoint.port)
    };
    let mut request = Zeroizing::new(format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
    ));
    if let Some(credentials) = credentials {
        if credentials.username.expose().contains(':') {
            return Err(Error::Proxy);
        }
        let plain = Zeroizing::new(format!(
            "{}:{}",
            credentials.username.expose(),
            credentials.password.expose()
        ));
        request.reserve(32 + base64::encoded_len(plain.len(), true).ok_or(Error::Proxy)?);
        request.push_str("Proxy-Authorization: Basic ");
        STANDARD.encode_string(plain.as_bytes(), &mut request);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    socket
        .write_all(request.as_bytes())
        .await
        .map_err(|_| Error::Proxy)?;
    let mut header = Vec::new();
    while header.len() < 16 * 1024 {
        // Preserve an SSH banner already sent immediately after the headers.
        header.push(socket.read_u8().await.map_err(|_| Error::Proxy)?);
        if header.ends_with(b"\r\n\r\n") {
            let mut fields = header
                .split(|&byte| byte == b'\n')
                .next()
                .ok_or(Error::Proxy)?
                .split(|&byte| byte == b' ');
            let version = fields.next();
            let status = fields.next().ok_or(Error::Proxy)?;
            return if matches!(version, Some(b"HTTP/1.0" | b"HTTP/1.1"))
                && matches!(status, [b'2', a, b] if a.is_ascii_digit() && b.is_ascii_digit())
            {
                Ok(())
            } else {
                Err(Error::Proxy)
            };
        }
    }
    Err(Error::Proxy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_substitutions_keep_the_host_a_literal_token() {
        let mut endpoint = Endpoint {
            host: "ssh.example".to_owned(),
            port: 2222,
        };
        assert_eq!(
            expand("--target=%h:%p%%", &endpoint).expect("expand"),
            "--target=ssh.example:2222%"
        );
        assert_eq!(expand("%x", &endpoint), Err(Error::Proxy));
        for host in [
            "x; whoami",
            "x&whoami",
            "$(whoami)",
            "%PATH%",
            "-v",
            "x\nwhoami",
        ] {
            endpoint.host = host.to_owned();
            assert_eq!(expand("%h", &endpoint), Err(Error::Proxy));
        }
    }
}
