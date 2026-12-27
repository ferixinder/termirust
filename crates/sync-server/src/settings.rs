//! What the admin decides: a TOML file, environment variables, or both.
use std::{env, net::IpAddr, net::SocketAddr, path::PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use axum::http::HeaderName;
use serde::Deserialize;
use termirust_sync_protocol::Endpoint;

pub enum Tls {
    /// Clients know the key from the setup code, so nobody has to sign it.
    SelfSigned,
    /// A certificate that a public authority signed for the host.
    Files { certificate: PathBuf, key: PathBuf },
    /// Something in front of this server ends TLS. Only it may connect.
    Proxy {
        peers: Vec<IpAddr>,
        header: HeaderName,
    },
}

pub struct Settings {
    pub data: PathBuf,
    /// The address that the clients use, such as `https://sync.example.org:8443`.
    pub origin: String,
    pub listen: SocketAddr,
    pub accounts: u32,
    pub tls: Tls,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    data: Option<PathBuf>,
    origin: Option<String>,
    listen: Option<String>,
    accounts: Option<u32>,
    tls: Option<String>,
    certificate: Option<PathBuf>,
    key: Option<PathBuf>,
    private_network: Option<bool>,
    trusted_proxies: Option<Vec<IpAddr>>,
    client_ip_header: Option<String>,
}

impl Settings {
    /// The environment wins over the file.
    pub fn load(file: Option<PathBuf>) -> Result<Self> {
        let var = |name: &str| env::var(format!("TERMIRUST_SYNC_{name}")).ok();
        let file = file.or_else(|| var("CONFIG").map(PathBuf::from));
        let text = match &file {
            Some(path) => {
                std::fs::read_to_string(path).context("cannot read the configuration file")?
            }
            None => String::new(),
        };
        Self::parse(&text, var)
    }

    pub fn parse(text: &str, var: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let mut raw: Raw = toml::from_str(text).map_err(|e: toml::de::Error| {
            let line = e.span().map_or(1, |span| {
                text.as_bytes()[..span.start]
                    .iter()
                    .filter(|b| **b == b'\n')
                    .count()
                    + 1
            });
            anyhow::anyhow!("invalid configuration near line {line}, check field names and values")
        })?;
        let path = |name| var(name).map(PathBuf::from);
        raw.data = path("DATA").or(raw.data);
        raw.origin = var("ORIGIN").or(raw.origin);
        raw.listen = var("LISTEN").or(raw.listen);
        raw.tls = var("TLS").or(raw.tls);
        raw.certificate = path("CERTIFICATE").or(raw.certificate);
        raw.key = path("KEY").or(raw.key);
        raw.client_ip_header = var("CLIENT_IP_HEADER").or(raw.client_ip_header);
        if let Some(value) = var("PRIVATE_NETWORK") {
            raw.private_network = Some(
                value
                    .parse()
                    .context("private_network must be true or false")?,
            );
        }
        if let Some(accounts) = var("ACCOUNTS") {
            raw.accounts = Some(accounts.parse().context("accounts is not a number")?);
        }
        if let Some(list) = var("TRUSTED_PROXIES") {
            let list = list.split(',').map(|ip| ip.trim().parse());
            let list = list.collect::<Result<_, _>>();
            raw.trusted_proxies = Some(list.context("trusted_proxies needs IP addresses")?);
        }
        raw.check()
    }
}

impl Raw {
    fn check(self) -> Result<Settings> {
        let origin = self.origin.context("origin is not set")?;
        let origin = origin.trim_end_matches('/').to_owned();
        ensure!(
            Endpoint::new(&origin, [0; 32]).is_ok(),
            "origin must be a lowercase HTTPS origin without a path or explicit port 443"
        );
        let mode = self.tls.as_deref().unwrap_or("self-signed");
        ensure!(
            mode == "files" || self.certificate.is_none() && self.key.is_none(),
            "certificate and key only belong to tls = \"files\""
        );
        ensure!(
            mode == "proxy" || self.trusted_proxies.is_none() && self.client_ip_header.is_none(),
            "trusted_proxies and client_ip_header only belong to tls = \"proxy\""
        );
        let listen: SocketAddr = self
            .listen
            .as_deref()
            .unwrap_or("127.0.0.1:8443")
            .parse()
            .context("listen must be an IP address and port")?;
        ensure!(
            mode == "proxy" || self.private_network.is_none(),
            "private_network requires proxy mode"
        );
        ensure!(
            mode != "proxy"
                || listen.ip().to_canonical().is_loopback()
                || self.private_network == Some(true),
            "proxy mode requires a loopback listener or private_network = true on an isolated container network"
        );
        ensure!(self.accounts != Some(0), "accounts must be positive");
        let tls = match mode {
            "self-signed" => Tls::SelfSigned,
            "files" => Tls::Files {
                certificate: self.certificate.context("certificate is not set")?,
                key: self.key.context("key is not set")?,
            },
            "proxy" => Tls::Proxy {
                peers: self
                    .trusted_proxies
                    .filter(|peers| !peers.is_empty())
                    .context("trusted_proxies has to name the address of the proxy")?,
                header: self
                    .client_ip_header
                    .context("client_ip_header is not set, for example \"x-real-ip\"")?
                    .parse()
                    .context("client_ip_header is not the name of a header")?,
            },
            _ => bail!("tls has to be \"self-signed\", \"files\" or \"proxy\""),
        };
        Ok(Settings {
            data: self.data.context("data is not set")?,
            origin,
            listen,
            accounts: self.accounts.unwrap_or(8),
            tls,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str, vars: &[(&str, &str)]) -> Result<Settings> {
        Settings::parse(text, |name| {
            let var = vars.iter().find(|(key, _)| *key == name);
            var.map(|(_, value)| (*value).to_owned())
        })
    }

    #[test]
    fn a_file_and_the_environment_are_combined() {
        let text = "data = '/data'\norigin = 'https://a.example/'\naccounts = 3";
        let settings = parse(text, &[]).expect("valid");
        assert_eq!(settings.origin, "https://a.example");
        assert_eq!(settings.listen.to_string(), "127.0.0.1:8443");
        assert_eq!(settings.accounts, 3);
        assert!(matches!(settings.tls, Tls::SelfSigned));

        let vars = [
            ("DATA", "/other"),
            ("ORIGIN", "https://[fd00::1]:8443"),
            ("LISTEN", "0.0.0.0:80"),
            ("TLS", "proxy"),
            ("PRIVATE_NETWORK", "true"),
            ("TRUSTED_PROXIES", "127.0.0.1, ::1"),
            ("CLIENT_IP_HEADER", "X-Real-IP"),
        ];
        let settings = parse(text, &vars).expect("valid");
        assert_eq!(settings.data, PathBuf::from("/other"));
        assert_eq!(settings.origin, "https://[fd00::1]:8443");
        assert!(matches!(
            settings.tls,
            Tls::Proxy { peers, header } if peers.len() == 2 && header == "x-real-ip"
        ));
    }

    #[test]
    fn plaintext_requires_explicit_consent_off_loopback() {
        let proxy = "data = '/data'\norigin = 'https://a.example'\ntls = 'proxy'\ntrusted_proxies = ['127.0.0.1']\nclient_ip_header = 'x-real-ip'";
        assert!(parse(proxy, &[]).is_ok());
        let public = format!("{proxy}\nlisten = '0.0.0.0:8443'");
        assert!(parse(&public, &[]).is_err());
        assert!(parse(&public, &[("PRIVATE_NETWORK", "false")]).is_err());
        assert!(parse(&format!("{public}\nprivate_network = true"), &[]).is_ok());
    }

    #[test]
    fn half_a_configuration_is_refused() {
        let base = "data = '/data'\norigin = 'https://a.example'\n";
        assert!(parse(base, &[]).is_ok());
        assert!(parse("", &[]).is_err());
        for wrong in [
            "orign = 'x'",
            "listen = '8443'",
            "tls = 'none'",
            "tls = 'files'",
            "tls = 'proxy'",
            "tls = 'proxy'\nclient_ip_header = 'x-real-ip'\ntrusted_proxies = []",
            // Would be ignored, although the admin counts on it.
            "certificate = 'a.pem'",
            "trusted_proxies = ['127.0.0.1']",
        ] {
            assert!(parse(&format!("{base}{wrong}"), &[]).is_err(), "{wrong}");
        }
        for origin in ["http://a.example", "https://a.example/x", "a.example"] {
            assert!(parse(base, &[("ORIGIN", origin)]).is_err(), "{origin}");
        }
    }
}
