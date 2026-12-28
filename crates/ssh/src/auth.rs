use std::sync::Arc;
use std::time::Duration;

use russh::client::{AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::keys::agent::{AgentIdentity, AgentSessionBinding};
use russh::keys::{Algorithm, Certificate, HashAlg, PrivateKey, PrivateKeyWithHashAlg};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::connect::Handler;
use crate::runtime::deadline;
use crate::{Auth, Error, InteractivePrompt, MethodKind, Peer, Prompter, Question, Secret};

type Agent = Box<dyn AgentStream + Send + Unpin>;
pub(crate) const SESSION_BIND: &[u8] = b"\x1b\0\0\0\x18session-bind@openssh.com";

pub(crate) async fn open_agent() -> Result<Agent, Error> {
    #[cfg(unix)]
    {
        AgentClient::connect_env()
            .await
            .map(AgentClient::into_inner)
            .map_err(|_| Error::AgentUnavailable)
    }
    #[cfg(windows)]
    {
        if let Ok(agent) = AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await {
            return Ok(agent.into_inner());
        }
        AgentClient::connect_pageant()
            .await
            .map(AgentClient::into_inner)
            .map_err(|_| Error::AgentUnavailable)
    }
    #[cfg(not(any(unix, windows)))]
    Err(Error::AgentUnavailable)
}

pub(crate) async fn bind_agent(
    agent: &mut (impl AgentStream + Unpin),
    binding: &AgentSessionBinding,
    forwarding: bool,
) -> Result<bool, Error> {
    // russh maps every non-success reply to AgentFailure. Only explicit refusals
    // permit us to keep using an unbound connection.
    let mut frame = vec![0; 4];
    frame.extend_from_slice(SESSION_BIND);
    for field in [
        binding.host_key(),
        binding.session_id(),
        binding.signature(),
    ] {
        frame.extend_from_slice(&(field.len() as u32).to_be_bytes());
        frame.extend_from_slice(field);
    }
    frame.push(u8::from(forwarding));
    let len = frame.len() - 4;
    frame[..4].copy_from_slice(&(len as u32).to_be_bytes());
    agent
        .write_all(&frame)
        .await
        .map_err(|_| Error::AgentUnavailable)?;
    agent.flush().await.map_err(|_| Error::AgentUnavailable)?;
    if agent.read_u32().await.ok() != Some(1) {
        return Err(Error::AgentUnavailable);
    }
    match agent.read_u8().await {
        Ok(6) => Ok(true),
        Ok(5 | 28) => Ok(false),
        _ => Err(Error::AgentUnavailable),
    }
}

pub(crate) async fn authenticate(
    handle: &mut Handle<Handler>,
    peer: &Peer,
    methods: Vec<Auth>,
    legacy: bool,
    prompter: &dyn Prompter,
    timeout: Duration,
) -> Result<(), Error> {
    let mut result = deadline(timeout, async {
        Ok(handle.authenticate_none(&peer.username).await?)
    })
    .await?;
    // A successful anonymous login cannot verify possession of a key.
    if matches!(methods.as_slice(), [Auth::Key { .. }]) && matches!(result, AuthResult::Success) {
        return Err(Error::AuthFailed {
            remaining: Vec::new(),
        });
    }
    let mut credential_error = None;
    let mut rsa_hashes = None;
    for method in methods {
        let AuthResult::Failure {
            remaining_methods, ..
        } = &result
        else {
            return Ok(());
        };
        let kind = match &method {
            Auth::Agent | Auth::Key { .. } => MethodKind::PublicKey,
            Auth::Password(_) => MethodKind::Password,
            Auth::KeyboardInteractive => MethodKind::KeyboardInteractive,
        };
        if !remaining_methods.contains(&kind) {
            continue;
        }
        let attempt = match method {
            Auth::Agent => {
                deadline(
                    timeout,
                    agent_auth(handle, &peer.username, legacy, &mut rsa_hashes),
                )
                .await
            }
            Auth::Key {
                private_key,
                passphrase,
                certificate,
            } => {
                let key = load_key(private_key, passphrase, prompter, peer).await;
                match key {
                    Ok(key) => {
                        deadline(
                            timeout,
                            key_auth(
                                handle,
                                &peer.username,
                                key,
                                certificate,
                                legacy,
                                &mut rsa_hashes,
                            ),
                        )
                        .await
                    }
                    Err(error) => Err(error),
                }
            }
            Auth::Password(password) => {
                let password = match password {
                    Some(password) => password,
                    None => prompter
                        .password(peer.clone())
                        .await
                        .ok_or(Error::Cancelled)?,
                };
                deadline(timeout, async {
                    Ok(Some(
                        handle
                            .authenticate_password(&peer.username, password.expose())
                            .await?,
                    ))
                })
                .await
            }
            Auth::KeyboardInteractive => {
                interactive(handle, peer, prompter, timeout).await.map(Some)
            }
        };
        match attempt {
            Ok(Some(reply)) => {
                result = reply;
                credential_error = None;
            }
            Ok(None) => {}
            Err(
                error @ (Error::WrongPassphrase | Error::KeyUnreadable | Error::AgentUnavailable),
            ) => {
                credential_error = Some(error);
            }
            Err(error) => return Err(error),
        }
    }
    match result {
        AuthResult::Success => Ok(()),
        AuthResult::Failure {
            remaining_methods, ..
        } => Err(credential_error.unwrap_or_else(|| Error::AuthFailed {
            remaining: remaining_methods.to_vec(),
        })),
    }
}

/// Limit UTF-8 bytes after removing terminal sequences and directional controls.
pub(crate) fn display_text(input: &str, limit: usize, multiline: bool) -> String {
    let mut output = String::new();
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        let control = if ch == '\x1b' {
            match chars.next() {
                Some(c @ '@'..='_') => char::from(c as u8 + 0x40),
                Some(' '..='/') => {
                    while chars.next_if(|c| (' '..='/').contains(c)).is_some() {}
                    chars.next_if(|c| ('0'..='~').contains(c));
                    continue;
                }
                _ => continue,
            }
        } else {
            ch
        };
        match control {
            '\u{9b}' => {
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            '\u{90}' | '\u{98}' | '\u{9d}'..='\u{9f}' => {
                while let Some(c) = chars.next() {
                    if matches!(c, '\x07' | '\u{9c}')
                        || c == '\x1b' && chars.next_if_eq(&'\\').is_some()
                    {
                        break;
                    }
                }
            }
            '\u{61c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => {}
            c if c.is_control() && !(multiline && c == '\n') => {}
            c => {
                if output.len() + c.len_utf8() > limit {
                    break;
                }
                output.push(c);
            }
        }
    }
    output
}

async fn interactive(
    handle: &mut Handle<Handler>,
    peer: &Peer,
    prompter: &dyn Prompter,
    timeout: Duration,
) -> Result<AuthResult, Error> {
    use KeyboardInteractiveAuthResponse as Response;
    let mut remaining = timeout;
    let mut rounds = 0;
    let mut start = Instant::now();
    let mut response = deadline(remaining, async {
        Ok(handle
            .authenticate_keyboard_interactive_start(&peer.username, None)
            .await?)
    })
    .await?;
    loop {
        remaining = remaining
            .checked_sub(start.elapsed())
            .ok_or(Error::Timeout)?;
        response = match response {
            Response::Success => return Ok(AuthResult::Success),
            Response::Failure {
                remaining_methods,
                partial_success,
            } => {
                return Ok(AuthResult::Failure {
                    remaining_methods,
                    partial_success,
                });
            }
            Response::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                rounds += 1;
                let count = prompts.len();
                if rounds > 16 || count > 32 {
                    return Err(Error::Protocol);
                }
                let answers = if count == 0 {
                    Vec::new()
                } else {
                    prompter
                        .keyboard_interactive(InteractivePrompt {
                            peer: peer.clone(),
                            name: display_text(&name, 256, false),
                            instructions: display_text(&instructions, 4096, true),
                            questions: prompts
                                .into_iter()
                                .map(|prompt| Question {
                                    text: display_text(&prompt.prompt, 1024, false),
                                    echo: prompt.echo,
                                })
                                .collect(),
                        })
                        .await
                        .ok_or(Error::Cancelled)?
                };
                if answers.len() != count {
                    return Err(Error::Protocol);
                }
                let responses = answers
                    .into_iter()
                    .map(|value| value.expose().to_owned())
                    .collect();
                start = Instant::now();
                deadline(remaining, async {
                    Ok(handle
                        .authenticate_keyboard_interactive_respond(responses)
                        .await?)
                })
                .await?
            }
        };
    }
}

async fn load_key(
    text: Secret,
    passphrase: Option<Secret>,
    prompter: &dyn Prompter,
    peer: &Peer,
) -> Result<Arc<PrivateKey>, Error> {
    let (text, unencrypted) = tokio::task::spawn_blocking(move || {
        let pem = text.expose().trim();
        let key = russh::keys::decode_secret_key(pem, None).map_err(|error| {
            use russh::keys::Error as KeyError;
            if matches!(
                error,
                KeyError::KeyIsEncrypted | KeyError::SshKey(russh::keys::ssh_key::Error::Encrypted)
            ) || (pem.starts_with("PuTTY-User-Key-File-")
                && pem.lines().nth(1) == Some("Encryption: aes256-cbc"))
            {
                Error::WrongPassphrase
            } else {
                Error::KeyUnreadable
            }
        });
        (text, key)
    })
    .await
    .map_err(|_| Error::Runtime)?;
    match unencrypted {
        Ok(key) => return Ok(Arc::new(key)),
        Err(Error::WrongPassphrase) => {}
        Err(error) => return Err(error),
    }
    let passphrase = match passphrase {
        Some(value) => value,
        None => prompter
            .key_passphrase(peer.clone())
            .await
            .ok_or(Error::Cancelled)?,
    };
    tokio::task::spawn_blocking(move || {
        russh::keys::decode_secret_key(text.expose().trim(), Some(passphrase.expose()))
            .map(Arc::new)
            .map_err(|_| Error::WrongPassphrase)
    })
    .await
    .map_err(|_| Error::Runtime)?
}

async fn hashes(
    handle: &Handle<Handler>,
    algorithm: Algorithm,
    legacy: bool,
    cached: &mut Option<Vec<Option<HashAlg>>>,
) -> Result<Vec<Option<HashAlg>>, Error> {
    if !algorithm.is_rsa() {
        return Ok(vec![None]);
    }
    if let Some(hashes) = cached {
        return Ok(hashes.clone());
    }
    let hashes = match handle.best_supported_rsa_hash().await? {
        Some(Some(hash)) => vec![Some(hash)],
        Some(None) if legacy => vec![None],
        Some(None) => Vec::new(),
        None if legacy => vec![Some(HashAlg::Sha512), Some(HashAlg::Sha256), None],
        None => vec![Some(HashAlg::Sha512), Some(HashAlg::Sha256)],
    };
    *cached = Some(hashes.clone());
    Ok(hashes)
}

async fn key_auth(
    handle: &mut Handle<Handler>,
    username: &str,
    key: Arc<PrivateKey>,
    certificate: Option<String>,
    legacy: bool,
    rsa_hashes: &mut Option<Vec<Option<HashAlg>>>,
) -> Result<Option<AuthResult>, Error> {
    let certificate = certificate
        .map(|text| Certificate::from_openssh(&text).map_err(|_| Error::KeyUnreadable))
        .transpose()?;
    if let Some(cert) = &certificate {
        if cert.public_key() != key.public_key().key_data() {
            return Err(Error::KeyUnreadable);
        }
        if !legacy && cert.signature().algorithm() == (Algorithm::Rsa { hash: None }) {
            return Err(Error::KeyUnreadable);
        }
    }
    let mut result = None;
    for hash in hashes(handle, key.algorithm(), legacy, rsa_hashes).await? {
        let key = PrivateKeyWithHashAlg::new(key.clone(), hash);
        let reply = match &certificate {
            Some(cert) => {
                handle
                    .authenticate_openssh_cert(username, key, cert.clone())
                    .await?
            }
            None => handle.authenticate_publickey(username, key).await?,
        };
        if finished_key_attempt(&reply) {
            return Ok(Some(reply));
        }
        result = Some(reply);
    }
    Ok(result)
}

fn finished_key_attempt(reply: &AuthResult) -> bool {
    match reply {
        AuthResult::Success => true,
        AuthResult::Failure {
            remaining_methods,
            partial_success,
        } => *partial_success || !remaining_methods.contains(&MethodKind::PublicKey),
    }
}

async fn agent_auth(
    handle: &mut Handle<Handler>,
    username: &str,
    legacy: bool,
    rsa_hashes: &mut Option<Vec<Option<HashAlg>>>,
) -> Result<Option<AuthResult>, Error> {
    let mut agent = open_agent().await?;
    if let Some(binding) = handle.agent_session_binding() {
        bind_agent(&mut agent, binding, false).await?;
    }
    let mut agent = AgentClient::connect(agent);
    let identities = agent
        .request_identities()
        .await
        .map_err(|_| Error::AgentUnavailable)?;
    let mut result = None;
    let mut refused = false;
    'identity: for identity in identities {
        let algorithm = identity.public_key().algorithm();
        let certificate = match &identity {
            AgentIdentity::Certificate { certificate, .. } => Some(certificate),
            _ => None,
        };
        if !legacy
            && certificate
                .is_some_and(|cert| cert.signature().algorithm() == (Algorithm::Rsa { hash: None }))
        {
            continue;
        }
        for hash in hashes(handle, algorithm.clone(), legacy, rsa_hashes).await? {
            let reply = match &identity {
                AgentIdentity::PublicKey { key, .. } => {
                    handle
                        .authenticate_publickey_with(username, key.clone(), hash, &mut agent)
                        .await
                }
                AgentIdentity::Certificate { certificate, .. } => {
                    handle
                        .authenticate_certificate_with(
                            username,
                            certificate.clone(),
                            hash,
                            &mut agent,
                        )
                        .await
                }
            };
            let reply = match reply {
                Ok(reply) => reply,
                Err(russh::AgentAuthError::Key(russh::keys::Error::AgentFailure)) => {
                    refused = true;
                    continue 'identity;
                }
                Err(russh::AgentAuthError::Send(_)) => return Err(Error::Disconnected),
                Err(_) => return Err(Error::AgentUnavailable),
            };
            if finished_key_attempt(&reply) {
                return Ok(Some(reply));
            }
            result = Some(reply);
        }
    }
    if refused && result.is_none() {
        return Err(Error::AgentUnavailable);
    }
    Ok(result)
}
