use std::sync::Arc;
use std::time::Duration;

use russh::client::{AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::keys::{Algorithm, Certificate, HashAlg, PrivateKey, PrivateKeyWithHashAlg};

use crate::connect::Handler;
use crate::runtime::deadline;
use crate::{Auth, Error, InteractivePrompt, MethodKind, Peer, Prompter, Question, Secret};

pub(crate) type Agent = AgentClient<Box<dyn AgentStream + Send + Unpin>>;

pub(crate) async fn open_agent() -> Result<Agent, Error> {
    #[cfg(unix)]
    {
        AgentClient::connect_env()
            .await
            .map(AgentClient::dynamic)
            .map_err(|_| Error::AgentUnavailable)
    }
    #[cfg(windows)]
    {
        if let Ok(agent) = AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await {
            return Ok(agent.dynamic());
        }
        AgentClient::connect_pageant()
            .await
            .map(AgentClient::dynamic)
            .map_err(|_| Error::AgentUnavailable)
    }
    #[cfg(not(any(unix, windows)))]
    Err(Error::AgentUnavailable)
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
    let mut credential_error = None;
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
            Auth::Agent => deadline(timeout, agent_auth(handle, &peer.username, legacy)).await,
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
                            key_auth(handle, &peer.username, key, certificate, legacy),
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

async fn interactive(
    handle: &mut Handle<Handler>,
    peer: &Peer,
    prompter: &dyn Prompter,
    timeout: Duration,
) -> Result<AuthResult, Error> {
    use KeyboardInteractiveAuthResponse as Response;
    let mut response = deadline(timeout, async {
        Ok(handle
            .authenticate_keyboard_interactive_start(&peer.username, None)
            .await?)
    })
    .await?;
    loop {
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
                let count = prompts.len();
                let answers = if count == 0 {
                    Vec::new()
                } else {
                    prompter
                        .keyboard_interactive(InteractivePrompt {
                            peer: peer.clone(),
                            name,
                            instructions,
                            questions: prompts
                                .into_iter()
                                .map(|prompt| Question {
                                    text: prompt.prompt,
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
                deadline(timeout, async {
                    let answers = answers
                        .iter()
                        .map(|value| value.expose().to_owned())
                        .collect();
                    Ok(handle
                        .authenticate_keyboard_interactive_respond(answers)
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
        let key = russh::keys::decode_secret_key(text.expose(), None).map_err(|error| {
            use russh::keys::Error as KeyError;
            if matches!(
                error,
                KeyError::KeyIsEncrypted | KeyError::SshKey(russh::keys::ssh_key::Error::Encrypted)
            ) || (text.expose().starts_with("PuTTY-User-Key-File-")
                && text.expose().lines().nth(1) == Some("Encryption: aes256-cbc"))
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
        russh::keys::decode_secret_key(text.expose(), Some(passphrase.expose()))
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
) -> Result<Vec<Option<HashAlg>>, Error> {
    if !algorithm.is_rsa() {
        return Ok(vec![None]);
    }
    Ok(match handle.best_supported_rsa_hash().await? {
        Some(Some(hash)) => vec![Some(hash)],
        Some(None) if legacy => vec![None],
        Some(None) => Vec::new(),
        None if legacy => vec![Some(HashAlg::Sha512), Some(HashAlg::Sha256), None],
        None => vec![Some(HashAlg::Sha512), Some(HashAlg::Sha256)],
    })
}

async fn key_auth(
    handle: &mut Handle<Handler>,
    username: &str,
    key: Arc<PrivateKey>,
    certificate: Option<String>,
    legacy: bool,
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
    for hash in hashes(handle, key.algorithm(), legacy).await? {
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
) -> Result<Option<AuthResult>, Error> {
    let mut agent = open_agent().await?;
    if let Some(binding) = handle.agent_session_binding() {
        // Older agents do not implement the OpenSSH session-bind extension.
        let _ = agent.bind_session(binding, false).await;
    }
    let identities = agent
        .request_identities()
        .await
        .map_err(|_| Error::AgentUnavailable)?;
    let mut result = None;
    for identity in identities {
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
        for hash in hashes(handle, algorithm.clone(), legacy).await? {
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
            }
            .map_err(|_| {
                if handle.is_closed() {
                    Error::Disconnected
                } else {
                    Error::AgentUnavailable
                }
            })?;
            if finished_key_attempt(&reply) {
                return Ok(Some(reply));
            }
            result = Some(reply);
        }
    }
    Ok(result)
}
