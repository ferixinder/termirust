//! Local key generation and public key presentation.
use crate::Secret;
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey, ssh_key::LineEnding};

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Ed25519,
    Rsa,
    P256,
}

/// A new private key as OpenSSH PEM, encrypted when `pass` is not empty.
pub fn generate(kind: Kind, pass: &str) -> Option<Secret> {
    let algorithm = match kind {
        Kind::Ed25519 => Algorithm::Ed25519,
        Kind::Rsa => Algorithm::Rsa { hash: None },
        Kind::P256 => Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        },
    };
    let mut rng = rand::rng();
    let key = PrivateKey::random(&mut rng, algorithm).ok()?;
    let key = if pass.is_empty() {
        key
    } else {
        key.encrypt(&mut rng, pass).ok()?
    };
    key.to_openssh(LineEnding::LF).ok().map(Secret)
}

/// The line for `authorized_keys` and the fingerprint. The comment is made of safe characters.
pub fn public(private: &str, pass: Option<&str>, name: &str) -> Option<(String, String)> {
    let key = PrivateKey::from_openssh(private)
        .or_else(|_| russh::keys::decode_secret_key(private, pass))
        .ok()?;
    let public = PublicKey::new(key.public_key().key_data().clone(), "");
    let comment: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || " ._-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    Some((
        format!("{} {}", public.to_openssh().ok()?, comment),
        public.fingerprint(HashAlg::Sha256).to_string(),
    ))
}

pub(crate) fn validated(line: &str) -> Option<Vec<u8>> {
    let key = PublicKey::from_openssh(line).ok()?;
    if !matches!(
        key.algorithm(),
        Algorithm::Ed25519 | Algorithm::Rsa { .. } | Algorithm::Ecdsa { .. }
    ) {
        return None;
    }
    let mut fields = line.splitn(3, ' ');
    fields.next()?;
    fields.next()?;
    let comment = fields.next().unwrap_or_default();
    if !comment
        .chars()
        .all(|c| c.is_alphanumeric() || " ._-".contains(c))
        || key.to_openssh().ok()? != line
    {
        return None;
    }
    Some(format!("{line}\n").into_bytes())
}

// Only this fixed program is quoted for the login shell. Key data travels on stdin.
pub(crate) fn command() -> String {
    format!(
        "sh -c '{}'",
        include_str!("install.sh")
            .replace("\r\n", "\n")
            .replace('\'', "'\"'\"'")
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[cfg(unix)]
    #[test]
    fn append_only() {
        use std::{
            fs,
            io::Write,
            process::{Command, Stdio},
        };
        let home = std::env::temp_dir().join(format!("termirust-{}", std::process::id()));
        fs::create_dir(&home).unwrap();
        let path = home.join(".ssh/authorized_keys");
        let run = || {
            let mut child = Command::new("sh")
                .args(["-c", &command()])
                .env("HOME", &home)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(b"ssh-ed25519 AAAA test\n")
                .unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            out.stdout
        };
        assert_eq!(run(), b"added\n");
        fs::write(&path, "old").unwrap();
        assert_eq!(run(), b"added\n");
        assert_eq!(run(), b"present\n");
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "old\nssh-ed25519 AAAA test\n"
        );
        // Behind options it counts, in a comment it does not.
        for (content, expected) in [
            (
                "from=\"10.0.0.1\",no-pty ssh-ed25519 AAAA other\n",
                "present\n",
            ),
            (
                "command=\"echo \\\"ssh-a b\\\" ssh-c d\" ssh-ed25519 AAAA x\n",
                "present\n",
            ),
            ("# ssh-ed25519 AAAA test\n", "added\n"),
            ("ssh-ed25519 AAAAB test\n", "added\n"),
            ("ssh-rsa AAAAB for ssh-ed25519 AAAA\n", "added\n"),
        ] {
            fs::write(&path, content).unwrap();
            assert_eq!(run(), expected.as_bytes(), "{content}");
            assert!(fs::read_to_string(&path).unwrap().starts_with(content));
        }
        use std::os::unix::fs::PermissionsExt as _;
        fs::remove_dir_all(home.join(".ssh")).unwrap();
        run();
        for (path, mode) in [(home.join(".ssh"), 0o700), (path, 0o600)] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                mode
            );
        }
        fs::remove_dir_all(home).unwrap();
    }
    #[test]
    fn round_trip() {
        for kind in [Kind::Ed25519, Kind::P256, Kind::Rsa] {
            for pass in ["", "test secret"] {
                let pem = generate(kind, pass).unwrap();
                let key = russh::keys::decode_secret_key(
                    pem.expose(),
                    (!pass.is_empty()).then_some(pass),
                )
                .unwrap();
                let (line, fp) = public(pem.expose(), None, "my key\n$(evil)'").unwrap();
                assert!(validated(&line).is_some());
                assert!(validated(&format!("{line}\ncommand")).is_none());
                assert!(validated(&format!("{line};evil")).is_none());
                assert!(line.ends_with(" my key___evil__"));
                assert_eq!(
                    fp,
                    key.public_key().fingerprint(HashAlg::Sha256).to_string()
                );
                assert_eq!(format!("{:?}", pem), "Secret([redacted])");
            }
        }
    }
}
