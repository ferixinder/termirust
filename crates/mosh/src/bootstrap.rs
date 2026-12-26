use std::ops::RangeInclusive;

use base64::Engine;
use base64::prelude::BASE64_STANDARD_NO_PAD;
use zeroize::Zeroizing;

use crate::Error;

/// The secret of one session, erased when dropped.
pub struct Key(pub(crate) Zeroizing<[u8; 16]>);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key([redacted])")
    }
}

#[derive(Clone, Debug)]
pub struct ServerOptions {
    /// The server program. A name is looked up in the PATH of the remote user.
    pub program: String,
    /// Used when the remote environment has no UTF-8 locale. The server does not start
    /// without one. Small Linux systems often only have `C.UTF-8`, which old macOS lacks.
    pub locale: String,
    /// How many colors programs may use, sent as part of TERM.
    pub colors: u16,
    /// `None` lets the server choose from 60000 to 61000.
    pub ports: Option<RangeInclusive<u16>>,
    /// Listen only on the address that the SSH connection came in on. Turn this off when
    /// the UDP packets go to another address than SSH, for example with a jump host.
    pub same_address: bool,
    /// Program and arguments to run instead of the login shell.
    pub command: Vec<String>,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            program: "mosh-server".into(),
            locale: "en_US.UTF-8".into(),
            colors: 256,
            ports: None,
            same_address: true,
            command: Vec::new(),
        }
    }
}

/// The command to run over SSH. It ends at once and leaves the server in the background.
pub fn server_command(options: &ServerOptions) -> String {
    let mut words = vec![options.program.clone(), "new".into()];
    if options.same_address {
        words.push("-s".into());
    }
    words.extend(["-c".into(), options.colors.to_string()]);
    if let Some(ports) = &options.ports {
        words.extend(["-p".into(), format!("{}:{}", ports.start(), ports.end())]);
    }
    for name in ["LANG", "LC_ALL"] {
        words.extend(["-l".into(), format!("{name}={}", options.locale)]);
    }
    if !options.command.is_empty() {
        words.push("--".into());
        words.extend(options.command.iter().cloned());
    }
    let words: Vec<_> = words.iter().map(|word| quote(word)).collect();
    words.join(" ")
}

fn quote(word: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_./:=+,@".contains(&b);
    if !word.is_empty() && word.bytes().all(plain) {
        return word.into();
    }
    let mut quoted = String::from("'");
    for c in word.chars() {
        match c {
            '\'' => quoted.push_str(r"'\''"),
            // Outside the quotes, because fish treats it as special inside.
            '\\' => quoted.push_str(r"'\\'"),
            c => quoted.push(c),
        }
    }
    quoted.push('\'');
    quoted
}

/// Finds the UDP port and the key in the output of the server. The output is a secret too,
/// so erase it afterwards.
pub fn parse(output: &[u8]) -> Result<(u16, Key), Error> {
    let mut answers = output
        .split(|&b| b == b'\n')
        .filter_map(|line| line.trim_ascii().strip_prefix(b"MOSH CONNECT "));
    let (Some(answer), None) = (answers.next(), answers.next()) else {
        return Err(Error::NoAnswer);
    };
    let (port, text) = std::str::from_utf8(answer)
        .ok()
        .and_then(|answer| answer.split_once(' '))
        .ok_or(Error::NoAnswer)?;
    let port: u16 = port.parse().map_err(|_| Error::NoAnswer)?;
    let mut decoded = Zeroizing::new([0; 18]);
    let length = BASE64_STANDARD_NO_PAD.decode_slice(text, &mut *decoded);
    if port == 0 || length != Ok(16) {
        return Err(Error::NoAnswer);
    }
    let mut key = Zeroizing::new([0; 16]);
    key.copy_from_slice(&decoded[..16]);
    Ok((port, Key(key)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_are_quoted() {
        assert_eq!(
            server_command(&ServerOptions::default()),
            "mosh-server new -s -c 256 -l LANG=en_US.UTF-8 -l LC_ALL=en_US.UTF-8"
        );
        let options = ServerOptions {
            program: "/opt/my tools/mosh-server".into(),
            locale: "$(id)".into(),
            colors: 8,
            ports: Some(60010..=60020),
            same_address: false,
            command: vec!["echo".into(), "it's".into(), r"a\".into(), String::new()],
        };
        assert_eq!(
            server_command(&options),
            r"'/opt/my tools/mosh-server' new -c 8 -p 60010:60020 -l 'LANG=$(id)' -l 'LC_ALL=$(id)' -- echo 'it'\''s' 'a'\\'' ''"
        );
    }

    #[test]
    fn reads_the_answer() {
        let output = b"Welcome\r\n\r\nMOSH CONNECT 60001 AAECAwQFBgcICQoLDA0ODw\r\n\nmosh-server\n";
        let (port, key) = parse(output).expect("answer");
        assert_eq!(port, 60001);
        assert_eq!(*key.0, std::array::from_fn(|i| i as u8));
        assert_eq!(format!("{key:?}"), "Key([redacted])");
    }

    #[test]
    fn rejects_other_output() {
        for output in [
            "",
            "sh: mosh-server: not found",
            "MOSH CONNECT ",
            "MOSH CONNECT 60001",
            "MOSH CONNECT 0 AAECAwQFBgcICQoLDA0ODw",
            "MOSH CONNECT 70000 AAECAwQFBgcICQoLDA0ODw",
            "MOSH CONNECT 60001 AAECAwQFBgcICQoLDA0OD",
            "MOSH CONNECT 60001 AAECAwQFBgcICQoLDA0ODw==",
            "MOSH CONNECT 60001 AAECAwQFBgcICQoLDA0ODwAA",
            "MOSH CONNECT 60001 AAECAwQFBgcICQoLDA0ODwAAAAAAAAAAAAAAAAAAAAAA",
            "MOSH CONNECT 60001 AAECAwQFBgcICQoLDA0OD!",
            "MOSH CONNECT 60001 AAECAwQFBgcICQoLDA0ODw x",
            "MOSH CONNECT 1 AAECAwQFBgcICQoLDA0ODw\nMOSH CONNECT 2 AAECAwQFBgcICQoLDA0ODw",
        ] {
            let result = parse(output.as_bytes());
            assert_eq!(result.err(), Some(Error::NoAnswer), "{output}");
        }
    }
}
