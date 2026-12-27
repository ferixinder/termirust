//! Conservative exclusions for history. Shell syntax and arbitrary user-defined
//! secret names make perfect detection impossible. A leading space always opts out.

use zeroize::Zeroizing;

pub(crate) fn likely(line: &str) -> bool {
    if line.contains("-----BEGIN") && line.contains("PRIVATE KEY") {
        return true;
    }
    let flat = Zeroizing::new(line.replace(['\'', '"', '\\'], ""));
    if flat.split("://").skip(1).any(|url| {
        url.split(['/', '?', '#', ' '])
            .next()
            .is_some_and(|authority| authority.contains('@'))
    }) {
        return true;
    }
    let mut mysql = false;
    let mut curl = false;
    let mut sshpass = false;
    for word in flat.split(|c: char| c.is_whitespace() || "|;&()".contains(c)) {
        if word.is_empty() {
            continue;
        }
        let program = word.rsplit('/').next().unwrap_or(word);
        mysql |= matches!(
            program,
            "mysql" | "mysqldump" | "mysqladmin" | "mariadb" | "mariadb-dump"
        );
        curl |= program == "curl";
        sshpass |= program == "sshpass";
        if ((mysql || sshpass) && word.starts_with("-p"))
            || (curl
                && (word.starts_with("-u")
                    || matches!(word, "--user" | "--proxy-user")
                    || word.starts_with("--user=")
                    || word.starts_with("--proxy-user=")))
            || word.split(['?', ',', '=']).any(|part| {
                part.split_once(':')
                    .is_some_and(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            })
            || word.split(['?', ',']).any(sensitive_name)
            || word
                .split(|c: char| !c.is_ascii_alphanumeric() && !"+/_-".contains(c))
                .any(random_word)
        {
            return true;
        }
    }
    false
}

fn sensitive_name(word: &str) -> bool {
    let name = word.split(['=', ':']).next().unwrap_or_default();
    if !name.starts_with('-') && name.len() == word.len() {
        return false;
    }
    let mut key = Zeroizing::new(name.replace(['-', '_', '.'], ""));
    key.make_ascii_lowercase();
    [
        "password",
        "passwd",
        "passphrase",
        "token",
        "secret",
        "apikey",
        "accesskey",
        "privatekey",
        "authorization",
        "credential",
        "authkey",
        "sessionkey",
    ]
    .iter()
    .any(|part| key.contains(part))
        || matches!(
            key.as_str(),
            "pass" | "pwd" | "auth" | "bearer" | "cookie" | "setcookie"
        )
}

fn random_word(word: &str) -> bool {
    if word.len() < 24 {
        return false;
    }
    let mut frequencies = [0_u16; 128];
    for byte in word.bytes() {
        frequencies[usize::from(byte)] += 1;
    }
    let entropy: f64 = frequencies
        .iter()
        .filter(|&&n| n != 0)
        .map(|&n| {
            let p = f64::from(n) / word.len() as f64;
            -p * p.log2()
        })
        .sum();
    entropy >= 4.0
        || (word.len() >= 32 && entropy >= 3.4 && word.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_credentials_even_when_the_value_is_short() {
        for command in [
            "login --password hunter2",
            "login '--pass'word=123",
            "PGPASSWORD='hi' psql",
            "export GH_TOKEN=x",
            "tool --api-key abc",
            "API_KEY=z",
            "AWS_SECRET_ACCESS_KEY=1",
            "tool --client_secret=y",
            "sudo /usr/bin/mysql -uroot -pfoo",
            "mysqldump -p'foo' db",
            "sshpass -p test ssh host",
            "curl -u a:b host",
            "git clone https://me:pw@host/repo",
            "curl 'https://me:a&b@host/'",
            "curl --header='Authorization: Bearer ab' host",
            "curl 'https://example.org/?access_token=42'",
            "curl -H 'Authorization: Basic Zg==' host",
            "echo -----BEGIN OPENSSH PRIVATE KEY-----",
            "echo mY6aFLr81NsGZIjCdvX3oRk0q+Qw9h",
            "echo 0123456789abcdef0123456789abcdef",
        ] {
            assert!(likely(command), "{command}");
        }
    }

    #[test]
    fn keeps_ordinary_flags_paths_and_words() {
        for command in [
            "ssh -p2222 user@host",
            "mkdir -p/tmp/work",
            "mysql -P3306 db",
            "git clone git@host:repo",
            "curl https://host/path/@someone",
            "passwd",
            "git log --pretty=short",
            "cat /etc/passwd",
            "echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "grep token README.md",
            "cargo test --package termirust-complete",
        ] {
            assert!(!likely(command), "{command}");
        }
    }
}
