//! Termius encrypts single fields: `base64(4 1 | nonce[24] | XSalsa20-Poly1305)`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use crypto_secretbox::aead::{Aead as _, KeyInit as _};
use crypto_secretbox::{Nonce, XSalsa20Poly1305};
use zeroize::Zeroizing;

use super::Error;
use super::v8::Value;

const VERSION: [u8; 2] = [4, 1];
const NONCE: usize = 24;
const TAG: usize = 16;

pub(super) enum Field {
    /// Without the version.
    Encrypted(Vec<u8>),
    Plain,
    /// Long enough to be encrypted, but not in the known way.
    Unknown,
}

pub(super) fn classify(text: &str) -> Field {
    match STANDARD.decode(text) {
        Ok(bytes) if bytes.len() >= VERSION.len() + NONCE + TAG => match bytes.split_at(2) {
            (version, sealed) if version == VERSION => Field::Encrypted(sealed.to_vec()),
            _ => Field::Unknown,
        },
        _ => Field::Plain,
    }
}

pub(super) struct Cipher(XSalsa20Poly1305);

impl Cipher {
    /// `stored` is what Termius keeps in the system keychain: the key in base64, as UTF-8
    /// or UTF-16.
    pub fn from_keychain(stored: &[u8]) -> Option<Self> {
        let narrow: Zeroizing<Vec<u8>> =
            Zeroizing::new(stored.iter().copied().filter(|b| *b != 0).collect());
        let key = Zeroizing::new(STANDARD.decode(narrow.trim_ascii()).ok()?);
        XSalsa20Poly1305::new_from_slice(&key).ok().map(Self)
    }

    pub fn open(&self, sealed: &[u8]) -> Option<Zeroizing<String>> {
        let (nonce, body) = sealed.split_first_chunk::<NONCE>()?;
        let plain = self.0.decrypt(Nonce::from_slice(nonce), body).ok()?;
        match String::from_utf8(plain) {
            Ok(text) => Some(Zeroizing::new(text)),
            Err(err) => {
                drop(Zeroizing::new(err.into_bytes()));
                None
            }
        }
    }

    /// The text of a field, decrypted if necessary. An empty text is a normal value.
    pub fn text(&self, value: Option<&Value>) -> Result<Zeroizing<String>, Error> {
        Ok(match value {
            Some(Value::Text(text)) => match classify(text) {
                Field::Encrypted(sealed) => self.open(&sealed).ok_or(Error::Unreadable)?,
                Field::Plain | Field::Unknown => Zeroizing::new(text.clone()),
            },
            Some(Value::Number(n)) => Zeroizing::new(n.to_string()),
            _ => Zeroizing::default(),
        })
    }

    /// Like [`Self::text`], for fields where text in an unknown format means that Termius
    /// changed its encryption.
    pub fn secret(&self, value: Option<&Value>) -> Result<Zeroizing<String>, Error> {
        if let Some(Value::Text(text)) = value
            && matches!(classify(text), Field::Unknown)
        {
            return Err(Error::UnknownEncryption);
        }
        self.text(value)
    }
}

/// Encrypts fields for tests.
#[cfg(test)]
pub(super) mod testing {
    use super::*;

    pub const KEY: [u8; 32] = [7; 32];

    pub fn seal(text: &str) -> String {
        let nonce = [9; NONCE];
        let sealed = XSalsa20Poly1305::new(&KEY.into())
            .encrypt(Nonce::from_slice(&nonce), text.as_bytes())
            .expect("sealed");
        STANDARD.encode([VERSION.as_slice(), &nonce, &sealed].concat())
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{KEY, seal};
    use super::*;

    #[test]
    fn only_the_right_key_opens_a_field() {
        let sealed = seal("");
        let Field::Encrypted(sealed) = classify(&sealed) else {
            panic!("not recognised");
        };
        let cipher = Cipher::from_keychain(STANDARD.encode(KEY).as_bytes()).expect("key");
        assert_eq!(
            cipher.open(&sealed).as_deref().map(String::as_str),
            Some("")
        );
        let other = Cipher::from_keychain(STANDARD.encode([8; 32]).as_bytes()).expect("key");
        assert!(other.open(&sealed).is_none());
    }

    #[test]
    fn keys_are_read_as_utf8_and_utf16() {
        let text = STANDARD.encode(KEY);
        let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(Cipher::from_keychain(&wide).is_some());
        assert!(Cipher::from_keychain(b"too short").is_none());
    }
}
