use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use keyring_core::{CredentialStore, Entry};
use zeroize::{Zeroize as _, Zeroizing};

use crate::{Error, Result};

const SERVICE: &str = "termirust";

/// Keeps vault keys on this device, outside the vault file.
pub trait DeviceKeys: Send + Sync {
    fn load(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>>;
    fn save(&self, name: &str, key: &[u8]) -> Result<()>;
    fn delete(&self, name: &str) -> Result<()>;
}

/// Windows Credential Manager, the macOS keychain or the Secret Service on Linux.
pub struct OsKeychain(Arc<CredentialStore>);

fn unavailable(err: keyring_core::Error) -> Error {
    Error::Keychain(match err {
        // Its message could contain the stored bytes.
        keyring_core::Error::BadEncoding(mut bytes)
        | keyring_core::Error::BadDataFormat(mut bytes, _) => {
            bytes.zeroize();
            "unreadable entry".into()
        }
        other => other.to_string(),
    })
}

impl OsKeychain {
    pub fn new() -> Result<Self> {
        #[cfg(windows)]
        let store = windows_native_keyring_store::Store::new();
        #[cfg(target_os = "macos")]
        let store = apple_native_keyring_store::keychain::Store::new();
        #[cfg(target_os = "linux")]
        let store = zbus_secret_service_keyring_store::Store::new();
        Ok(Self(store.map_err(unavailable)?))
    }

    fn entry(&self, name: &str) -> Result<Entry> {
        // Otherwise Windows copies the key to other computers of the same domain.
        #[cfg(windows)]
        let entry = {
            let local = std::collections::HashMap::from([("persistence", "Local")]);
            Entry::new_in_store_with_modifiers(&self.0, SERVICE, name, &local)
        };
        #[cfg(not(windows))]
        let entry = Entry::new_in_store(&self.0, SERVICE, name);
        entry.map_err(unavailable)
    }
}

impl DeviceKeys for OsKeychain {
    fn load(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let text = match self.entry(name)?.get_password() {
            Ok(text) => Zeroizing::new(text),
            Err(keyring_core::Error::NoEntry) => return Ok(None),
            Err(err) => return Err(unavailable(err)),
        };
        let key = STANDARD
            .decode(text.as_bytes())
            .map_err(|_| Error::Keychain("unreadable entry".into()))?;
        Ok(Some(Zeroizing::new(key)))
    }

    fn save(&self, name: &str, key: &[u8]) -> Result<()> {
        // Text, because some keychains cannot store arbitrary bytes.
        let text = Zeroizing::new(STANDARD.encode(key));
        self.entry(name)?.set_password(&text).map_err(unavailable)
    }

    fn delete(&self, name: &str) -> Result<()> {
        match self.entry(name)?.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(err) => Err(unavailable(err)),
        }
    }
}
