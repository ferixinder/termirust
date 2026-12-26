use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use keyring_core::{CredentialStore, Entry};
use parking_lot::Mutex;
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
///
/// Connects on first use: a vault with a master password opens without any keychain.
#[derive(Default)]
pub struct OsKeychain(Mutex<Option<Arc<CredentialStore>>>);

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
    fn store(&self) -> Result<Arc<CredentialStore>> {
        let mut connected = self.0.lock();
        if let Some(store) = &*connected {
            return Ok(store.clone());
        }
        #[cfg(windows)]
        let store = windows_native_keyring_store::Store::new();
        #[cfg(target_os = "macos")]
        let store = apple_native_keyring_store::keychain::Store::new();
        #[cfg(target_os = "linux")]
        let store = zbus_secret_service_keyring_store::Store::new();
        let store: Arc<CredentialStore> = store.map_err(unavailable)?;
        Ok(connected.insert(store).clone())
    }

    fn entry(&self, name: &str) -> Result<Entry> {
        let store = self.store()?;
        // Otherwise Windows copies the key to other computers of the same domain.
        #[cfg(windows)]
        let entry = {
            let local = std::collections::HashMap::from([("persistence", "Local")]);
            Entry::new_in_store_with_modifiers(&store, SERVICE, name, &local)
        };
        #[cfg(not(windows))]
        let entry = Entry::new_in_store(&store, SERVICE, name);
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
        // Of fixed size, so that it is wiped even when decoding fails.
        let mut buffer = Zeroizing::new([0; 128]);
        let len = STANDARD
            .decode_slice(text.as_bytes(), buffer.as_mut_slice())
            .map_err(|_| Error::Keychain("unreadable entry".into()))?;
        Ok(Some(Zeroizing::new(buffer[..len].to_vec())))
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
