//! Proves in the browser that somebody knows the password of an account, without sending it.
//! See "The page of the server" in docs/SYNC.md. The build script of the server makes the
//! files for the browser out of this.
use termirust_sync_protocol::Error;
use termirust_sync_protocol::signin::messages::{decode_login_answer, encode_login};
use termirust_sync_protocol::signin::{Attempt, Password, UserName};
use wasm_bindgen::prelude::*;

/// "wrong" when the name or the password is, and "failed" for everything else.
fn refuse(err: Error) -> JsError {
    JsError::new(match err {
        Error::Forbidden => "wrong",
        _ => "failed",
    })
}

#[wasm_bindgen]
pub struct Login {
    attempt: Attempt,
    request: Vec<u8>,
}

#[wasm_bindgen]
impl Login {
    #[wasm_bindgen(constructor)]
    pub fn new(name: &str, password: &str) -> Result<Login, JsError> {
        let wrong = |_| refuse(Error::Forbidden);
        let name = UserName::new(name).map_err(wrong)?;
        let password = Password::new(password).map_err(wrong)?;
        let (attempt, request) = Attempt::start(&name, &password).map_err(refuse)?;
        let request = encode_login(&name, &request).map_err(refuse)?;
        Ok(Self { attempt, request })
    }

    /// For the server.
    pub fn request(&self) -> Vec<u8> {
        self.request.clone()
    }

    /// Takes the answer of the server. Returns the id of the login, which is 16 bytes, and
    /// then the proof. Takes a few seconds and 256 MiB of memory.
    pub fn finish(self, answer: &[u8]) -> Result<Vec<u8>, JsError> {
        let (login, response) = decode_login_answer(answer).map_err(refuse)?;
        let (_, proof) = self.attempt.finish(response).map_err(refuse)?;
        Ok([login.as_slice(), &proof].concat())
    }
}
