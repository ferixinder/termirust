//! What the client and the relay send each other for the sign-in.
use super::{
    LOGIN_REQUEST, LOGIN_RESPONSE, RECORD, REGISTRATION_REQUEST, REGISTRATION_RESPONSE,
    SEALED_LOCKER, UserName,
};
use crate::relay::{MAX_CONTROL, challenge_request, read_challenge_request};
use crate::{Decoder, Encoder, Error, Id, Result};

/// Names a login that has begun. Random, so that nobody else can go on with it.
pub type LoginId = [u8; 16];

fn sized<'a>(input: &mut Decoder<'a>, len: usize) -> Result<&'a [u8]> {
    let bytes = input.bytes(len)?;
    match bytes.len() == len {
        true => Ok(bytes),
        false => Err(Error::Framing),
    }
}

fn named(name: &UserName, bytes: &[u8]) -> Result<Vec<u8>> {
    let mut out = Encoder::new(MAX_CONTROL);
    out.bytes(name.as_str().as_bytes())?;
    out.bytes(bytes)?;
    Ok(out.finish())
}

fn read_named(body: &[u8], len: usize) -> Result<(UserName, &[u8])> {
    let mut input = Decoder::new(body, MAX_CONTROL)?;
    let name = UserName::read(&mut input)?;
    let bytes = sized(&mut input, len)?;
    input.finish()?;
    Ok((name, bytes))
}

pub fn encode_login(name: &UserName, request: &[u8]) -> Result<Vec<u8>> {
    named(name, request)
}

pub fn decode_login(body: &[u8]) -> Result<(UserName, &[u8])> {
    read_named(body, LOGIN_REQUEST)
}

pub fn encode_registration(name: &UserName, request: &[u8]) -> Result<Vec<u8>> {
    named(name, request)
}

pub fn decode_registration(body: &[u8]) -> Result<(UserName, &[u8])> {
    read_named(body, REGISTRATION_REQUEST)
}

pub fn encode_registration_answer(response: &[u8]) -> Result<Vec<u8>> {
    let mut out = Encoder::new(MAX_CONTROL);
    out.bytes(response)?;
    Ok(out.finish())
}

pub fn decode_registration_answer(body: &[u8]) -> Result<&[u8]> {
    let mut input = Decoder::new(body, MAX_CONTROL)?;
    let response = sized(&mut input, REGISTRATION_RESPONSE)?;
    input.finish()?;
    Ok(response)
}

pub fn encode_login_answer(login: LoginId, response: &[u8]) -> Result<Vec<u8>> {
    let mut out = Encoder::new(MAX_CONTROL);
    out.put(&login)?;
    out.bytes(response)?;
    Ok(out.finish())
}

pub fn decode_login_answer(body: &[u8]) -> Result<(LoginId, &[u8])> {
    let mut input = Decoder::new(body, MAX_CONTROL)?;
    let login = input.array()?;
    let response = sized(&mut input, LOGIN_RESPONSE)?;
    input.finish()?;
    Ok((login, response))
}

/// What a device stores on the relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: UserName,
    /// The sign-in device so far. The relay refuses when there is another one by now.
    pub before: Option<Id>,
    pub device: Id,
    pub record: Vec<u8>,
    pub locker: Vec<u8>,
}

impl Entry {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Encoder::new(MAX_CONTROL);
        out.bytes(self.name.as_str().as_bytes())?;
        out.put(&challenge_request(self.before))?;
        out.put(&self.device.bytes())?;
        out.bytes(&self.record)?;
        out.bytes(&self.locker)?;
        Ok(out.finish())
    }

    pub fn decode(body: &[u8]) -> Result<Self> {
        let mut input = Decoder::new(body, MAX_CONTROL)?;
        let entry = Self {
            name: UserName::read(&mut input)?,
            before: read_challenge_request(input.take(16)?)?,
            device: Id::new(input.array()?)?,
            record: sized(&mut input, RECORD)?.to_vec(),
            locker: sized(&mut input, SEALED_LOCKER)?.to_vec(),
        };
        input.finish()?;
        super::check_record(&entry.record)?;
        Ok(entry)
    }
}

/// The entry of an account as its devices may see it.
pub fn encode_current(name: &UserName, device: Id) -> Result<Vec<u8>> {
    let mut out = Encoder::new(MAX_CONTROL);
    out.bytes(name.as_str().as_bytes())?;
    out.put(&device.bytes())?;
    Ok(out.finish())
}

pub fn decode_current(body: &[u8]) -> Result<(UserName, Id)> {
    let mut input = Decoder::new(body, MAX_CONTROL)?;
    let name = UserName::read(&mut input)?;
    let device = Id::new(input.array()?)?;
    input.finish()?;
    Ok((name, device))
}
