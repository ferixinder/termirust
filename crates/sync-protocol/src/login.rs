use crate::{Bundle, Context, Decoder, Encoder, Endpoint, Error, Hash, Id, Keys, Result};

pub struct Login {
    device: Option<Id>,
    challenge: Hash,
    signature: [u8; 64],
}

fn payload(endpoint: &Endpoint, bundle: Bundle, challenge: Hash) -> Result<Vec<u8>> {
    let mut out = Encoder::new(336 + 48);
    out.put(&endpoint.encode()?)?;
    out.put(&bundle.recipient())?;
    out.put(&challenge)?;
    Ok(out.finish())
}

impl Login {
    pub fn sign(
        context: Context,
        endpoint: &Endpoint,
        keys: &Keys,
        challenge: Hash,
    ) -> Result<Self> {
        let bytes = payload(endpoint, keys.bundle(), challenge)?;
        Ok(Self {
            device: keys.bundle().id(),
            challenge,
            signature: keys.sign(context, "login", &bytes)?,
        })
    }

    pub fn device(&self) -> Option<Id> {
        self.device
    }

    pub fn challenge(&self) -> Hash {
        self.challenge
    }

    /// The relay must also consume the challenge and check its expiry and manifest binding.
    pub fn verify(
        &self,
        context: Context,
        endpoint: &Endpoint,
        roster_bundle: Bundle,
        expected: Hash,
    ) -> Result<()> {
        let bytes = payload(endpoint, roster_bundle, self.challenge)?;
        roster_bundle.verify(context, "login", &bytes, &self.signature)?;
        if self.device != roster_bundle.id() || self.challenge != expected {
            return Err(Error::Forbidden);
        }
        Ok(())
    }

    pub fn encode(&self) -> [u8; 112] {
        let mut bytes = [0; 112];
        bytes[..16].copy_from_slice(&self.device.map_or([0; 16], Id::bytes));
        bytes[16..48].copy_from_slice(&self.challenge);
        bytes[48..].copy_from_slice(&self.signature);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut input = Decoder::new(bytes, 112)?;
        let raw = input.array()?;
        Ok(Self {
            device: if raw == [0; 16] {
                None
            } else {
                Some(Id::new(raw)?)
            },
            challenge: input.array()?,
            signature: input.array()?,
        })
    }
}
