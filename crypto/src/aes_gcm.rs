pub use crate::aead::{Forged, TAG};
use silica_accel::gcm::{self, Direction};

pub const KEY: usize = gcm::KEY;

pub struct Key(gcm::Key);

pub fn in_hardware() -> bool {
    silica_accel::features().has(silica_accel::Features::AES)
}

impl Key {
    pub fn new(key: &[u8; KEY]) -> Key {
        Key(gcm::Key::new(key))
    }

    pub fn seal(&self, nonce: &[u8; 12], ad: &[u8], buf: &mut [u8]) {
        let (text, tag) = buf.split_last_chunk_mut::<TAG>().expect("a sealed message has room for its tag");
        *tag = self.0.apply(Direction::Seal, nonce, ad, text);
    }

    pub fn open(&self, nonce: &[u8; 12], ad: &[u8], buf: &mut [u8]) -> Result<usize, Forged> {
        let (text, tag) = buf.split_last_chunk_mut::<TAG>().ok_or(Forged)?;
        if crate::equal(&self.0.apply(Direction::Open, nonce, ad, text), tag) {
            return Ok(text.len());
        }
        crate::wipe(text);
        Err(Forged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_forged_message_opens_as_nothing() {
        let key = Key::new(&[7; KEY]);
        let mut sealed = [0x55; 200 + TAG];
        key.seal(&[9; 12], b"front", &mut sealed);
        for at in 0..sealed.len() {
            let mut forged = sealed;
            forged[at] ^= 1;
            assert_eq!(key.open(&[9; 12], b"front", &mut forged), Err(Forged));
            assert_eq!(forged[..200], [0; 200]);
        }
        let mut other = sealed;
        assert_eq!(key.open(&[9; 12], b"Front", &mut other), Err(Forged));
        assert_eq!(key.open(&[9; 12], b"front", &mut sealed[..TAG - 1]), Err(Forged));
        assert_eq!(key.open(&[9; 12], b"front", &mut sealed), Ok(200));
        assert_eq!(sealed[..200], [0x55; 200]);
    }
}
