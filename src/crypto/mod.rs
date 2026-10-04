use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit};
use chacha20poly1305::aead::{Aead, Payload};
use hkdf::Hkdf;
use rand::{RngCore, thread_rng};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey, SharedSecret};

pub type AeadKey = [u8; 32];
pub type Nonce = [u8; 12];

pub struct AeadCipher(ChaCha20Poly1305);

impl AeadCipher {
    pub fn new(_algorithm: &super::config::EncryptionAlgorithm, key: &AeadKey) -> Self {
        let key = Key::from_slice(key);
        Self(ChaCha20Poly1305::new(key))
    }

    pub fn encrypt(&self, nonce: &Nonce, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        self.0.encrypt(nonce.into(), Payload { msg: plaintext, aad }).unwrap()
    }

    pub fn decrypt(&self, nonce: &Nonce, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, ()> {
        self.0.decrypt(nonce.into(), Payload { msg: ciphertext, aad }).map_err(|_| ())
    }
}

pub fn generate_ephemeral_keypair() -> (EphemeralSecret, PublicKey) {
    let secret = EphemeralSecret::random_from_rng(thread_rng());
    let public = PublicKey::from(&secret);
    (secret, public)
}

pub fn derive_shared_secret(secret: EphemeralSecret, peer_public: &PublicKey) -> SharedSecret {
    secret.diffie_hellman(peer_public)
}

pub fn derive_key(shared_secret: &[u8], salt: &[u8]) -> AeadKey {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut key = [0u8; 32];
    hkdf.expand(b"key", &mut key).unwrap();
    key
}

pub fn generate_nonce() -> Nonce {
    let mut nonce = [0u8; 12];
    thread_rng().fill_bytes(&mut nonce);
    nonce
}

pub fn derive_psk_key(psk: &[u8]) -> AeadKey {
    let hkdf = Hkdf::<Sha256>::new(None, psk);
    let mut key = [0u8; 32];
    hkdf.expand(b"psk", &mut key).unwrap();
    key
}