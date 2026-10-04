use log::info;
use std::collections::HashMap;

use crate::config::Config;
use crate::crypto::{AeadCipher, AeadKey, derive_key, derive_psk_key, derive_shared_secret, generate_ephemeral_keypair, generate_nonce, Nonce};

#[derive(Debug, Clone, Copy)]
pub enum PacketType {
    HandshakeInit = 1,
    HandshakeResponse = 2,
    Data = 3,
    Ack = 4,
    Keepalive = 5,
    Close = 6,
}

impl TryFrom<u8> for PacketType {
    type Error = ();
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::HandshakeInit),
            2 => Ok(Self::HandshakeResponse),
            3 => Ok(Self::Data),
            4 => Ok(Self::Ack),
            5 => Ok(Self::Keepalive),
            6 => Ok(Self::Close),
            _ => Err(()),
        }
    }
}

pub enum ProtocolState {
    HandshakeInit,
    HandshakeResponse { client_pub: [u8; 32] },
    Established { key: AeadKey, cipher: AeadCipher },
    Closed,
}

pub struct Protocol {
    is_server: bool,
    state: ProtocolState,
    config: Config,
    psk_key: AeadKey,
    my_secret: Option<x25519_dalek::EphemeralSecret>,
    my_pub: Option<[u8; 32]>,
    peer_pub: Option<[u8; 32]>,
    seq_num: u64,
    acked_seq: u64,
    pending_acks: HashMap<u64, Vec<u8>>, // seq -> packet
    streams: HashMap<u32, Stream>,
    received_data: Vec<Vec<u8>>,
}

#[derive(Debug)]
pub struct Stream {
    id: u32,
    data: Vec<u8>,
}

impl Protocol {
    pub fn new(config: Config, is_server: bool) -> Self {
        let psk_key = derive_psk_key(&config.pre_shared_key);
        Self {
            is_server,
            state: ProtocolState::HandshakeInit,
            config,
            psk_key,
            my_secret: None,
            my_pub: None,
            peer_pub: None,
            seq_num: 0,
            acked_seq: 0,
            pending_acks: HashMap::new(),
            streams: HashMap::new(),
            received_data: Vec::new(),
        }
    }

    pub fn is_established(&self) -> bool {
        matches!(self.state, ProtocolState::Established { .. })
    }

    pub fn take_received_data(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.received_data)
    }

    pub fn create_data_packet(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        if let ProtocolState::Established { key, .. } = &self.state {
            let seq = self.seq_num;
            self.seq_num += 1;
            let stream_id: u32 = 0; // default
            let payload = [seq.to_le_bytes().as_slice(), stream_id.to_le_bytes().as_slice(), data].concat();
            let nonce = generate_nonce();
            let cipher = AeadCipher::new(&self.config.encryption_algorithm, key);
            let encrypted = cipher.encrypt(&nonce, &payload, &[]);
            let mut packet = vec![PacketType::Data as u8];
            packet.extend_from_slice(&nonce);
            packet.extend_from_slice(&encrypted);
            let role = if self.is_server { "SERVER" } else { "CLIENT" };
            info!("[{}] DATA packet sent, seq: {}, len: {}", role, seq, data.len());
            Some(packet)
        } else {
            None
        }
    }

    pub fn start_handshake(&mut self) -> Vec<u8> {
        let (secret, pub_key) = generate_ephemeral_keypair();
        self.my_secret = Some(secret);
        let pub_key_bytes = pub_key.to_bytes();
        self.my_pub = Some(pub_key_bytes.clone());
        let timestamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let auth_data = [pub_key_bytes.as_slice(), &timestamp.to_le_bytes()].concat();
        let cipher = AeadCipher::new(&self.config.encryption_algorithm, &self.psk_key);
        let nonce = generate_nonce();
        let encrypted_auth = cipher.encrypt(&nonce, &auth_data, &[]);
        let mut packet = vec![PacketType::HandshakeInit as u8];
        packet.extend_from_slice(&pub_key_bytes);
        packet.extend_from_slice(&nonce);
        packet.extend_from_slice(&encrypted_auth);
        info!("[CLIENT] HandshakeInit sent");
        packet
    }

    pub fn handle_packet(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.is_empty() {
            return None;
        }
        let packet_type = PacketType::try_from(packet[0]).ok()?;
        match packet_type {
            PacketType::HandshakeInit => self.handle_handshake_init(&packet[1..]),
            PacketType::HandshakeResponse => self.handle_handshake_response(&packet[1..]),
            PacketType::Data => self.handle_data(&packet[1..]),
            PacketType::Ack => self.handle_ack(&packet[1..]),
            PacketType::Keepalive => Some(vec![PacketType::Keepalive as u8]), // echo
            PacketType::Close => {
                self.state = ProtocolState::Closed;
                Some(vec![PacketType::Close as u8])
            }
        }
    }

    fn handle_handshake_init(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        if payload.len() < 32 + 12 + 16 { // pub + nonce + tag
            return None;
        }
        let client_pub = payload[..32].try_into().ok()?;
        let nonce: Nonce = payload[32..44].try_into().ok()?;
        let encrypted_auth = &payload[44..];
        let cipher = AeadCipher::new(&self.config.encryption_algorithm, &self.psk_key);
        let auth_data = cipher.decrypt(&nonce, encrypted_auth, &[]).ok()?;
        if auth_data.len() < 32 + 8 {
            return None;
        }
        let claimed_pub: [u8; 32] = auth_data[..32].try_into().ok()?;
        if claimed_pub != client_pub {
            return None;
        }
        // auth ok
        self.peer_pub = Some(client_pub);
        self.state = ProtocolState::HandshakeResponse { client_pub };
        info!("[SERVER] HandshakeInit received");
        let response = self.start_handshake_response();
        self.establish_keys();
        response
    }

    fn start_handshake_response(&mut self) -> Option<Vec<u8>> {
        let (secret, pub_key) = generate_ephemeral_keypair();
        self.my_secret = Some(secret);
        let pub_key_bytes = pub_key.to_bytes();
        self.my_pub = Some(pub_key_bytes.clone());
        let client_pub = self.peer_pub?;
        let auth_data = [pub_key_bytes.as_slice(), client_pub.as_slice()].concat();
        let cipher = AeadCipher::new(&self.config.encryption_algorithm, &self.psk_key);
        let nonce = generate_nonce();
        let encrypted_auth = cipher.encrypt(&nonce, &auth_data, &[]);
        let mut packet = vec![PacketType::HandshakeResponse as u8];
        packet.extend_from_slice(&pub_key_bytes);
        packet.extend_from_slice(&nonce);
        packet.extend_from_slice(&encrypted_auth);
        info!("[SERVER] HandshakeResponse sent");
        Some(packet)
    }

    fn handle_handshake_response(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        if payload.len() < 32 + 12 + 16 {
            return None;
        }
        let server_pub = payload[..32].try_into().ok()?;
        let nonce: Nonce = payload[32..44].try_into().ok()?;
        let encrypted_auth = &payload[44..];
        let cipher = AeadCipher::new(&self.config.encryption_algorithm, &self.psk_key);
        let auth_data = cipher.decrypt(&nonce, encrypted_auth, &[]).ok()?;
        if auth_data.len() < 32 + 32 {
            return None;
        }
        let claimed_pub: [u8; 32] = auth_data[..32].try_into().ok()?;
        let claimed_client_pub: [u8; 32] = auth_data[32..64].try_into().ok()?;
        if claimed_pub != server_pub || claimed_client_pub != self.my_pub? {
            return None;
        }
        // auth ok
        self.peer_pub = Some(server_pub);
        self.establish_keys();
        info!("[CLIENT] HandshakeResponse received");
        None // no response needed
    }

    fn establish_keys(&mut self) {
        if let (Some(my_secret), Some(peer_pub_bytes)) = (self.my_secret.take(), self.peer_pub) {
            let peer_pub = x25519_dalek::PublicKey::from(peer_pub_bytes);
            let shared = derive_shared_secret(my_secret, &peer_pub);
            let salt = b"handshake_salt";
            let key = derive_key(&shared, salt);
            let cipher = AeadCipher::new(&self.config.encryption_algorithm, &key);
            self.state = ProtocolState::Established { key, cipher };
            let role = if self.is_server { "SERVER" } else { "CLIENT" };
            info!("[{}] state -> Established", role);
        }
    }

    fn handle_data(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        if let ProtocolState::Established { key, .. } = &self.state {
            let cipher = AeadCipher::new(&self.config.encryption_algorithm, key);
            if payload.len() < 12 {
                return None;
            }
            let nonce: Nonce = payload[..12].try_into().ok()?;
            let encrypted = &payload[12..];
            let decrypted = cipher.decrypt(&nonce, encrypted, &[]).ok()?;
            if decrypted.len() < 8 + 4 {
                return None;
            }
            let seq = u64::from_le_bytes(decrypted[..8].try_into().ok()?);
            let stream_id = u32::from_le_bytes(decrypted[8..12].try_into().ok()?);
            let data = &decrypted[12..];
            let role = if self.is_server { "SERVER" } else { "CLIENT" };
            info!("[{}] DATA packet received, seq: {}, len: {}", role, seq, data.len());
            self.received_data.push(data.to_vec());
            // Echo back
            self.create_data_packet(data)
        } else {
            None
        }
    }

    fn handle_ack(&mut self, payload: &[u8]) -> Option<Vec<u8>> {
        if let ProtocolState::Established { key, .. } = &self.state {
            let cipher = AeadCipher::new(&self.config.encryption_algorithm, key);
            if payload.len() < 12 {
                return None;
            }
            let nonce: Nonce = payload[..12].try_into().ok()?;
            let encrypted = &payload[12..];
            let decrypted = cipher.decrypt(&nonce, encrypted, &[]).ok()?;
            if decrypted.len() == 8 {
                let seq = u64::from_le_bytes(decrypted[..8].try_into().ok()?);
                self.acked_seq = seq.max(self.acked_seq);
            }
        }
        None
    }
}