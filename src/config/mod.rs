use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub mtu: usize,
    pub packet_size_min: usize,
    pub packet_size_max: usize,
    pub encryption_algorithm: EncryptionAlgorithm,
    pub padding_strategy: PaddingStrategy,
    pub keepalive_interval: u64, // in seconds
    pub key_rotation_interval: u64, // number of packets
    pub obfuscation_enabled: bool,
    pub jitter_range: (u64, u64), // min, max ms
    pub fake_packet_probability: f64,
    pub pre_shared_key: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EncryptionAlgorithm {
    ChaCha20Poly1305,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PaddingStrategy {
    Random,
    Fixed(usize),
    None,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mtu: 1500,
            packet_size_min: 64,
            packet_size_max: 1400,
            encryption_algorithm: EncryptionAlgorithm::ChaCha20Poly1305,
            padding_strategy: PaddingStrategy::Random,
            keepalive_interval: 30,
            key_rotation_interval: 1000,
            obfuscation_enabled: true,
            jitter_range: (0, 100),
            fake_packet_probability: 0.01,
            pre_shared_key: b"example_psk_32_bytes_long_key!!".to_vec(),
        }
    }
}