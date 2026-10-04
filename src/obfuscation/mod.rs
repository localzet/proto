use rand::Rng;
use crate::config::Config;

pub struct Obfuscator {
    config: Config,
}

impl Obfuscator {
    pub fn new(config: Config) -> Self {
        Self { config }
    }

    pub fn pad_packet(&self, mut packet: Vec<u8>) -> Vec<u8> {
        let min_size = self.config.packet_size_min;
        if packet.len() < min_size {
            let padding_len = min_size - packet.len();
            let padding = match self.config.padding_strategy {
                crate::config::PaddingStrategy::Random => {
                    (0..padding_len).map(|_| rand::thread_rng().gen()).collect::<Vec<_>>()
                }
                crate::config::PaddingStrategy::Fixed(len) => vec![0u8; len.min(padding_len)],
                crate::config::PaddingStrategy::None => vec![],
            };
            packet.extend(padding);
        }
        packet
    }

    pub fn should_send_fake(&self) -> bool {
        rand::thread_rng().gen_bool(self.config.fake_packet_probability)
    }

    pub fn jitter_delay(&self) -> std::time::Duration {
        let (min, max) = self.config.jitter_range;
        let delay = rand::thread_rng().gen_range(min..=max);
        std::time::Duration::from_millis(delay)
    }
}