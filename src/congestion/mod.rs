use std::collections::HashMap;
use std::time::{Duration, Instant};

pub struct CongestionControl {
    sent_packets: HashMap<u64, (Vec<u8>, Instant)>,
    rto: Duration,
}

impl CongestionControl {
    pub fn new() -> Self {
        Self {
            sent_packets: HashMap::new(),
            rto: Duration::from_millis(1000),
        }
    }

    pub fn send_packet(&mut self, seq: u64, packet: Vec<u8>) {
        self.sent_packets.insert(seq, (packet, Instant::now()));
    }

    pub fn ack_packet(&mut self, seq: u64) {
        self.sent_packets.remove(&seq);
    }

    pub fn check_retransmit(&mut self) -> Vec<(u64, Vec<u8>)> {
        let now = Instant::now();
        let mut retrans = Vec::new();
        for (seq, (packet, sent_time)) in &self.sent_packets {
            if now.duration_since(*sent_time) > self.rto {
                retrans.push((*seq, packet.clone()));
            }
        }
        retrans
    }
}