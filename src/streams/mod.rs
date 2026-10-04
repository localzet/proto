use rand::Rng;
use std::collections::HashMap;

pub type StreamId = u32;

pub struct StreamManager {
    streams: HashMap<StreamId, Stream>,
    next_id: StreamId,
}

pub struct Stream {
    pub id: StreamId,
    pub buffer: Vec<u8>,
    pub window: usize,
}

impl StreamManager {
    pub fn new() -> Self {
        Self {
            streams: HashMap::new(),
            next_id: rand::thread_rng().gen(),
        }
    }

    pub fn open_stream(&mut self) -> StreamId {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(rand::thread_rng().gen_range(1..100));
        self.streams.insert(id, Stream { id, buffer: Vec::new(), window: 1024 });
        id
    }

    pub fn close_stream(&mut self, id: StreamId) {
        self.streams.remove(&id);
    }

    pub fn write_stream(&mut self, id: StreamId, data: &[u8]) -> bool {
        if let Some(stream) = self.streams.get_mut(&id) {
            if stream.buffer.len() + data.len() <= stream.window {
                stream.buffer.extend_from_slice(data);
                true
            } else {
                false // backpressure
            }
        } else {
            false
        }
    }

    pub fn read_stream(&mut self, id: StreamId, len: usize) -> Option<Vec<u8>> {
        self.streams.get_mut(&id)?.buffer.drain(..len).collect::<Vec<_>>().into()
    }
}