use std::collections::{HashMap, VecDeque};
use syki_filter_core::{DetectedSpan, EnabledGroups};

/// Ephemeral keyed-BLAKE3 span cache.
/// Stores ONLY `Vec<DetectedSpan>` keyed by `[u8; 32]` keyed-BLAKE3 hash.
/// Never stores plaintext input, original secrets, or masked strings.
pub struct SpanCache {
    salt: [u8; 32],
    entries: HashMap<[u8; 32], Vec<DetectedSpan>>,
    lru: VecDeque<[u8; 32]>,
    capacity: usize,
}

impl SpanCache {
    pub fn new(capacity: usize) -> Self {
        let mut salt = [0u8; 32];
        getrandom::getrandom(&mut salt).expect("OS CSPRNG available for span cache salt");
        Self {
            salt,
            entries: HashMap::new(),
            lru: VecDeque::new(),
            capacity: capacity.max(1),
        }
    }

    pub fn compute_key(&self, text: &str, enabled: EnabledGroups, dict_hash: &[u8; 32]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(&self.salt);
        hasher.update(&(text.len() as u64).to_le_bytes());
        hasher.update(text.as_bytes());
        let flags = (enabled.key as u8)
            | ((enabled.entities as u8) << 1)
            | ((enabled.contact as u8) << 2)
            | ((enabled.id as u8) << 3)
            | ((enabled.fin as u8) << 4);
        hasher.update(&[flags]);
        hasher.update(dict_hash);
        *hasher.finalize().as_bytes()
    }

    pub fn compute_l2_chunk_key(&self, chunk: &str) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(&self.salt);
        hasher.update(b"l2chunk\0");
        hasher.update(&(chunk.len() as u64).to_le_bytes());
        hasher.update(chunk.as_bytes());
        *hasher.finalize().as_bytes()
    }

    pub fn get(&mut self, key: &[u8; 32]) -> Option<Vec<DetectedSpan>> {
        let found = self.entries.get(key).cloned();
        if found.is_some() {
            self.lru.retain(|k| k != key);
            self.lru.push_back(*key);
        }
        found
    }

    pub fn insert(&mut self, key: [u8; 32], spans: Vec<DetectedSpan>) {
        if self.entries.contains_key(&key) {
            self.lru.retain(|k| k != &key);
        } else {
            while self.entries.len() >= self.capacity {
                if let Some(oldest) = self.lru.pop_front() {
                    self.entries.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        self.entries.insert(key, spans);
        self.lru.push_back(key);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
