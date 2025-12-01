use crate::types::ReplayStore;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// In-memory replay store with LRU-like behavior
#[derive(Clone)]
pub struct InMemoryReplayStore {
    cache: Arc<Mutex<HashMap<String, u64>>>,
    max_size: usize,
}

impl InMemoryReplayStore {
    pub fn new() -> Self {
        Self {
            cache: Arc::new(Mutex::new(HashMap::new())),
            max_size: 10000,
        }
    }

    pub fn with_max_size(max_size: usize) -> Self {
        Self {
            cache: Arc::new(Mutex::new(HashMap::new())),
            max_size,
        }
    }

    fn cleanup(&self) {
        let mut cache = self.cache.lock().unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        cache.retain(|_, &mut expiry| now <= expiry);
    }

    pub fn clear(&self) {
        let mut cache = self.cache.lock().unwrap();
        cache.clear();
    }
}

impl ReplayStore for InMemoryReplayStore {
    fn check(&self, key: &str, _ttl_seconds: u64) -> Result<bool, Box<dyn std::error::Error>> {
        let cache = self.cache.lock().unwrap();
        
        if let Some(&expiry) = cache.get(key) {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();

            if now > expiry {
                drop(cache);
                let mut cache = self.cache.lock().unwrap();
                cache.remove(key);
                return Ok(false);
            }

            return Ok(true);
        }

        Ok(false)
    }

    fn store(&self, key: &str, ttl_seconds: u64) -> Result<(), Box<dyn std::error::Error>> {
        let mut cache = self.cache.lock().unwrap();

        // Simple LRU: remove oldest if at capacity
        if cache.len() >= self.max_size {
            if let Some(oldest_key) = cache.keys().next().cloned() {
                cache.remove(&oldest_key);
            }
        }

        let expiry = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + ttl_seconds;

        cache.insert(key.to_string(), expiry);

        // Periodic cleanup (1% chance)
        if rand::random::<u8>() < 3 {
            drop(cache);
            self.cleanup();
        }

        Ok(())
    }
}

impl Default for InMemoryReplayStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_replay_store() {
        let store = InMemoryReplayStore::new();

        let key = "test:nonce123";
        
        // First check should return false
        assert!(!store.check(key, 60).unwrap());

        // Store the key
        store.store(key, 60).unwrap();

        // Second check should return true
        assert!(store.check(key, 60).unwrap());
    }

    #[test]
    fn test_replay_store_expiry() {
        let store = InMemoryReplayStore::new();
        let key = "test:nonce456";

        // Store with 0 second TTL
        store.store(key, 0).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));

        // Should be expired
        assert!(!store.check(key, 0).unwrap());
    }
}