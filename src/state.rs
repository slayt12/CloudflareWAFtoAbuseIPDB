use std::collections::HashMap;
use std::fs;
use std::path::Path;
use chrono::{DateTime, Utc, Duration};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Default)]
pub struct Cache {
    // Map from IP address to the Utc datetime when it was reported
    pub reported_ips: HashMap<String, DateTime<Utc>>,
}

pub struct StateManager {
    cache_path: String,
    cache: Cache,
}

impl StateManager {
    pub fn load(cache_path: &str) -> Self {
        let path = Path::new(cache_path);
        let cache = if path.exists() {
            match fs::read_to_string(path) {
                Ok(content) => serde_json::from_str::<Cache>(&content).unwrap_or_else(|e| {
                    log::warn!("Failed to parse cache file '{}': {}. Starting with clean cache.", cache_path, e);
                    Cache::default()
                }),
                Err(e) => {
                    log::warn!("Failed to read cache file '{}': {}. Starting with clean cache.", cache_path, e);
                    Cache::default()
                }
            }
        } else {
            Cache::default()
        };

        let mut manager = StateManager {
            cache_path: cache_path.to_string(),
            cache,
        };
        
        manager.prune_old_entries();
        manager
    }

    /// Prunes entries older than 24 hours
    pub fn prune_old_entries(&mut self) {
        let now = Utc::now();
        let cutoff = now - Duration::days(1);
        
        let initial_len = self.cache.reported_ips.len();
        self.cache.reported_ips.retain(|_, reported_at| *reported_at > cutoff);
        
        let pruned = initial_len - self.cache.reported_ips.len();
        if pruned > 0 {
            log::info!("Pruned {} expired entries from IP report cache", pruned);
            let _ = self.save();
        }
    }

    /// Returns true if the IP has been reported within the last 24 hours
    pub fn is_already_reported(&self, ip: &str) -> bool {
        if let Some(reported_at) = self.cache.reported_ips.get(ip) {
            let cutoff = Utc::now() - Duration::days(1);
            *reported_at > cutoff
        } else {
            false
        }
    }

    /// Marks an IP as reported
    pub fn mark_as_reported(&mut self, ip: String) {
        self.cache.reported_ips.insert(ip, Utc::now());
        let _ = self.save();
    }

    /// Saves the current cache state to disk
    pub fn save(&self) -> Result<(), String> {
        let path = Path::new(&self.cache_path);
        
        // Ensure parent directory exists
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create parent directories for cache: {}", e))?;
            }
        }

        let serialized = serde_json::to_string_pretty(&self.cache)
            .map_err(|e| format!("Failed to serialize cache: {}", e))?;
        
        fs::write(path, serialized)
            .map_err(|e| format!("Failed to write cache file: {}", e))?;
            
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn test_cache_logic() {
        let temp_file = NamedTempFile::new().unwrap();
        let path_str = temp_file.path().to_str().unwrap();

        let mut manager = StateManager::load(path_str);
        assert!(!manager.is_already_reported("1.1.1.1"));

        manager.mark_as_reported("1.1.1.1".to_string());
        assert!(manager.is_already_reported("1.1.1.1"));

        // Reload and verify persistence
        let reloaded = StateManager::load(path_str);
        assert!(reloaded.is_already_reported("1.1.1.1"));
    }
}
