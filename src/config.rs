use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub cloudflare_api_token: String,
    pub cloudflare_zone_id: String,
    pub cloudflare_endpoint_url: Option<String>,
    pub abuseipdb_api_key: String,
    pub abuseipdb_endpoint_url: Option<String>,
    #[serde(default = "default_categories")]
    pub abuseipdb_categories: Vec<u32>,
    #[serde(default = "default_confidence_score")]
    pub abuseipdb_confidence_score: u32,
    #[serde(default = "default_poll_interval_secs")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_daemon_mode")]
    pub daemon_mode: bool,
    #[serde(default = "default_cache_path")]
    pub reported_ips_cache_path: String,
    #[serde(default = "default_cf_limit")]
    pub cloudflare_limit: u32,
    #[serde(default = "default_max_reported_per_run")]
    pub max_reported_per_run: u32,
    #[serde(default = "default_whitelist")]
    pub whitelist_ips: Vec<String>,
    #[serde(default = "default_action_triggers")]
    pub cloudflare_action_triggers: Option<Vec<String>>,
}

fn default_categories() -> Vec<u32> {
    vec![15, 19] // Hacking & Bad Web Bot are appropriate default categories for WAF blocks
}

fn default_confidence_score() -> u32 {
    90
}

fn default_poll_interval_secs() -> u64 {
    300
}

fn default_daemon_mode() -> bool {
    false
}

fn default_cache_path() -> String {
    "reported_ips_cache.json".to_string()
}

fn default_cf_limit() -> u32 {
    100
}

fn default_max_reported_per_run() -> u32 {
    100
}

fn default_whitelist() -> Vec<String> {
    vec![]
}

fn default_action_triggers() -> Option<Vec<String>> {
    Some(vec!["block".to_string(), "challenge".to_string(), "jschallenge".to_string()])
}

impl Config {
    /// Creates a default/placeholder configuration template
    pub fn create_template_file(path: &Path) -> Result<(), String> {
        let template = serde_json::json!({
            "cloudflare_api_token": "YOUR_CLOUDFLARE_API_TOKEN",
            "cloudflare_zone_id": "YOUR_CLOUDFLARE_ZONE_ID",
            "cloudflare_endpoint_url": "https://api.cloudflare.com/client/v4/zones/YOUR_CLOUDFLARE_ZONE_ID/firewall/events",
            "abuseipdb_api_key": "YOUR_ABUSEIPDB_API_KEY",
            "abuseipdb_endpoint_url": "https://api.abuseipdb.com/api/v2/report",
            "abuseipdb_categories": [15, 19],
            "abuseipdb_confidence_score": 90,
            "poll_interval_secs": 300,
            "daemon_mode": false,
            "reported_ips_cache_path": "reported_ips_cache.json",
            "cloudflare_limit": 100,
            "max_reported_per_run": 100,
            "whitelist_ips": [
                "127.0.0.1",
                "10.0.0.0/8"
            ],
            "cloudflare_action_triggers": [
                "block",
                "challenge",
                "jschallenge"
            ]
        });

        let serialized = serde_json::to_string_pretty(&template)
            .map_err(|e| format!("Failed to serialize config template: {}", e))?;

        fs::write(path, serialized)
            .map_err(|e| format!("Failed to write placeholder config.json: {}", e))?;

        Ok(())
    }

    /// Loads the configuration, resolving path from explicit, CONFIG_PATH, CWD, or exe dir fallback.
    pub fn load_from(explicit_path: Option<&str>) -> Result<Self, String> {
        // Load dotenv file if present
        let _ = dotenvy::dotenv();

        let mut cf_token = None;
        let mut cf_zone = None;
        let mut cf_url = None;
        let mut abuse_key = None;
        let mut abuse_url = None;
        let mut categories = None;
        let mut confidence = None;
        let mut poll_interval = None;
        let mut daemon = None;
        let mut cache = None;
        let mut cf_lim = None;
        let mut max_rep = None;
        let mut whitelist = None;
        let mut action_triggers = None;

        // Resolve config file path
        let config_path = if let Some(p) = explicit_path {
            PathBuf::from(p)
        } else if let Ok(p) = env::var("CONFIG_PATH") {
            PathBuf::from(p)
        } else {
            let mut p = PathBuf::from("config.json");
            if !p.exists() {
                if let Ok(exe_path) = env::current_exe() {
                    if let Some(exe_dir) = exe_path.parent() {
                        let fallback = exe_dir.join("config.json");
                        if fallback.exists() {
                            p = fallback;
                        }
                    }
                }
            }
            p
        };
        
        // 1. If resolved config file doesn't exist, create a placeholder for high quality UX
        if !config_path.exists() {
            log::info!("'config.json' not found at '{:?}'. Creating a placeholder config file.", config_path);
            if let Err(e) = Self::create_template_file(&config_path) {
                log::warn!("Could not create placeholder config.json: {}", e);
            }
        } else {
            // Load and validate from existing config.json
            match fs::read_to_string(&config_path) {
                Ok(content) => {
                    match serde_json::from_str::<serde_json::Value>(&content) {
                        Ok(mut json) => {
                            // Check for missing optional or default values and write them back ONLY IF safe and valid
                            let mut rewritten = false;
                            if let Some(json_obj) = json.as_object_mut() {
                                if !json_obj.contains_key("cloudflare_api_token") {
                                    json_obj.insert("cloudflare_api_token".to_string(), serde_json::json!("YOUR_CLOUDFLARE_API_TOKEN"));
                                    rewritten = true;
                                }
                                if !json_obj.contains_key("cloudflare_zone_id") {
                                    json_obj.insert("cloudflare_zone_id".to_string(), serde_json::json!("YOUR_CLOUDFLARE_ZONE_ID"));
                                    rewritten = true;
                                }
                                if !json_obj.contains_key("abuseipdb_api_key") {
                                    json_obj.insert("abuseipdb_api_key".to_string(), serde_json::json!("YOUR_ABUSEIPDB_API_KEY"));
                                    rewritten = true;
                                }
                                if !json_obj.contains_key("cloudflare_action_triggers") {
                                    json_obj.insert("cloudflare_action_triggers".to_string(), serde_json::to_value(default_action_triggers()).unwrap());
                                    rewritten = true;
                                }
                                if !json_obj.contains_key("whitelist_ips") {
                                    json_obj.insert("whitelist_ips".to_string(), serde_json::to_value(default_whitelist()).unwrap());
                                    rewritten = true;
                                }
                                if !json_obj.contains_key("max_reported_per_run") {
                                    json_obj.insert("max_reported_per_run".to_string(), serde_json::to_value(default_max_reported_per_run()).unwrap());
                                    rewritten = true;
                                }
                                if !json_obj.contains_key("cloudflare_limit") {
                                    json_obj.insert("cloudflare_limit".to_string(), serde_json::to_value(default_cf_limit()).unwrap());
                                    rewritten = true;
                                }
                                if !json_obj.contains_key("reported_ips_cache_path") {
                                    json_obj.insert("reported_ips_cache_path".to_string(), serde_json::to_value(default_cache_path()).unwrap());
                                    rewritten = true;
                                }
                                if !json_obj.contains_key("daemon_mode") {
                                    json_obj.insert("daemon_mode".to_string(), serde_json::to_value(default_daemon_mode()).unwrap());
                                    rewritten = true;
                                }
                                if !json_obj.contains_key("poll_interval_secs") {
                                    json_obj.insert("poll_interval_secs".to_string(), serde_json::to_value(default_poll_interval_secs()).unwrap());
                                    rewritten = true;
                                }
                                if !json_obj.contains_key("abuseipdb_confidence_score") {
                                    json_obj.insert("abuseipdb_confidence_score".to_string(), serde_json::to_value(default_confidence_score()).unwrap());
                                    rewritten = true;
                                }
                                if !json_obj.contains_key("abuseipdb_categories") {
                                    json_obj.insert("abuseipdb_categories".to_string(), serde_json::to_value(default_categories()).unwrap());
                                    rewritten = true;
                                }

                                if rewritten {
                                    // Double-check: ensure that writing back preserves a completely valid config (preventing corruption)
                                    match serde_json::from_value::<Config>(serde_json::Value::Object(json_obj.clone())) {
                                        Ok(_) => {
                                            log::info!("Updating config.json to include newly added or missing default configuration keys safely.");
                                            if let Ok(serialized) = serde_json::to_string_pretty(&json_obj) {
                                                if let Err(e) = fs::write(&config_path, serialized) {
                                                    log::warn!("Failed to save updated config.json: {}", e);
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            log::error!("Attempted config upgrade resulted in an invalid configuration struct: {}. Aborting upgrade to prevent file corruption.", e);
                                        }
                                    }
                                }
                            }

                            cf_token = json.get("cloudflare_api_token").and_then(|v| v.as_str().map(String::from));
                            cf_zone = json.get("cloudflare_zone_id").and_then(|v| v.as_str().map(String::from));
                            cf_url = json.get("cloudflare_endpoint_url").and_then(|v| v.as_str().map(String::from));
                            abuse_key = json.get("abuseipdb_api_key").and_then(|v| v.as_str().map(String::from));
                            abuse_url = json.get("abuseipdb_endpoint_url").and_then(|v| v.as_str().map(String::from));
                            
                            categories = json.get("abuseipdb_categories").and_then(|v| {
                                v.as_array().map(|arr| {
                                    arr.iter().filter_map(|item| item.as_u64().map(|n| n as u32)).collect::<Vec<u32>>()
                                })
                            });

                            confidence = json.get("abuseipdb_confidence_score").and_then(|v| v.as_u64().map(|n| n as u32));
                            poll_interval = json.get("poll_interval_secs").and_then(|v| v.as_u64());
                            daemon = json.get("daemon_mode").and_then(|v| v.as_bool());
                            cache = json.get("reported_ips_cache_path").and_then(|v| v.as_str().map(String::from));
                            cf_lim = json.get("cloudflare_limit").and_then(|v| v.as_u64().map(|n| n as u32));
                            max_rep = json.get("max_reported_per_run").and_then(|v| v.as_u64().map(|n| n as u32));
                            
                            whitelist = json.get("whitelist_ips").and_then(|v| {
                                v.as_array().map(|arr| {
                                    arr.iter().filter_map(|item| item.as_str().map(String::from)).collect::<Vec<String>>()
                                })
                            });

                            action_triggers = if json.get("cloudflare_action_triggers").map_or(false, |v| v.is_null()) {
                                Some(None)
                            } else {
                                json.get("cloudflare_action_triggers").and_then(|v| {
                                    v.as_array().map(|arr| {
                                        Some(arr.iter().filter_map(|item| item.as_str().map(String::from)).collect::<Vec<String>>())
                                    })
                                })
                            };
                        }
                        Err(e) => {
                            return Err(format!("Failed to parse config.json: {}", e));
                        }
                    }
                }
                Err(e) => {
                    return Err(format!("Failed to read config.json: {}", e));
                }
            }
        }

        // 2. Override / set from environment variables
        if let Ok(val) = env::var("CLOUDFLARE_API_TOKEN") {
            cf_token = Some(val);
        }
        if let Ok(val) = env::var("CLOUDFLARE_ZONE_ID") {
            cf_zone = Some(val);
        }
        if let Ok(val) = env::var("CLOUDFLARE_ENDPOINT_URL") {
            cf_url = Some(val);
        }
        if let Ok(val) = env::var("ABUSEIPDB_API_KEY") {
            abuse_key = Some(val);
        }
        if let Ok(val) = env::var("ABUSEIPDB_ENDPOINT_URL") {
            abuse_url = Some(val);
        }
        if let Ok(val) = env::var("ABUSEIPDB_CATEGORIES") {
            let parsed_cats: Vec<u32> = val
                .split(',')
                .filter_map(|s| s.trim().parse::<u32>().ok())
                .collect();
            if !parsed_cats.is_empty() {
                categories = Some(parsed_cats);
            }
        }
        if let Ok(val) = env::var("ABUSEIPDB_CONFIDENCE_SCORE") {
            if let Ok(n) = val.parse::<u32>() {
                confidence = Some(n);
            }
        }
        if let Ok(val) = env::var("POLL_INTERVAL_SECS") {
            if let Ok(n) = val.parse::<u64>() {
                poll_interval = Some(n);
            }
        }
        if let Ok(val) = env::var("DAEMON_MODE") {
            if let Ok(b) = val.parse::<bool>() {
                daemon = Some(b);
            }
        }
        if let Ok(val) = env::var("CACHE_PATH") {
            cache = Some(val);
        }
        if let Ok(val) = env::var("CF_LIMIT") {
            if let Ok(n) = val.parse::<u32>() {
                cf_lim = Some(n);
            }
        }
        if let Ok(val) = env::var("MAX_REPORTED_PER_RUN") {
            if let Ok(n) = val.parse::<u32>() {
                max_rep = Some(n);
            }
        }
        if let Ok(val) = env::var("WHITELIST_IPS") {
            let parsed_whitelist: Vec<String> = val
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !parsed_whitelist.is_empty() {
                whitelist = Some(parsed_whitelist);
            }
        }
        if let Ok(val) = env::var("CLOUDFLARE_ACTION_TRIGGERS") {
            if val.trim().to_lowercase() == "all" || val.trim().to_lowercase() == "null" {
                action_triggers = Some(None);
            } else {
                let parsed_triggers: Vec<String> = val
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if !parsed_triggers.is_empty() {
                    action_triggers = Some(Some(parsed_triggers));
                }
            }
        }

        // 3. Filter placeholders so they act as missing variables (not valid credentials)
        let final_cf_token = cf_token.filter(|v| v != "YOUR_CLOUDFLARE_API_TOKEN");
        let final_cf_zone = cf_zone.filter(|v| v != "YOUR_CLOUDFLARE_ZONE_ID");
        let final_abuse_key = abuse_key.filter(|v| v != "YOUR_ABUSEIPDB_API_KEY");

        // 4. Construct and validate config
        let cloudflare_api_token = final_cf_token.ok_or_else(|| {
            "Missing Cloudflare API Token. Set CLOUDFLARE_API_TOKEN in env or configure config.json".to_string()
        })?;
        let cloudflare_zone_id = final_cf_zone.ok_or_else(|| {
            "Missing Cloudflare Zone ID. Set CLOUDFLARE_ZONE_ID in env or configure config.json".to_string()
        })?;
        let abuseipdb_api_key = final_abuse_key.ok_or_else(|| {
            "Missing AbuseIPDB API Key. Set ABUSEIPDB_API_KEY in env or configure config.json".to_string()
        })?;

        Ok(Config {
            cloudflare_api_token,
            cloudflare_zone_id,
            cloudflare_endpoint_url: cf_url,
            abuseipdb_api_key,
            abuseipdb_endpoint_url: abuse_url,
            abuseipdb_categories: categories.unwrap_or_else(default_categories),
            abuseipdb_confidence_score: confidence.unwrap_or_else(default_confidence_score),
            poll_interval_secs: poll_interval.unwrap_or_else(default_poll_interval_secs),
            daemon_mode: daemon.unwrap_or_else(default_daemon_mode),
            reported_ips_cache_path: cache.unwrap_or_else(default_cache_path),
            cloudflare_limit: cf_lim.unwrap_or_else(default_cf_limit),
            max_reported_per_run: max_rep.unwrap_or_else(default_max_reported_per_run),
            whitelist_ips: whitelist.unwrap_or_else(default_whitelist),
            cloudflare_action_triggers: action_triggers.unwrap_or_else(default_action_triggers),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_suite() {
        // Since environment variables are process-global, we run these tests sequentially
        // in a single test block to avoid parallel test execution races.

        // 1. Test missing vars (using a non-existent explicit file to bypass local workspace config)
        let temp_config_path = "temp_missing_config_test.json";
        let _ = fs::remove_file(temp_config_path);

        let result = Config::load_from(Some(temp_config_path));
        let _ = fs::remove_file(temp_config_path);

        assert!(result.is_err());
        let err_msg = result.err().unwrap();
        assert!(
            err_msg.contains("Missing Cloudflare API Token")
                || err_msg.contains("Missing Cloudflare Zone ID")
                || err_msg.contains("Missing AbuseIPDB API Key")
        );

        // 2. Test env overrides (using a non-existent explicit file to ensure env overrides take precedence over placeholders)
        let temp_env_config_path = "temp_env_config_test.json";
        let _ = fs::remove_file(temp_env_config_path);

        unsafe {
            env::set_var("CLOUDFLARE_API_TOKEN", "test_env_token");
            env::set_var("CLOUDFLARE_ZONE_ID", "test_env_zone");
            env::set_var("ABUSEIPDB_API_KEY", "test_env_key");
            env::set_var("ABUSEIPDB_CONFIDENCE_SCORE", "85");
            env::set_var("DAEMON_MODE", "true");
            env::set_var("ABUSEIPDB_CATEGORIES", "1,2,3");
            env::set_var("WHITELIST_IPS", "1.1.1.1,2.2.2.0/24");
            env::set_var("CLOUDFLARE_ACTION_TRIGGERS", "block,challenge");
        }

        let config = Config::load_from(Some(temp_env_config_path)).expect("Should parse from environment variables");
        
        assert_eq!(config.cloudflare_api_token, "test_env_token");
        assert_eq!(config.cloudflare_zone_id, "test_env_zone");
        assert_eq!(config.abuseipdb_api_key, "test_env_key");
        assert_eq!(config.abuseipdb_confidence_score, 85);
        assert!(config.daemon_mode);
        assert_eq!(config.abuseipdb_categories, vec![1, 2, 3]);
        assert_eq!(config.whitelist_ips, vec!["1.1.1.1".to_string(), "2.2.2.0/24".to_string()]);
        assert_eq!(config.cloudflare_action_triggers, Some(vec!["block".to_string(), "challenge".to_string()]));

        // 3. Test env override to "all" (None triggers)
        unsafe {
            env::set_var("CLOUDFLARE_ACTION_TRIGGERS", "all");
        }
        let config_all = Config::load_from(Some(temp_env_config_path)).expect("Should parse");
        assert_eq!(config_all.cloudflare_action_triggers, None);

        let _ = fs::remove_file(temp_env_config_path);

        // Clean up environment to avoid side effects
        unsafe {
            env::remove_var("CLOUDFLARE_API_TOKEN");
            env::remove_var("CLOUDFLARE_ZONE_ID");
            env::remove_var("ABUSEIPDB_API_KEY");
            env::remove_var("ABUSEIPDB_CONFIDENCE_SCORE");
            env::remove_var("DAEMON_MODE");
            env::remove_var("ABUSEIPDB_CATEGORIES");
            env::remove_var("WHITELIST_IPS");
            env::remove_var("CLOUDFLARE_ACTION_TRIGGERS");
        }
    }
}
