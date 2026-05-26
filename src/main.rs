pub mod config;
pub mod ip_utils;
pub mod cloudflare;
pub mod abuseipdb;
pub mod state;

use std::collections::HashSet;
use std::env;
use std::process;
use std::time::Duration;
use tokio::time::sleep;

use config::Config;
use cloudflare::CloudflareClient;
use abuseipdb::AbuseIPDBClient;
use state::StateManager;

/// Parse --config <path> or --config=<path> from command line arguments.
/// Supports simple usage without pulling in clap or similar.
fn parse_config_path_from_args() -> Option<String> {
    let args: Vec<String> = env::args().collect();
    for (i, arg) in args.iter().enumerate() {
        if arg == "--config" || arg == "-c" {
            if let Some(next) = args.get(i + 1) {
                if !next.starts_with('-') {
                    return Some(next.clone());
                }
            }
        } else if let Some(path) = arg.strip_prefix("--config=") {
            if !path.is_empty() {
                return Some(path.to_string());
            }
        } else if let Some(path) = arg.strip_prefix("-c=") {
            if !path.is_empty() {
                return Some(path.to_string());
            }
        }
    }
    None
}

#[tokio::main]
async fn main() {
    // Initialize env_logger with default level 'info' if not specified, safely without env::set_var
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    log::info!("Starting Cloudflare WAF to AbuseIPDB Sync Service...");

    // Parse simple CLI args for --config (no extra dependencies)
    let config_path = parse_config_path_from_args();

    // 1. Load config (supports explicit path, CONFIG_PATH env, CWD, and exe dir)
    let config = match Config::load_from(config_path.as_deref()) {
        Ok(cfg) => cfg,
        Err(e) => {
            log::error!("Configuration Error: {}", e);
            process::exit(1);
        }
    };

    log::info!(
        "Configuration loaded successfully. Daemon mode: {}, Poll interval: {}s, Max reports per run: {}",
        config.daemon_mode,
        config.poll_interval_secs,
        config.max_reported_per_run
    );

    // 2. Initialize Clients
    let cf_client = CloudflareClient::new(
        config.cloudflare_api_token.clone(),
        config.cloudflare_zone_id.clone(),
        config.cloudflare_endpoint_url.clone(),
        config.cloudflare_limit,
        config.cloudflare_action_triggers.clone(),
    );

    let abuse_client = AbuseIPDBClient::new(
        config.abuseipdb_api_key.clone(),
        config.abuseipdb_endpoint_url.clone(),
        &config.abuseipdb_categories,
    );

    // 3. Main execution control
    if config.daemon_mode {
        log::info!("Running in daemon mode. Initiating polling loop.");
        loop {
            if let Err(e) = run_sync(&config, &cf_client, &abuse_client).await {
                log::error!("Sync cycle failed: {}", e);
            }
            log::info!("Sleeping for {} seconds before next check...", config.poll_interval_secs);
            sleep(Duration::from_secs(config.poll_interval_secs)).await;
        }
    } else {
        log::info!("Running single-run sync execution.");
        match run_sync(&config, &cf_client, &abuse_client).await {
            Ok(_) => {
                log::info!("Sync run completed successfully.");
            }
            Err(e) => {
                log::error!("Sync run failed: {}", e);
                process::exit(1);
            }
        }
    }
}

/// Core synchronization logic
async fn run_sync(
    config: &Config,
    cf_client: &CloudflareClient,
    abuse_client: &AbuseIPDBClient,
) -> Result<(), String> {
    log::info!("Beginning sync run...");

    // Initialize/reload StateManager cache
    let mut state_manager = StateManager::load(&config.reported_ips_cache_path);

    // Initialize IP Whitelist
    let whitelist = ip_utils::IpWhitelist::new(&config.whitelist_ips);

    // Fetch WAF / firewall logs
    log::info!("Fetching latest firewall events from Cloudflare...");
    let events = cf_client.fetch_firewall_events().await?;
    log::info!("Successfully fetched {} firewall events.", events.len());

    // Process and filter events
    let mut reported_count = 0;
    let mut skipped_invalid = 0;
    let mut skipped_cached = 0;
    let mut skipped_duplicates = 0;
    let mut skipped_whitelisted = 0;

    // Track unique IPs in this single batch to avoid double reporting the same IP in the same run
    let mut processed_in_batch = HashSet::new();

    // Filter to retain only malicious events (dynamically loaded from config, if not None)
    let action_triggers: Option<HashSet<String>> = config
        .cloudflare_action_triggers
        .as_ref()
        .map(|triggers| {
            triggers
                .iter()
                .map(|s| s.to_lowercase())
                .collect()
        });

    for event in events {
        if let Some(ref triggers) = action_triggers {
            let action_lower = event.action.to_lowercase();
            if !triggers.contains(&action_lower) {
                continue;
            }
        }

        let ip = event.client_ip.trim().to_string();

        // 1. Validate public IP address
        if !ip_utils::is_valid_public_ip(&ip) {
            skipped_invalid += 1;
            log::debug!("Skipping invalid or non-public IP: {}", ip);
            continue;
        }

        // 2. Check IP Whitelist
        if whitelist.is_whitelisted(&ip) {
            skipped_whitelisted += 1;
            log::info!("Skipping whitelisted IP address: {}", ip);
            continue;
        }

        // 3. Check if already processed in this batch run
        if processed_in_batch.contains(&ip) {
            skipped_duplicates += 1;
            continue;
        }

        // 4. Check if already reported in the 24h cache window
        if state_manager.is_already_reported(&ip) {
            skipped_cached += 1;
            log::debug!("IP already reported in last 24 hours: {}", ip);
            continue;
        }

        // Add to batch tracking
        processed_in_batch.insert(ip.clone());

        // Respect max reports limit per run to avoid exhaustion
        if reported_count >= config.max_reported_per_run {
            log::warn!("Reached maximum report limit per run ({})", config.max_reported_per_run);
            break;
        }

        // 5. Report to AbuseIPDB
        let rule_str = event.rule_id.as_deref().unwrap_or("none");
        log::info!(
            "Reporting malicious IP {} (Action: {}, Rule ID: {}) to AbuseIPDB...",
            ip,
            event.action,
            rule_str
        );
        let comment = ip_utils::generate_safe_comment(&event.action, &event.source);

        match abuse_client.report_ip(&ip, &comment).await {
            Ok(data) => {
                log::info!(
                    "Successfully reported {}. Abuse Confidence Score: {}%",
                    ip,
                    data.abuse_confidence_score
                );
                state_manager.mark_as_reported(ip);
                reported_count += 1;
            }
            Err(err) => {
                if err == "RATE_LIMIT_EXHAUSTED" {
                    log::error!("AbuseIPDB daily report limit or rate limit exhausted! Halting sync for this run.");
                    break;
                } else {
                    log::error!("Failed to report IP {}: {}", ip, err);
                }
            }
        }
    }

    log::info!(
        "Sync metrics -> Reported: {}, Skipped (invalid/private): {}, Skipped (whitelisted): {}, Skipped (already reported <24h): {}, Duplicates in batch: {}",
        reported_count,
        skipped_invalid,
        skipped_whitelisted,
        skipped_cached,
        skipped_duplicates
    );

    Ok(())
}
