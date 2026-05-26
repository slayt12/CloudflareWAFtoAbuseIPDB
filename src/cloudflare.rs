use chrono::{Duration as ChronoDuration, Utc};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::time::sleep;

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct CloudflareFirewallEvent {
    #[serde(alias = "id")]
    pub id: Option<String>,
    
    #[serde(alias = "action")]
    pub action: String,
    
    #[serde(alias = "client_ip", alias = "clientIP", alias = "ip")]
    pub client_ip: String,
    
    #[serde(alias = "occurred_at", alias = "datetime", alias = "timestamp")]
    pub occurred_at: String,
    
    #[serde(alias = "source")]
    pub source: String,
    
    #[serde(alias = "rule_id", alias = "ruleId")]
    pub rule_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CloudflareResponse {
    pub result: Option<Vec<CloudflareFirewallEvent>>,
    pub success: bool,
    pub errors: Option<Vec<CloudflareError>>,
}

#[derive(Debug, Deserialize)]
struct CloudflareError {
    pub code: Option<i32>,
    pub message: String,
}

#[derive(Debug, Deserialize)]
struct GraphQLResponse {
    data: Option<GraphQLData>,
    errors: Option<Vec<GraphQLError>>,
}

#[derive(Debug, Deserialize)]
struct GraphQLData {
    viewer: Option<GraphQLViewer>,
}

#[derive(Debug, Deserialize)]
struct GraphQLViewer {
    zones: Option<Vec<GraphQLZone>>,
}

#[derive(Debug, Deserialize)]
struct GraphQLZone {
    #[serde(rename = "firewallEventsAdaptive")]
    firewall_events_adaptive: Option<Vec<GraphQLFirewallEvent>>,
}

#[derive(Debug, Deserialize)]
struct GraphQLFirewallEvent {
    action: Option<String>,
    #[serde(rename = "clientIP")]
    client_ip: Option<String>,
    datetime: Option<String>,
    source: Option<String>,
    #[serde(rename = "ruleId")]
    rule_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphQLError {
    message: String,
}

pub struct CloudflareClient {
    client: reqwest::Client,
    api_token: String,
    zone_id: String,
    endpoint_url: String,
    limit: u32,
    use_graphql: bool,
    action_triggers: Option<Vec<String>>,
}

impl CloudflareClient {
    pub fn new(api_token: String, zone_id: String, endpoint_url: Option<String>, limit: u32, action_triggers: Option<Vec<String>>) -> Self {
        // Default to the modern GraphQL Analytics API for firewall/WAF events.
        // Users can still override with a custom REST endpoint via config if needed.
        let (endpoint, use_graphql) = match endpoint_url {
            Some(url) if !url.trim().is_empty() => {
                let is_graphql = url.contains("graphql");
                (url, is_graphql)
            }
            _ => ("https://api.cloudflare.com/client/v4/graphql".to_string(), true),
        };

        // Build a client with sensible timeout. Fall back gracefully.
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        CloudflareClient {
            client,
            api_token,
            zone_id,
            endpoint_url: endpoint,
            limit,
            use_graphql,
            action_triggers,
        }
    }

    /// Fetches the latest firewall events from Cloudflare.
    /// Uses the GraphQL Analytics API (`firewallEventsAdaptive`) by default for modern compatibility.
    /// Falls back to legacy REST behavior only for explicitly provided non-GraphQL endpoints.
    pub async fn fetch_firewall_events(&self) -> Result<Vec<CloudflareFirewallEvent>, String> {
        if self.use_graphql {
            self.fetch_via_graphql().await
        } else {
            self.fetch_via_rest().await
        }
    }

    /// Modern path: GraphQL Analytics API
    async fn fetch_via_graphql(&self) -> Result<Vec<CloudflareFirewallEvent>, String> {
        let mut headers = HeaderMap::new();
        let token_val = format!("Bearer {}", self.api_token);

        let mut auth_header = HeaderValue::from_str(&token_val)
            .map_err(|e| format!("Invalid authorization header value: {}", e))?;
        auth_header.set_sensitive(true);

        headers.insert(AUTHORIZATION, auth_header);
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        // Query a recent time window (last ~2 hours) and request up to the configured limit.
        // GraphQL adaptive datasets are sampled on some plans; this is the supported way to access Security Events.
        let now = Utc::now();
        let since = now - ChronoDuration::hours(2);

        let datetime_geq = since.to_rfc3339();
        let datetime_leq = now.to_rfc3339();

        // Build the GraphQL query for firewallEventsAdaptive with proper JSON structure and escaping
        let query_str = "query ListFirewallEvents($zoneTag: String!, $filter: FirewallEventsAdaptiveFilter_InputObject, $limit: Int!) { \
            viewer { \
                zones(filter: { zoneTag: $zoneTag }) { \
                    firewallEventsAdaptive( \
                        filter: $filter \
                        limit: $limit \
                        orderBy: [datetime_DESC] \
                    ) { \
                        action \
                        clientIP \
                        datetime \
                        source \
                        ruleId \
                    } \
                } \
            } \
        }";

        let mut filter_obj = serde_json::json!({
            "datetime_geq": datetime_geq,
            "datetime_leq": datetime_leq
        });

        if let Some(triggers) = &self.action_triggers {
            if let Some(obj) = filter_obj.as_object_mut() {
                obj.insert("action_in".to_string(), serde_json::to_value(triggers).unwrap());
            }
        }

        let payload = serde_json::json!({
            "query": query_str,
            "variables": {
                "zoneTag": self.zone_id,
                "limit": self.limit,
                "filter": filter_obj
            }
        });

        log::debug!("Fetching Cloudflare WAF logs via GraphQL from {}", self.endpoint_url);

        let mut retries = 3;
        let mut delay = Duration::from_secs(2);

        loop {
            let response = self
                .client
                .post(&self.endpoint_url)
                .headers(headers.clone())
                .json(&payload)
                .send()
                .await;

            match response {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        let text = resp.text().await
                            .map_err(|e| format!("Failed to read Cloudflare GraphQL response: {}", e))?;

                        let parsed: GraphQLResponse = serde_json::from_str(&text)
                            .map_err(|e| format!("Failed to parse Cloudflare GraphQL response: {}. Content: {}", e, text))?;

                        if let Some(errors) = parsed.errors {
                            let err_str: String = errors.iter().map(|e| e.message.clone()).collect::<Vec<_>>().join("; ");
                            return Err(format!("Cloudflare GraphQL errors: {}", err_str));
                        }

                        let events = parsed
                            .data
                            .and_then(|d| d.viewer)
                            .and_then(|v| v.zones)
                            .and_then(|zones| zones.into_iter().next())
                            .and_then(|z| z.firewall_events_adaptive)
                            .unwrap_or_default();

                        // Map GraphQL events into our internal struct (serde aliases handle field variations)
                        let mapped: Vec<CloudflareFirewallEvent> = events
                            .into_iter()
                            .map(|e| CloudflareFirewallEvent {
                                id: None,
                                action: e.action.unwrap_or_default(),
                                client_ip: e.client_ip.unwrap_or_default(),
                                occurred_at: e.datetime.unwrap_or_default(),
                                source: e.source.unwrap_or_default(),
                                rule_id: e.rule_id,
                            })
                            .collect();

                        return Ok(mapped);
                    } else if status.as_u16() == 429 {
                        log::warn!("Cloudflare API rate limit hit (429). Retrying in {} seconds...", delay.as_secs());
                        if retries > 0 {
                            sleep(delay).await;
                            retries -= 1;
                            delay *= 2;
                            continue;
                        } else {
                            return Err("Cloudflare API rate limit exceeded and retries exhausted.".to_string());
                        }
                    } else {
                        let err_text = resp.text().await.unwrap_or_default();
                        return Err(format!("Cloudflare API returned status {}: {}", status, err_text));
                    }
                }
                Err(e) => {
                    log::error!("Network error fetching Cloudflare logs (GraphQL): {}", e);
                    if retries > 0 {
                        sleep(delay).await;
                        retries -= 1;
                        delay *= 2;
                        continue;
                    } else {
                        return Err(format!("Network error and retries exhausted: {}", e));
                    }
                }
            }
        }
    }

    /// Legacy REST path (only used when user explicitly overrides endpoint_url to a non-GraphQL REST endpoint)
    async fn fetch_via_rest(&self) -> Result<Vec<CloudflareFirewallEvent>, String> {
        let mut headers = HeaderMap::new();
        let token_val = format!("Bearer {}", self.api_token);

        let mut auth_header = HeaderValue::from_str(&token_val)
            .map_err(|e| format!("Invalid authorization header value: {}", e))?;
        auth_header.set_sensitive(true);

        headers.insert(AUTHORIZATION, auth_header);
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let url = format!("{}?limit={}", self.endpoint_url, self.limit);
        log::debug!("Fetching Cloudflare WAF logs (legacy REST) from {}", url);

        let mut retries = 3;
        let mut delay = Duration::from_secs(2);

        loop {
            let response = self.client.get(&url)
                .headers(headers.clone())
                .send()
                .await;

            match response {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        let text = resp.text().await
                            .map_err(|e| format!("Failed to read Cloudflare response text: {}", e))?;

                        let parsed: CloudflareResponse = serde_json::from_str(&text)
                            .map_err(|e| format!("Failed to parse Cloudflare response JSON: {}. Response content: {}", e, text))?;

                        if !parsed.success {
                            let errors_str = parsed.errors
                                .map(|errs| errs.iter().map(|e| format!("[{}]: {}", e.code.unwrap_or(0), e.message)).collect::<Vec<_>>().join(", "))
                                .unwrap_or_else(|| "Unknown error".to_string());
                            return Err(format!("Cloudflare API returned success=false. Errors: {}", errors_str));
                        }

                        return Ok(parsed.result.unwrap_or_default());
                    } else if status.as_u16() == 429 {
                        log::warn!("Cloudflare API rate limit hit (429). Retrying in {} seconds...", delay.as_secs());
                        if retries > 0 {
                            sleep(delay).await;
                            retries -= 1;
                            delay *= 2;
                            continue;
                        } else {
                            return Err("Cloudflare API rate limit exceeded and retries exhausted.".to_string());
                        }
                    } else {
                        let err_text = resp.text().await.unwrap_or_default();
                        return Err(format!("Cloudflare API returned status {}: {}", status, err_text));
                    }
                }
                Err(e) => {
                    log::error!("Network error fetching Cloudflare logs: {}", e);
                    if retries > 0 {
                        sleep(delay).await;
                        retries -= 1;
                        delay *= 2;
                        continue;
                    } else {
                        return Err(format!("Network error and retries exhausted: {}", e));
                    }
                }
            }
        }
    }
}
