use reqwest::header::{HeaderMap, HeaderValue, ACCEPT};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::time::sleep;

#[derive(Debug, Serialize)]
struct ReportRequest<'a> {
    pub ip: &'a str,
    pub categories: String,
    pub comment: &'a str,
}

#[derive(Debug, Deserialize)]
pub struct ReportResponseData {
    #[serde(rename = "ipAddress")]
    pub ip_address: String,
    #[serde(rename = "abuseConfidenceScore")]
    pub abuse_confidence_score: u32,
}

#[derive(Debug, Deserialize)]
struct ReportResponse {
    pub data: Option<ReportResponseData>,
    pub errors: Option<Vec<AbuseIPDBError>>,
}

#[derive(Debug, Deserialize)]
struct AbuseIPDBError {
    pub detail: String,
    #[serde(rename = "status")]
    pub _status: Option<u32>,
}

pub struct AbuseIPDBClient {
    client: reqwest::Client,
    api_key: String,
    endpoint_url: String,
    categories_str: String,
}

impl AbuseIPDBClient {
    pub fn new(api_key: String, endpoint_url: Option<String>, categories: &[u32]) -> Self {
        let endpoint = endpoint_url.unwrap_or_else(|| {
            "https://api.abuseipdb.com/api/v2/report".to_string()
        });

        let categories_str = categories
            .iter()
            .map(|c| c.to_string())
            .collect::<Vec<String>>()
            .join(",");

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_default();

        AbuseIPDBClient {
            client,
            api_key,
            endpoint_url: endpoint,
            categories_str,
        }
    }

    /// Reports a single IP to AbuseIPDB.
    /// Returns the response data with the confidence score, or an error.
    /// Handles 429 Rate Limiting specifically to let the caller know when limits are reached.
    pub async fn report_ip(&self, ip: &str, comment: &str) -> Result<ReportResponseData, String> {
        let mut headers = HeaderMap::new();
        
        let mut key_header = HeaderValue::from_str(&self.api_key)
            .map_err(|e| format!("Invalid API key header value: {}", e))?;
        key_header.set_sensitive(true);

        headers.insert("Key", key_header);
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));

        let payload = ReportRequest {
            ip,
            categories: self.categories_str.clone(),
            comment,
        };

        log::debug!("Reporting IP {} to AbuseIPDB", ip);

        let mut retries = 2;
        let mut delay = Duration::from_secs(2);

        loop {
            let response = self.client.post(&self.endpoint_url)
                .headers(headers.clone())
                .form(&payload)
                .send()
                .await;

            match response {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        let text = resp.text().await
                            .map_err(|e| format!("Failed to read AbuseIPDB response text: {}", e))?;
                        
                        let parsed: ReportResponse = serde_json::from_str(&text)
                            .map_err(|e| format!("Failed to parse AbuseIPDB response JSON: {}. Content: {}", e, text))?;

                        if let Some(data) = parsed.data {
                            return Ok(data);
                        } else {
                            let errors_str = parsed.errors
                                .map(|errs| errs.iter().map(|e| e.detail.clone()).collect::<Vec<_>>().join(", "))
                                .unwrap_or_else(|| "Unknown API error".to_string());
                            return Err(format!("AbuseIPDB API reported errors: {}", errors_str));
                        }
                    } else if status.as_u16() == 429 {
                        // Rate limit error - we return a specific error string so caller can handle daily limit exhaustions vs transient 429s.
                        log::warn!("AbuseIPDB API rate limit hit (429).");
                        let err_text = resp.text().await.unwrap_or_default();
                        if err_text.contains("daily limit") || err_text.contains("exhausted") {
                            return Err("RATE_LIMIT_EXHAUSTED".to_string());
                        }

                        if retries > 0 {
                            log::warn!("Retrying in {} seconds...", delay.as_secs());
                            sleep(delay).await;
                            retries -= 1;
                            delay *= 2;
                            continue;
                        } else {
                            return Err("RATE_LIMIT_EXHAUSTED".to_string());
                        }
                    } else {
                        let err_text = resp.text().await.unwrap_or_default();
                        // Try parsing as API error
                        if let Ok(parsed) = serde_json::from_str::<ReportResponse>(&err_text) {
                            if let Some(errs) = parsed.errors {
                                let errors_str = errs.iter().map(|e| e.detail.clone()).collect::<Vec<_>>().join(", ");
                                return Err(format!("AbuseIPDB status {}: {}", status, errors_str));
                            }
                        }
                        return Err(format!("AbuseIPDB API returned status {}: {}", status, err_text));
                    }
                }
                Err(e) => {
                    log::error!("Network error reporting to AbuseIPDB: {}", e);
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
