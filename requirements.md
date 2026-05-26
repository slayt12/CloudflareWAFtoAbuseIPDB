# Rust - Cloudflare WAF to AbuseIPDB

* Requirements
    * Rust 2021+
    * Cloudflare API Token with `Analytics:Read` + `Zone:Read` (for the GraphQL firewallEventsAdaptive dataset)
    * AbuseIPDB API Key
    * The tool defaults to the modern Cloudflare GraphQL Analytics API: `https://api.cloudflare.com/client/v4/graphql`
    * Endpoint URL for AbuseIPDB (e.g., `https://api.abuseipdb.com/api/v2/report`)

* Functionality
    * Fetch WAF logs from Cloudflare
    * Parse the logs to extract IP addresses and relevant information
    * Report malicious IP addresses to AbuseIPDB with appropriate details (e.g., reason for reporting, confidence level)
    * Handle API rate limits and errors gracefully
    * Load the script configuration (e.g., API keys, endpoints) from a configuration file or environment variables
    * Optionally, implement a scheduling mechanism to run the script at regular intervals (e.g., using `cron` or a Rust scheduling library)
* Security Considerations
    * Ensure that API keys and tokens are stored securely (e.g., using environment variables or a secure vault)
    * Validate and sanitize all inputs and outputs to prevent injection attacks
    * Generate generic reports to Abuse IPDB to avoid exposing sensitive information about the WAF logs
    * Implement whitlisting of IP addresses to avoid reporting false positives (e.g., known good IPs or internal IPs)