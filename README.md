# Cloudflare WAF to AbuseIPDB Synchronization Tool

A robust, high-performance Rust service designed to fetch Cloudflare Web Application Firewall (WAF) block and challenge events, parse them to extract malicious IP addresses, filter them through custom whitelists, and report them automatically to AbuseIPDB.

---

## Features

- **Automated Logging**: Periodically polls Cloudflare WAF activity logs.
- **Intelligent Deduplication**: Uses a local 24-hour cache (`reported_ips_cache.json`) to prevent redundant reporting and conserve your AbuseIPDB API limits.
- **CIDR Whitelisting**: Supports individual IP and CIDR subnet whitelists to avoid reporting known safe/internal IPs.
- **Sanitized Reports**: Standardizes comment descriptions to prevent sensitive data leaks (e.g. URI paths, user agents) and avoid payload injection attacks.
- **Dual Configuration Modes**: Seamlessly loads settings via a user-friendly `config.json` (auto-generated on first launch) or environment variables.
- **Daemon Mode**: Can run as a persistent background daemon (polling at regular intervals) or as a one-time cron-triggered script.

---

## Prerequisites
- [Rust Toolchain](https://rustup.rs/) (edition 2021)

---

## Cloudflare Requirements & Setup

### 1. Acquiring a Cloudflare API Token
To read WAF / Security Events, the tool uses Cloudflare's modern **GraphQL Analytics API** (`firewallEventsAdaptive`). You need a token with appropriate permissions:
1. Log in to your [Cloudflare Dashboard](https://dash.cloudflare.com/).
2. Navigate to **My Profile** (top-right user icon) -> **API Tokens**.
3. Click **Create Token**.
4. Select the **Create Custom Token** template.
5. Configure the token with the following details:
   - **Token Name**: `Cloudflare WAF logs reader`
   - **Permissions** (recommended):
     - `Zone` -> `Analytics` -> `Read`   (required for GraphQL firewall events)
     - `Zone` -> `Zone` -> `Read`
     - `Zone` -> `Firewall Services` -> `Read` (helpful for broader access)
   - **Zone Resources**:
     - `Include` -> `Specific zone` -> Select the domain zone you want to monitor.
6. Click **Continue to summary**, then click **Create Token** and copy the generated token.

> **Note**: The older REST endpoint (`/zones/{id}/firewall/events`) is deprecated. The tool defaults to the supported GraphQL API. You can still override the endpoint via config if you have a custom Logpush or other integration.

### 2. Locating your Cloudflare Zone ID
The tool requires the Zone ID of the domain you want to monitor.
1. Navigate to your website's domain overview page in the Cloudflare Dashboard.
2. Scroll down to the right-hand sidebar to locate your **Zone ID** under the "API" section.
3. **CRITICAL WARNING**: The Zone ID must be a **32-character hexadecimal string** (e.g., `74c8a1b42ff4cf479c93412621d5fc87`). Do **not** use your plain domain name (e.g., `example.com`), as doing so will cause the API to return an error.

---

## AbuseIPDB Requirements & Setup

### 1. Acquiring an AbuseIPDB API Key
To report malicious IPs, you need an AbuseIPDB account and API key:
1. Register or log in to [AbuseIPDB](https://www.abuseipdb.com/).
2. Navigate to your Account Dashboard.
3. Click on the **API** tab.
4. Click **Create Key**, name it (e.g., `WAF-Sync`), and click **Create**.
5. Copy and store the generated API key securely.

### 2. AbuseIPDB Categories & Report Settings
The tool reports blocks to AbuseIPDB under specified category IDs.
- By default, events are reported under categories `15` (**Hacking**) and `19` (**Bad Web Bot**), which are standard for WAF blocks.
- The default confidence level is set to `90` (configurable in settings).

---

## Configuration

When you run the tool for the first time, it automatically creates a template `config.json` in the current directory (or next to the executable if nothing is found in the working directory).

**Example `config.json`** (modern default uses the GraphQL API):

```json
{
  "cloudflare_api_token": "YOUR_CLOUDFLARE_API_TOKEN",
  "cloudflare_zone_id": "YOUR_CLOUDFLARE_ZONE_ID",
  "cloudflare_endpoint_url": "https://api.cloudflare.com/client/v4/graphql",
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
  ]
}
```

Replace the values with your actual Cloudflare and AbuseIPDB credentials.

You can also point the binary at a specific config file:

```bash
./target/release/cloudflarewaftoabuseipdb --config /etc/cfwaf/config.json
# or
./target/release/cloudflarewaftoabuseipdb -c ./my-config.json
```

### Configuration via Environment Variables

You can configure (or override) everything using environment variables or a `.env` file in the current directory. Environment variables take precedence over values in `config.json`.

| Variable Name              | Description                                      | Default / Notes                          |
|----------------------------|--------------------------------------------------|------------------------------------------|
| `CLOUDFLARE_API_TOKEN`     | Cloudflare API Token (Required)                  | -                                        |
| `CLOUDFLARE_ZONE_ID`       | Cloudflare Zone ID (Required, 32-char hex)       | -                                        |
| `ABUSEIPDB_API_KEY`        | AbuseIPDB API Key (Required)                     | -                                        |
| `CLOUDFLARE_ENDPOINT_URL`  | Override Cloudflare endpoint (GraphQL or REST)   | `https://api.cloudflare.com/client/v4/graphql` (recommended) |
| `ABUSEIPDB_ENDPOINT_URL`   | AbuseIPDB report endpoint override               | `https://api.abuseipdb.com/api/v2/report` |
| `ABUSEIPDB_CATEGORIES`     | Comma-separated categories                       | `15,19`                                  |
| `ABUSEIPDB_CONFIDENCE_SCORE` | Minimum confidence for reports                 | `90`                                     |
| `POLL_INTERVAL_SECS`       | Seconds between polls in daemon mode             | `300`                                    |
| `DAEMON_MODE`              | `true` to run forever, `false` for single run    | `false`                                  |
| `CACHE_PATH`               | Path for the 24h reported-IP dedup cache         | `reported_ips_cache.json`                |
| `CF_LIMIT`                 | Max events requested per Cloudflare call         | `100`                                    |
| `MAX_REPORTED_PER_RUN`     | Safety cap on reports in one execution           | `100`                                    |
| `WHITELIST_IPS`            | Comma-separated IPs or CIDRs to skip             | -                                        |
| `CONFIG_PATH` or `CFWAF_CONFIG` | Explicit path to config file (highest priority) | -                              |

### How the Tool Finds config.json

The tool searches for configuration in this order:

1. Path given on the command line: `--config /path/to/config.json` or `-c ./config.json`
2. `CONFIG_PATH` or `CFWAF_CONFIG` environment variable
3. `./config.json` in the current working directory
4. `config.json` next to the executable binary (`target/release/config.json` etc.)
5. If nothing is found, it creates a fresh template `config.json` in the current directory.

This makes it easy to run the binary from anywhere while keeping the config next to it or in a system location.

---

## Build and Run

### Building the Project
Build the release binary using cargo:
```bash
cargo build --release
```

### Packaging for Debian and Red Hat Distributions
You can easily package this tool into native `.deb` and `.rpm` system installers complete with a `systemd` service configuration and fallback configuration templates.

#### 1. Compile and build Debian package (.deb):
```bash
cargo deb
```
This generates your installer at:
`target/debian/cloudflarewaftoabuseipdb_0.1.0-1_amd64.deb`

#### 2. Compile and build Red Hat package (.rpm):
```bash
cargo generate-rpm
```
This generates your installer at:
`target/generate-rpm/cloudflarewaftoabuseipdb-0.1.0-1.x86_64.rpm`

### Installing & Running as a System Service
Upon installing the generated package, the application places:
- The binary at `/usr/bin/cloudflarewaftoabuseipdb`
- The system configuration file at `/etc/cloudflarewaftoabuseipdb/config.json`
- The systemd unit file at `/lib/systemd/system/cloudflarewaftoabuseipdb.service`

#### 1. Configuration Path as a Service
When running as a systemd service, the application is explicitly instructed by systemd to load its configuration from `/etc/cloudflarewaftoabuseipdb/config.json` (via the `--config` parameter).

#### 2. Service Log & Report Redirection
Because it runs as a standard background systemd daemon, all sync metrics, reports, and warnings are securely logged directly to **`journald`** (the system log manager).

To inspect report logs or follow them live:
```bash
# View the last 100 entries of the sync service
sudo journalctl -u cloudflarewaftoabuseipdb -n 100

# Follow new sync logs in real time
sudo journalctl -u cloudflarewaftoabuseipdb -f
```

#### 3. Enable and start the service:
```bash
# 1. Edit /etc/cloudflarewaftoabuseipdb/config.json to add actual credentials!
# 2. Start and enable the daemon on system boot
sudo systemctl daemon-reload
sudo systemctl enable --now cloudflarewaftoabuseipdb
```

---

## Running Tests
Run the included test suite to verify everything works properly on your platform:
```bash
cargo test
```
