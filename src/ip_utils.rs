use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use ipnet::IpNet;

/// Validates that a string is a valid public IP address.
/// Returns false if the IP is invalid, loopback, private, link-local, unspecified, or multicast.
pub fn is_valid_public_ip(ip_str: &str) -> bool {
    let trimmed = ip_str.trim();
    let ip = match IpAddr::from_str(trimmed) {
        Ok(ip) => ip,
        Err(_) => return false,
    };

    match ip {
        IpAddr::V4(ipv4) => is_valid_public_ipv4(ipv4),
        IpAddr::V6(ipv6) => is_valid_public_ipv6(ipv6),
    }
}

fn is_valid_public_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    
    // Unspecified (0.0.0.0/8)
    if octets[0] == 0 {
        return false;
    }
    
    // Loopback (127.0.0.0/8)
    if octets[0] == 127 {
        return false;
    }

    // Private network ranges:
    // 10.0.0.0/8
    if octets[0] == 10 {
        return false;
    }
    // 172.16.0.0/12
    if octets[0] == 172 && (octets[1] >= 16 && octets[1] <= 31) {
        return false;
    }
    // 192.168.0.0/16
    if octets[0] == 192 && octets[1] == 168 {
        return false;
    }

    // Link-local (169.254.0.0/16)
    if octets[0] == 169 && octets[1] == 254 {
        return false;
    }

    // Multicast (224.0.0.0/4)
    if octets[0] >= 224 && octets[0] <= 239 {
        return false;
    }

    // Reserved (240.0.0.0/4)
    if octets[0] >= 240 {
        return false;
    }

    true
}

fn is_valid_public_ipv6(ip: Ipv6Addr) -> bool {
    // Loopback (::1)
    if ip.is_loopback() {
        return false;
    }

    // Unspecified (::)
    if ip.is_unspecified() {
        return false;
    }

    let segments = ip.segments();

    // Unique Local Addresses (fc00::/7)
    if (segments[0] & 0xfe00) == 0xfc00 {
        return false;
    }

    // Link-local (fe80::/10)
    if (segments[0] & 0xffc0) == 0xfe80 {
        return false;
    }

    // Multicast (ff00::/8)
    if (segments[0] & 0xff00) == 0xff00 {
        return false;
    }

    true
}

/// Generates a sanitized, generic comment for the AbuseIPDB report.
/// This avoids exposing sensitive info about internal infrastructure, WAF rules, or paths.
pub fn generate_safe_comment(action: &str, source: &str) -> String {
    // Strictly sanitize and map inputs to safe, generic strings
    let safe_action = match action.to_lowercase().as_str() {
        "block" => "blocked",
        "challenge" => "challenged",
        "jschallenge" => "challenged",
        "simulate" => "flagged",
        _ => "flagged",
    };

    let safe_source = match source.to_lowercase().as_str() {
        "waf" => "Web Application Firewall (WAF)",
        "firewall" => "Firewall Rule",
        "securitylevel" => "IP Reputation / Security Level",
        "ratelimit" => "Rate Limiting rule",
        _ => "security rules",
    };

    format!(
        "IP address {} by Cloudflare {} due to suspicious activity and security violations.",
        safe_action, safe_source
    )
}

/// Stores and checks whitelisted IP networks (including individual IPs and CIDR blocks)
pub struct IpWhitelist {
    networks: Vec<IpNet>,
}

impl IpWhitelist {
    pub fn new(rules: &[String]) -> Self {
        let mut networks = Vec::new();
        for rule in rules {
            let trimmed = rule.trim();
            if trimmed.is_empty() {
                continue;
            }

            // 1. Try to parse directly as CIDR (e.g. 192.168.0.0/16)
            if let Ok(net) = trimmed.parse::<IpNet>() {
                networks.push(net);
                continue;
            }

            // 2. Try to parse as single IP (e.g. 1.1.1.1 or 2001:db8::1)
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                let prefix = match ip {
                    IpAddr::V4(_) => 32,
                    IpAddr::V6(_) => 128,
                };
                if let Ok(net) = IpNet::new(ip, prefix) {
                    networks.push(net);
                }
                continue;
            }

            log::warn!("Invalid whitelist entry: '{}'. Skipping.", rule);
        }

        IpWhitelist { networks }
    }

    /// Returns true if the IP matches any of the whitelisted networks/addresses
    pub fn is_whitelisted(&self, ip_str: &str) -> bool {
        let ip = match IpAddr::from_str(ip_str.trim()) {
            Ok(addr) => addr,
            Err(_) => return false, // Invalid IPs are not considered whitelisted
        };

        for net in &self.networks {
            if net.contains(&ip) {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_public_ipv4() {
        assert!(is_valid_public_ip("8.8.8.8"));
        assert!(is_valid_public_ip("1.1.1.1"));
        assert!(is_valid_public_ip("203.0.113.1"));
    }

    #[test]
    fn test_invalid_and_private_ipv4() {
        assert!(!is_valid_public_ip("127.0.0.1"));
        assert!(!is_valid_public_ip("10.0.0.1"));
        assert!(!is_valid_public_ip("172.16.10.10"));
        assert!(!is_valid_public_ip("192.168.1.1"));
        assert!(!is_valid_public_ip("169.254.1.1"));
        assert!(!is_valid_public_ip("224.0.0.1"));
        assert!(!is_valid_public_ip("not-an-ip"));
        assert!(!is_valid_public_ip("300.300.300.300"));
    }

    #[test]
    fn test_valid_public_ipv6() {
        assert!(is_valid_public_ip("2001:db8::1"));
        assert!(is_valid_public_ip("2606:4700:4700::1111"));
    }

    #[test]
    fn test_invalid_and_private_ipv6() {
        assert!(!is_valid_public_ip("::1"));
        assert!(!is_valid_public_ip("::"));
        assert!(!is_valid_public_ip("fe80::1"));
        assert!(!is_valid_public_ip("fc00::1"));
    }

    #[test]
    fn test_generate_safe_comment() {
        let comment = generate_safe_comment("block", "waf");
        assert!(comment.contains("blocked"));
        assert!(comment.contains("Web Application Firewall (WAF)"));
    }

    #[test]
    fn test_ip_whitelist() {
        let rules = vec![
            "1.1.1.1".to_string(),
            "192.168.1.0/24".to_string(),
            "2001:db8::/32".to_string(),
            "invalid-entry".to_string(),
        ];
        let whitelist = IpWhitelist::new(&rules);

        // Individual IP matches
        assert!(whitelist.is_whitelisted("1.1.1.1"));
        assert!(!whitelist.is_whitelisted("1.1.1.2"));

        // Subnet matches IPv4
        assert!(whitelist.is_whitelisted("192.168.1.50"));
        assert!(whitelist.is_whitelisted("192.168.1.254"));
        assert!(!whitelist.is_whitelisted("192.168.2.1"));

        // Subnet matches IPv6
        assert!(whitelist.is_whitelisted("2001:db8::1234"));
        assert!(whitelist.is_whitelisted("2001:db8:ffff::ffff"));
        assert!(!whitelist.is_whitelisted("2001:dc9::1"));

        // Invalid IP check
        assert!(!whitelist.is_whitelisted("invalid-ip"));
    }
}
