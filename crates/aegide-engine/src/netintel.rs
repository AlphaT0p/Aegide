//! Network reputation: known malicious IPs and domains (C2 servers, malware hosts) from
//! threat intelligence feeds, plus a built-in harmless test indicator.
//!
//! Feeds are parsed conservatively: a false indicator would flag a legitimate connection,
//! so domains are taken only where the feed says the value IS a domain (ThreatFox
//! `domain` IOCs), never from URL hosts (URLhaus lists legitimate hosting sites too).

use std::collections::HashMap;
use std::net::IpAddr;

/// Harmless test target: TEST-NET-1 (RFC 5737), never routed on the Internet.
pub const TEST_IP: &str = "192.0.2.1";
/// Harmless test domain: the `.invalid` TLD never resolves (RFC 2606).
pub const TEST_DOMAIN: &str = "aegide-net-test.invalid";
/// Name reported for the test indicators.
pub const TEST_THREAT: &str = "Aegide.NetTest";

/// Known malicious IPs and domains, each with the name of its threat or source.
#[derive(Debug, Default)]
pub struct Indicators {
    ips: HashMap<IpAddr, String>,
    domains: HashMap<String, String>,
}

impl Indicators {
    /// Builds the set from stored `(value, threat)` pairs, plus the test indicators.
    pub fn new(entries: impl IntoIterator<Item = (String, String)>) -> Self {
        let mut me = Self::default();
        let builtin = [(TEST_IP.to_string(), TEST_THREAT.to_string()), (TEST_DOMAIN.to_string(), TEST_THREAT.to_string())];
        for (value, threat) in entries.into_iter().chain(builtin) {
            match value.parse::<IpAddr>() {
                Ok(ip) => me.ips.insert(ip, threat),
                Err(_) => me.domains.insert(value.to_ascii_lowercase(), threat),
            };
        }
        me
    }

    /// Number of indicators, test ones included.
    pub fn len(&self) -> usize {
        self.ips.len() + self.domains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Threat name if the IP, the domain or one of its parent domains is known malicious
    /// (`a.b.evil.com` matches `evil.com`).
    pub fn lookup(&self, ip: IpAddr, domain: Option<&str>) -> Option<&str> {
        if let Some(t) = self.ips.get(&ip) {
            return Some(t);
        }
        let domain = domain?.trim_end_matches('.').to_ascii_lowercase();
        let mut d = domain.as_str();
        loop {
            if let Some(t) = self.domains.get(d) {
                return Some(t);
            }
            match d.split_once('.') {
                // Stop at the TLD: "com" alone is never an indicator.
                Some((_, rest)) if rest.contains('.') => d = rest,
                _ => return None,
            }
        }
    }
}

/// True for addresses that can be a remote Internet host (not loopback, private, link-local,
/// multicast or unspecified): only those are accepted as indicators.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.octets()[0] == 0)
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80)
        }
    }
}

/// Splits one CSV line, honouring double quotes (fields may contain commas).
pub fn split_csv(line: &str) -> Vec<String> {
    let (mut fields, mut cur, mut quoted) = (Vec::new(), String::new(), false);
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => fields.push(std::mem::take(&mut cur).trim().to_string()),
            _ => cur.push(c),
        }
    }
    fields.push(cur.trim().to_string());
    fields
}

/// A public IP from `1.2.3.4`, `1.2.3.4:443`, `[2001:db8::1]:443` or a URL whose host is an IP.
fn ip_of(field: &str) -> Option<IpAddr> {
    let host = match field.split_once("://") {
        Some((_, rest)) => rest.split(['/', '?', '#']).next().unwrap_or(""),
        None => field,
    };
    let ip = host.parse::<IpAddr>().ok().or_else(|| {
        let bare = match host.strip_prefix('[') {
            Some(v6) => v6.split(']').next()?,
            None => host.rsplit_once(':')?.0,
        };
        bare.parse().ok()
    })?;
    is_public(ip).then_some(ip)
}

fn is_domain(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    s.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        && labels.last().is_some_and(|tld| tld.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// Indicators of a feed: ThreatFox / URLhaus CSV exports or plain IP lists (Feodo Tracker).
/// Returns `(value, threat)` with `threat` = `source`.
pub fn parse_feed(body: &str, source: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in body.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let fields: Vec<String> = split_csv(line).into_iter().map(|f| f.to_ascii_lowercase()).collect();
        // ThreatFox layout: ioc_value is the field just before its ioc_type.
        if let Some(i) = fields.iter().position(|f| f == "domain")
            && let Some(d) = i.checked_sub(1).map(|j| fields[j].trim_end_matches('.'))
            && is_domain(d)
        {
            out.push((d.to_string(), source.to_string()));
            continue;
        }
        if let Some(ip) = fields.iter().find_map(|f| ip_of(f)) {
            out.push((ip.to_string(), source.to_string()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn harmless_test_target_is_always_known() {
        let set = Indicators::new([]);
        assert_eq!(set.lookup(ip(TEST_IP), None), Some(TEST_THREAT));
        assert_eq!(set.lookup(ip("198.51.100.7"), Some(TEST_DOMAIN)), Some(TEST_THREAT));
        assert_eq!(set.lookup(ip("198.51.100.7"), Some("cdn.AEGIDE-NET-TEST.invalid.")), Some(TEST_THREAT));
        assert_eq!(set.lookup(ip("198.51.100.7"), Some("example.com")), None);
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn ip_and_domain_reputation() {
        let set = Indicators::new([
            ("203.0.113.66".to_string(), "ThreatFox".to_string()),
            ("evil-c2.example".to_string(), "ThreatFox".to_string()),
            ("2001:db8::bad".to_string(), "FeodoTracker".to_string()),
        ]);
        assert_eq!(set.lookup(ip("203.0.113.66"), None), Some("ThreatFox"));
        assert_eq!(set.lookup(ip("2001:db8::bad"), None), Some("FeodoTracker"));
        assert_eq!(set.lookup(ip("203.0.113.67"), Some("api.evil-c2.example")), Some("ThreatFox"));
        assert_eq!(set.lookup(ip("203.0.113.67"), Some("notevil-c2.example")), None);
        // A TLD alone never matches.
        assert_eq!(Indicators::new([("example".to_string(), "x".to_string())]).lookup(ip("203.0.113.1"), Some("a.example")), None);
    }

    #[test]
    fn feeds_are_parsed_conservatively() {
        let threatfox = "# ThreatFox\n\
            \"2026-12-10 08:00:00\",\"1\",\"evil-c2.example\",\"domain\",\"botnet_cc\",\"win.emotet\",\"\",\"Emotet\"\n\
            \"2026-12-10 08:00:00\",\"2\",\"203.0.113.66:443\",\"ip:port\",\"botnet_cc\",\"win.cobalt_strike\"\n\
            \"2026-12-10 08:00:00\",\"3\",\"https://github.com/x/y.exe\",\"url\",\"payload_delivery\",\"win.agent_tesla\"\n";
        let iocs = parse_feed(threatfox, "ThreatFox");
        assert_eq!(
            iocs,
            vec![("evil-c2.example".into(), "ThreatFox".into()), ("203.0.113.66".into(), "ThreatFox".into())],
            "no domain from URL hosts or malware names"
        );
        let urlhaus = "\"1\",\"2026-12-10\",\"http://198.51.100.9:8080/mozi.m\",\"online\"\n\
            \"2\",\"2026-12-10\",\"https://cdn.discordapp.com/a.exe\",\"online\"\n";
        assert_eq!(parse_feed(urlhaus, "URLhaus"), vec![("198.51.100.9".into(), "URLhaus".into())]);
        let feodo = "# Feodo\n198.51.100.20\n10.0.0.1\n127.0.0.1\n";
        assert_eq!(parse_feed(feodo, "FeodoTracker"), vec![("198.51.100.20".into(), "FeodoTracker".into())]);
    }
}
