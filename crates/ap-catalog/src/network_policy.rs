use serde_json::{Value as JsonValue, json};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const ALLOWED_HASH_KEYS: &[&str] = &["public", "private", "deny"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cidr {
    ip: IpAddr,
    prefix: u8,
}

impl Cidr {
    fn parse(value: &str) -> Option<Self> {
        if !value.is_ascii() {
            return None;
        }
        let mut parts = value.split('/');
        let addr_str = parts.next()?;
        let prefix_str = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        if addr_str.is_empty()
            || addr_str.chars().any(|c| c.is_whitespace() || c == '%')
            || !valid_prefix_str(prefix_str)
        {
            return None;
        }
        let ip: IpAddr = addr_str.parse().ok()?;
        let prefix: u8 = prefix_str.parse().ok()?;
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return None;
        }
        let masked = mask_ip(ip, prefix);
        Some(Self { ip: masked, prefix })
    }

    fn format(&self) -> String {
        format!("{}/{}", self.ip, self.prefix)
    }

    fn overlaps(&self, other: &Self) -> bool {
        match (self.ip, other.ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let min_prefix = self.prefix.min(other.prefix);
                mask_v4(a, min_prefix) == mask_v4(b, min_prefix)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let min_prefix = self.prefix.min(other.prefix);
                mask_v6(a, min_prefix) == mask_v6(b, min_prefix)
            }
            _ => false,
        }
    }
}

fn valid_prefix_str(s: &str) -> bool {
    if s == "0" {
        return true;
    }
    let bytes = s.as_bytes();
    (1..=3).contains(&bytes.len())
        && (b'1'..=b'9').contains(&bytes[0])
        && bytes[1..].iter().all(|b| b.is_ascii_digit())
}

fn mask_ip(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(mask_v4(v4, prefix)),
        IpAddr::V6(v6) => IpAddr::V6(mask_v6(v6, prefix)),
    }
}

fn mask_v4(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let bits = u32::from(ip);
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Ipv4Addr::from(bits & mask)
}

fn mask_v6(ip: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let bits = u128::from(ip);
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    Ipv6Addr::from(bits & mask)
}

fn forbidden_private_cidrs() -> Vec<Cidr> {
    [
        "127.0.0.0/8",
        "0.0.0.0/8",
        "169.254.0.0/16",
        "::1/128",
        "::/128",
        "fe80::/10",
        "::ffff:127.0.0.0/104",
        "::ffff:0.0.0.0/104",
        "::ffff:169.254.0.0/112",
    ]
    .iter()
    .filter_map(|s| Cidr::parse(s))
    .collect()
}

fn is_forbidden_private_cidr(cidr: &Cidr) -> bool {
    forbidden_private_cidrs()
        .iter()
        .any(|forbidden| cidr.overlaps(forbidden))
}

pub fn default_policy() -> JsonValue {
    json!({
        "mode": "none",
        "allow_hosts": [],
        "allow_patterns": [],
        "allow_private": [],
        "deny_cidrs": []
    })
}

pub fn parse_network_policy(raw: Option<&JsonValue>) -> Result<JsonValue, String> {
    let Some(raw) = raw else {
        return Ok(default_policy());
    };
    if raw.is_null() {
        return Ok(default_policy());
    }

    match raw {
        JsonValue::String(s) => match s.as_str() {
            "none" => Ok(default_policy()),
            "public" => Ok(build_policy("public", vec![], vec![], vec![], vec![])),
            _ => Err(format!("Invalid network policy string: {s:?}")),
        },
        JsonValue::Array(arr) => {
            let (hosts, patterns) = parse_host_entries(arr)?;
            if hosts.is_empty() && patterns.is_empty() {
                Ok(default_policy())
            } else {
                Ok(build_policy("allowlist", hosts, patterns, vec![], vec![]))
            }
        }
        JsonValue::Object(map) => parse_hash(map),
        other => Err(format!("Invalid network policy type: {other}")),
    }
}

fn parse_hash(map: &serde_json::Map<String, JsonValue>) -> Result<JsonValue, String> {
    let unknown: Vec<&String> = map
        .keys()
        .filter(|k| !ALLOWED_HASH_KEYS.contains(&k.as_str()))
        .collect();
    if !unknown.is_empty() {
        let joined = unknown
            .iter()
            .map(|k| format!("{k:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!("Unknown network policy keys: {joined}"));
    }

    let allow_private = parse_cidr_list(map.get("private"), "private", true)?;
    let deny_cidrs = parse_cidr_list(map.get("deny"), "deny", false)?;

    let mut allow_hosts = Vec::new();
    let mut allow_patterns = Vec::new();
    let public_mode = match map.get("public") {
        None | Some(JsonValue::Null) | Some(JsonValue::Bool(false)) => "none",
        Some(JsonValue::String(s)) if s == "none" => "none",
        Some(JsonValue::Bool(true)) => "public",
        Some(JsonValue::String(s)) if s == "public" => "public",
        Some(JsonValue::Array(arr)) => {
            let (h, p) = parse_host_entries(arr)?;
            allow_hosts = h;
            allow_patterns = p;
            if allow_hosts.is_empty() && allow_patterns.is_empty() {
                "none"
            } else {
                "allowlist"
            }
        }
        Some(other) => {
            return Err(format!("Invalid network policy public value: {other}"));
        }
    };

    let mode = if public_mode == "public" {
        "public"
    } else if public_mode == "allowlist" || !allow_private.is_empty() {
        "allowlist"
    } else {
        "none"
    };

    Ok(build_policy(
        mode,
        allow_hosts,
        allow_patterns,
        allow_private,
        deny_cidrs,
    ))
}

fn parse_host_entries(entries: &[JsonValue]) -> Result<(Vec<String>, Vec<String>), String> {
    let mut hosts = Vec::new();
    let mut patterns = Vec::new();
    let mut seen_hosts = HashSet::new();
    let mut seen_patterns = HashSet::new();

    for entry in entries {
        let Some(s) = entry.as_str() else {
            return Err(format!("Host allowlist entry must be a string: {entry}"));
        };
        if s.starts_with("*.") {
            if !valid_dns_pattern(s) {
                return Err(format!("Invalid wildcard pattern: {s:?}"));
            }
            if seen_patterns.insert(s.to_owned()) {
                patterns.push(s.to_owned());
            }
        } else if s.contains('*') {
            return Err(format!("Invalid wildcard pattern: {s:?}"));
        } else {
            if !valid_dns_host(s) {
                return Err(format!("Invalid DNS hostname: {s:?}"));
            }
            if seen_hosts.insert(s.to_owned()) {
                hosts.push(s.to_owned());
            }
        }
    }

    Ok((hosts, patterns))
}

fn parse_cidr_list(
    raw: Option<&JsonValue>,
    field_name: &str,
    forbid_reserved: bool,
) -> Result<Vec<String>, String> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if raw.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = raw.as_array() else {
        return Err(format!("Network policy {field_name} must be an array"));
    };

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for entry in arr {
        let Some(s) = entry.as_str() else {
            return Err(format!("Invalid CIDR in {field_name}: {entry}"));
        };
        let Some(parsed) = Cidr::parse(s) else {
            return Err(format!("Invalid CIDR in {field_name}: {s:?}"));
        };
        if forbid_reserved && is_forbidden_private_cidr(&parsed) {
            return Err(format!("Forbidden CIDR in {field_name}: {s:?}"));
        }
        let formatted = parsed.format();
        if seen.insert(formatted.clone()) {
            out.push(formatted);
        }
    }
    Ok(out)
}

fn valid_dns_host(value: &str) -> bool {
    if !value.is_ascii() || value.is_empty() || value.len() > 253 {
        return false;
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return false;
    }
    let labels: Vec<&str> = value.split('.').collect();
    if labels.iter().any(|l| !valid_dns_label(l)) {
        return false;
    }
    if labels
        .last()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    true
}

fn valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
        return false;
    }
    bytes.iter().all(|&b| is_alnum(b) || b == b'-')
}

fn valid_dns_pattern(value: &str) -> bool {
    let Some(domain) = value.strip_prefix("*.") else {
        return false;
    };
    domain.contains('.') && valid_dns_host(domain)
}

fn build_policy(
    mode: &str,
    allow_hosts: Vec<String>,
    allow_patterns: Vec<String>,
    allow_private: Vec<String>,
    deny_cidrs: Vec<String>,
) -> JsonValue {
    json!({
        "mode": mode,
        "allow_hosts": allow_hosts,
        "allow_patterns": allow_patterns,
        "allow_private": allow_private,
        "deny_cidrs": deny_cidrs
    })
}
