//! Host names: the `hosts` a `[[proxy]]` entry serves, matching a request's
//! `Host` against them, and whether a certificate covers them.
//!
//! Names are compared in one normal form: lower case, no trailing dot, and
//! IP addresses without brackets in their standard spelling.

use std::net::IpAddr;

/// Checks a name from the config file's `hosts` and returns its normal form.
pub fn parse(name: &str) -> Result<String, String> {
    if name.is_empty() {
        return Err("a host name can't be empty".into());
    }
    if name.contains("://") || name.contains('/') {
        return Err(format!(
            "`{name}` isn't a host name; give the name alone, without `https://` or a path"
        ));
    }
    if name.contains('*') {
        return Err(format!(
            "`{name}`: wildcards aren't supported; list each name, e.g. \
             hosts = [\"www.example.com\", \"docs.example.com\"]"
        ));
    }
    if let Some(ip) = parse_ip(name) {
        return Ok(ip.to_string());
    }
    if name.contains(':') {
        return Err(format!(
            "`{name}`: leave the port out; the entry's `listen` sets it"
        ));
    }
    if !name.is_ascii() {
        return Err(format!(
            "`{name}`: write an international name in its ASCII form (`xn--...`)"
        ));
    }
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    let valid_label = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if trimmed.len() > 253 || !trimmed.split('.').all(valid_label) {
        return Err(format!(
            "`{name}` isn't a valid host name; use letters, digits, `-` and `.`, \
             e.g. `www.example.com`"
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// The normal form of a request's `Host` (or HTTP/2 `:authority`), with any
/// port removed: `WWW.Example.com.:443` → `www.example.com`,
/// `[::1]:443` → `::1`.
pub fn from_request(host: &str) -> String {
    let without_port = match host.rfind(':') {
        Some(i) if !host[..i].contains(':') => &host[..i],
        Some(i) if host.starts_with('[') && !host[i..].contains(']') => &host[..i],
        _ => host,
    };
    match parse_ip(without_port) {
        Some(ip) => ip.to_string(),
        None => {
            let name = without_port.strip_suffix('.').unwrap_or(without_port);
            name.to_ascii_lowercase()
        }
    }
}

/// An IP address, with or without brackets.
fn parse_ip(s: &str) -> Option<IpAddr> {
    let s = s
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(s);
    s.parse().ok()
}

/// Whether one of a certificate's names covers `host` (in normal form), as
/// browsers decide it: exactly, or by a wildcard for one leftmost label
/// (`*.example.com` covers `www.example.com`, not `example.com` or
/// `a.b.example.com`).
pub fn is_covered(cert_names: &[String], host: &str) -> bool {
    cert_names.iter().any(|name| {
        let name = name.to_ascii_lowercase();
        let name = name.strip_suffix('.').unwrap_or(&name);
        if let Some(ip) = parse_ip(name) {
            return ip.to_string() == host;
        }
        match name.strip_prefix("*.") {
            Some(parent) => host
                .split_once('.')
                .is_some_and(|(label, rest)| !label.is_empty() && rest == parent),
            None => name == host,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_names_into_normal_form() {
        assert_eq!(parse("WWW.Example.com.").unwrap(), "www.example.com");
        assert_eq!(parse("localhost").unwrap(), "localhost");
        assert_eq!(parse("[::1]").unwrap(), "::1");
        assert_eq!(parse("0:0::1").unwrap(), "::1");
        assert_eq!(parse("10.0.0.5").unwrap(), "10.0.0.5");
    }

    #[test]
    fn refuses_what_isnt_a_name() {
        for (name, says) in [
            ("", "can't be empty"),
            ("https://example.com", "without `https://`"),
            ("example.com/docs", "without `https://` or a path"),
            ("*.example.com", "wildcards aren't supported"),
            ("example.com:443", "leave the port out"),
            ("bücher.example", "xn--"),
            ("a..b", "isn't a valid host name"),
            ("exa mple.com", "isn't a valid host name"),
            (".", "isn't a valid host name"),
        ] {
            let e = parse(name).unwrap_err();
            assert!(e.contains(says), "{name}: {e}");
        }
    }

    #[test]
    fn normalizes_request_hosts() {
        assert_eq!(from_request("WWW.Example.com.:443"), "www.example.com");
        assert_eq!(from_request("example.com"), "example.com");
        assert_eq!(from_request("[::1]:8443"), "::1");
        assert_eq!(from_request("[::1]"), "::1");
        assert_eq!(from_request("127.0.0.1:443"), "127.0.0.1");
        // A bare IPv6 address isn't valid in Host, but it mustn't lose a
        // group to port stripping either.
        assert_eq!(from_request("::1"), "::1");
    }

    #[test]
    fn certificate_names_cover_hosts_as_browsers_decide() {
        let names = vec![
            "example.com".to_string(),
            "*.Apps.example.com".to_string(),
            "::1".to_string(),
        ];
        assert!(is_covered(&names, "example.com"));
        assert!(is_covered(&names, "docs.apps.example.com"));
        assert!(is_covered(&names, "::1"));
        assert!(!is_covered(&names, "www.example.com"));
        assert!(!is_covered(&names, "apps.example.com"));
        assert!(!is_covered(&names, "a.b.apps.example.com"));
        assert!(!is_covered(&names, "127.0.0.1"));
    }
}
