//! HTTPS URLs for the lane-bound HTTP client (chain reads, canary).
//!
//! ESP-IDF's HTTP client looks a host name up through lwIP's global resolver, whose query
//! leaves by the default netif: through whichever modem lwIP picked, not necessarily the
//! lane's. So the lane client never hands it a name: the host is resolved through the lane
//! (`Lane::resolve`), the request goes to `https://<address>:<port><path>`, and the name is
//! given back where TLS and HTTP need it (SNI and certificate check via `common_name`, the
//! `Host` header).

use std::net::Ipv4Addr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsUrl<'a> {
    pub host: &'a str,
    pub port: u16,
    /// Path and query, at least "/".
    pub path: &'a str,
}

/// Split an `https://` URL. Plain `http://`, user info, IPv6 literals and fragments are
/// refused: chain reads go over authenticated TLS and nothing else is needed.
pub fn split_https(url: &str) -> Result<HttpsUrl<'_>, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("not an https URL: {url}"))?;
    if rest.contains('#') {
        return Err("fragment in URL".into());
    }
    let (authority, path) = match rest.find(['/', '?']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err("user info in URL".into());
    }
    if authority.starts_with('[') {
        return Err("IPv6 literal refused".into());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (
            host,
            port.parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| format!("bad port in {url}"))?,
        ),
        None => (authority, 443),
    };
    let ok = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if !ok {
        return Err(format!("bad host in {url}"));
    }
    // "?a=b" without a path is "/?a=b".
    if path.starts_with('?') {
        return Err("query without a path; write /?...".into());
    }
    Ok(HttpsUrl { host, port, path })
}

/// The `Host` header for `host` (port omitted when it is 443).
pub fn host_header(host: &str, port: u16) -> String {
    if port == 443 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

/// The URL actually requested: the resolved address instead of the name.
pub fn by_address(addr: Ipv4Addr, url: &HttpsUrl) -> String {
    format!("https://{addr}:{}{}", url.port, url.path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits() {
        assert_eq!(
            split_https("https://ethereum-sepolia-rpc.publicnode.com").unwrap(),
            HttpsUrl {
                host: "ethereum-sepolia-rpc.publicnode.com",
                port: 443,
                path: "/"
            }
        );
        assert_eq!(
            split_https("https://rpc.example:8545/v1/abc?x=1").unwrap(),
            HttpsUrl {
                host: "rpc.example",
                port: 8545,
                path: "/v1/abc?x=1"
            }
        );
        assert_eq!(split_https("https://1.2.3.4/").unwrap().host, "1.2.3.4");
    }

    #[test]
    fn refusals() {
        for bad in [
            "http://rpc.example/",
            "https://",
            "https:///x",
            "https://user@rpc.example/",
            "https://[::1]/",
            "https://rpc.example:0/",
            "https://rpc.example:99999/",
            "https://rpc example/",
            "https://rpc.example/#frag",
            "https://rpc.example?x=1",
        ] {
            assert!(split_https(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn headers_and_address_urls() {
        assert_eq!(host_header("a.example", 443), "a.example");
        assert_eq!(host_header("a.example", 8443), "a.example:8443");
        let u = split_https("https://a.example:8443/p?q").unwrap();
        assert_eq!(by_address(Ipv4Addr::new(9, 9, 9, 9), &u), "https://9.9.9.9:8443/p?q");
    }
}
