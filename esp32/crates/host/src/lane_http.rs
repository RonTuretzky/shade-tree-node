//! HTTPS through a bound lane, for a lane's chain reads and canary probes.
//!
//! ureq 2 takes a custom resolver but always makes its own TCP connection on the default
//! route, so on a bound lane its requests would leave by another interface. This is a small
//! HTTP/1.1 client over the lane's own sockets instead: the lane's DNS, a connection pinned to
//! the lane's interface, rustls with the same webpki roots ureq uses, one request per
//! connection. Enough for JSON-RPC and a status probe; not a general client.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use microtor::net::Lane;
use shadenode::chain::Http;

/// The largest response read (an `eth_getLogs` answer can be large; a probe is small).
const MAX_RESPONSE: usize = 8 * 1024 * 1024;

pub struct LaneHttp {
    lane: Lane,
    tls: Arc<rustls::ClientConfig>,
}

struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl LaneHttp {
    pub fn new(lane: Lane) -> Self {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("ring supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        Self {
            lane,
            tls: Arc::new(tls),
        }
    }

    fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<&str>,
        timeout: Duration,
    ) -> Result<Response, String> {
        let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(format!("unsupported URL {url}"));
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().map_err(|_| "bad port".to_string())?),
            None => (authority, if tls { 443 } else { 80 }),
        };
        if host.is_empty() || host.contains(['[', ']', '@']) {
            return Err(format!("unsupported host in {url}"));
        }
        // `timeout` bounds each step (resolve, connect, one read or write); the whole request
        // ends by `until`, so a server that sends a byte every few seconds cannot hold the
        // job, and the node's background slot with it, for as long as it likes.
        let until = Instant::now() + timeout * 4;
        let addresses = self.lane.resolve(host, port, timeout)?;
        let mut last = String::from("no address");
        let mut tcp = None;
        for address in addresses {
            match self.lane.connect(address, timeout) {
                Ok(stream) => {
                    tcp = Some(stream);
                    break;
                }
                Err(e) => last = format!("{address}: {e}"),
            }
        }
        let tcp = tcp.ok_or(last)?;
        tcp.set_read_timeout(Some(timeout)).ok();
        tcp.set_write_timeout(Some(timeout)).ok();

        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: shadenode-host\r\nAccept: */*\r\nConnection: close\r\n"
        );
        if let Some(body) = body {
            head.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        head.push_str("\r\n");
        let raw = if tls {
            let name = rustls::pki_types::ServerName::try_from(host.to_string())
                .map_err(|e| e.to_string())?;
            let conn =
                rustls::ClientConnection::new(self.tls.clone(), name).map_err(|e| e.to_string())?;
            exchange(rustls::StreamOwned::new(conn, tcp), &head, body, until)?
        } else {
            exchange(tcp, &head, body, until)?
        };
        parse(&raw)
    }
}

fn exchange(
    mut io: impl Read + Write,
    head: &str,
    body: Option<&str>,
    until: Instant,
) -> Result<Vec<u8>, String> {
    io.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    if let Some(body) = body {
        io.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
    }
    io.flush().map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        if Instant::now() >= until {
            return Err("response took too long".into());
        }
        match io.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > MAX_RESPONSE {
                    return Err("response too large".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            // Servers often close without a TLS close_notify; what arrived is the answer.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => break,
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(raw)
}

fn parse(raw: &[u8]) -> Result<Response, String> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no response head")?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| "response head is not text")?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("bad status line {status_line:?}"))?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let rest = &raw[end + 4..];
    let body = if header("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        dechunk(rest)?
    } else if let Some(len) = header("content-length").and_then(|v| v.parse::<usize>().ok()) {
        if rest.len() < len {
            return Err("response body cut short".into());
        }
        rest[..len].to_vec()
    } else {
        rest.to_vec()
    };
    Ok(Response {
        status,
        headers,
        body,
    })
}

fn dechunk(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let line_end = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("chunk size line cut short")?;
        let line = std::str::from_utf8(&data[..line_end]).map_err(|_| "chunk size")?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| format!("bad chunk size {line:?}"))?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        // `size` is the server's: checked, so a huge one is an error, not an overflow.
        if size.checked_add(2).is_none_or(|needed| data.len() < needed) {
            return Err("chunk cut short".into());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

impl Http for LaneHttp {
    fn post_json(&self, url: &str, body: &str) -> Result<String, String> {
        let response = self.request("POST", url, Some(body), Duration::from_secs(15))?;
        if !(200..300).contains(&response.status) {
            return Err(format!("HTTP {}", response.status));
        }
        String::from_utf8(response.body).map_err(|e| e.to_string())
    }

    fn get_status(&self, url: &str) -> Result<(u16, bool), String> {
        let response = self.request("GET", url, None, Duration::from_secs(20))?;
        let mitigated = response.headers.iter().any(|(k, _)| k == "cf-mitigated");
        Ok((response.status, mitigated))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chunked_and_sized_bodies() {
        let r = parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nCF-Mitigated: challenge\r\n\r\n4\r\n{\"a\"\r\n3;x=y\r\n:1}\r\n0\r\n\r\n").unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"{\"a\":1}");
        assert!(r.headers.iter().any(|(k, _)| k == "cf-mitigated"));
        let r = parse(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\nnoEXTRA").unwrap();
        assert_eq!((r.status, r.body.as_slice()), (403, &b"no"[..]));
        assert!(parse(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort").is_err());
        assert!(parse(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n").is_err());
        // A chunk size that overflows when its trailing CRLF is added.
        assert!(parse(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nab\r\n"
        )
        .is_err());
        assert!(parse(b"garbage").is_err());
    }

    /// A plain HTTP server on loopback, reached through a lane pinned to loopback.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn a_request_goes_through_the_lane() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, peer) = listener.accept().unwrap();
            // Head and body, so nothing is left unread when it closes.
            let mut got = Vec::new();
            let mut buf = [0u8; 2048];
            while !got.ends_with(b"\r\n\r\n{}") {
                let n = s.read(&mut buf).unwrap();
                assert!(n > 0);
                got.extend_from_slice(&buf[..n]);
            }
            let request = String::from_utf8_lossy(&got).to_string();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong")
                .unwrap();
            (request, peer)
        });
        let ifname = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let lane = Lane::bound("loopback", move || {
            Ok(microtor::net::Via {
                ifname: ifname.into(),
                addr: std::net::Ipv4Addr::LOCALHOST,
                dns: Vec::new(),
            })
        });
        let http = LaneHttp::new(lane);
        let body = http
            .post_json(&format!("http://127.0.0.1:{port}/rpc"), "{}")
            .unwrap();
        assert_eq!(body, "pong");
        let (request, peer) = server.join().unwrap();
        assert!(request.starts_with("POST /rpc HTTP/1.1\r\n"), "{request}");
        assert_eq!(peer.ip(), std::net::Ipv4Addr::LOCALHOST);
        // The lane down: no request at all.
        let down = LaneHttp::new(Lane::bound("down", || Err("detached".into())));
        assert!(down
            .post_json(&format!("http://127.0.0.1:{port}/rpc"), "{}")
            .unwrap_err()
            .contains("detached"));
    }
}
