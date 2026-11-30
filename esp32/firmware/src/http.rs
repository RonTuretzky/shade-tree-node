//! HTTPS for the node's chain reads and the canary, through ESP-IDF's HTTP client: mbedTLS
//! with the built-in certificate bundle, so servers are authenticated.
//!
//! Each request opens and closes its own connection. A kept-alive TLS session would hold
//! tens of kilobytes that the proof verifier needs.

use std::time::Duration;

use esp_idf_svc::http::client::{Configuration, EspHttpConnection};
use esp_idf_svc::http::Method;
use shadenode::chain::Http;

/// The largest response body read. Every JSON-RPC answer the node asks for is a few hundred
/// bytes (`eth_feeHistory` with no percentiles is the largest); the cap also bounds the JSON
/// tree parsed from it, which is not built fallibly.
const BODY_LIMIT: usize = 4 * 1024;

pub struct EspHttp;

/// Free heap a request needs before it starts. A chain read's handshake and request took
/// 11 to 28 KB (measured on the board, during downloads); this leaves 20 KB or more. Paused
/// tunnels got the board there within 0.15 s every time it was measured (26 to 37 KB free
/// before, 52 to 78 KB after).
const HANDSHAKE_FREE: usize = 48 * 1024;

/// Make sure a request has the memory its TLS handshake needs, pausing busy tunnels for it
/// (`microtor::rt::make_room_blocking`). A chain read landing in the middle of a download
/// ran the heap down to 6 KB (largest block 1.3 KB) before this, and both the handshake and
/// the tunnel's radio transmissions failed. The pause ends with the job, however many
/// requests the job makes (`shadenode::node::Node::http_job`).
fn make_room() -> Result<(), String> {
    microtor::rt::make_room_blocking(HANDSHAKE_FREE)
}

fn connection() -> Result<EspHttpConnection, String> {
    EspHttpConnection::new(&Configuration {
        buffer_size: Some(1024),
        buffer_size_tx: Some(1024),
        timeout: Some(Duration::from_secs(15)),
        crt_bundle_attach: Some(esp_idf_svc::sys::esp_crt_bundle_attach),
        ..Default::default()
    })
    .map_err(|e| e.to_string())
}

impl Http for EspHttp {
    fn post_json(&self, url: &str, body: &str) -> Result<String, String> {
        make_room()?;
        let mut conn = connection()?;
        let length = body.len().to_string();
        let headers = [
            ("Content-Type", "application/json"),
            ("Content-Length", length.as_str()),
            ("Connection", "close"),
        ];
        conn.initiate_request(Method::Post, url, &headers)
            .map_err(|e| e.to_string())?;
        conn.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
        conn.initiate_response().map_err(|e| e.to_string())?;
        let status = conn.status();
        // An error page is not read at all.
        if status != 200 {
            return Err(format!("HTTP {status}"));
        }
        let mut out = Vec::new();
        let mut buf = [0u8; 512];
        loop {
            let n = conn.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            if out.len() + n > BODY_LIMIT {
                return Err("response too large".into());
            }
            microtor::util::try_reserve(&mut out, n).map_err(|e| e.to_string())?;
            out.extend_from_slice(&buf[..n]);
        }
        String::from_utf8(out).map_err(|_| "response is not UTF-8".to_string())
    }

    fn get_status(&self, url: &str) -> Result<(u16, bool), String> {
        make_room()?;
        let mut conn = connection()?;
        let headers = [
            ("Connection", "close"),
            ("User-Agent", "curl/8.5.0"),
            ("Accept", "*/*"),
        ];
        conn.initiate_request(Method::Get, url, &headers)
            .map_err(|e| e.to_string())?;
        conn.initiate_response().map_err(|e| e.to_string())?;
        // Only the status and one header matter; the body is not read.
        Ok((conn.status(), conn.header("cf-mitigated").is_some()))
    }
}
