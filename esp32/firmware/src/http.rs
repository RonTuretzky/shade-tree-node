//! HTTPS for the node's chain reads and the canary, through ESP-IDF's HTTP client: mbedTLS
//! with the built-in certificate bundle, so servers are authenticated.
//!
//! Each request opens and closes its own connection. A kept-alive TLS session would hold
//! tens of kilobytes that the proof verifier needs.

use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use esp_idf_svc::http::client::{Configuration, EspHttpConnection};
use esp_idf_svc::http::Method;
use shadenode::chain::Http;

/// The largest response body kept (a JSON-RPC answer is a few hundred bytes).
const BODY_LIMIT: usize = 8 * 1024;

pub struct EspHttp;

static RPC_HEAP_SAMPLES: AtomicU8 = AtomicU8::new(0);

/// The USB heap probe samples the next ordinary RPC calls without issuing additional ones.
pub fn sample_next_rpc_calls() {
    RPC_HEAP_SAMPLES.store(6, Ordering::Relaxed);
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

fn post_json_request(url: &str, body: &str) -> Result<String, String> {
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
        out.extend_from_slice(&buf[..n]);
    }
    if status != 200 {
        return Err(format!("HTTP {status}"));
    }
    String::from_utf8(out).map_err(|_| "response is not UTF-8".to_string())
}

impl Http for EspHttp {
    fn post_json(&self, url: &str, body: &str) -> Result<String, String> {
        let sample = RPC_HEAP_SAMPLES
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
        let before = sample.ok().map(|_| crate::platform::heap_free());
        let reply = post_json_request(url, body);
        if let Some(before) = before {
            // The returned body is the only allocation owned by the request at this point.
            let reply_capacity = reply
                .as_ref()
                .map_or_else(|error| error.capacity(), |body| body.capacity());
            println!(
                "HEAP_PROBE rpc_ok={} before={} after={} reply_capacity={}",
                reply.is_ok() as u8,
                before,
                crate::platform::heap_free(),
                reply_capacity
            );
        }
        reply
    }

    fn get_status(&self, url: &str) -> Result<(u16, bool), String> {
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
