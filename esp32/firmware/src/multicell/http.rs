//! HTTPS for one lane's chain reads and canary: ESP-IDF's HTTP client (mbedTLS, certificate
//! bundle) bound to the lane's PPP netif, with the host looked up through the lane.
//!
//! Same behaviour as `src/http.rs` (one connection per request, `Connection: close`, 1 KB
//! buffers, 15 s timeout, 4 KB body cap), with four differences:
//!
//! * **Bound.** `if_name` is set, so esp-tls puts `SO_BINDTODEVICE` on the socket and a failed
//!   bind fails the request (esp_tls.c): it never leaves by another modem. esp-idf-svc's
//!   wrapper has `if_name` but not `common_name`, so the client is driven through `sys`.
//! * **No global DNS.** Given a host name, esp-tls calls `getaddrinfo`, i.e. lwIP's global
//!   resolver, whose query leaves by the *default* netif: through whichever modem lwIP picked,
//!   a DNS leak out of the wrong lane (and a lookup that fails when that modem is down). So the
//!   host is resolved through the lane (`Lane::resolve`, a query bound to this netif to this
//!   link's DNS servers), the client gets `https://<address>:<port>/path` (an IP literal makes
//!   no DNS query), and the name goes back in where it matters: `common_name` (esp-tls uses
//!   it for both the certificate name check and SNI) and the `Host` header.
//! * **No redirects followed** (a redirect could name another host, resolved globally).
//! * **No wait for memory** (`src/http.rs` calls `microtor::rt::make_room_blocking`). That
//!   wait pauses every tunnel in the process, the other lane's too, and this firmware
//!   registers no heap gauge (see `mod.rs`), so it would return at once anyway. mbedTLS
//!   allocates from PSRAM here (`CONFIG_MBEDTLS_EXTERNAL_MEM_ALLOC`).

use std::ffi::{c_char, c_void, CStr, CString};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use esp_idf_svc::sys;
use microtor::net::Lane;
use shadenet_lanes::url::{by_address, host_header, split_https};
use shadenode::chain::Http;

/// As in `src/http.rs`.
const BODY_LIMIT: usize = 4 * 1024;
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(8);
const TIMEOUT_MS: i32 = 15_000;

pub struct LaneHttp {
    lane: Lane,
}

impl LaneHttp {
    pub fn new(lane: Lane) -> Self {
        Self { lane }
    }
}

/// What the event handler saw. Only one response header matters (`cf-mitigated`).
#[derive(Default)]
struct Seen {
    cf_mitigated: bool,
}

unsafe extern "C" fn on_event(event: *mut sys::esp_http_client_event_t) -> sys::esp_err_t {
    // SAFETY: the client passes a live event; `user_data` is the `Seen` of the request that
    // owns this client, alive until `esp_http_client_cleanup`.
    unsafe {
        let event = &*event;
        if event.event_id == sys::esp_http_client_event_id_t_HTTP_EVENT_ON_HEADER
            && !event.header_key.is_null()
            && !event.user_data.is_null()
        {
            let key = CStr::from_ptr(event.header_key);
            if key.to_bytes().eq_ignore_ascii_case(b"cf-mitigated") {
                (*(event.user_data as *mut Seen)).cf_mitigated = true;
            }
        }
    }
    sys::ESP_OK
}

/// Frees the client however the request ends.
struct Client(sys::esp_http_client_handle_t);

impl Drop for Client {
    fn drop(&mut self) {
        // SAFETY: a handle from `esp_http_client_init`, freed once.
        unsafe {
            sys::esp_http_client_cleanup(self.0);
        }
    }
}

fn check(what: &str, err: sys::esp_err_t) -> Result<(), String> {
    if err == sys::ESP_OK {
        Ok(())
    } else {
        Err(format!("{what}: {}", sys::EspError::from(err).map_or("?".into(), |e| e.to_string())))
    }
}

struct Answer {
    status: u16,
    cf_mitigated: bool,
    body: Vec<u8>,
}

impl LaneHttp {
    fn exchange(&self, url: &str, post: Option<&str>, read_body: bool) -> Result<Answer, String> {
        let parts = split_https(url)?;
        let via = self
            .lane
            .via()?
            .ok_or_else(|| "lane HTTP on an unbound lane".to_string())?;
        // The lookup goes out of this lane only (see the module comment).
        let addr = self
            .lane
            .resolve(parts.host, parts.port, RESOLVE_TIMEOUT)?
            .into_iter()
            .find_map(|a| match a {
                SocketAddr::V4(a) => Some(*a.ip()),
                SocketAddr::V6(_) => None,
            })
            .ok_or_else(|| format!("{}: no IPv4 address", parts.host))?;
        let target = CString::new(by_address(addr, &parts)).map_err(|e| e.to_string())?;
        let name = CString::new(parts.host).map_err(|e| e.to_string())?;
        let host = CString::new(host_header(parts.host, parts.port)).map_err(|e| e.to_string())?;

        let mut ifr = sys::ifreq::default();
        let bytes = via.ifname.as_bytes();
        if bytes.is_empty() || bytes.len() >= ifr.ifr_name.len() {
            return Err(format!("interface name {:?} does not fit", via.ifname));
        }
        for (dst, src) in ifr.ifr_name.iter_mut().zip(bytes) {
            *dst = *src as c_char;
        }

        let mut seen = Seen::default();
        let config = sys::esp_http_client_config_t {
            url: target.as_ptr(),
            common_name: name.as_ptr(),
            crt_bundle_attach: Some(sys::esp_crt_bundle_attach),
            if_name: &mut ifr,
            method: if post.is_some() {
                sys::esp_http_client_method_t_HTTP_METHOD_POST
            } else {
                sys::esp_http_client_method_t_HTTP_METHOD_GET
            },
            timeout_ms: TIMEOUT_MS,
            buffer_size: 1024,
            buffer_size_tx: 1024,
            disable_auto_redirect: true,
            event_handler: Some(on_event),
            user_data: &mut seen as *mut Seen as *mut c_void,
            ..Default::default()
        };
        // SAFETY: every pointer in `config` outlives the client. esp_http_client_init parses
        // the URL into its own strings and copies `if_name` into a buffer of its own, but keeps
        // `common_name` as the pointer given (esp_transport_ssl_set_common_name stores it;
        // esp-tls reads it at connect time). That is safe only because `name`
        // (like `target`, `ifr` and `seen`) is a local of this function and `client` is
        // dropped (esp_http_client_cleanup) before any of them.
        let raw = unsafe { sys::esp_http_client_init(&config) };
        if raw.is_null() {
            return Err("esp_http_client_init failed".into());
        }
        let client = Client(raw);

        let mut headers: Vec<(&CStr, &CStr)> = vec![(c"Host", host.as_c_str()), (c"Connection", c"close")];
        let length;
        if post.is_some() {
            headers.push((c"Content-Type", c"application/json"));
        } else {
            headers.push((c"User-Agent", c"curl/8.5.0"));
            headers.push((c"Accept", c"*/*"));
        }
        for (key, value) in headers {
            // SAFETY: live client and C strings.
            check("header", unsafe {
                sys::esp_http_client_set_header(client.0, key.as_ptr(), value.as_ptr())
            })?;
        }
        let body = post.unwrap_or("");
        length = body.len();
        // SAFETY: live client; `body` is valid for `length` bytes during the writes.
        unsafe {
            check("open", sys::esp_http_client_open(client.0, length as i32))?;
            let mut sent = 0;
            while sent < length {
                let n = sys::esp_http_client_write(
                    client.0,
                    body.as_ptr().add(sent) as *const c_char,
                    (length - sent) as i32,
                );
                if n <= 0 {
                    return Err("write failed".into());
                }
                sent += n as usize;
            }
            if sys::esp_http_client_fetch_headers(client.0) < 0 {
                return Err("no response headers".into());
            }
        }
        // SAFETY: live client.
        let status = unsafe { sys::esp_http_client_get_status_code(client.0) };
        let status = u16::try_from(status).map_err(|_| format!("bad status {status}"))?;
        let mut out = Vec::new();
        if read_body && status == 200 {
            let mut buf = [0u8; 512];
            loop {
                // SAFETY: live client, `buf` valid for its length.
                let n = unsafe {
                    sys::esp_http_client_read(client.0, buf.as_mut_ptr() as *mut c_char, buf.len() as i32)
                };
                if n < 0 {
                    return Err("read failed".into());
                }
                if n == 0 {
                    break;
                }
                let n = n as usize;
                if out.len() + n > BODY_LIMIT {
                    return Err("response too large".into());
                }
                microtor::util::try_reserve(&mut out, n).map_err(|e| e.to_string())?;
                out.extend_from_slice(&buf[..n]);
            }
        }
        drop(client);
        Ok(Answer {
            status,
            cf_mitigated: seen.cf_mitigated,
            body: out,
        })
    }
}

impl Http for LaneHttp {
    fn post_json(&self, url: &str, body: &str) -> Result<String, String> {
        let answer = self.exchange(url, Some(body), true)?;
        // An error page is not read at all.
        if answer.status != 200 {
            return Err(format!("HTTP {}", answer.status));
        }
        String::from_utf8(answer.body).map_err(|_| "response is not UTF-8".to_string())
    }

    fn get_status(&self, url: &str) -> Result<(u16, bool), String> {
        // Only the status and one header matter; the body is not read.
        let answer = self.exchange(url, None, false)?;
        Ok((answer.status, answer.cf_mitigated))
    }
}

/// The address a name resolves to through `lane` (first IPv4), for logs and SNTP.
pub fn resolve_v4(lane: &Lane, host: &str, port: u16, timeout: Duration) -> Result<Vec<SocketAddr>, String> {
    Ok(lane
        .resolve(host, port, timeout)?
        .into_iter()
        .filter(|a| matches!(a.ip(), IpAddr::V4(_)))
        .collect())
}
