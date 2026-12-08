//! Just enough HTTP/1.1 for the setup page: read one bounded request from a stream, write one
//! response, close. No keep-alive, no chunked bodies.

use std::io::{Read, Write};
use std::time::Instant;

/// Longest request line plus headers.
pub const MAX_HEAD: usize = 2048;
/// Longest request body. The largest legitimate one is a Wi-Fi form (about 150 bytes).
pub const MAX_BODY: usize = 1024;
/// Longest header value kept; longer ones are cut and so fail any check made on them.
const MAX_VALUE: usize = 256;
/// The session cookie's name.
pub const COOKIE: &str = "sn_setup";

/// Which side of the radio a request arrived on: [`crate::Setup::classify`] decides from the
/// socket's local address and the client's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// A phone joined to the board's own access point (which needed the sticker password).
    Hotspot,
    /// Anyone on the network the board joined.
    Lan,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Head,
    Post,
    Other,
}

/// One request, with only the headers the setup core looks at. `Debug` leaves out the body
/// and the session token, which can hold passwords and credentials.
#[derive(Clone)]
pub struct Request {
    pub method: Method,
    /// Path without the query, for example `/api/state`.
    pub path: String,
    /// Query without the `?` (may be empty).
    pub query: String,
    pub host: Option<String>,
    pub origin: Option<String>,
    /// The value of the `sn_setup` cookie, taken from the whole `Cookie` header however many
    /// other cookies come before it.
    pub session: Option<String>,
    /// `Sec-Fetch-Site`, when the browser sends it.
    pub fetch_site: Option<String>,
    /// The request carried `X-Shade-Setup: 1`, which the page adds to every API call. A
    /// cross-site page cannot add it without a CORS preflight, which is never answered.
    pub setup_header: bool,
    pub accepts_gzip: bool,
    pub body: Vec<u8>,
    pub via: Via,
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("host", &self.host)
            .field("via", &self.via)
            .field("session", &self.session.as_ref().map(|_| "(set)"))
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

impl Request {
    /// A request with no headers and no body, for tests and simulators.
    pub fn new(method: Method, target: &str, via: Via) -> Self {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        Self {
            method,
            path: path.to_string(),
            query: query.to_string(),
            host: None,
            origin: None,
            session: None,
            fetch_site: None,
            setup_header: false,
            accepts_gzip: false,
            body: Vec::new(),
            via,
        }
    }
}

/// Why a request could not be read. Each maps to the status the server answers with.
#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The connection closed or timed out before a whole request arrived: answer nothing.
    Closed,
    /// 400: not HTTP/1.x, or a malformed line.
    Malformed,
    /// 431: the head is longer than [`MAX_HEAD`].
    HeadTooLarge,
    /// 413: the body is longer than [`MAX_BODY`].
    BodyTooLarge,
    /// 411: a body without `Content-Length` (chunked bodies are not supported).
    LengthRequired,
}

impl ReadError {
    /// The response for this error, `None` for [`ReadError::Closed`].
    pub fn response(&self) -> Option<Response> {
        let (status, text) = match self {
            ReadError::Closed => return None,
            ReadError::Malformed => (400, "bad request"),
            ReadError::HeadTooLarge => (431, "request head too large"),
            ReadError::BodyTooLarge => (413, "request body too large"),
            ReadError::LengthRequired => (411, "length required"),
        };
        Some(Response::text(status, text))
    }
}

/// Read one request. Never buffers more than [`MAX_HEAD`] + [`MAX_BODY`] bytes, and gives up
/// at `deadline` (5 s after the connection was accepted is right). The deadline is checked
/// between reads, so the stream needs a read timeout too (at most 2 s): together they bound
/// how long one client can hold a server that answers one request at a time.
pub fn read_request(
    stream: &mut impl Read,
    via: Via,
    deadline: Instant,
) -> Result<Request, ReadError> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 256];
    let head_end = loop {
        if let Some(end) = find_head_end(&buf) {
            break end;
        }
        if buf.len() >= MAX_HEAD {
            return Err(ReadError::HeadTooLarge);
        }
        if Instant::now() >= deadline {
            return Err(ReadError::Closed);
        }
        let room = (MAX_HEAD + MAX_BODY - buf.len()).min(chunk.len());
        let n = stream
            .read(&mut chunk[..room])
            .map_err(|_| ReadError::Closed)?;
        if n == 0 {
            return Err(ReadError::Closed);
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    if head_end > MAX_HEAD {
        return Err(ReadError::HeadTooLarge);
    }
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| ReadError::Malformed)?;
    let mut lines = head.split("\r\n");
    let mut parts = lines.next().unwrap_or("").split(' ');
    let (method, target, version) = (parts.next(), parts.next(), parts.next());
    let (Some(method), Some(target), Some(version)) = (method, target, version) else {
        return Err(ReadError::Malformed);
    };
    if !version.starts_with("HTTP/1.") || !target.starts_with('/') {
        return Err(ReadError::Malformed);
    }
    let method = match method {
        "GET" => Method::Get,
        "HEAD" => Method::Head,
        "POST" => Method::Post,
        _ => Method::Other,
    };
    let mut request = Request::new(method, target, via);
    let mut length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        let kept = || value.chars().take(MAX_VALUE).collect::<String>();
        match name.trim().to_ascii_lowercase().as_str() {
            "host" => request.host = Some(kept()),
            "origin" => request.origin = Some(kept()),
            "cookie" => {
                if let Some(token) = value
                    .split(';')
                    .find_map(|part| part.trim().strip_prefix(COOKIE)?.strip_prefix('='))
                {
                    request.session = Some(token.chars().take(64).collect());
                }
            }
            "sec-fetch-site" => request.fetch_site = Some(kept()),
            "x-shade-setup" => request.setup_header = value == "1",
            "accept-encoding" => request.accepts_gzip = value.contains("gzip"),
            "content-length" => {
                length = Some(value.parse().map_err(|_| ReadError::Malformed)?);
            }
            "transfer-encoding" => chunked = true,
            _ => {}
        }
    }
    if chunked {
        return Err(ReadError::LengthRequired);
    }
    let length = length.unwrap_or(0);
    if length > MAX_BODY {
        return Err(ReadError::BodyTooLarge);
    }
    let mut body = buf.split_off(head_end + 4);
    body.truncate(length);
    while body.len() < length {
        if Instant::now() >= deadline {
            return Err(ReadError::Closed);
        }
        let want = (length - body.len()).min(chunk.len());
        let n = stream
            .read(&mut chunk[..want])
            .map_err(|_| ReadError::Closed)?;
        if n == 0 {
            return Err(ReadError::Closed);
        }
        body.extend_from_slice(&chunk[..n]);
    }
    request.body = body;
    Ok(request)
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// A response body: flash-resident bytes or a small heap buffer.
#[derive(Clone, Debug)]
pub enum Body {
    Static(&'static [u8]),
    Owned(Vec<u8>),
}

impl Body {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Body::Static(b) => b,
            Body::Owned(b) => b,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Body,
    /// `Content-Encoding: gzip`.
    pub gzip: bool,
    /// `Location` for redirects.
    pub location: Option<String>,
    /// `Set-Cookie`.
    pub set_cookie: Option<String>,
    /// HTML gets the content security policy; everything is `no-store`.
    pub html: bool,
}

/// The page's Content-Security-Policy. The branded page carries its logo inline as a `data:`
/// PNG, which is the one thing it adds (`img-src ... data:`); nothing else changes.
#[cfg(not(feature = "brand-decentralpark"))]
pub(crate) const CSP: &str = "Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'\r\n";
#[cfg(feature = "brand-decentralpark")]
pub(crate) const CSP: &str = "Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'\r\n";

impl Response {
    pub fn new(status: u16, content_type: &'static str, body: Body) -> Self {
        Self {
            status,
            content_type,
            body,
            gzip: false,
            location: None,
            set_cookie: None,
            html: false,
        }
    }

    pub fn text(status: u16, text: &str) -> Self {
        Self::new(
            status,
            "text/plain; charset=utf-8",
            Body::Owned(text.as_bytes().to_vec()),
        )
    }

    pub fn json(status: u16, value: &serde_json::Value) -> Self {
        Self::new(
            status,
            "application/json",
            Body::Owned(value.to_string().into_bytes()),
        )
    }

    pub fn redirect(location: String) -> Self {
        let mut r = Self::text(302, "the setup page is at the address in Location");
        r.location = Some(location);
        r
    }

    /// Write the whole response. `head_only` for `HEAD` requests.
    pub fn write_to(&self, out: &mut impl Write, head_only: bool) -> std::io::Result<()> {
        let body = self.body.bytes();
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\n",
            self.status,
            reason(self.status),
            self.content_type,
            body.len()
        );
        if self.html {
            // Nothing may load from anywhere: there is no internet on the hotspot, and
            // nothing on the page should talk to anyone but the board.
            head.push_str(CSP);
        }
        if self.gzip {
            head.push_str("Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n");
        }
        if let Some(location) = &self.location {
            head.push_str(&format!("Location: {location}\r\n"));
        }
        if let Some(cookie) = &self.set_cookie {
            head.push_str(&format!("Set-Cookie: {cookie}\r\n"));
        }
        head.push_str("\r\n");
        out.write_all(head.as_bytes())?;
        if !head_only {
            out.write_all(body)?;
        }
        out.flush()
    }

    /// The whole response as bytes (tests).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let _ = self.write_to(&mut out, false);
        out
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Payload Too Large",
        421 => "Misdirected Request",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    }
}

/// A request body: one flat JSON object whose values are strings or booleans, at most 8 of
/// them, each string at most 256 bytes. Anything else (nesting, arrays, numbers) is refused.
/// The parser is a loop, so its stack use does not depend on the input.
#[derive(Debug, Default)]
pub struct Form(Vec<(String, String)>);

impl Form {
    pub fn parse(body: &[u8]) -> Option<Form> {
        let text = std::str::from_utf8(body).ok()?;
        let mut chars = text.chars().peekable();
        let mut fields = Vec::new();
        let skip = |c: &mut std::iter::Peekable<std::str::Chars>| {
            while c.peek().is_some_and(|x| x.is_ascii_whitespace()) {
                c.next();
            }
        };
        skip(&mut chars);
        if chars.next()? != '{' {
            return None;
        }
        skip(&mut chars);
        if chars.peek() == Some(&'}') {
            chars.next();
        } else {
            loop {
                skip(&mut chars);
                let key = string(&mut chars)?;
                skip(&mut chars);
                if chars.next()? != ':' {
                    return None;
                }
                skip(&mut chars);
                let value = match chars.peek()? {
                    '"' => string(&mut chars)?,
                    't' | 'f' => {
                        let mut word = String::new();
                        while let Some(c) = chars.peek().copied().filter(char::is_ascii_alphabetic)
                        {
                            word.push(c);
                            chars.next();
                            if word.len() > 5 {
                                return None;
                            }
                        }
                        match word.as_str() {
                            "true" | "false" => word,
                            _ => return None,
                        }
                    }
                    _ => return None,
                };
                if fields.len() == 8 {
                    return None;
                }
                fields.push((key, value));
                skip(&mut chars);
                match chars.next()? {
                    ',' => continue,
                    '}' => break,
                    _ => return None,
                }
            }
        }
        skip(&mut chars);
        chars.next().is_none().then_some(Form(fields))
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// A JSON string at the iterator, up to 256 bytes once unescaped.
fn string(chars: &mut std::iter::Peekable<std::str::Chars>) -> Option<String> {
    if chars.next()? != '"' {
        return None;
    }
    let mut out = String::new();
    loop {
        let c = match chars.next()? {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => '"',
                '\\' => '\\',
                '/' => '/',
                'b' => '\u{8}',
                'f' => '\u{c}',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?
                }
                _ => return None,
            },
            c if (c as u32) < 0x20 => return None,
            c => c,
        };
        out.push(c);
        if out.len() > 256 {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(raw: &[u8]) -> Result<Request, ReadError> {
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        read_request(&mut &raw[..], Via::Lan, deadline)
    }

    #[test]
    fn reads_a_request() {
        let r = read(b"POST /api/wifi?x=1 HTTP/1.1\r\nHost: 192.168.4.1\r\nX-Shade-Setup: 1\r\nAccept-Encoding: gzip, br\r\nContent-Length: 5\r\nCookie: a=b; sn_setup=tok\r\n\r\nhelloEXTRA").unwrap();
        assert_eq!(r.method, Method::Post);
        assert_eq!((r.path.as_str(), r.query.as_str()), ("/api/wifi", "x=1"));
        assert_eq!(r.host.as_deref(), Some("192.168.4.1"));
        assert!(r.setup_header && r.accepts_gzip);
        assert_eq!(r.body, b"hello");
        assert_eq!(r.session.as_deref(), Some("tok"));
        assert!(!format!("{r:?}").contains("hello") && !format!("{r:?}").contains("tok"));
    }

    #[test]
    fn bounds() {
        let mut big = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
        big.extend(std::iter::repeat_n(b'a', MAX_HEAD));
        big.extend_from_slice(b"\r\n\r\n");
        assert_eq!(read(&big).unwrap_err(), ReadError::HeadTooLarge);
        assert_eq!(
            read(b"POST / HTTP/1.1\r\nContent-Length: 1025\r\n\r\n").unwrap_err(),
            ReadError::BodyTooLarge
        );
        assert_eq!(
            read(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap_err(),
            ReadError::LengthRequired
        );
        assert_eq!(read(b"GET / HTTP/1.1\r\n").unwrap_err(), ReadError::Closed);
        assert_eq!(
            read(b"POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\nshort").unwrap_err(),
            ReadError::Closed
        );
        assert_eq!(read(b"GET\r\n\r\n").unwrap_err(), ReadError::Malformed);
        assert_eq!(
            read(b"GET http://x/ HTTP/1.1\r\n\r\n").unwrap_err(),
            ReadError::Malformed
        );
    }
}

#[cfg(test)]
mod more_tests {
    use super::*;
    use std::time::Duration;

    /// Item 12: unrelated cookies ahead of ours do not cut it off.
    #[test]
    fn the_session_cookie_survives_long_cookie_headers() {
        let raw = format!(
            "GET / HTTP/1.1\r\nCookie: junk={}; sn_setup=0123456789abcdef0123456789abcdef\r\n\r\n",
            "x".repeat(300)
        );
        let r = read_request(
            &mut raw.as_bytes(),
            Via::Lan,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(
            r.session.as_deref(),
            Some("0123456789abcdef0123456789abcdef")
        );
    }

    /// A client that keeps sending a byte now and then is cut off at the deadline.
    #[test]
    fn a_slow_client_hits_the_deadline() {
        struct Dribble(u32);
        impl Read for Dribble {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.0 += 1;
                std::thread::sleep(Duration::from_millis(20));
                buf[0] = b'a';
                Ok(1)
            }
        }
        let mut slow = Dribble(0);
        let started = Instant::now();
        let r = read_request(
            &mut slow,
            Via::Lan,
            Instant::now() + Duration::from_millis(200),
        );
        assert_eq!(r.unwrap_err(), ReadError::Closed);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn bodies_are_flat_objects() {
        let f = Form::parse(br#" { "ssid" : "caf\u00e9 \"x\"", "password":"p\\q", "ok": true } "#)
            .unwrap();
        assert_eq!(f.get("ssid"), Some("café \"x\""));
        assert_eq!(f.get("password"), Some("p\\q"));
        assert_eq!(f.get("ok"), Some("true"));
        assert!(Form::parse(b"{}").is_some());
        for bad in [
            &b"{\"a\":{\"b\":1}}"[..],
            b"{\"a\":[1]}",
            b"{\"a\":1}",
            b"[]",
            b"{\"a\":\"b\"} x",
            b"{\"a\":\"b\",}",
            b"{\"a\":\"\n\"}",
        ] {
            assert!(
                Form::parse(bad).is_none(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        // Deep nesting is refused at the first `{` inside, whatever the depth.
        let deep = format!("{{\"a\":{}", "[".repeat(100_000));
        assert!(Form::parse(deep.as_bytes()).is_none());
        let long = format!("{{\"a\":\"{}\"}}", "x".repeat(300));
        assert!(Form::parse(long.as_bytes()).is_none());
        let many: Vec<String> = (0..9).map(|i| format!("\"k{i}\":\"v\"")).collect();
        assert!(Form::parse(format!("{{{}}}", many.join(",")).as_bytes()).is_none());
    }
}
