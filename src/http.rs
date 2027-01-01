//! HTTP/1.1 heads: the first line and the headers of requests and responses.
//!
//! The proxy parses a request once into a [`RequestHead`] and asks it every
//! question it refuses requests on, so the checks can't disagree about what
//! the request says. [`ResponseHead`] is the same for responses. Everything
//! here works on bytes, no I/O.

/// The most headers a request may have. `httparse` needs a fixed array, and
/// 128 is far above what a real client sends. A request with more is refused
/// with 431 rather than read until the size limit.
pub const MAX_HEADERS: usize = 128;

/// The offset just past the blank line that ends the head of `data`, or
/// `None` if the head isn't complete yet.
#[must_use]
pub fn header_end(data: &[u8]) -> Option<usize> {
    data.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
}

/// The head of a response: its status and headers, and where its body starts.
pub struct ResponseHead<'a> {
    /// The status code, or `None` if the head can't be read.
    code: Option<u16>,
    headers: Vec<httparse::Header<'a>>,
    body_offset: usize,
}

impl<'a> ResponseHead<'a> {
    /// Parse the head at the start of `data`, or `None` if it isn't complete
    /// yet.
    ///
    /// A head that can't be read ends at the blank line. It goes to the guest
    /// with everything that follows, and the guest can judge for itself what
    /// to make of it.
    #[must_use]
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut response = httparse::Response::new(&mut headers);
        match response.parse(data) {
            Ok(httparse::Status::Complete(body_offset)) => Some(Self {
                code: response.code,
                headers: response.headers.to_vec(),
                body_offset,
            }),
            Ok(httparse::Status::Partial) => None,
            Err(_) => Some(Self {
                code: None,
                headers: Vec::new(),
                body_offset: header_end(data)?,
            }),
        }
    }

    /// Where the body starts, just past the blank line after the headers.
    #[must_use]
    pub const fn body_offset(&self) -> usize {
        self.body_offset
    }

    /// Whether this is an interim response like `100 Continue` or `103 Early
    /// Hints`. The actual response follows after it.
    #[must_use]
    pub const fn is_interim(&self) -> bool {
        matches!(self.code, Some(100..=199))
    }

    /// Whether the body is compressed, so nobody finds a secret in it.
    #[must_use]
    pub fn is_compressed(&self) -> bool {
        values(&self.headers, "content-encoding")
            .any(|coding| !coding.trim_ascii().eq_ignore_ascii_case(b"identity"))
    }

    /// How the body is delimited. `to_head` says whether this answers a
    /// `HEAD` request, which never gets a body.
    #[must_use]
    pub fn framing(&self, to_head: bool) -> Framing {
        let Some(code) = self.code else {
            return Framing::UntilClose;
        };
        if to_head || matches!(code, 204 | 304) {
            return Framing::Length(0);
        }
        // It wins over a length, and chunks are always the last coding.
        if let Some(coding) = values(&self.headers, "transfer-encoding").last() {
            if coding.to_ascii_lowercase().ends_with(b"chunked") {
                return Framing::Chunked;
            }
            return Framing::UntilClose;
        }
        let length = values(&self.headers, "content-length").next();
        match length.and_then(parse_length) {
            Some(length) => Framing::Length(length),
            None => Framing::UntilClose,
        }
    }
}

/// The values of every header called `name`, ignoring case.
fn values<'a>(headers: &[httparse::Header<'a>], name: &str) -> impl Iterator<Item = &'a [u8]> {
    headers
        .iter()
        .filter(move |header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value)
}

/// The number in a `Content-Length`, or `None` if it isn't one.
fn parse_length(value: &[u8]) -> Option<u64> {
    // `parse` would also take a leading plus sign.
    if !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(value).ok()?.parse().ok()
}

/// The first line of `data` for a log line, with control characters
/// escaped so text from the guest or an upstream can't move your terminal's
/// cursor or change its colors.
#[must_use]
pub fn first_line(data: &[u8]) -> String {
    let end = data
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(data.len());
    let line = String::from_utf8_lossy(data.get(..end).unwrap_or(data));
    let mut out = String::new();
    for c in line.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// The credentials of an `Authorization` header value that uses the Basic
/// scheme, still base64-encoded. The scheme name is case-insensitive
/// ([RFC 9110, section 11.1](https://www.rfc-editor.org/rfc/rfc9110#section-11.1)).
#[must_use]
pub fn basic_token(value: &[u8]) -> Option<&str> {
    let value = std::str::from_utf8(value).ok()?;
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    Some(token.trim())
}

/// Why a request can't be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// More than [`MAX_HEADERS`] headers.
    TooManyHeaders,
    /// Not a valid HTTP/1.1 request head.
    Malformed,
}

/// How the body of a request or a response is delimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// This many bytes.
    Length(u64),
    /// Chunks, each with its own size in front.
    Chunked,
    /// Everything until the connection ends. Only responses can do that.
    UntilClose,
}

/// Why the end of a request's body can't be found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnclearBody {
    /// The length isn't a number, or the headers give more than one answer.
    Length,
    /// A `Transfer-Encoding` other than `chunked`.
    Coding,
}

/// The head of a request: its line and headers, and where its body starts.
/// It holds header values like `Authorization` verbatim, so it has no
/// `Debug`.
pub struct RequestHead<'a> {
    method: &'a str,
    target: &'a str,
    headers: Vec<httparse::Header<'a>>,
    body_offset: usize,
}

impl<'a> RequestHead<'a> {
    /// Parse the head at the start of `data`, or `Ok(None)` if it isn't
    /// complete yet.
    ///
    /// # Errors
    ///
    /// Returns why the head can't be read, when it can't.
    pub fn parse(data: &'a [u8]) -> Result<Option<Self>, Invalid> {
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut request = httparse::Request::new(&mut headers);
        let body_offset = match request.parse(data) {
            Ok(httparse::Status::Complete(offset)) => offset,
            Ok(httparse::Status::Partial) => return Ok(None),
            Err(httparse::Error::TooManyHeaders) => return Err(Invalid::TooManyHeaders),
            Err(_) => return Err(Invalid::Malformed),
        };
        let (Some(method), Some(target)) = (request.method, request.path) else {
            return Err(Invalid::Malformed);
        };
        Ok(Some(Self {
            method,
            target,
            headers: request.headers.to_vec(),
            body_offset,
        }))
    }

    /// The values of every header called `name`, ignoring case.
    pub fn values(&self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + '_ {
        values(&self.headers, name)
    }

    /// Where the body starts, just past the blank line after the headers.
    #[must_use]
    pub const fn body_offset(&self) -> usize {
        self.body_offset
    }

    /// How the body is delimited.
    ///
    /// # Errors
    ///
    /// Returns why that's unclear. The server could then read another body
    /// than the proxy does, so
    /// [RFC 9112, section 6.3](https://www.rfc-editor.org/rfc/rfc9112#section-6.3)
    /// says to refuse the request.
    pub fn framing(&self) -> Result<Framing, UnclearBody> {
        let mut lengths = self.values("content-length");
        let length = lengths.next();
        let mut codings = self.values("transfer-encoding");
        if let Some(coding) = codings.next() {
            if length.is_some() {
                return Err(UnclearBody::Length);
            }
            if codings.next().is_some() || !coding.eq_ignore_ascii_case(b"chunked") {
                return Err(UnclearBody::Coding);
            }
            return Ok(Framing::Chunked);
        }

        let Some(length) = length else {
            return Ok(Framing::Length(0));
        };
        if lengths.any(|other| other != length) {
            return Err(UnclearBody::Length);
        }
        let length = parse_length(length).ok_or(UnclearBody::Length)?;
        Ok(Framing::Length(length))
    }

    /// Whether the method is `CONNECT`. Past TLS termination it makes no
    /// sense, and with a plain-text upstream it would be a tunnel.
    #[must_use]
    pub const fn is_connect(&self) -> bool {
        self.method.eq_ignore_ascii_case("CONNECT")
    }

    /// Whether the method is `HEAD`, so the response has no body.
    #[must_use]
    pub fn is_head(&self) -> bool {
        self.method == "HEAD"
    }

    /// Whether the client waits for `100 Continue` before it sends the body.
    #[must_use]
    pub fn expects_continue(&self) -> bool {
        self.values("expect")
            .any(|value| value.eq_ignore_ascii_case(b"100-continue"))
    }

    /// Whether the request asks for a protocol switch, like a WebSocket,
    /// whose framing the proxy can't scrub.
    #[must_use]
    pub fn has_upgrade(&self) -> bool {
        self.values("upgrade").next().is_some()
    }

    /// Whether the request names `sni` and no other host. A secret is
    /// injected for the SNI, so the target has to be a path (a full URL can
    /// name another host), and there has to be exactly one `Host` naming
    /// `sni`, alone or with `:443`.
    #[must_use]
    pub fn is_addressed_to(&self, sni: &str) -> bool {
        if !self.target.starts_with('/') {
            return false;
        }
        let mut hosts = self.values("host");
        let Some(host) = hosts.next() else {
            return false;
        };
        if hosts.next().is_some() {
            return false;
        }
        let host_without_port = host.strip_suffix(b":443").unwrap_or(host);
        host.eq_ignore_ascii_case(sni.as_bytes())
            || host_without_port.eq_ignore_ascii_case(sni.as_bytes())
    }
}

/// A response with `status` (like `403 Forbidden`) that closes the
/// connection, with `body` as plain text when it isn't empty.
#[must_use]
pub fn response(status: &str, body: &str) -> Vec<u8> {
    if body.is_empty() {
        return format!("HTTP/1.1 {status}\r\nConnection: close\r\n\r\n").into_bytes();
    }
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(request: &str) -> RequestHead<'_> {
        RequestHead::parse(request.as_bytes()).unwrap().unwrap()
    }

    #[test]
    fn interim_response_ends_before_the_actual_one() {
        let hints = "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n";
        let response = "HTTP/1.1 200 OK\r\n\r\n";

        let both = format!("{hints}{response}");
        let first = ResponseHead::parse(both.as_bytes()).unwrap();
        assert!(first.is_interim());
        assert_eq!(first.body_offset(), hints.len());
        assert!(
            !ResponseHead::parse(response.as_bytes())
                .unwrap()
                .is_interim()
        );
        assert!(ResponseHead::parse(b"HTTP/1.1 100 Continue\r\n").is_none());
    }

    #[test]
    fn a_compressed_response_says_so() {
        for (header, compressed) in [
            ("Content-Encoding: gzip", true),
            ("Content-Encoding: identity", false),
            ("Content-Type: text/plain", false),
        ] {
            let response = format!("HTTP/1.1 200 OK\r\n{header}\r\n\r\n");
            let head = ResponseHead::parse(response.as_bytes()).unwrap();
            assert_eq!(head.is_compressed(), compressed, "{header}");
        }
    }

    #[test]
    fn a_request_with_too_many_headers_is_invalid_right_away() {
        let headers = "X-Pad: v\r\n".repeat(MAX_HEADERS + 1);
        let request = format!("GET / HTTP/1.1\r\n{headers}");

        assert_eq!(
            RequestHead::parse(request.as_bytes()).err(),
            Some(Invalid::TooManyHeaders)
        );
    }

    #[test]
    fn a_request_that_is_not_http_is_invalid() {
        assert_eq!(
            RequestHead::parse(b"\x16\x03\x01 not http\r\n\r\n").err(),
            Some(Invalid::Malformed)
        );
    }

    #[test]
    fn header_names_match_in_any_case() {
        let head = head("GET / HTTP/1.1\r\nUpgrade: websocket\r\nCONTENT-length: 7\r\n\r\n");

        assert!(head.has_upgrade());
        assert_eq!(head.framing(), Ok(Framing::Length(7)));
    }

    #[test]
    fn connect_is_recognized_in_any_case() {
        assert!(head("CONNECT h:443 HTTP/1.1\r\nHost: h\r\n\r\n").is_connect());
        assert!(head("connect h:443 HTTP/1.1\r\nHost: h\r\n\r\n").is_connect());
        assert!(!head("GET / HTTP/1.1\r\nHost: h\r\n\r\n").is_connect());
    }

    #[test]
    fn the_headers_say_how_long_the_body_is() {
        for (headers, framing) in [
            ("", Ok(Framing::Length(0))),
            ("Content-Length: 5\r\n", Ok(Framing::Length(5))),
            (
                "Content-Length: 5\r\nContent-Length: 5\r\n",
                Ok(Framing::Length(5)),
            ),
            ("Transfer-Encoding: Chunked\r\n", Ok(Framing::Chunked)),
            (
                "Content-Length: 5\r\nContent-Length: 10\r\n",
                Err(UnclearBody::Length),
            ),
            ("Content-Length: +5\r\n", Err(UnclearBody::Length)),
            ("Content-Length: five\r\n", Err(UnclearBody::Length)),
            ("Content-Length:\r\n", Err(UnclearBody::Length)),
            (
                "Content-Length: 99999999999999999999\r\n",
                Err(UnclearBody::Length),
            ),
            (
                "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
                Err(UnclearBody::Length),
            ),
            ("Transfer-Encoding: gzip\r\n", Err(UnclearBody::Coding)),
            (
                "Transfer-Encoding: gzip, chunked\r\n",
                Err(UnclearBody::Coding),
            ),
            (
                "Transfer-Encoding: chunked\r\nTransfer-Encoding: gzip\r\n",
                Err(UnclearBody::Coding),
            ),
        ] {
            let request = format!("POST / HTTP/1.1\r\n{headers}\r\n");
            assert_eq!(head(&request).framing(), framing, "{headers}");
        }
    }

    #[test]
    fn a_response_says_where_its_body_ends() {
        for (head, to_head, framing) in [
            ("200 OK\r\nContent-Length: 5\r\n", false, Framing::Length(5)),
            ("200 OK\r\nContent-Length: 5\r\n", true, Framing::Length(0)),
            (
                "304 Not Modified\r\nContent-Length: 5\r\n",
                false,
                Framing::Length(0),
            ),
            (
                "200 OK\r\nTransfer-Encoding: chunked\r\n",
                false,
                Framing::Chunked,
            ),
            (
                "200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: gzip, Chunked\r\n",
                false,
                Framing::Chunked,
            ),
            (
                "200 OK\r\nTransfer-Encoding: gzip\r\n",
                false,
                Framing::UntilClose,
            ),
            (
                "200 OK\r\nContent-Length: five\r\n",
                false,
                Framing::UntilClose,
            ),
            ("200 OK\nServer: old\n", false, Framing::UntilClose),
            ("200 OK\r\nNot a header\r\n", false, Framing::UntilClose),
        ] {
            let line_break = if head.contains('\r') { "\r\n" } else { "\n" };
            let head = format!("HTTP/1.1 {head}");
            assert!(ResponseHead::parse(head.as_bytes()).is_none(), "{head}");

            let complete = format!("{head}{line_break}");
            let response = format!("{complete}body");
            let parsed = ResponseHead::parse(response.as_bytes()).unwrap();
            assert_eq!(parsed.body_offset(), complete.len(), "{head}");
            assert_eq!(parsed.framing(to_head), framing, "{head}");
        }
    }

    #[test]
    fn requests_for_the_sni_host_are_addressed_to_it() {
        for request in [
            "GET /v1/models HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: API.Example.com:443\r\n\r\n",
            "POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\n\r\nhello",
        ] {
            assert!(
                head(request).is_addressed_to("api.example.com"),
                "{request}"
            );
        }
    }

    /// Secrets are injected by SNI, so anything that could address the
    /// request to another host is refused before injection.
    #[test]
    fn requests_that_name_another_host_are_misaddressed() {
        for request in [
            "GET / HTTP/1.1\r\nHost: other.example\r\n\r\n",
            "GET / HTTP/1.1\r\nAccept: */*\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: api.example.com\r\nHost: other.example\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: api.example.com:8443\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: api.example.com:x@other.example\r\n\r\n",
            "GET https://other.example/ HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
        ] {
            assert!(
                !head(request).is_addressed_to("api.example.com"),
                "{request}"
            );
        }
    }

    #[test]
    fn a_log_line_stops_at_the_first_line_and_escapes_control_characters() {
        assert_eq!(
            first_line(b"GET /\x1b[2J HTTP/1.1\r\nHost: h\r\n\r\nbody"),
            "GET /\\u{1b}[2J HTTP/1.1"
        );
        assert_eq!(first_line(b"no line break"), "no line break");
        assert_eq!(first_line(b""), "");
    }

    #[test]
    fn the_basic_scheme_is_case_insensitive() {
        for value in ["Basic dXNlcg==", "basic dXNlcg==", "BASIC  dXNlcg== "] {
            assert_eq!(basic_token(value.as_bytes()), Some("dXNlcg=="), "{value}");
        }
        assert_eq!(basic_token(b"Bearer dXNlcg=="), None);
        assert_eq!(basic_token(b"Basicx dXNlcg=="), None);
    }

    #[test]
    fn a_response_with_a_body_says_how_long_it_is() {
        assert_eq!(
            response("405 Method Not Allowed", ""),
            b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(
            response("403 Forbidden", "no"),
            b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\
              Connection: close\r\n\r\nno"
        );
    }
}
