//! HTTP/1.1 request heads as the proxy reads them from the guest.
//!
//! The proxy parses a request once into a [`RequestHead`] and asks it every
//! question it refuses requests on, so the checks can't disagree about what
//! the request says. Everything here works on bytes, no I/O.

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

/// The offset just past an interim response like `100 Continue` or `103 Early
/// Hints` at the start of `data`, or `None` if there isn't a complete one. The
/// actual response follows after it.
#[must_use]
pub fn interim_response_end(data: &[u8]) -> Option<usize> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut response = httparse::Response::new(&mut headers);
    let Ok(httparse::Status::Complete(end)) = response.parse(data) else {
        return None;
    };
    if matches!(response.code, Some(100..=199)) {
        Some(end)
    } else {
        None
    }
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

/// How far a request has arrived.
#[derive(Debug, PartialEq, Eq)]
pub enum Progress {
    /// The head and the whole body are there.
    Complete,
    /// More bytes are needed.
    Partial,
    /// The request can't be read: too many headers or not HTTP/1.1.
    Invalid(Invalid),
}

/// Why a request can't be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// More than [`MAX_HEADERS`] headers.
    TooManyHeaders,
    /// Not a valid HTTP/1.1 request head.
    Malformed,
}

/// Whether `data` holds a complete request, with `max_body` the largest
/// `Content-Length` the caller reads.
#[must_use]
pub fn progress(data: &[u8], max_body: usize) -> Progress {
    let head = match RequestHead::parse(data) {
        Ok(Some(head)) => head,
        Ok(None) => return Progress::Partial,
        Err(invalid) => return Progress::Invalid(invalid),
    };
    match head.content_length() {
        Some(length) if length > max_body => Progress::Partial,
        Some(length) if data.len().saturating_sub(head.body_offset) < length => Progress::Partial,
        _ => Progress::Complete,
    }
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
        self.headers
            .iter()
            .filter(move |header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value)
    }

    /// The first `Content-Length`, if there's one that parses.
    #[must_use]
    pub fn content_length(&self) -> Option<usize> {
        let value = self.values("content-length").next()?;
        let value = std::str::from_utf8(value).ok()?;
        value.trim().parse().ok()
    }

    /// Whether the method is `CONNECT`. Past TLS termination it makes no
    /// sense, and with a plain-text upstream it would be a tunnel.
    #[must_use]
    pub const fn is_connect(&self) -> bool {
        self.method.eq_ignore_ascii_case("CONNECT")
    }

    /// Whether the request asks for a protocol switch, like a WebSocket,
    /// whose framing the proxy can't scrub.
    #[must_use]
    pub fn has_upgrade(&self) -> bool {
        self.values("upgrade").next().is_some()
    }

    /// Whether two `Content-Length` headers disagree, which
    /// [RFC 9112, section 6.3](https://www.rfc-editor.org/rfc/rfc9112#section-6.3)
    /// says to refuse, since the two ends could read different bodies.
    #[must_use]
    pub fn has_conflicting_lengths(&self) -> bool {
        let mut lengths = self.values("content-length");
        let Some(first) = lengths.next() else {
            return false;
        };
        lengths.any(|other| other != first)
    }

    /// Whether the body is chunked. The proxy reads a request up to its
    /// `Content-Length`, so a chunked body would be cut short.
    #[must_use]
    pub fn is_chunked(&self) -> bool {
        self.values("transfer-encoding").any(|value| {
            String::from_utf8_lossy(value)
                .to_ascii_lowercase()
                .contains("chunked")
        })
    }

    /// Whether this is one request for `sni` and nothing else, with `total`
    /// the number of bytes read. A secret is injected for the SNI, so the
    /// target has to be a path (a full URL can name another host), there has
    /// to be exactly one `Host` naming `sni`, alone or with `:443`, and no
    /// second request may follow the body, since only this one is checked.
    ///
    /// # Errors
    ///
    /// Returns what's wrong with the request when it isn't.
    pub fn check_addressed_to(&self, sni: &str, total: usize) -> Result<(), Misaddressed> {
        if !self.target.starts_with('/') {
            return Err(Misaddressed::OtherHost);
        }
        let mut hosts = self.values("host");
        let Some(host) = hosts.next() else {
            return Err(Misaddressed::OtherHost);
        };
        if hosts.next().is_some() {
            return Err(Misaddressed::OtherHost);
        }
        let host_without_port = host.strip_suffix(b":443").unwrap_or(host);
        if !host.eq_ignore_ascii_case(sni.as_bytes())
            && !host_without_port.eq_ignore_ascii_case(sni.as_bytes())
        {
            return Err(Misaddressed::OtherHost);
        }
        let end = self
            .body_offset
            .saturating_add(self.content_length().unwrap_or(0));
        if total > end {
            return Err(Misaddressed::Pipelined);
        }
        Ok(())
    }
}

/// Why a request isn't addressed to the host it's sent to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Misaddressed {
    /// Its target or `Host` names another host, or it has no single `Host`.
    OtherHost,
    /// A second request follows it.
    Pipelined,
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
        assert_eq!(interim_response_end(both.as_bytes()), Some(hints.len()));
        assert_eq!(interim_response_end(response.as_bytes()), None);
        assert_eq!(interim_response_end(b"HTTP/1.1 100 Continue\r\n"), None);
    }

    #[test]
    fn a_request_is_complete_once_its_body_is_there() {
        let max = 1024;
        assert_eq!(
            progress(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n", max),
            Progress::Complete
        );
        assert_eq!(
            progress(
                b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello",
                max
            ),
            Progress::Complete
        );
        assert_eq!(
            progress(
                b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\nhello",
                max
            ),
            Progress::Partial
        );
        assert_eq!(
            progress(b"GET / HTTP/1.1\r\nHost: h\r\n", max),
            Progress::Partial
        );
    }

    #[test]
    fn a_request_with_too_many_headers_is_invalid_right_away() {
        let headers = "X-Pad: v\r\n".repeat(MAX_HEADERS + 1);
        let request = format!("GET / HTTP/1.1\r\n{headers}");

        assert_eq!(
            progress(request.as_bytes(), 1024),
            Progress::Invalid(Invalid::TooManyHeaders)
        );
    }

    #[test]
    fn a_request_that_is_not_http_is_invalid() {
        assert_eq!(
            progress(b"\x16\x03\x01 not http\r\n\r\n", 1024),
            Progress::Invalid(Invalid::Malformed)
        );
    }

    #[test]
    fn header_names_match_in_any_case() {
        let head = head("GET / HTTP/1.1\r\nUpgrade: websocket\r\nCONTENT-length: 7\r\n\r\n");

        assert!(head.has_upgrade());
        assert_eq!(head.content_length(), Some(7));
    }

    #[test]
    fn connect_is_recognized_in_any_case() {
        assert!(head("CONNECT h:443 HTTP/1.1\r\nHost: h\r\n\r\n").is_connect());
        assert!(head("connect h:443 HTTP/1.1\r\nHost: h\r\n\r\n").is_connect());
        assert!(!head("GET / HTTP/1.1\r\nHost: h\r\n\r\n").is_connect());
    }

    #[test]
    fn only_disagreeing_content_lengths_conflict() {
        assert!(
            head("POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n")
                .has_conflicting_lengths()
        );
        assert!(
            !head("POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n")
                .has_conflicting_lengths()
        );
        assert!(!head("POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\n").has_conflicting_lengths());
    }

    #[test]
    fn chunked_is_found_among_other_codings() {
        assert!(head("POST / HTTP/1.1\r\nTransfer-Encoding: gzip, Chunked\r\n\r\n").is_chunked());
        assert!(!head("POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n").is_chunked());
    }

    #[test]
    fn requests_for_the_sni_host_are_addressed_to_it() {
        for request in [
            "GET /v1/models HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: API.Example.com:443\r\n\r\n",
            "POST /v1 HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 5\r\n\r\nhello",
        ] {
            assert_eq!(
                head(request).check_addressed_to("api.example.com", request.len()),
                Ok(()),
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
            assert_eq!(
                head(request).check_addressed_to("api.example.com", request.len()),
                Err(Misaddressed::OtherHost),
                "{request}"
            );
        }
    }

    #[test]
    fn a_second_request_after_the_first_is_pipelined() {
        let request = "GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n\
                       GET / HTTP/1.1\r\nHost: other.example\r\n\r\n";

        assert_eq!(
            head(request).check_addressed_to("api.example.com", request.len()),
            Err(Misaddressed::Pipelined)
        );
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
