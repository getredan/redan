//! Secret injection and response scrubbing.
//!
//! Secrets are defined as bindings between a placeholder token (visible to
//! the guest) and a real value (only in host memory). The proxy replaces
//! placeholders with real values in outbound HTTP request headers and scrubs
//! real values from inbound responses: [`scrub`] the headers, [`mask`] the
//! body.
//!
//! ## Limitations
//!
//! Response scrubbing is best-effort. It matches the literal secret bytes.
//! Secrets reflected in encoded forms will not be caught, including:
//!
//! - Base64 encoding
//! - URL-encoding (percent-encoding)
//! - JSON unicode escapes (`\u0041` etc.)
//! - HTML entity encoding
//! - Compression (gzip, brotli, zstd, deflate)
//!
//! Primary defense against compression bypass: outgoing requests have
//! `Accept-Encoding` stripped, forcing upstream to return uncompressed
//! responses.
//!
//! Scrubbing reduces accidental exposure; it is not a hard security
//! boundary. The primary protection is host-based allowlisting -- secrets
//! are only injected for requests to explicitly permitted hosts.

use zeroize::{Zeroize, Zeroizing};

/// A secret the proxy knows how to inject.
///
/// `real_value` is wrapped in `Zeroizing<String>` so the secret bytes
/// are overwritten with zeros when the binding is dropped. This prevents
/// secrets from lingering in freed heap memory (core dumps, swap, etc.).
#[derive(Clone)]
pub struct SecretBinding {
    placeholder: String,
    real_value: Zeroizing<String>,
    allowed_hosts: Vec<String>,
}

impl SecretBinding {
    #[must_use]
    pub fn placeholder(&self) -> &str {
        &self.placeholder
    }

    #[must_use]
    pub fn real_value(&self) -> &str {
        &self.real_value
    }

    #[must_use]
    pub fn allowed_hosts(&self) -> &[String] {
        &self.allowed_hosts
    }
}

impl SecretBinding {
    /// Create a binding with an auto-generated placeholder.
    ///
    /// The placeholder embeds the env name (lowercased) plus a random suffix.
    ///
    /// # Errors
    ///
    /// Returns an error if `real_value` contains CR or LF (header injection
    /// risk), if any entry of `allowed_hosts` contains a `*` wildcard, or if
    /// the system random source fails while generating the placeholder suffix.
    pub fn new(
        env_name: &str,
        real_value: String,
        allowed_hosts: Vec<String>,
    ) -> Result<Self, crate::error::Error> {
        if real_value.contains('\r') || real_value.contains('\n') {
            return Err(
                format!("secret for {env_name} contains CR/LF (header injection risk)").into(),
            );
        }

        // Injection matches the TLS SNI by exact (case-insensitive) hostname,
        // not by wildcard. A wildcard host would be added to the connection
        // allowlist (which does match wildcards) yet never inject, failing
        // silently. Reject it so the misconfiguration surfaces.
        if let Some(host) = allowed_hosts.iter().find(|h| h.contains('*')) {
            return Err(format!(
                "secret for {env_name} has wildcard host {host:?}; secret hosts must be exact \
                 hostnames (injection matches the TLS SNI exactly, not by wildcard)"
            )
            .into());
        }

        let mut buf = [0u8; 16];
        getrandom::fill(&mut buf).map_err(|e| format!("failed to generate placeholder: {e}"))?;
        let suffix = buf.map(|b| format!("{b:02x}")).join("");

        Ok(Self {
            placeholder: format!("redan_ph_{}_{suffix}", env_name.to_lowercase()),
            real_value: Zeroizing::new(real_value),
            allowed_hosts,
        })
    }
}

impl std::fmt::Debug for SecretBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretBinding")
            .field("placeholder", &self.placeholder)
            .field("real_value", &"[REDACTED]")
            .field("allowed_hosts", &self.allowed_hosts())
            .finish()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl SecretBinding {
    /// Construct with explicit fields, bypassing CRLF validation.
    ///
    /// Available only under `#[cfg(test)]` or the `test-support` feature.
    /// Production code should use `new()` which validates.
    #[must_use]
    pub fn new_unchecked(
        placeholder: String,
        real_value: String,
        allowed_hosts: Vec<String>,
    ) -> Self {
        Self {
            placeholder,
            real_value: Zeroizing::new(real_value),
            allowed_hosts,
        }
    }
}

impl Drop for SecretBinding {
    fn drop(&mut self) {
        // Zeroizing<String> handles real_value automatically.
        // Also zeroize the placeholder since it could aid reverse-engineering.
        self.placeholder.zeroize();
    }
}

/// Replace placeholder tokens with real values in HTTP request headers only.
///
/// The request line and body are left untouched to prevent secrets from
/// leaking into URL paths, query strings, or request bodies that could
/// end up in server logs, CDN caches, or Referer headers.
///
/// Two passes run in sequence:
/// 1. Literal byte replacement (handles `Authorization: Bearer <ph>`, etc.)
/// 2. Base64 Basic auth: decode `Authorization: Basic <b64>`, replace any
///    placeholder inside the decoded credentials, re-encode.
///
/// Returns the (possibly modified) request data and the number of injections.
#[must_use]
pub fn inject(data: &[u8], hostname: &str, secrets: &[SecretBinding]) -> (Vec<u8>, usize) {
    let header_end = crate::http::header_end(data).unwrap_or(data.len());
    // Find end of request line (first \r\n)
    let request_line_end = data[..header_end]
        .windows(2)
        .position(|w| w == b"\r\n")
        .map_or(0, |p| p + 2);

    // Only operate on headers (between request line and body)
    let headers = &data[request_line_end..header_end];
    let mut header_bytes = headers.to_vec();
    let mut count = 0;

    for secret in secrets {
        if !secret
            .allowed_hosts()
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(hostname))
        {
            continue;
        }
        if let Some((replaced, n)) = byte_replace(
            &header_bytes,
            secret.placeholder().as_bytes(),
            secret.real_value().as_bytes(),
        ) {
            header_bytes = replaced;
            count += n;
        }
    }

    // Reassemble after literal pass (even if count == 0, Basic auth pass may
    // still find something below).
    let intermediate = if count > 0 {
        let mut buf = Vec::with_capacity(data.len());
        buf.extend_from_slice(&data[..request_line_end]);
        buf.extend_from_slice(&header_bytes);
        buf.extend_from_slice(&data[header_end..]);
        buf
    } else {
        data.to_vec()
    };

    // Pass 2: Base64 Basic auth injection.
    let (result, basic_count) = inject_basic_auth(&intermediate, hostname, secrets);
    let total = count + basic_count;
    if total == 0 {
        return (data.to_vec(), 0);
    }
    (result, total)
}

/// Decode `Authorization: Basic <b64>`, replace placeholders, re-encode.
///
/// Handles the common pattern where an agent passes a placeholder as the
/// username or password of HTTP Basic credentials. The decoded credentials
/// are treated as an opaque string -- both username and password fields are
/// eligible for replacement.
///
/// Returns (data, injections). Returns `(data.to_vec(), 0)` if nothing
/// changed, so the caller never sees a spurious allocation.
fn inject_basic_auth(data: &[u8], hostname: &str, secrets: &[SecretBinding]) -> (Vec<u8>, usize) {
    let applicable: Vec<&SecretBinding> = secrets
        .iter()
        .filter(|s| {
            s.allowed_hosts()
                .iter()
                .any(|h| h.eq_ignore_ascii_case(hostname))
        })
        .collect();

    if applicable.is_empty() {
        return (data.to_vec(), 0);
    }

    let mut parsed_headers = [httparse::EMPTY_HEADER; crate::http::MAX_HEADERS];
    let mut req = httparse::Request::new(&mut parsed_headers);
    let Ok(httparse::Status::Complete(body_offset)) = req.parse(data) else {
        return (data.to_vec(), 0);
    };

    let method = req.method.unwrap_or("GET");
    let path = req.path.unwrap_or("/");
    let version = req.version.unwrap_or(1);

    let mut result = Vec::with_capacity(data.len());
    result.extend_from_slice(format!("{method} {path} HTTP/1.{version}\r\n").as_bytes());

    let mut total = 0;
    let mut any_injected = false;

    for header in req.headers.iter() {
        if header.name.eq_ignore_ascii_case("authorization")
            && let Some((new_b64, n)) = try_inject_basic(header.value, &applicable)
        {
            result.extend_from_slice(b"Authorization: Basic ");
            result.extend_from_slice(new_b64.as_bytes());
            result.extend_from_slice(b"\r\n");
            total += n;
            any_injected = true;
            continue;
        }
        result.extend_from_slice(header.name.as_bytes());
        result.extend_from_slice(b": ");
        result.extend_from_slice(header.value);
        result.extend_from_slice(b"\r\n");
    }
    result.extend_from_slice(b"\r\n");
    result.extend_from_slice(&data[body_offset..]);

    if !any_injected {
        return (data.to_vec(), 0);
    }
    (result, total)
}

/// Try to inject secrets into a single `Authorization: Basic` header value.
///
/// `value` is the raw header value bytes (e.g. `Basic dXNlcjpwYXNz`).
/// Returns `Some((new_b64, count))` if any placeholder was replaced,
/// `None` if the header is not Basic auth or no placeholder was found.
fn try_inject_basic(value: &[u8], secrets: &[&SecretBinding]) -> Option<(String, usize)> {
    let encoded = crate::http::basic_token(value)?;

    let decoded_bytes =
        base64::engine::Engine::decode(&base64::engine::general_purpose::STANDARD, encoded).ok()?;
    let mut decoded = String::from_utf8(decoded_bytes).ok()?;

    let mut count = 0;
    for secret in secrets {
        if decoded.contains(secret.placeholder()) {
            decoded = decoded.replace(secret.placeholder(), secret.real_value());
            count += 1;
        }
    }

    if count == 0 {
        return None;
    }

    let re_encoded =
        base64::engine::Engine::encode(&base64::engine::general_purpose::STANDARD, &decoded);
    Some((re_encoded, count))
}

/// The first secret whose real value `request` carries to a host that secret
/// isn't bound to, anywhere in the request or in decoded Basic credentials.
///
/// The guest only ever gets placeholders, but scrubbing responses is best
/// effort, so a real value can still reach it. The proxy checks this before
/// it injects anything.
#[must_use]
pub fn misdirected_secret<'a>(
    request: &[u8],
    hostname: &str,
    secrets: &'a [SecretBinding],
) -> Option<&'a SecretBinding> {
    let basic = basic_credentials(request);
    for secret in secrets {
        if secret
            .allowed_hosts()
            .iter()
            .any(|host| host.eq_ignore_ascii_case(hostname))
        {
            continue;
        }
        let value = secret.real_value().as_bytes();
        if contains(request, value) {
            return Some(secret);
        }
        for decoded in &basic {
            if contains(decoded, value) {
                return Some(secret);
            }
        }
    }
    None
}

/// Whether `needle` occurs in `haystack`. An empty needle never does.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// The decoded credentials of every `Authorization: Basic` header in
/// `request`.
fn basic_credentials(request: &[u8]) -> Vec<Vec<u8>> {
    let mut headers = [httparse::EMPTY_HEADER; crate::http::MAX_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    if req.parse(request).is_err() {
        return Vec::new();
    }
    req.headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("authorization"))
        .filter_map(|header| crate::http::basic_token(header.value))
        .filter_map(|encoded| {
            base64::engine::Engine::decode(&base64::engine::general_purpose::STANDARD, encoded).ok()
        })
        .collect()
}

/// Replace real secret values with placeholders in the headers of a response.
///
/// The guest can use what it gets, a renewed session cookie for example, in
/// its next request.
///
/// Only secrets whose `allowed_hosts` include `hostname` are scrubbed, so a
/// response from one host can't expose a secret scoped to another. Mirrors
/// the host filtering in [`inject`].
///
/// Best-effort: matches literal bytes only. See module docs for limitations.
///
/// Returns the (possibly modified) response data and the number of scrubs.
#[must_use]
pub fn scrub(data: &[u8], hostname: &str, secrets: &[SecretBinding]) -> (Vec<u8>, usize) {
    replace_values(data, hostname, secrets, |secret| {
        secret.placeholder().as_bytes().to_vec()
    })
}

/// Replace every byte of real secret values with `*` in the body of a
/// response.
///
/// Like [`scrub`], but the body keeps its length, because the guest already
/// has `Content-Length` and the chunk sizes when the body streams through.
#[must_use]
pub fn mask(data: &[u8], hostname: &str, secrets: &[SecretBinding]) -> (Vec<u8>, usize) {
    replace_values(data, hostname, secrets, |secret| {
        b"*".repeat(secret.real_value().len())
    })
}

/// Replace the real value of each secret that's bound to `hostname`.
fn replace_values(
    data: &[u8],
    hostname: &str,
    secrets: &[SecretBinding],
    replacement: impl Fn(&SecretBinding) -> Vec<u8>,
) -> (Vec<u8>, usize) {
    let mut result = data.to_vec();
    let mut count = 0;

    for secret in secrets {
        if !secret
            .allowed_hosts()
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(hostname))
        {
            continue;
        }
        if let Some((replaced, n)) = byte_replace(
            &result,
            secret.real_value().as_bytes(),
            &replacement(secret),
        ) {
            result = replaced;
            count += n;
        }
    }

    (result, count)
}

/// Rewrite outgoing request headers.
///
/// Strips Accept-Encoding (forces uncompressed responses for scrubbing)
/// and forces Connection: close (so upstream closes after the response,
/// preventing keep-alive stalls on responses with no Content-Length or
/// Transfer-Encoding).
///
/// Uses httparse for header parsing to handle RFC 7230 edge cases
/// (obs-fold, case-insensitive names). The body is passed through
/// as raw bytes.
#[must_use]
pub fn rewrite_request_headers(data: &[u8]) -> Vec<u8> {
    let mut parsed_headers = [httparse::EMPTY_HEADER; crate::http::MAX_HEADERS];
    let mut req = httparse::Request::new(&mut parsed_headers);
    // Incomplete or malformed: return data as-is (safe default)
    let Ok(httparse::Status::Complete(body_offset)) = req.parse(data) else {
        return data.to_vec();
    };

    // Rebuild: request line + filtered headers + body
    let method = req.method.unwrap_or("GET");
    let path = req.path.unwrap_or("/");
    let version = req.version.unwrap_or(1);
    let mut result = Vec::with_capacity(data.len());
    result.extend_from_slice(format!("{method} {path} HTTP/1.{version}\r\n").as_bytes());

    let mut has_connection = false;
    for header in req.headers.iter() {
        if header.name.eq_ignore_ascii_case("accept-encoding") {
            continue;
        }
        if header.name.eq_ignore_ascii_case("connection") {
            result.extend_from_slice(b"Connection: close\r\n");
            has_connection = true;
            continue;
        }
        result.extend_from_slice(header.name.as_bytes());
        result.extend_from_slice(b": ");
        result.extend_from_slice(header.value);
        result.extend_from_slice(b"\r\n");
    }
    if !has_connection {
        result.extend_from_slice(b"Connection: close\r\n");
    }
    result.extend_from_slice(b"\r\n");
    result.extend_from_slice(&data[body_offset..]);
    result
}

/// Replace all occurrences of `needle` in `haystack` with `replacement`.
/// Returns `None` if needle is not found (avoids allocation).
/// Returns `Some((result, count))` with the number of replacements made.
/// Operates on raw bytes -- no UTF-8 assumptions.
fn byte_replace(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Option<(Vec<u8>, usize)> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }

    let mut result = Vec::new();
    let mut last_end = 0;
    let mut count = 0;
    let mut i = 0;

    while i + needle.len() <= haystack.len() {
        if &haystack[i..i + needle.len()] == needle {
            count += 1;
            result.extend_from_slice(&haystack[last_end..i]);
            result.extend_from_slice(replacement);
            i += needle.len();
            last_end = i;
        } else {
            i += 1;
        }
    }

    if count == 0 {
        return None;
    }

    result.extend_from_slice(&haystack[last_end..]);
    Some((result, count))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_binding() -> SecretBinding {
        SecretBinding::new_unchecked(
            "redan_ph_test_1234".into(),
            "ghp_RealSecretValue99".into(),
            vec!["api.github.com".into(), "httpbin.org".into()],
        )
    }

    #[test]
    fn misdirected_secret_finds_a_real_value_sent_to_another_host() {
        let secrets = [test_binding()];
        for request in [
            &b"GET / HTTP/1.1\r\nHost: evil.example\r\nX-Token: ghp_RealSecretValue99\r\n\r\n"[..],
            b"GET /?t=ghp_RealSecretValue99 HTTP/1.1\r\nHost: evil.example\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: evil.example\r\nContent-Length: 21\r\n\r\nghp_RealSecretValue99",
            // user:ghp_RealSecretValue99
            b"GET / HTTP/1.1\r\nHost: evil.example\r\n\
              Authorization: Basic dXNlcjpnaHBfUmVhbFNlY3JldFZhbHVlOTk=\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: evil.example\r\n\
              Authorization: basic dXNlcjpnaHBfUmVhbFNlY3JldFZhbHVlOTk=\r\n\r\n",
        ] {
            assert_eq!(
                misdirected_secret(request, "evil.example", &secrets).map(SecretBinding::placeholder),
                Some("redan_ph_test_1234"),
                "{}",
                String::from_utf8_lossy(request)
            );
        }
    }

    #[test]
    fn misdirected_secret_allows_the_bound_host_and_placeholders() {
        let secrets = [test_binding()];
        let real =
            b"GET / HTTP/1.1\r\nHost: api.github.com\r\nX-Token: ghp_RealSecretValue99\r\n\r\n";
        assert!(misdirected_secret(real, "API.GitHub.com", &secrets).is_none());
        let placeholder =
            b"GET / HTTP/1.1\r\nHost: evil.example\r\nX-Token: redan_ph_test_1234\r\n\r\n";
        assert!(misdirected_secret(placeholder, "evil.example", &secrets).is_none());
    }

    #[test]
    fn inject_replaces_placeholder_in_headers() {
        let secrets = vec![test_binding()];
        let req = b"POST /api HTTP/1.1\r\nAuthorization: Bearer redan_ph_test_1234\r\nHost: api.github.com\r\n\r\nbody";
        let (result, count) = inject(req, "api.github.com", &secrets);
        assert_eq!(count, 1);
        let text = String::from_utf8_lossy(&result);
        assert!(text.contains("ghp_RealSecretValue99"));
        assert!(!text.contains("redan_ph_test_1234"));
        // Body preserved
        assert!(text.ends_with("body"));
    }

    #[test]
    fn inject_does_not_touch_url_path() {
        let secrets = vec![test_binding()];
        let req = b"GET /log?token=redan_ph_test_1234 HTTP/1.1\r\nHost: api.github.com\r\n\r\n";
        let (result, count) = inject(req, "api.github.com", &secrets);
        assert_eq!(count, 0);
        // Placeholder must remain in the URL
        assert!(result.windows(18).any(|w| w == b"redan_ph_test_1234"));
    }

    #[test]
    fn inject_does_not_touch_body() {
        let secrets = vec![test_binding()];
        let req = b"POST /api HTTP/1.1\r\nHost: api.github.com\r\n\r\nredan_ph_test_1234";
        let (result, count) = inject(req, "api.github.com", &secrets);
        assert_eq!(count, 0);
        assert_eq!(result, req);
    }

    #[test]
    fn inject_skips_disallowed_host() {
        let secrets = vec![test_binding()];
        let req = b"GET / HTTP/1.1\r\nAuthorization: Bearer redan_ph_test_1234\r\n\r\n";
        let (result, count) = inject(req, "evil.com", &secrets);
        assert_eq!(count, 0);
        assert_eq!(result, req);
    }

    #[test]
    fn inject_no_match_returns_unchanged() {
        let secrets = vec![test_binding()];
        let req = b"GET / HTTP/1.1\r\nHost: api.github.com\r\n\r\n";
        let (result, count) = inject(req, "api.github.com", &secrets);
        assert_eq!(count, 0);
        assert_eq!(result, req);
    }

    #[test]
    fn scrub_removes_real_value() {
        let secrets = vec![test_binding()];
        let resp = b"Token: ghp_RealSecretValue99 is active";
        let (result, count) = scrub(resp, "api.github.com", &secrets);
        assert_eq!(count, 1);
        assert!(result.windows(18).any(|w| w == b"redan_ph_test_1234"));
        assert!(!result.windows(21).any(|w| w == b"ghp_RealSecretValue99"));
    }

    #[test]
    fn scrub_no_match_returns_unchanged() {
        let secrets = vec![test_binding()];
        let resp = b"HTTP/1.1 200 OK\r\n\r\nno secrets here";
        let (result, count) = scrub(resp, "api.github.com", &secrets);
        assert_eq!(count, 0);
        assert_eq!(result, resp);
    }

    #[test]
    fn scrub_handles_binary_data() {
        let secrets = vec![test_binding()];
        let resp: Vec<u8> = vec![0xFF, 0xFE, 0x00, 0x01]; // invalid UTF-8
        let (result, count) = scrub(&resp, "api.github.com", &secrets);
        assert_eq!(count, 0);
        assert_eq!(result, resp); // must not corrupt
    }

    #[test]
    fn scrub_skips_disallowed_host() {
        // A response from a host the secret is not bound to must not be
        // scrubbed: scrub() filters on allowed_hosts the way inject() does.
        let secrets = vec![test_binding()];
        let resp = b"Token: ghp_RealSecretValue99 is active";
        let (result, count) = scrub(resp, "evil.com", &secrets);
        assert_eq!(count, 0);
        assert_eq!(result, resp);
    }

    #[test]
    fn byte_replace_finds_needle() {
        let (result, count) = byte_replace(b"hello world", b"world", b"rust").unwrap();
        assert_eq!(result, b"hello rust");
        assert_eq!(count, 1);
    }

    #[test]
    fn byte_replace_multiple_occurrences() {
        let (result, count) = byte_replace(b"aa bb aa cc aa", b"aa", b"xx").unwrap();
        assert_eq!(result, b"xx bb xx cc xx");
        assert_eq!(count, 3);
    }

    #[test]
    fn byte_replace_no_match() {
        assert!(byte_replace(b"hello world", b"xyz", b"abc").is_none());
    }

    #[test]
    fn debug_redacts_real_value() {
        let b = test_binding();
        let debug = format!("{b:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("ghp_RealSecretValue99"));
    }

    // --- Basic auth injection ---

    fn basic_b64(user: &str, pass: &str) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
    }

    #[test]
    fn inject_basic_auth_placeholder_as_password() {
        let secrets = vec![test_binding()];
        let b64 = basic_b64("user", "redan_ph_test_1234");
        let req =
            format!("GET / HTTP/1.1\r\nAuthorization: Basic {b64}\r\nHost: api.github.com\r\n\r\n");
        let (result, count) = inject(req.as_bytes(), "api.github.com", &secrets);
        assert_eq!(count, 1);
        let expected_b64 = basic_b64("user", "ghp_RealSecretValue99");
        let text = String::from_utf8_lossy(&result);
        assert!(text.contains(&expected_b64), "re-encoded b64 not found");
        assert!(!text.contains(&b64), "original b64 still present");
    }

    #[test]
    fn inject_basic_auth_placeholder_as_username() {
        let secrets = vec![test_binding()];
        let b64 = basic_b64("redan_ph_test_1234", "");
        let req =
            format!("GET / HTTP/1.1\r\nAuthorization: Basic {b64}\r\nHost: api.github.com\r\n\r\n");
        let (result, count) = inject(req.as_bytes(), "api.github.com", &secrets);
        assert_eq!(count, 1);
        let expected_b64 = basic_b64("ghp_RealSecretValue99", "");
        let text = String::from_utf8_lossy(&result);
        assert!(text.contains(&expected_b64));
    }

    #[test]
    fn inject_basic_auth_wrong_host_no_injection() {
        let secrets = vec![test_binding()];
        let b64 = basic_b64("user", "redan_ph_test_1234");
        let req = format!("GET / HTTP/1.1\r\nAuthorization: Basic {b64}\r\nHost: evil.com\r\n\r\n");
        let (result, count) = inject(req.as_bytes(), "evil.com", &secrets);
        assert_eq!(count, 0);
        assert_eq!(result, req.as_bytes());
    }

    #[test]
    fn inject_basic_auth_bearer_unchanged() {
        // Bearer headers must not be decoded as if they were Basic
        let secrets = vec![test_binding()];
        let req = b"GET / HTTP/1.1\r\nAuthorization: Bearer redan_ph_test_1234\r\nHost: api.github.com\r\n\r\n";
        let (result, count) = inject(req, "api.github.com", &secrets);
        // The Bearer placeholder is caught by the literal pass, not the Basic pass
        assert_eq!(count, 1);
        let text = String::from_utf8_lossy(&result);
        assert!(text.contains("ghp_RealSecretValue99"));
        assert!(!text.contains("redan_ph_test_1234"));
    }

    #[test]
    fn inject_basic_auth_invalid_b64_unchanged() {
        let secrets = vec![test_binding()];
        let req = b"GET / HTTP/1.1\r\nAuthorization: Basic not-valid-b64!!!\r\nHost: api.github.com\r\n\r\n";
        let (result, count) = inject(req, "api.github.com", &secrets);
        assert_eq!(count, 0);
        assert_eq!(result, req.to_vec());
    }

    #[test]
    fn inject_basic_auth_no_placeholder_in_credentials_unchanged() {
        let secrets = vec![test_binding()];
        let b64 = basic_b64("user", "unrelated-password");
        let req =
            format!("GET / HTTP/1.1\r\nAuthorization: Basic {b64}\r\nHost: api.github.com\r\n\r\n");
        let (result, count) = inject(req.as_bytes(), "api.github.com", &secrets);
        assert_eq!(count, 0);
        assert_eq!(result, req.as_bytes());
    }

    #[test]
    fn new_rejects_wildcard_host() {
        // Injection matches the SNI exactly, so a wildcard host would silently
        // never inject. Reject it loudly at construction instead.
        let err = SecretBinding::new("TOKEN", "val".into(), vec!["*.github.com".into()])
            .expect_err("wildcard host must be rejected");
        assert!(err.to_string().contains("wildcard"), "got: {err}");
    }

    #[test]
    fn new_accepts_exact_hosts() {
        let binding = SecretBinding::new(
            "TOKEN",
            "val".into(),
            vec!["api.github.com".into(), "github.com".into()],
        )
        .expect("exact hosts must be accepted");
        assert_eq!(binding.allowed_hosts(), &["api.github.com", "github.com"]);
    }
}
