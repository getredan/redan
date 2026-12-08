/// Synthetic DNS resolver.
///
/// All A record queries resolve to the gateway IP. AAAA queries get an empty
/// response (NOERROR, zero answers). This forces all guest traffic through
/// the MITM proxy and prevents DNS exfiltration.
use smoltcp::wire::Ipv4Address;

/// Extract just the queried hostname from a DNS query packet.
///
/// Used by callers that need the hostname before deciding which IP to
/// return, without parsing the packet twice.
/// Returns `None` for malformed packets or non-standard queries.
#[must_use]
pub fn query_hostname(packet: &[u8]) -> Option<String> {
    if packet.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qd_count = u16::from_be_bytes([packet[4], packet[5]]);
    if flags & 0x8000 != 0 || flags & 0x7800 != 0 || qd_count != 1 {
        return None;
    }
    let (qname, qname_end) = parse_qname(packet, 12)?;
    // Ensure QTYPE (2 bytes) and QCLASS (2 bytes) are present after the name.
    // Without this check a packet truncated right after QNAME would return a
    // hostname and trigger host-pool allocation on a malformed query.
    if qname_end + 4 > packet.len() {
        return None;
    }
    Some(qname.trim_end_matches('.').to_string())
}

/// Parse a DNS query and build a synthetic response.
///
/// `resolve_ip` is the IP address to use in A record responses. The
/// caller is responsible for choosing the right IP (per-host allocated
/// or loopback for localhost). For non-A queries, `resolve_ip` is ignored
/// and an empty NOERROR response is returned.
///
/// Returns `Some((hostname, response_bytes))` on success, `None` if the
/// packet is malformed or not a query we handle.
#[must_use]
pub fn handle_query(packet: &[u8], resolve_ip: Ipv4Address) -> Option<(String, Vec<u8>)> {
    if packet.len() < 12 {
        return None;
    }

    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qd_count = u16::from_be_bytes([packet[4], packet[5]]);

    // Must be a standard query (QR=0, OPCODE=0) with exactly one question.
    // Reject multi-question packets: we only handle one, and a malformed
    // response for extra questions could confuse the guest resolver.
    if flags & 0x8000 != 0 || flags & 0x7800 != 0 || qd_count != 1 {
        return None;
    }

    let (qname, qname_end) = parse_qname(packet, 12)?;
    if qname_end + 4 > packet.len() {
        return None;
    }

    let qtype = u16::from_be_bytes([packet[qname_end], packet[qname_end + 1]]);
    let qclass = u16::from_be_bytes([packet[qname_end + 2], packet[qname_end + 3]]);

    if qclass != 1 {
        return None; // Only IN class
    }

    let hostname = qname.trim_end_matches('.').to_string();
    let question_end = qname_end + 4;

    let response = match qtype {
        1 => {
            // localhost always resolves to loopback regardless of `resolve_ip`.
            // Programs expect 127.0.0.1 for localhost; routing it through the
            // proxy would break any service binding to the loopback interface.
            // Case-insensitive per RFC 4343.
            let ip = if hostname.eq_ignore_ascii_case("localhost") {
                Ipv4Address::LOCALHOST
            } else {
                resolve_ip
            };
            build_a_response(id, packet, question_end, ip)
        }
        _ => build_empty_response(id, packet, question_end),
    };

    Some((hostname, response))
}

/// Parse a DNS name from wire format into a dotted string.
fn parse_qname(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;

    loop {
        if pos >= packet.len() {
            return None;
        }
        let len = packet[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        // Reject compression pointers. Malicious guests could send crafted
        // packets with pointer loops (CVE-2020-25681 class). Safe to reject
        // since stub resolvers never use compression in queries.
        if len & 0xC0 == 0xC0 {
            return None;
        }
        // RFC 1035 s2.3.4: labels are 63 octets or less
        if len > 63 {
            return None;
        }
        if pos + 1 + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[pos + 1..pos + 1 + len]).ok()?;
        labels.push(label.to_string());
        pos += 1 + len;
    }

    if labels.is_empty() {
        return None;
    }

    // The guest picks the name, and it reaches log lines, the audit log and,
    // for SSH, your resolver, so a name that isn't a hostname gets no answer.
    // That also keeps it within 253 characters (RFC 1035 s2.3.4).
    let name = labels.join(".");
    if !crate::host::is_name(&name) {
        return None;
    }
    Some((name, pos))
}

/// DNS name compression pointer to the question name at byte offset 12.
/// RFC 1035 s4.1.4: top 2 bits = 0b11 (pointer), lower 14 = offset.
const NAME_PTR_QUESTION: u16 = 0xC000 | 0x0C;

fn build_a_response(id: u16, query: &[u8], question_end: usize, ip: Ipv4Address) -> Vec<u8> {
    let mut resp = Vec::with_capacity(question_end + 16);

    // Header
    resp.extend_from_slice(&id.to_be_bytes());
    resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    // Question (copy from query)
    resp.extend_from_slice(&query[12..question_end]);

    // Answer: pointer to name + A record
    resp.extend_from_slice(&NAME_PTR_QUESTION.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    resp.extend_from_slice(&60u32.to_be_bytes()); // TTL 60s
    resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
    resp.extend_from_slice(&ip.octets());

    resp
}

fn build_empty_response(id: u16, query: &[u8], question_end: usize) -> Vec<u8> {
    let mut resp = Vec::with_capacity(question_end);

    resp.extend_from_slice(&id.to_be_bytes());
    resp.extend_from_slice(&0x8180u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());

    resp.extend_from_slice(&query[12..question_end]);

    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_query(id: u16, hostname: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());

        for label in hostname.split('.') {
            pkt.push(u8::try_from(label.len()).expect("DNS labels are at most 63 bytes"));
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);

        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());

        pkt
    }

    #[test]
    fn a_record_resolves_to_gateway() {
        let gw = Ipv4Address::new(192, 168, 127, 1);
        let query = build_query(0x1234, "httpbin.org", 1);

        let (hostname, response) = handle_query(&query, gw).unwrap();
        assert_eq!(hostname, "httpbin.org");
        assert_eq!(response[0..2], 0x1234u16.to_be_bytes());
        assert_eq!(response[2] & 0x80, 0x80); // QR=1
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1); // ANCOUNT

        let ip_offset = response.len() - 4;
        assert_eq!(&response[ip_offset..], &[192, 168, 127, 1]);
    }

    #[test]
    fn aaaa_returns_empty() {
        let gw = Ipv4Address::new(192, 168, 127, 1);
        let query = build_query(0xABCD, "example.com", 28);

        let (hostname, response) = handle_query(&query, gw).unwrap();
        assert_eq!(hostname, "example.com");
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    }

    #[test]
    fn subdomain_resolution() {
        let gw = Ipv4Address::new(192, 168, 127, 1);
        let query = build_query(0x0001, "api.github.com", 1);

        let (hostname, response) = handle_query(&query, gw).unwrap();
        assert_eq!(hostname, "api.github.com");
        let ip_offset = response.len() - 4;
        assert_eq!(&response[ip_offset..], &[192, 168, 127, 1]);
    }

    #[test]
    fn rejects_response_packets() {
        let gw = Ipv4Address::new(192, 168, 127, 1);
        let mut query = build_query(0x1234, "example.com", 1);
        query[2] |= 0x80;
        assert!(handle_query(&query, gw).is_none());
    }

    #[test]
    fn rejects_truncated_packet() {
        let gw = Ipv4Address::new(192, 168, 127, 1);
        assert!(handle_query(&[0; 5], gw).is_none());
    }

    #[test]
    fn localhost_resolves_to_loopback() {
        // localhost is always overridden to 127.0.0.1 regardless of resolve_ip.
        let gw = Ipv4Address::new(192, 168, 127, 1);
        let query = build_query(0x0042, "localhost", 1);
        let (hostname, response) = handle_query(&query, gw).unwrap();
        assert_eq!(hostname, "localhost");
        let ip_offset = response.len() - 4;
        assert_eq!(&response[ip_offset..], &[127, 0, 0, 1]);
    }

    #[test]
    fn a_name_that_is_not_a_hostname_gets_no_answer() {
        for name in [
            "a]b.example.com",
            "esc\x1b[2J.example.com",
            "10.0.0.5",
            "a b.example",
        ] {
            let query = build_query(1, name, 1);
            assert_eq!(query_hostname(&query), None, "{name:?}");
            assert_eq!(
                handle_query(&query, Ipv4Address::new(192, 168, 127, 1)),
                None,
                "{name:?}"
            );
        }
    }

    #[test]
    fn query_hostname_extracts_name() {
        let query = build_query(0x1234, "api.github.com", 1);
        assert_eq!(query_hostname(&query).unwrap(), "api.github.com");
    }

    #[test]
    fn query_hostname_rejects_malformed() {
        assert!(query_hostname(&[0; 5]).is_none());
    }

    #[test]
    fn query_hostname_rejects_truncated_after_qname() {
        // Build a valid query then truncate it to remove QTYPE/QCLASS.
        let full = build_query(0x1234, "example.com", 1);
        // Trim the last 4 bytes (QTYPE + QCLASS).
        let truncated = &full[..full.len() - 4];
        assert!(query_hostname(truncated).is_none());
    }

    #[test]
    fn rejects_multi_question_packet() {
        let gw = Ipv4Address::new(192, 168, 127, 1);
        let mut pkt = build_query(0x1234, "example.com", 1);
        // Set QDCOUNT to 2
        pkt[4] = 0;
        pkt[5] = 2;
        assert!(handle_query(&pkt, gw).is_none());
    }

    #[test]
    fn rejects_oversized_label() {
        let gw = Ipv4Address::new(192, 168, 127, 1);
        // Build a query with a 64-byte label (exceeds 63 max)
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x1234u16.to_be_bytes());
        pkt.extend_from_slice(&0x0100u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&[0u8; 6]); // ANCOUNT, NSCOUNT, ARCOUNT
        // Label: length 64 + 64 bytes of 'a'
        pkt.push(64);
        pkt.extend_from_slice(&[b'a'; 64]);
        pkt.push(0); // root
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN

        assert!(handle_query(&pkt, gw).is_none());
    }

    #[test]
    fn rejects_name_exceeding_253_chars() {
        let gw = Ipv4Address::new(192, 168, 127, 1);
        // 4 labels of 63 chars each = 63*4 + 3 dots = 255 > 253
        let long_label = "a".repeat(63);
        let hostname = format!("{long_label}.{long_label}.{long_label}.{long_label}");
        assert!(hostname.len() > 253);
        let query = build_query(0x1234, &hostname, 1);
        assert!(handle_query(&query, gw).is_none());
    }

    #[test]
    fn rejects_compression_pointer() {
        let gw = Ipv4Address::new(192, 168, 127, 1);
        // Build a query with a compression pointer (0xC0 0x0C) instead
        // of a proper label. This would point back to offset 12 in a
        // real DNS packet -- could cause infinite loops in naive parsers.
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0xAAAAu16.to_be_bytes()); // ID
        pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // flags (standard query)
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        // Question: compression pointer instead of label
        pkt.extend_from_slice(&[0xC0, 0x0C]); // pointer to offset 12
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN

        assert!(handle_query(&pkt, gw).is_none());
    }
}
