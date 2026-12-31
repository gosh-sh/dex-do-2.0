//! Technical section 4: the canonical inference endpoint and the exact API
//! model ID, checked by the one parser that the core, the seller program and
//! the owner client share.

/// Technical section 4: `https://` + lower-case public DNS host + optional
/// non-default port + optional fixed base path without a trailing slash;
/// 1..255 ASCII bytes in total. Any other spelling is refused, never
/// normalized.
pub fn canonical_endpoint(url: &str) -> bool {
    if url.is_empty() || url.len() > 255 || !url.is_ascii() {
        return false;
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host = match authority.split_once(':') {
        Some((host, port)) => {
            if port.is_empty()
                || port.starts_with('0')
                || !port.bytes().all(|b| b.is_ascii_digit())
                || !port.parse::<u16>().is_ok_and(|port| port != 443)
            {
                return false;
            }
            host
        }
        None => authority,
    };
    dns_host(host) && base_path(path)
}

/// Market P2: `<host>` and `<port>` of `<host>:<port>`, the port decimal and 1024 to 65535.
pub fn host_port(address: &str) -> Option<(&str, u16)> {
    let (host, text) = address.rsplit_once(':')?;
    let port: u16 = text.parse().ok().filter(|port| *port >= 1024)?;
    (port.to_string() == text).then_some((host, port))
}

/// Technical section 4: the canonical form of the owner's spelling of an
/// endpoint, for the owner client before it signs: the scheme and the host in
/// lower case, without the default port and without a trailing slash. `None`
/// when that is not canonical.
pub fn normalized_endpoint(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (scheme, authority) = (scheme.to_ascii_lowercase(), authority.to_ascii_lowercase());
    let host = authority.strip_suffix(":443").unwrap_or(&authority);
    let path = path.strip_suffix('/').unwrap_or(path);
    Some(format!("{scheme}://{host}{path}")).filter(|url| canonical_endpoint(url))
}

/// Technical section 4, M P8: the DNS host of a canonical endpoint. The granted endpoints of one
/// host share one provider quota pool, whatever their ports, paths and keys. Any other profile
/// name is its own host.
pub fn endpoint_host(url: &str) -> &str {
    let rest = url.strip_prefix("https://").unwrap_or(url);
    rest.split(['/', ':']).next().unwrap_or(rest)
}

/// A lower-case DNS name of at least two labels, each 1..63 bytes of
/// `[a-z0-9-]` that start and end alphanumeric, at most 253 bytes, whose last
/// label is not numeric, so no IP literal, wildcard or trailing dot passes.
fn dns_host(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    host.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|label| {
            let bytes = label.as_bytes();
            (1..=63).contains(&bytes.len())
                && bytes[0].is_ascii_alphanumeric()
                && bytes[bytes.len() - 1].is_ascii_alphanumeric()
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        })
        && !labels[labels.len() - 1].bytes().all(|b| b.is_ascii_digit())
}

/// Empty, or `/segment` repeated without a trailing slash; a segment is
/// nonempty unreserved ASCII `[A-Za-z0-9._~-]` and never `.` or `..`.
fn base_path(path: &str) -> bool {
    path.is_empty()
        || path.starts_with('/')
            && path[1..].split('/').all(|segment| {
                !segment.is_empty()
                    && segment != "."
                    && segment != ".."
                    && segment
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
            })
}

/// Market K1: the name under which the market sells a provider's model: its first 128 bytes, without
/// a part of a character. A request to the provider carries the whole ID.
pub fn market_model(id: &str) -> &str {
    &id[..id.floor_char_boundary(128)]
}

/// Technical section 4: a market model name is 1..128 visible ASCII bytes,
/// without whitespace or controls.
pub fn model_id(id: &str) -> bool {
    (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// K1: the whole name up to 128 bytes, then the first 128 bytes without half a character.
    #[test]
    fn k1_a_longer_model_name_is_cut_to_the_field_of_the_book() {
        let exact = "m".repeat(128);
        for (id, name) in [
            ("m", "m"),
            (&exact, &exact),
            (&format!("{exact}-2026"), &exact),
            (&format!("{}\u{e9}", &exact[1..]), &exact[1..]),
        ] {
            assert_eq!(market_model(id), name);
        }
    }

    /// T §4: the canonical endpoints that the specification names, and the
    /// edges of every rule.
    #[test]
    fn t4_canonical_endpoints_are_accepted() {
        let long_label = "a".repeat(63);
        let long_path = format!("https://a.example/{}", "p".repeat(255 - 18));
        for url in [
            "https://api.openai.com/v1",
            "https://api.x.ai/v1",
            "https://openrouter.ai/api/v1",
            "https://api.groq.com/openai/v1",
            "https://api.example.com",
            "https://api.example.com:8443/v1",
            "https://api.example.com:1",
            "https://api.example.com:65535",
            "https://1api.example-host.com/V1/a.b_c~d-e",
            &format!("https://{long_label}.example"),
            &long_path,
        ] {
            assert!(canonical_endpoint(url), "{url}");
        }
        assert_eq!(long_path.len(), 255);
    }

    /// T §4, M P8: the host of an endpoint is its DNS name without port and path, never only a
    /// part of that name.
    #[test]
    fn t4_the_host_of_an_endpoint_leaves_out_its_port_and_path() {
        for (url, host) in [
            ("https://api.example.com", "api.example.com"),
            ("https://api.example.com/v1", "api.example.com"),
            ("https://api.example.com:8443/v1/a:b", "api.example.com"),
            ("https://eu.api.example.com/v1", "eu.api.example.com"),
            ("https://example.com.evil.test/v1", "example.com.evil.test"),
            ("fixture", "fixture"),
        ] {
            assert_eq!(endpoint_host(url), host);
        }
    }

    /// T §4: every noncanonical or ambiguous spelling is refused, not
    /// normalized.
    #[test]
    fn t4_noncanonical_endpoints_are_refused() {
        let too_long = format!("https://a.example/{}", "p".repeat(256 - 18));
        let long_label = "a".repeat(64);
        for url in [
            "",
            "http://api.example.com/v1",
            "HTTPS://api.example.com/v1",
            "https://API.example.com/v1",
            "https://api.example.com/v1/",
            "https://api.example.com/",
            "https://api.example.com.",
            "https://api.example.com./v1",
            "https://localhost/v1",
            "https://127.0.0.1/v1",
            "https://[::1]/v1",
            "https://10.0.0.1",
            "https://*.example.com/v1",
            "https://user@api.example.com/v1",
            "https://user:pw@api.example.com/v1",
            "https://api.example.com/v1?x=1",
            "https://api.example.com/v1#f",
            "https://api.example.com:443/v1",
            "https://api.example.com:0/v1",
            "https://api.example.com:08443/v1",
            "https://api.example.com:65536/v1",
            "https://api.example.com:/v1",
            "https://api.example.com:+1/v1",
            "https://-api.example.com/v1",
            "https://api-.example.com/v1",
            "https://api..example.com/v1",
            "https://xn--bcher-kva.example/v1/../v2",
            "https://api.example.com/./v1",
            "https://api.example.com//v1",
            "https://api.example.com/v%31",
            "https://api.example.com/v1\\x",
            "https://api.example.com/v 1",
            "https://api.example.com/v1\n",
            "https://api.ex\u{e4}mple.com/v1",
            "https://api_x.example.com/v1",
            &format!("https://{long_label}.example"),
            &too_long,
        ] {
            assert!(!canonical_endpoint(url), "{url:?}");
        }
        assert_eq!(too_long.len(), 256);
        assert!(canonical_endpoint("https://xn--bcher-kva.example/v1"));
    }

    /// T §4: the owner client's normalization changes only the case of the
    /// scheme and host, the default port and a trailing slash; the path keeps
    /// its case, and every other deviation stays refused.
    #[test]
    fn t4_the_owner_spelling_is_normalized_or_refused() {
        for (url, canonical) in [
            ("https://api.example.com/v1", "https://api.example.com/v1"),
            ("HTTPS://API.Example.com/V1/", "https://api.example.com/V1"),
            (
                "https://api.example.com:443/v1",
                "https://api.example.com/v1",
            ),
            ("https://api.example.com:443/", "https://api.example.com"),
            (
                "https://api.example.com:8443/",
                "https://api.example.com:8443",
            ),
        ] {
            assert_eq!(normalized_endpoint(url).as_deref(), Some(canonical));
        }
        for url in [
            "",
            "api.example.com/v1",
            "http://api.example.com/v1",
            "https://127.0.0.1/v1",
            "https://user@api.example.com/v1",
            "https://api.example.com./v1",
            "https://api.example.com/v1//",
            "https://api.example.com/v1/../v2",
            "https://api.example.com/v1?x=1",
            "https://api.example.com:0443/v1",
            "https://api.ex\u{e4}mple.com/v1",
            " https://api.example.com/v1",
        ] {
            assert_eq!(normalized_endpoint(url), None, "{url:?}");
        }
    }

    /// T §4: an exact API model ID is 1..128 visible ASCII bytes.
    #[test]
    fn t4_model_ids_are_visible_ascii_of_at_most_128_bytes() {
        for id in ["m", "openai/gpt-oss-120b", "a:b@c", &"m".repeat(128)] {
            assert!(model_id(id), "{id}");
        }
        for id in [
            "",
            " m",
            "m n",
            "m\t",
            "m\u{7f}",
            "m\u{e9}",
            &"m".repeat(129),
        ] {
            assert!(!model_id(id), "{id:?}");
        }
    }

    /// T §4: a DNS name of at most 253 bytes. `https://` leaves it 247 of the endpoint's 255
    /// bytes, so the endpoint's own bound refuses a longer name first.
    #[test]
    fn t4_the_whole_host_name_is_bounded() {
        let label = "a".repeat(63);
        let host = |len: usize| format!("{label}.{label}.{label}.{}", "a".repeat(len - 192));
        assert_eq!(host(253).len(), 253);
        assert!(dns_host(&host(253)));
        assert!(!dns_host(&host(254)));
        assert!(canonical_endpoint(&format!("https://{}", host(247))));
        assert!(!canonical_endpoint(&format!("https://{}", host(248))));
    }

    /// T §4: of all ASCII characters a path takes only the unreserved ones and `/` between its
    /// segments.
    #[test]
    fn t4_a_path_takes_no_ascii_character_outside_the_unreserved_set() {
        for byte in 0..=127u8 {
            let character = char::from(byte);
            let taken = character.is_ascii_alphanumeric() || "-._~/".contains(character);
            let url = format!("https://api.example.com/v{character}1");
            assert_eq!(canonical_endpoint(&url), taken, "{url:?}");
        }
    }
}
