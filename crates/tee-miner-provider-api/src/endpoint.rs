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

/// Technical section 4: an exact API model ID is 1..128 visible ASCII bytes,
/// without whitespace or controls.
pub fn model_id(id: &str) -> bool {
    (1..=128).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
