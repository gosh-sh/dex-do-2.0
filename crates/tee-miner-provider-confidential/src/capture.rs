// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

use futures_util::StreamExt;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, TRANSFER_ENCODING};
use tee_miner_provider_api::{Head, PluginError, ProviderBody};
use zeroize::Zeroizing;

/// Read a capture response without allocating from an unchecked peer length.
/// Chutes discovery can carry private invocation nonces.
pub(crate) async fn collect_body(
    head: Head,
    mut body: ProviderBody,
    bound: usize,
) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let bad = || PluginError::Transport("invalid provider evidence framing".to_owned());
    if head.status != 200 {
        return Err(PluginError::Provider(head.status));
    }
    let headers = &head.headers;
    for (name, value) in [
        (CONTENT_ENCODING, "identity"),
        (TRANSFER_ENCODING, "chunked"),
    ] {
        let values = headers.get_all(name);
        let mut values = values.iter();
        if values
            .next()
            .is_some_and(|header| !header.as_bytes().eq_ignore_ascii_case(value.as_bytes()))
            || values.next().is_some()
        {
            return Err(bad());
        }
    }

    let lengths = headers.get_all(CONTENT_LENGTH);
    let mut lengths = lengths.iter();
    let declared = match lengths.next() {
        Some(header) => {
            if lengths.next().is_some() || headers.contains_key(TRANSFER_ENCODING) {
                return Err(bad());
            }
            let length = header
                .to_str()
                .ok()
                .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|value| value.parse::<usize>().ok())
                .filter(|length| *length <= bound)
                .ok_or_else(bad)?;
            Some(length)
        }
        None => None,
    };
    let limit = declared.unwrap_or(bound);
    let mut raw = Zeroizing::new(Vec::with_capacity(limit));
    while let Some(chunk) = body.next().await {
        let chunk = chunk?;
        if chunk.len() > limit.saturating_sub(raw.len()) {
            return Err(bad());
        }
        raw.extend_from_slice(&chunk);
    }
    if raw.is_empty() || declared.is_some_and(|length| length != raw.len()) {
        return Err(bad());
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::{HeaderMap, HeaderValue};
    use std::task::Poll;

    fn head(headers: HeaderMap) -> Head {
        Head {
            status: 200,
            headers,
            peer_certificate: Bytes::new(),
        }
    }

    #[tokio::test]
    async fn public_capture_checks_length_before_polling_and_rejects_truncation() {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("8"));
        let never = Box::pin(futures_util::stream::poll_fn(
            |_| -> Poll<Option<Result<Bytes, PluginError>>> {
                panic!("body must not be polled before checking Content-Length")
            },
        ));
        assert!(collect_body(head(headers.clone()), never, 7).await.is_err());
        let short = Box::pin(futures_util::stream::iter([Ok(Bytes::from_static(
            b"short",
        ))]));
        assert!(collect_body(head(headers.clone()), short, 8).await.is_err());
        let exact = Box::pin(futures_util::stream::iter([
            Ok(Bytes::from_static(b"abc")),
            Ok(Bytes::from_static(b"defgh")),
        ]));
        assert_eq!(
            collect_body(head(headers), exact, 8)
                .await
                .unwrap()
                .as_slice(),
            b"abcdefgh"
        );
    }
}
