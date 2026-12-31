//! T 10.8. The only signing input is an ordered sequence of originals, or none for an empty bill.
use super::{no_query, ApiError, ToolState};
use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::{Request, StatusCode},
};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use tee_market_api::{
    context_preimage, invoice_digest, stream_invoice_digest, Address, Certificate, InvoiceList,
    InvoiceRow, Tmu5, CERT_SIGNATURE_LEN,
};

const HEADER: usize = 64 + 32 + 2;

pub(super) async fn sign(
    State(state): State<ToolState>,
    request: Request<Body>,
) -> Result<Vec<u8>, ApiError> {
    if state.tool != "seller" {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "forbidden"));
    }
    no_query(&request)?;
    // Reserve a shared core request buffer before polling even a chunked body.
    let _slot = state
        .miner
        .slots
        .try_acquire()
        .map_err(|_| ApiError::not_ready())?;
    let body = to_bytes(request.into_body(), crate::inference::CORE_REQUEST)
        .await
        .map_err(|_| ApiError::malformed())?;
    let key = VerifyingKey::from_bytes(&state.miner.keys.sign_public)
        .map_err(|_| ApiError::internal())?;
    let digest = checked_digest(&key, &body).ok_or_else(ApiError::malformed)?;
    Ok(state.miner.keys.sign_raw(&digest).to_vec())
}

fn checked_digest(key: &VerifyingKey, body: &[u8]) -> Option<[u8; 32]> {
    let header = body.get(..HEADER)?;
    let stream = Address(header[..64].try_into().ok()?);
    let model = header[64..96].try_into().ok()?;
    let count = usize::from(u16::from_le_bytes(header[96..].try_into().ok()?));
    if count > InvoiceList::MAX_ROWS {
        return None;
    }
    let mut list = InvoiceList {
        rows: Vec::with_capacity(count),
    };
    let mut left = &body[HEADER..];
    // M S2: an empty bill; the byte 1 makes it the last one of the deal.
    if count == 0 {
        let last = !left.is_empty();
        return (left.is_empty() || left == [1])
            .then(|| stream_invoice_digest(&stream, &model, &list, last));
    }
    for _ in 0..count {
        let (n, rest) = left.split_first_chunk()?;
        let n = u64::from_le_bytes(*n);
        // The usage says how many lines it has.
        let head = rest.get(..Tmu5::MIN_PREIMAGE_LEN)?;
        let lines = u16::from_be_bytes(*head.last_chunk()?);
        let length = Tmu5::MIN_PREIMAGE_LEN + 6 * usize::from(lines) + CERT_SIGNATURE_LEN;
        let (original, rest) = rest.split_at_checked(length)?;
        left = rest;
        let original = Certificate(original.to_vec());
        let cert = original.fields()?;
        let row = InvoiceRow::from_tmu5(n, &cert);
        if cert.miner_pubkey != key.to_bytes()
            || cert.model_hash != model
            || cert.context != <[u8; 32]>::from(Sha256::digest(context_preimage(&stream, n)))
            || !row.valid_usage()
            || list
                .rows
                .first()
                .is_some_and(|first| matches!(first.status, 1 | 6) != matches!(row.status, 1 | 6))
        {
            return None;
        }
        key.verify_strict(
            &Sha256::digest(original.preimage()),
            &Signature::from_bytes(&original.signature()),
        )
        .ok()?;
        list.rows.push(row);
    }
    (left.is_empty() && list.valid_numbers()).then(|| invoice_digest(&stream, &model, &list))
}
