//! The bytes of the seller program's calls (`TEE_Market.md` G12, W1).

use crate::{
    state::{amount, decode_hex, provider_digest, UNNAMED},
    SellerError, WalletCall,
};
use serde::Serialize;
use serde_json::{Map, Value};
use tee_market_api::Encode;
use tee_miner_provider_api::endpoint::canonical_endpoint;

/// W4: the wallet itself writes its key and its registration over these bytes.
const REGISTRATION: [u8; 113] = [0; 113];

/// Fixed tariff a user call leaves in the verifier contract.
pub use tee_market_api::CALL_FEE as VERIFIER_CALL_FEE;

/// Fixed SHELL a standard call adds to its carried value. V4 preparation
/// includes the verifier tariff and storage funding in one attachment.
pub fn tariff(id: u64) -> u128 {
    use tee_market_api::method as m;
    match id {
        m::MARKET_SELL
        | m::MARKET_WITHDRAW
        | m::MARKET_ORDER
        | m::MARKET_NEXT
        | m::MARKET_RECLAIM
        | m::BOOK_ELIGIBILITY_SYNC => tee_market_api::BOOK_FEE,
        m::VERIFIER_PREPARE_COLLATERAL => tee_market_api::VERIFIER_PREPARE_VALUE,
        m::VERIFIER_CHALLENGE | m::VERIFIER_VERIFY | m::TEE_DEPLOY_ANSWER => VERIFIER_CALL_FEE,
        _ => 0,
    }
}

/// The method id that the AVM SDK builder derives from a method's name.
pub fn method_id(name: &str) -> u64 {
    let hash = blake3::hash(name.as_bytes());
    u64::from_le_bytes(hash.as_bytes()[..8].try_into().expect("eight bytes"))
}
/// One ABI `bytes` value: its length and its bytes.
fn bytes(value: &[u8]) -> Vec<u8> {
    [&(value.len() as u32).to_le_bytes(), value].concat()
}
fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, SellerError> {
    value[key].as_str().ok_or_else(SellerError::malformed)
}
/// G12: the exact canonical endpoint of `sell` (T §4).
fn provider(value: &Value) -> Result<Vec<u8>, SellerError> {
    let url = text(value, "provider")?;
    if !canonical_endpoint(url) {
        return Err(SellerError::malformed());
    }
    Ok(bytes(url.as_bytes()))
}
/// G12: the 32 raw bytes of the endpoint's SHA-256, as `withdraw` names it;
/// P3: an endpoint of no `config` of this start is named by that reference.
fn provider_reference(value: &Value) -> Result<Vec<u8>, SellerError> {
    let url = text(value, "provider")?;
    if let Some(digest) = url.strip_prefix(UNNAMED) {
        return Ok(bytes(&decode_hex::<32>(digest)?));
    }
    if !canonical_endpoint(url) {
        return Err(SellerError::malformed());
    }
    Ok(bytes(&provider_digest(url)))
}
fn number(value: &Value) -> Result<u64, SellerError> {
    value.as_u64().ok_or_else(SellerError::malformed)
}
/// T §12.3: the preimage and the signature of a certificate.
fn certificate(body: &Value) -> Result<Vec<u8>, SellerError> {
    let cert = &body["cert"];
    Ok([
        &decode_hex::<123>(text(cert, "preimage")?)?[..],
        &decode_hex::<64>(text(cert, "sig")?)?,
    ]
    .concat())
}

/// G11: the id of the method that a wallet call of `method` names.
pub(crate) fn call_method_id(method: &str) -> u64 {
    // GOSH Sandbox §4: the Sandbox delivery uses the W4 `stream.invoice` selector.
    if method == "sandbox.invoice" {
        return method_id("stream.invoice");
    }
    let contract = match method {
        "challenge" | "verify" => "tee.",
        "handover" => "tee.stream.",
        "sell" | "withdraw" => "market.",
        "invoice" | "refusal" | "close" => "stream.",
        _ => "",
    };
    method_id(&format!("{contract}{method}"))
}

/// T §10.10: the JSON text of the miner's sign-offer request, with
/// `slot_backing` as its exact u128 integer lexeme.
pub fn offer_request(body: &Value) -> Result<Vec<u8>, SellerError> {
    #[derive(Serialize)]
    struct Request {
        #[serde(flatten)]
        fields: Map<String, Value>,
        slot_backing: u128,
    }
    let slot_backing = amount(body, "slot_backing")?;
    let mut fields = body.as_object().ok_or_else(SellerError::malformed)?.clone();
    fields.remove("slot_backing");
    serde_json::to_vec(&Request {
        fields,
        slot_backing,
    })
    .map_err(|_| SellerError::malformed())
}

impl WalletCall {
    /// G11: the id of the method that the call names.
    pub(crate) fn method_id(&self) -> u64 {
        call_method_id(&self.method)
    }
    /// G12: the fields of the call; the other calls hold a JSON object.
    fn fields(&self) -> Result<Vec<u8>, SellerError> {
        let body = &self.body;
        Ok(match self.method.as_str() {
            "sell" => {
                let offer = &body["offer"];
                let prices = offer["prices"].as_array().filter(|p| p.len() == 3);
                let mut out = [&[0; 32][..], &REGISTRATION].concat();
                for price in prices.ok_or_else(SellerError::malformed)? {
                    out.extend(number(price)?.to_le_bytes());
                }
                out.extend(provider(offer)?);
                let length = u32::try_from(number(&offer["context_length"])?);
                out.extend(length.map_err(|_| SellerError::malformed())?.to_le_bytes());
                // G10, G12: the signed v3 allocation, deadline and Boost pair.
                let slots = u32::try_from(number(&body["add_slots"])?);
                out.extend(slots.map_err(|_| SellerError::malformed())?.to_le_bytes());
                out.extend(amount(body, "slot_backing")?.to_le_bytes());
                for name in ["expires_at", "boost_previous_signed_at", "boost_through"] {
                    out.extend(number(&body[name])?.to_le_bytes());
                }
                out.extend(number(&body["signed_at"])?.to_le_bytes());
                out.extend(decode_hex::<64>(text(body, "offer_sig")?)?);
                if let Some(value) = body.get("protected") {
                    let opening = crate::evidence::protected_sell(value)?;
                    // X11.1: version 1, mask 1, then the original offer evidence opening.
                    out.extend([1, 1]);
                    opening.protected.encode(&mut out);
                    (opening.evidence.len() as u32).encode(&mut out);
                    out.extend_from_slice(&opening.evidence);
                }
                out
            }
            // B3: `withdraw{provider}`. G12: W2 `receive{}` and GOSH Sandbox §5 `sandbox.close{}`
            // hold the empty JSON object `{}` (default arm).
            "withdraw" => provider_reference(body)?,
            "invoice" => [
                &REGISTRATION[..],
                &number(&body["n"])?.to_le_bytes(),
                &certificate(body)?,
            ]
            .concat(),
            "refusal" => [&number(&body["n"])?.to_le_bytes()[..], &certificate(body)?].concat(),
            "close" => {
                let reason = u8::try_from(number(&body["reason"])?);
                vec![reason.map_err(|_| SellerError::malformed())?]
            }
            // GOSH Sandbox §5, Extensions X12, B §§3-5: the exact carrier or canonical body that
            // `crate::sandbox` or `crate::mining` encodes.
            _ if body.get("bytes").is_some() => {
                hex::decode(text(body, "bytes")?).map_err(|_| SellerError::malformed())?
            }
            _ => body.to_string().into_bytes(),
        })
    }
    /// The body of the wallet's `send` (W1) for this call; `fuel` is the FUEL reserve of the
    /// message that the wallet sends. The message carries the call's `value` and its method's
    /// fixed attachment, once.
    pub fn send_body(&self, fuel: u128) -> Result<Vec<u8>, SellerError> {
        let method_id = self.method_id();
        Ok(send_body(
            &self.to,
            method_id,
            self.value.saturating_add(tariff(method_id)),
            fuel,
            &self.fields()?,
        ))
    }
}

/// W1: the body of the wallet's `send` of `fields` to the method `method_id` of `to` with
/// `value` SHELL and the FUEL reserve `fuel` of the message that the wallet sends. The deposit of
/// a Boosts migration is NACKL, and the wallet itself sets the reserve of a level purchase.
pub fn send_body(to: &[u8; 64], method_id: u64, value: u128, fuel: u128, fields: &[u8]) -> Vec<u8> {
    use tee_market_api::{method, NACKL_CURRENCY_ID, SHELL_CURRENCY_ID};
    let (currency, fuel) = match method_id {
        method::BOOSTS_MIGRATION_FUND => (NACKL_CURRENCY_ID, fuel),
        method::BOOSTS_BUY => (SHELL_CURRENCY_ID, 0),
        _ => (SHELL_CURRENCY_ID, fuel),
    };
    let mut out = to.to_vec();
    out.extend(method_id.to_le_bytes());
    out.extend(u32::from(value > 0).to_le_bytes());
    if value > 0 {
        out.extend(currency.to_le_bytes());
        out.extend(value.to_le_bytes());
    }
    out.extend(fuel.to_le_bytes());
    out.extend(bytes(&bytes(fields)));
    bytes(&out)
}
