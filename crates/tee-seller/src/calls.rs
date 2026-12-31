//! The bytes of the seller program's calls (`TEE_Market.md` G12, W1).

use crate::{
    state::{amount, decode_hex, provider_digest, UNNAMED},
    SellerError, WalletCall,
};
use serde::Serialize;
use serde_json::{Map, Value};
use tee_market_api::{Decode, Encode, Rates};
use tee_miner_provider_api::endpoint::canonical_endpoint;

/// W4: the wallet itself writes its key and its registration over these bytes.
const REGISTRATION: [u8; 113] = [0; 113];

/// Fixed tariff a user call leaves in the verifier contract.
pub use tee_market_api::CALL_FEE as VERIFIER_CALL_FEE;

/// G6: the fixed SHELL a standard call adds to its carried value: the receiver's tariff and the
/// funding of the messages that the call makes it send. V4 preparation includes the verifier
/// tariff and storage funding in one attachment. What `tee.deploy_answer` needs depends on the
/// answer, and `stream.invoice` on its list, so their senders attach it.
pub fn tariff(id: u64) -> u128 {
    use tee_market_api::method as m;
    match id {
        m::VERIFIER_PREPARE_COLLATERAL => tee_market_api::VERIFIER_PREPARE_VALUE,
        m::VERIFIER_CHALLENGE => VERIFIER_CALL_FEE,
        m::VERIFIER_VERIFY => VERIFIER_CALL_FEE + tee_market_api::VERIFIER_REPLY_ROUTE,
        _ => tee_market_api::book_call_funding(id),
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
pub(crate) fn certificate(body: &Value) -> Result<tee_market_api::Certificate, SellerError> {
    let cert = &body["cert"];
    let mut original =
        hex::decode(text(cert, "preimage")?).map_err(|_| SellerError::malformed())?;
    original.extend(decode_hex::<64>(text(cert, "sig")?)?);
    Ok(tee_market_api::Certificate(original))
}

/// The `method` of a wallet call that deploys a contract, whose `bytes` are the deploy envelope.
pub(crate) const DEPLOY: &str = "deploy";

/// G11: the id of the method that a wallet call of `method` names.
pub(crate) fn call_method_id(method: &str) -> u64 {
    // AVM: a deployment has no method.
    if method == DEPLOY {
        return 0;
    }
    // GOSH Sandbox §4: the Sandbox delivery uses the W4 `stream.invoice` selector.
    if method == "sandbox.invoice" {
        return method_id("stream.invoice");
    }
    // S2, P15: an empty bill is an `invoice` without a row.
    if method == "bill" {
        return method_id("stream.invoice");
    }
    let contract = match method {
        "challenge" | "verify" => "tee.",
        "handover" => "tee.stream.",
        "sell" | "withdraw" => "market.",
        "invoice" | "close" => "stream.",
        _ => "",
    };
    method_id(&format!("{contract}{method}"))
}

/// M G12: the `rates` in `text`, the hex of their bytes.
pub(crate) fn rates(text: &str) -> Result<Rates, SellerError> {
    hex::decode(text)
        .ok()
        .and_then(|bytes| Rates::from_bytes(&bytes).ok())
        .ok_or_else(SellerError::malformed)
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
    // The core signs the rates, which have the hash of the text.
    fields.remove("text");
    serde_json::to_vec(&Request {
        fields,
        slot_backing,
    })
    .map_err(|_| SellerError::malformed())
}

/// P12, T 10.8. Submit only the originals, in completion order. Independently
/// derive the exact signed fields and verify the core reply before W1.
pub async fn sign_invoice(
    miner: &reqwest::Client,
    stream: [u8; 64],
    model: [u8; 32],
    public: [u8; 32],
    originals: &[(u64, tee_market_api::Certificate)],
) -> Result<WalletCall, SellerError> {
    use tee_market_api::{invoice_digest, Address, InvoiceList, InvoiceRow};
    if !(1..=InvoiceList::MAX_ROWS).contains(&originals.len()) {
        return Err(SellerError::malformed());
    }
    let mut request = stream.to_vec();
    request.extend(model);
    request.extend((originals.len() as u16).to_le_bytes());
    let mut list = InvoiceList {
        rows: Vec::with_capacity(originals.len()),
    };
    for (n, original) in originals {
        let cert = original.fields().ok_or_else(SellerError::malformed)?;
        list.rows.push(InvoiceRow::from_tmu5(*n, &cert));
        request.extend(n.to_le_bytes());
        request.extend_from_slice(&original.0);
    }
    if !list.valid_numbers() {
        return Err(SellerError::malformed());
    }
    let digest = invoice_digest(&Address(stream), &model, &list);
    let signature = invoice_signature(miner, request, &digest, &public).await?;
    Ok(WalletCall {
        to: stream,
        method: "invoice".into(),
        body: serde_json::json!({"list":hex::encode(list.to_bytes()),"sig":hex::encode(signature)}),
        value: 0,
    })
}

/// P15: the empty bill of a deal whose seller still works; the `last` one ends the deal (S5).
pub async fn sign_bill(
    miner: &reqwest::Client,
    stream: [u8; 64],
    model: [u8; 32],
    public: [u8; 32],
    last: bool,
) -> Result<WalletCall, SellerError> {
    use tee_market_api::{stream_invoice_digest, Address, InvoiceList};
    let mut request = [&stream[..], &model, &0u16.to_le_bytes()].concat();
    request.extend(last.then_some(1));
    let list = InvoiceList { rows: Vec::new() };
    let digest = stream_invoice_digest(&Address(stream), &model, &list, last);
    let signature = invoice_signature(miner, request, &digest, &public).await?;
    Ok(WalletCall {
        to: stream,
        method: "bill".into(),
        body: serde_json::json!({"last":last,"sig":hex::encode(signature)}),
        value: 0,
    })
}

/// T §10.8: the miner's signature of `digest`, which the seller derived itself.
async fn invoice_signature(
    miner: &reqwest::Client,
    request: Vec<u8>,
    digest: &[u8; 32],
    public: &[u8; 32],
) -> Result<Vec<u8>, SellerError> {
    use ed25519_dalek::{Signature, VerifyingKey};
    let mut response = miner
        .post("http://miner/v1/invoice")
        .body(request)
        .send()
        .await
        .map_err(|_| SellerError::not_ready())?;
    if response.status() != http::StatusCode::OK {
        return Err(SellerError::not_ready());
    }
    let mut signature = Vec::with_capacity(64);
    while let Some(bytes) = response
        .chunk()
        .await
        .map_err(|_| SellerError::not_ready())?
    {
        if bytes.len() > 64 - signature.len() {
            return Err(SellerError::malformed());
        }
        signature.extend_from_slice(&bytes);
    }
    VerifyingKey::from_bytes(public)
        .map_err(|_| SellerError::malformed())?
        .verify_strict(
            digest,
            &Signature::from_slice(&signature).map_err(|_| SellerError::malformed())?,
        )
        .map_err(|_| SellerError::malformed())?;
    Ok(signature)
}

/// Recreate G12 only from stored originals, including when restoring one
/// W1 attempt. The caller must verify the core signature before submission.
pub fn invoice_attempt(
    originals: &[WalletCall],
    signature: [u8; 64],
) -> Result<WalletCall, SellerError> {
    use tee_market_api::{InvoiceList, InvoiceRow};
    let first = originals.first().ok_or_else(SellerError::malformed)?;
    if originals.len() > InvoiceList::MAX_ROWS {
        return Err(SellerError::malformed());
    }
    let mut list = InvoiceList {
        rows: Vec::with_capacity(originals.len()),
    };
    for call in originals {
        let cert = certificate(&call.body)?;
        let t = cert.fields().ok_or_else(SellerError::malformed)?;
        let n = number(&call.body["n"])?;
        if call.to != first.to || call.method != first.method || !matches!(t.status, 1 | 3..=6) {
            return Err(SellerError::malformed());
        }
        list.rows.push(InvoiceRow::from_tmu5(n, &t));
    }
    if !list.valid_numbers() {
        return Err(SellerError::malformed());
    }
    Ok(WalletCall {
        to: first.to,
        method: "invoice".into(),
        value: 0,
        body: serde_json::json!({"list":hex::encode(list.to_bytes()),"sig":hex::encode(signature)}),
    })
}

impl WalletCall {
    pub(crate) fn numbers(&self) -> Vec<u64> {
        use tee_market_api::InvoiceList;
        if self.method != "invoice" {
            return Vec::new();
        }
        self.body["list"]
            .as_str()
            .and_then(|s| hex::decode(s).ok())
            .and_then(|bytes| InvoiceList::from_bytes(&bytes).ok())
            .map(|list| list.rows.into_iter().map(|row| row.n).collect())
            .unwrap_or_default()
    }
}
impl WalletCall {
    /// G11: the id of the method that the call names.
    pub fn method_id(&self) -> u64 {
        call_method_id(&self.method)
    }
    /// G12: the fields of the call; the other calls hold a JSON object.
    pub(crate) fn fields(&self) -> Result<Vec<u8>, SellerError> {
        let body = &self.body;
        Ok(match self.method.as_str() {
            "sell" => {
                let offer = &body["offer"];
                let mut out = [&[0; 32][..], &REGISTRATION].concat();
                rates(text(offer, "rates")?)?.encode(&mut out);
                out.extend(provider(offer)?);
                // G12: the text of the offer, whose hash is in the rates.
                let words = hex::decode(text(offer, "text")?);
                words
                    .map_err(|_| SellerError::malformed())?
                    .encode(&mut out);
                // G10, G12: the signed allocation, deadline and Boost pair.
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
            "invoice" => {
                let list =
                    hex::decode(text(body, "list")?).map_err(|_| SellerError::malformed())?;
                tee_market_api::InvoiceList::from_bytes(&list)
                    .map_err(|_| SellerError::malformed())?;
                [
                    &REGISTRATION[..],
                    &list,
                    &decode_hex::<64>(text(body, "sig")?)?,
                ]
                .concat()
            }
            "bill" => {
                let mut out = [&REGISTRATION[..], &0u16.to_le_bytes()].concat();
                out.extend(decode_hex::<64>(text(body, "sig")?)?);
                out.extend((body["last"] == true).then_some(1u8));
                out
            }
            "refusal" => return Err(SellerError::malformed()),
            "close" => Vec::new(),
            // GOSH Sandbox §5, Extensions X12, B §§3-5: the exact carrier or canonical body that
            // `crate::sandbox` or `crate::mining` encodes.
            _ if body.get("bytes").is_some() => {
                hex::decode(text(body, "bytes")?).map_err(|_| SellerError::malformed())?
            }
            _ => {
                let mut ordered = body.clone();
                ordered.sort_all_objects();
                ordered.to_string().into_bytes()
            }
        })
    }
    /// The signed attachment, including the fixed tariff collected by the receiver.
    pub(crate) fn attached(&self) -> u128 {
        self.value.saturating_add(tariff(self.method_id()))
    }

    /// G6, G8: one funded W1 invoice, including its report value once.
    pub(crate) fn invoice_budget(&self) -> Result<u128, SellerError> {
        use tee_market_api::{wallet_send_fuel, ACCOUNT_MINIMUM, CALLBACK_FEE, DELIVERY_FEE};
        let (args, fuel) = self.funded_send()?;
        let value = self.attached();
        Ok(value
            + fuel
            + wallet_send_fuel(&args[4..])
            + 2 * DELIVERY_FEE
            + CALLBACK_FEE
            + ACCOUNT_MINIMUM)
    }

    /// G6: size the receiver reserve from exactly the fields being signed.
    pub(crate) fn funded_send(&self) -> Result<(Vec<u8>, u128), SellerError> {
        let fields = self.fields()?;
        let fuel = tee_market_api::message_fuel(self.method_id(), &fields);
        Ok((self.encode_send(&fields, fuel), fuel))
    }

    fn encode_send(&self, fields: &[u8], fuel: u128) -> Vec<u8> {
        send_body(&self.to, self.method_id(), self.attached(), fuel, fields)
    }

    /// W1: count the actual attachment once, and use the exact signed argument length.
    pub fn wallet_cost(&self) -> Result<u128, SellerError> {
        self.cost_with_fuel(self.receiver_fuel()?)
    }

    pub(crate) fn receiver_fuel(&self) -> Result<u128, SellerError> {
        Ok(tee_market_api::message_fuel(
            self.method_id(),
            &self.fields()?,
        ))
    }

    pub fn cost_with_fuel(&self, fuel: u128) -> Result<u128, SellerError> {
        let body = self.send_body(fuel)?;
        let value = if self.method_id() == tee_market_api::method::BOOSTS_MIGRATION_FUND {
            0
        } else {
            self.attached()
        };
        Ok(tee_market_api::wallet_call_cost(value, fuel, &body[4..]))
    }

    /// The body of the wallet's `send` (W1) for this call; `fuel` is the FUEL reserve of the
    /// message that the wallet sends. The message carries the call's `value` and its method's
    /// fixed attachment, once.
    pub fn send_body(&self, fuel: u128) -> Result<Vec<u8>, SellerError> {
        Ok(self.encode_send(&self.fields()?, fuel))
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
    // A deployment's body is its envelope, without the length of an ABI `bytes` value.
    out.extend(match method_id {
        0 => bytes(fields),
        _ => bytes(&bytes(fields)),
    });
    bytes(&out)
}

#[cfg(test)]
#[test]
fn w1_a_long_signed_call_pays_for_all_arguments_once() {
    let call = WalletCall {
        to: [7; 64],
        method: "tee.prepare_collateral".into(),
        body: serde_json::json!({"bytes":hex::encode([1;12_000])}),
        value: 100 * tee_market_api::FEE_UNIT,
    };
    let fuel = call.receiver_fuel().unwrap();
    let body = call.send_body(fuel).unwrap();
    let outer = tee_market_api::wallet_send_fuel(&body[4..]);
    assert!(outer > 2 * tee_market_api::FEE_UNIT);
    assert_eq!(
        call.wallet_cost().unwrap(),
        call.value
            + tariff(call.method_id())
            + fuel
            + outer
            + 2 * tee_market_api::DELIVERY_FEE
            + tee_market_api::CALLBACK_FEE
    );
}

#[cfg(test)]
mod ordered_json_tests {
    use super::*;

    #[test]
    fn structured_message_fields_are_sorted_recursively() {
        let body = serde_json::json!({"z":9,"a":{"z":2,"a":1}});
        let original = body.to_string();
        let call = WalletCall {
            to: [0; 64],
            method: "verify".into(),
            body,
            value: 0,
        };
        assert_eq!(call.fields().unwrap(), br#"{"a":{"a":1,"z":2},"z":9}"#);
        assert_eq!(call.body.to_string(), original);
    }
}
