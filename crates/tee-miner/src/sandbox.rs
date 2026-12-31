//! `POST /v1/sandbox/sign` of the measured parent (GOSH Sandbox §4 "SBC3 certificate",
//! GOSH Sandbox Interfaces §4.1, canon change C4.1).
//!
//! The core signs only typed records it rebuilds itself: the canonical Assignment
//! (after strictly verifying the co-signature over its digest), the SBC3 kind 1
//! certificate over H(Delivery), H(RekeyStart) of Interfaces §4.4 and H(RekeyAuthorization) of
//! Extensions X12. The network comes from the installed owner binding,
//! the seller wallet from the installed seller Wallet ID and the approved
//! NetworkRelease release input (Interfaces §3) by K1. No caller-selected digest, no
//! chain or daughter I/O.

use crate::{decode_hex, no_query, now, read_json_bytes, ApiError, Identity, Miner, ToolState};
use axum::{
    body::{to_bytes, Body},
    extract::State,
    http::Request,
    http::StatusCode,
    Json,
};
use sandbox_records::{
    canon::Reader, crypto, sbc3, Assignment, AttestationOpening, Boot, BootKey, Decision, Delivery,
    DeliveryEvidence, LeaseDelivered, NetworkRelease, OrderInitV2, Placement, Record,
    RekeyAuthorization, RekeyStart, Session,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tee_miner_provider_api::select_public_ip;

impl Miner {
    /// Installs the approved NetworkRelease release input once (Interfaces §3).
    pub fn set_network_release(&self, release: NetworkRelease) {
        let _ = self.network_release.set(release);
    }
}

/// Security Protocol S4 ASSIGNMENT data: the verified order and Boot, the Assignment fields that
/// neither they nor installed state give, and its strict co-signature.
struct CoSigned {
    decision: Decision,
    order_init: OrderInitV2,
    lease_nonce: [u8; 32],
    boot: Boot,
    challenge: [u8; 32],
    parent_addresses: Vec<String>,
    salt: [u8; 32],
    pubkey: [u8; 32],
    signature: [u8; 64],
}

/// Security Protocol S4 REKEY_AUTHORIZE data.
struct RekeyAuthorize {
    authorization: RekeyAuthorization,
    boot: AttestationOpening<Boot>,
    /// The original committed W4 carrier registration[113] || subject[8] || SBC3[187].
    certificate: [u8; sbc3::CARRIER_LEN],
    delivery: Delivery,
    session: AttestationOpening<Session>,
}

/// Security Protocol S4 REKEY_START data.
struct RekeyStarted {
    /// The original committed W4 carrier registration[113] || subject[8] || SBC3[187].
    certificate: [u8; sbc3::CARRIER_LEN],
    delivery: Delivery,
    start: RekeyStart,
}

enum Data {
    Assignment(Box<CoSigned>),
    Start(Box<RekeyStarted>),
    Delivered(Box<LeaseDelivered>),
    Rekey(Box<RekeyAuthorize>),
}

fn malformed<T>(_: T) -> ApiError {
    ApiError::malformed()
}

/// Decodes exactly `{data,destination,kind,subject}` in canonical form (Interfaces §1,
/// §4.1); `subject` is "0".
fn decode(bytes: &[u8]) -> Result<([u8; 64], Data), ApiError> {
    // `data` precedes `kind` in canonical order; the first member of `data` selects its
    // type, and `kind` must then name exactly that type.
    let kind;
    let mut reader = Reader::new(bytes).map_err(malformed)?;
    let mut object = reader.obj().map_err(malformed)?;
    let data = {
        let mut data = object
            .key("data")
            .map_err(malformed)?
            .obj()
            .map_err(malformed)?;
        let value = if data.has("authorization") {
            // Security Protocol S4: {authorization,boot,certificate,delivery,session}.
            kind = "REKEY_AUTHORIZE";
            let authorization = data.key("authorization").map_err(malformed)?;
            let authorization = RekeyAuthorization::decode(authorization).map_err(malformed)?;
            let boot = data.key("boot").map_err(malformed)?;
            let boot = AttestationOpening::<Boot>::decode(boot).map_err(malformed)?;
            let certificate = data.key("certificate").and_then(|r| r.hex());
            let certificate = certificate.map_err(malformed)?;
            let delivery = Delivery::decode(data.key("delivery").map_err(malformed)?);
            let delivery = delivery.map_err(malformed)?;
            let session = data.key("session").map_err(malformed)?;
            let session = AttestationOpening::<Session>::decode(session).map_err(malformed)?;
            Data::Rekey(Box::new(RekeyAuthorize {
                authorization,
                boot,
                certificate,
                delivery,
                session,
            }))
        } else if data.has("certificate") {
            // Security Protocol S4: {certificate,delivery,start}.
            kind = "REKEY_START";
            let certificate = data.key("certificate").and_then(|r| r.hex());
            let certificate = certificate.map_err(malformed)?;
            let delivery = Delivery::decode(data.key("delivery").map_err(malformed)?);
            let delivery = delivery.map_err(malformed)?;
            let start = RekeyStart::decode(data.key("start").map_err(malformed)?);
            Data::Start(Box::new(RekeyStarted {
                certificate,
                delivery,
                start: start.map_err(malformed)?,
            }))
        } else if data.has("assignment_pubkey") {
            // Security Protocol S4: {decision,order_init,lease_nonce,boot,challenge,
            // assignment_pubkey,assignment_signature,parent_addresses,salt}.
            kind = "ASSIGNMENT";
            let pubkey = data.key("assignment_pubkey").and_then(|r| r.hex());
            let signature = data.key("assignment_signature").and_then(|r| r.hex());
            let boot = data.key("boot").and_then(Boot::decode);
            let challenge = data.key("challenge").and_then(|r| r.hex());
            let decision = data.key("decision").and_then(Decision::decode);
            let lease_nonce = data.key("lease_nonce").and_then(|r| r.hex());
            let order_init = data.key("order_init").and_then(OrderInitV2::decode);
            let parent_addresses = data
                .key("parent_addresses")
                .and_then(|r| r.array(Reader::string));
            let salt = data.key("salt").and_then(|r| r.hex());
            let pubkey = pubkey.map_err(malformed)?;
            let parent_addresses = parent_addresses.map_err(malformed)?;
            // Interfaces §2: each address is public (T §8.1).
            let public = |ip: &String| select_public_ip(ip.parse().ok()).is_some();
            if !crypto::ed_key_valid(&pubkey)
                || !sandbox_records::parent_addresses_valid(&parent_addresses)
                || !parent_addresses.iter().all(public)
            {
                return Err(ApiError::malformed());
            }
            Data::Assignment(Box::new(CoSigned {
                decision: decision.map_err(malformed)?,
                order_init: order_init.map_err(malformed)?,
                lease_nonce: lease_nonce.map_err(malformed)?,
                boot: boot.map_err(malformed)?,
                challenge: challenge.map_err(malformed)?,
                parent_addresses,
                salt: salt.map_err(malformed)?,
                pubkey,
                signature: signature.map_err(malformed)?,
            }))
        } else if data.has("decision") {
            // Security Protocol S4: {decision,order_init,lease_nonce,delivery,evidence}.
            kind = "LEASE_DELIVERED";
            let decision = Decision::decode(data.key("decision").map_err(malformed)?);
            let decision = decision.map_err(malformed)?;
            let delivery = Delivery::decode(data.key("delivery").map_err(malformed)?);
            let delivery = delivery.map_err(malformed)?;
            let evidence = DeliveryEvidence::decode(data.key("evidence").map_err(malformed)?);
            let evidence = evidence.map_err(malformed)?;
            let lease_nonce = data.key("lease_nonce").and_then(|r| r.hex());
            let lease_nonce = lease_nonce.map_err(malformed)?;
            let order_init = OrderInitV2::decode(data.key("order_init").map_err(malformed)?);
            Data::Delivered(Box::new(LeaseDelivered {
                decision,
                order_init: order_init.map_err(malformed)?,
                lease_nonce,
                delivery,
                evidence,
            }))
        } else {
            return Err(ApiError::malformed());
        };
        data.end().map_err(malformed)?;
        value
    };
    let destination = object
        .key("destination")
        .and_then(|r| r.hex::<64>())
        .map_err(malformed)?;
    object
        .key("kind")
        .and_then(|r| r.constant(kind))
        .map_err(malformed)?;
    if object
        .key("subject")
        .and_then(|r| r.u64())
        .map_err(malformed)?
        != 0
    {
        return Err(ApiError::malformed());
    }
    object.end().map_err(malformed)?;
    reader.finish().map_err(malformed)?;
    Ok((destination, data))
}

/// The installed network, seller Wallet ID and its K1 wallet; absent ones are
/// `503 not_ready` (C4.1 "missing installed binding").
/// The network, the seller Wallet ID and its K1 seller wallet.
type Installed = ([u8; 32], [u8; 32], [u8; 64]);

fn installed(miner: &Miner) -> Result<Installed, ApiError> {
    let (network, key) = {
        let identity = miner.identity.read().unwrap_or_else(|e| e.into_inner());
        let network = identity
            .owner_binding
            .as_ref()
            .ok_or_else(ApiError::not_ready)?
            .context()
            .identity
            .network;
        (network, seller_key(&identity, "wallet_id")?)
    };
    let release = miner
        .network_release
        .get()
        .filter(|release| release.network == network)
        .ok_or_else(ApiError::not_ready)?;
    let wallet = release
        .seller_wallet(&key)
        .map_err(|_| ApiError::not_ready())?;
    Ok((network, key, wallet))
}

/// The key `name` that the measured seller tool registered (T §10.5).
fn seller_key(identity: &Identity, name: &str) -> Result<[u8; 32], ApiError> {
    let key = identity.tool_keys.get("seller").and_then(|k| k.get(name));
    key.and_then(|key| decode_hex(key).ok())
        .ok_or_else(ApiError::not_ready)
}

/// Security Protocol S4: the local checks of the order and its Decision that ASSIGNMENT and
/// LEASE_DELIVERED share. The order address follows from the typed OrderInitV2 and nonce, whose
/// Terms select the installed seller wallet; the registration names the installed sign key and
/// the seller's own TLS key; the authority holds at the P13-synchronized guest time.
fn decided(
    miner: &Miner,
    installed: &Installed,
    destination: &[u8; 64],
    decision: &Decision,
    order_init: &OrderInitV2,
    lease_nonce: &[u8; 32],
) -> Result<(), ApiError> {
    let (network, _, seller_wallet) = installed;
    let release = miner.network_release.get();
    let release = release.ok_or_else(ApiError::not_ready)?;
    let tls = {
        let identity = miner.identity.read().unwrap_or_else(|e| e.into_inner());
        seller_key(&identity, "tls_spki_sha256")?
    };
    let registration = sbc3::Registration(decision.registration);
    if order_init
        .funding_wallet
        .address(&order_init.order)
        .is_err()
        || order_init.order.network != *network
        || order_init.order.terms.seller_wallet != *seller_wallet
        || crypto::blake3(&order_init.to_canonical()) != decision.order_init_hash
        || order_init.order.terms.sha256() != decision.terms_sha256
        || sbc3::order_address(
            &release.order_package,
            &order_init.order.terms.customer_pubkey,
            lease_nonce,
            &decision.order_init_hash,
        ) != *destination
        || registration.miner_pubkey() != miner.keys.sign_public
        || registration.0[32..64] != tls
    {
        return Err(ApiError::malformed());
    }
    // S4: registration.issued_at <= decision.checkpoint_time <= now < authority_until <=
    // registration.expires_at, in seconds.
    let now_s = now() / 1000;
    if !(registration.issued_at() <= decision.checkpoint_time
        && decision.checkpoint_time <= now_s
        && now_s < decision.authority_until
        && decision.authority_until <= registration.expires_at())
    {
        return Err(ApiError::not_ready());
    }
    Ok(())
}

pub(crate) async fn sign(
    State(state): State<ToolState>,
    request: Request<Body>,
) -> Result<Json<Value>, ApiError> {
    // Security Protocol S4: only the existing measured seller tool signs.
    if state.tool != "seller" {
        return Err(ApiError::not_found());
    }
    no_query(&request)?;
    // GOSH Sandbox Security Protocol S4: the import-finish bound (section 17), enforced
    // while reading.
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, crate::handoff::FINISH_BODY)
        .await
        .map_err(|_| ApiError::malformed())?;
    let bytes = read_json_bytes(Request::from_parts(parts, Body::from(body))).await?;
    let (destination, data) = decode(&bytes)?;
    let miner = &state.miner;
    let installed = installed(miner)?;
    let (network, wallet_key, seller_wallet) = installed;
    let keys = &miner.keys;
    match data {
        Data::Assignment(signed) => {
            let CoSigned {
                decision,
                order_init,
                lease_nonce,
                boot,
                challenge,
                parent_addresses,
                salt,
                pubkey,
                signature,
            } = *signed;
            decided(
                miner,
                &installed,
                &destination,
                &decision,
                &order_init,
                &lease_nonce,
            )?;
            // The allocation's own key co-signs: the direct Boot names it, the module Boot's
            // ordering Wallet is the installed seller Wallet, whose key can have changed since the
            // order. The daughter compares it with the key of the paid order.
            let co_signs = match (&boot.key, &boot.placement) {
                (BootKey::AssignmentPubkey(key), _) => *key == pubkey,
                (
                    _,
                    Placement::Module {
                        ordering_wallet, ..
                    },
                ) => {
                    let identity = miner.identity.read().unwrap_or_else(|e| e.into_inner());
                    let declared = miner.wallet_keys.lock();
                    *ordering_wallet == seller_wallet
                        && (seller_key(&identity, "wallet_ed25519")? == pubkey
                            || declared
                                .unwrap_or_else(|e| e.into_inner())
                                .contains(&pubkey))
                }
                _ => false,
            };
            if !co_signs
                || boot.network != network
                || boot.profile != order_init.order.terms.profile
                || order_init.order.terms.byop == parent_addresses.is_empty()
            {
                return Err(ApiError::malformed());
            }
            let assignment = Assignment {
                network,
                allocation: boot.placement.sha256(),
                boot_sha256: boot.sha256(),
                lease: destination,
                terms_sha256: decision.terms_sha256,
                challenge,
                seller_wallet,
                parent_addresses_sha256: sandbox_records::parent_addresses_sha256(
                    &parent_addresses,
                    &salt,
                ),
            };
            let digest = assignment.sha256();
            if !crypto::verify_strict(&pubkey, &digest, &signature) {
                return Err(ApiError::new(StatusCode::UNAUTHORIZED, "bad_signature"));
            }
            // S4: the core signs one Assignment of an order. The identical request gets the same
            // signature again, a conflicting one is refused.
            let signed = (assignment, signature);
            let mut assignments = miner.assignments.lock().unwrap_or_else(|e| e.into_inner());
            if *assignments
                .entry(destination)
                .or_insert_with(|| signed.clone())
                != signed
            {
                return Err(ApiError::malformed());
            }
            Ok(Json(json!({"signature":miner.sign_digest(&digest)?})))
        }
        Data::Delivered(data) => {
            let LeaseDelivered {
                decision,
                order_init,
                lease_nonce,
                delivery,
                evidence,
            } = *data;
            let session = &delivery.manifest;
            decided(
                miner,
                &installed,
                &destination,
                &decision,
                &order_init,
                &lease_nonce,
            )?;
            if let Some(inference) = session.inference {
                let sandbox_records::BuyerWalletIdentity::Stable {
                    wallet_id,
                    operational_key,
                    generation,
                } = inference.buyer_wallet
                else {
                    return Err(ApiError::malformed());
                };
                let payer = order_init
                    .funding_wallet
                    .address(&order_init.order)
                    .map_err(malformed)?;
                let nonce: [u8; 32] = destination[..32].try_into().map_err(malformed)?;
                let expected = tee_market_api::wallet_account::multisig_identity(
                    tee_market_api::Address(payer),
                    &nonce,
                    false,
                );
                if generation == 0 || operational_key == [0; 32] || wallet_id != expected {
                    return Err(ApiError::malformed());
                }
            }
            let registration = sbc3::Registration(decision.registration);
            // Security Protocol S4: the local identity, order, Terms and evidence bindings of
            // the typed data. Session.inference is exactly the Terms' inference, with
            // H(Terms.inference_policy); the measured seller tool verified the wallet Init the
            // evidence names. The Session's historical appraisal view is of this decision's
            // block (Extensions X12).
            if session.lease != destination
                || session.network != network
                || session.seller_wallet != seller_wallet
                || session.inference.map(|i| i.inference_policy_sha256)
                    != order_init.order.terms.inference_policy_sha256()
                || session.terms_sha256 != decision.terms_sha256
                || evidence.sha256() != delivery.evidence_sha256
                || evidence.session_view.decision_block != decision.block_id
                || session.parent_identity_sha256 != registration.identity_sha256()
            {
                return Err(ApiError::malformed());
            }
            // S4: only the Assignment that this core signed for the order is delivered: the
            // evidence opens it, its co-signature, its Boot and this core's signature, and the
            // Session commits both hashes.
            let retained = {
                let assignments = miner.assignments.lock().unwrap_or_else(|e| e.into_inner());
                assignments.get(&destination).cloned()
            };
            let (assignment, co_signature) = retained.ok_or_else(ApiError::not_ready)?;
            let assigned = assignment.sha256();
            // The Session is of that Boot, with exactly the profile of the Terms.
            let boot = &evidence.boot.record;
            if evidence.assignment != assignment
                || !crypto::verify_strict(&keys.sign_public, &assigned, &evidence.parent_signature)
                || boot.sha256() != assignment.boot_sha256
                || evidence.session.record != *session
                || evidence.session.challenge != delivery.attestation_challenge
                || session.assignment_sha256 != assigned
                || session.boot_sha256 != assignment.boot_sha256
                || session.daughter_release != boot.daughter_release
                || session.tls_spki_sha256 != boot.tls_spki_sha256
                || session.profile != order_init.order.terms.profile
                || !session.observed_resources.covers(&session.profile)
            {
                return Err(ApiError::malformed());
            }
            // Security Protocol S4: an invalid co-signature.
            if evidence.assignment_signature != co_signature {
                return Err(ApiError::new(StatusCode::UNAUTHORIZED, "bad_signature"));
            }
            let preimage = sbc3::Preimage {
                kind: sbc3::LEASE_DELIVERED,
                scope: sbc3::scope(&network, &destination, &seller_wallet),
                // S3, S4: the exact block time of the verified order decision checkpoint.
                issued_at: decision.checkpoint_time,
                digest: delivery.sha256(),
                aux: wallet_key,
            }
            .to_bytes();
            let signature = miner.sign_digest(&Sha256::digest(preimage))?;
            let mut certificate = hex::encode(preimage);
            certificate.push_str(&signature);
            Ok(Json(json!({"certificate":certificate})))
        }
        Data::Start(data) => {
            let RekeyStarted {
                certificate,
                delivery,
                start,
            } = *data;
            original(&certificate, &delivery, &destination, &installed, keys)?;
            if start.network != network || start.lease != destination {
                return Err(ApiError::malformed());
            }
            Ok(Json(
                json!({"signature":miner.sign_digest(&start.sha256())?}),
            ))
        }
        Data::Rekey(data) => {
            let digest = rekey_authorization(*data, &destination, &installed, keys)?;
            Ok(Json(json!({"signature":miner.sign_digest(&digest)?})))
        }
    }
}

/// Security Protocol S4 REKEY_AUTHORIZE: H(RekeyAuthorization) once its local bindings hold. The
/// stamped original W4 carrier certifies exactly this Delivery for this destination and seller
/// under the installed sign key, valid now; the authorization names that delivery, this lease
/// and network, the next generation (the first one follows the original binding) and exactly
/// the fresh Boot and Session openings of a new candidate key, whose Session keeps every
/// immutable member of the original (Interfaces §4.4). The measured seller tool has verified the
/// native and hardware evidence; the core reads no foreign state.
fn rekey_authorization(
    data: RekeyAuthorize,
    destination: &[u8; 64],
    installed: &Installed,
    keys: &crate::crypto::Keys,
) -> Result<[u8; 32], ApiError> {
    let (network, _, _) = installed;
    let RekeyAuthorize {
        authorization: a,
        boot,
        certificate,
        delivery,
        session,
    } = data;
    original(&certificate, &delivery, destination, installed, keys)?;
    let delivery_sha256 = delivery.sha256();
    let original = &delivery.manifest;
    let candidate = &session.record;
    let unchanged = Session {
        boot_sha256: original.boot_sha256,
        tls_spki_sha256: original.tls_spki_sha256,
        endpoint: original.endpoint,
        ..candidate.clone()
    };
    let foreign_first = a.generation == 1 && a.previous_binding_sha256 != delivery_sha256;
    if a.network != *network
        || a.lease != *destination
        || a.delivery_sha256 != delivery_sha256
        || a.generation == 0
        || foreign_first
        || boot.record.sha256() != a.boot_sha256
        || boot.challenge != a.boot_challenge
        || session.record.sha256() != a.session_sha256
        || session.challenge != a.session_challenge
        || boot.record.tls_spki_sha256 != a.candidate_spki_sha256
        || candidate.tls_spki_sha256 != a.candidate_spki_sha256
        || candidate.boot_sha256 != a.boot_sha256
        || boot.record.network != *network
        || boot.record.daughter_release != original.daughter_release
        || unchanged != *original
        || a.candidate_spki_sha256 == original.tls_spki_sha256
    {
        return Err(ApiError::malformed());
    }
    Ok(a.sha256())
}

/// Security Protocol S4 REKEY_START and REKEY_AUTHORIZE: the stamped original W4 carrier
/// certifies exactly this Delivery for this destination and seller under the installed sign
/// key, and the registration is valid at the current P13-synchronized guest time.
fn original(
    certificate: &[u8; sbc3::CARRIER_LEN],
    delivery: &Delivery,
    destination: &[u8; 64],
    installed: &Installed,
    keys: &crate::crypto::Keys,
) -> Result<(), ApiError> {
    let (network, wallet_key, seller_wallet) = installed;
    let registration = sbc3::Registration(
        certificate[..sbc3::REGISTRATION_LEN]
            .try_into()
            .map_err(malformed)?,
    );
    let cert =
        sbc3::Certificate::parse(&certificate[sbc3::REGISTRATION_LEN + 8..]).map_err(malformed)?;
    let original = &delivery.manifest;
    if certificate[sbc3::REGISTRATION_LEN..sbc3::REGISTRATION_LEN + 8] != [0; 8]
        || registration.miner_pubkey() != keys.sign_public
        || cert.preimage.kind != sbc3::LEASE_DELIVERED
        || cert.preimage.digest != delivery.sha256()
        || cert.preimage.scope != sbc3::scope(network, destination, seller_wallet)
        || cert.preimage.aux != *wallet_key
        || !cert.verify(&keys.sign_public)
        || original.network != *network
        || original.lease != *destination
        || original.seller_wallet != *seller_wallet
    {
        return Err(ApiError::malformed());
    }
    let now_s = now() / 1000;
    if !(registration.issued_at() <= now_s && now_s < registration.expires_at()) {
        return Err(ApiError::not_ready());
    }
    Ok(())
}
