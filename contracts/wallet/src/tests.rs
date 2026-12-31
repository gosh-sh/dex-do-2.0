use super::*;
use common::testing::{self, a, envelope, Call, DAPP};

mod multisig_authority;
mod passed_on;

/// The test ids with the package of this wallet's Boosts literals (K1).
fn ids() -> tee_market_api::Ids {
    let mut ids = testing::ids();
    ids.packages.boosts = boosts_code().package_id;
    ids
}

fn shared() -> tee_market_api::Shared {
    k1::shared(&DAPP, &ids())
}
use common::{avm, FUEL};
use ed25519_dalek::{Signer, SigningKey};
use proptest::prelude::*;
use sha2::Digest;
use tee_market_api::status;
use tee_market_api::{Address, Amount, OwnerBinding, StreamTerms, TeeResult};

const NOW: u32 = 5_000;
const OWNER_SEED: [u8; 32] = [1; 32];
const MINER_SEED: [u8; 32] = [2; 32];
const HW: [u8; 32] = [0x77; 32];

fn owner() -> SigningKey {
    SigningKey::from_bytes(&OWNER_SEED)
}

fn miner() -> SigningKey {
    SigningKey::from_bytes(&MINER_SEED)
}

fn key() -> [u8; 32] {
    owner().verifying_key().to_bytes()
}

fn me() -> Address {
    k1::wallet(&shared(), &key())
}

fn prepared_read(root: Address) -> InternalEventReadRequest {
    InternalEventReadRequest {
        source: avm(root),
        event_class: tee_market_api::ROOT_EPOCH_PREPARED_CLASS,
    }
}

fn verifier(p: u8) -> Address {
    k1::verifier(&shared(), p).unwrap()
}

/// Explicit historical role4 fixture for compatibility of already-stored
/// accounts. No fresh constructor produces this state.
fn historical_wallet(shared: Shared, key: PublicKey, migrate_boosts: bool) -> Vec<u8> {
    Account::from_parts(
        Box::new(WalletState {
            shared,
            key,
            nonce: 0,
            registration: None,
            machine: None,
            proven_hw: None,
            module: None,
            boosts_at: NOW.into(),
            boosts_portions: [0; 3],
            boosts_epoch: 0,
            boosts_offers: 0,
            boosts_deals: 0,
            boosts_counts_due: false,
            boosts_purchase_receipts: 0,
            pending_deployment: None,
            paid_deployment: None,
            migrate_boosts,
        }),
        Authority::Single,
    )
    .to_bytes()
}

/// Historical contract-state fixtures are never used as fresh product deployment proof.
fn fresh() -> Vec<u8> {
    historical_wallet(shared(), key(), false)
}

fn owner_init_for(shared: &Shared, migrate: bool) -> (Address, Hash, MessageOutput) {
    let owner = Address::new([0x51; 32], [0x52; 32]);
    let nonce = [0x53; 32];
    let id = wallet_account::multisig_identity(owner, &nonce, migrate);
    let address = k1::wallet(shared, &id);
    let code = k1::child_code_in_package(&shared.ids.packages.wallet, &[0x41; 32], &[0x42; 32]);
    let body = wallet_account::multisig_deploy_body(&code, shared, owner, &nonce, migrate).unwrap();
    let out = testing::init::<Wallet>(Call::new(
        avm(address),
        Caller::External(key()),
        method::WALLET_INIT_MULTISIG,
        body,
        NOW,
    ));
    (address, id, out)
}

fn wallet(s: &[u8]) -> WalletState {
    *Account::from_bytes(s).unwrap().into_parts().0
}

#[test]
fn migration_rent_charges_the_fixed_native_storage_delta() {
    let mut w = wallet(&fresh());
    let ordinary_rate = boosts_rate(&w);
    w.migrate_boosts = true;
    assert_eq!(boosts_rate(&w) - ordinary_rate, 306);
}

fn send_args(to: Address, method: u64, body: Vec<u8>) -> SendArgs {
    SendArgs {
        to,
        method,
        value: vec![Amount {
            currency_id: 2,
            amount: 500,
        }],
        fuel: 33_000,
        body,
    }
}

fn one_row(input: u64, cached: u64, output: u64, up_to: u32) -> tee_market_api::Rates {
    tee_market_api::Rates::from_chat(vec![tee_market_api::RateRow {
        up_to,
        prices: tee_market_api::Prices {
            input,
            cached,
            write_short: input,
            write_long: input,
            output,
        },
    }])
}

/// G12: a `sell` payload (without its outer ABI length) naming `provider`;
/// the wallet overwrites its key and registration.
fn sell_payload(provider: &[u8]) -> Vec<u8> {
    let args = tee_market_api::SellArgs {
        wallet_pubkey: [0; 32],
        registration: Registration {
            miner_pubkey: [0; 32],
            tls_spki_sha256: [0; 32],
            platform: 0,
            release_id: [0; 32],
            issued_at: 0,
            expires_at: 0,
        },
        offer: tee_market_api::Offer {
            rates: one_row(1, 1, 1, 4_096),
            provider: provider.to_vec(),
            text: Vec::new(),
        },
        signed_at: 1,
        boost_previous_signed_at: 0,
        boost_through: 0,
        add_slots: 1,
        slot_backing: 1,
        expires_at: 2,
        offer_sig: [0x51; 64],
        protected: None,
    };
    args.to_body()[4..].to_vec()
}

const ENDPOINT: &[u8] = b"https://api.example.com/v1";

fn send(s: &[u8], from: Caller, nonce: u64, a: &SendArgs, time: u32) -> MessageOutput {
    let mut c = Call::new(avm(me()), from, method::WALLET_SEND, a.to_body(), time);
    c.nonce = nonce;
    c.balance = vec![(SHELL_CURRENCY_ID, 1_000_000_000_000)];
    testing::call::<Wallet>(s, c)
}

fn counts(offers: u32, deals: u32) -> Vec<u8> {
    BoostsCounts {
        offers,
        deals,
        earned_from: 0,
        earned_to: 0,
        endpoint: [0; 32],
        wallet_key: key(),
    }
    .to_body()
}

/// The code of a signed `send` the wallet refused: a failed call with no
/// effects and no event, so the wallet's nonce stays where it was.
fn refusal(out: &MessageOutput, _nonce: u64) -> u32 {
    assert_ne!(out.status_code, 0);
    assert!(out.state_update.is_none());
    assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
    assert!(out.event_intents.is_empty());
    out.status_code
}

fn names(out: &MessageOutput) -> Vec<&str> {
    out.event_intents
        .iter()
        .map(|e| e.event_name.as_str())
        .collect()
}

fn tee(p: u8) -> TeeResult {
    TeeResult {
        platform: p,
        hw_identity: HW,
        release_id: [0x52; 32],
        miner_pubkey: miner().verifying_key().to_bytes(),
        collateral_expires_at: u64::from(NOW) + 1_000_000,
        wallet_ed25519: Some(key()),
        tls_spki_sha256: Some([0x71; 32]),
    }
}

fn binding() -> OwnerBinding {
    let mut b = OwnerBinding {
        network: shared().gosh,
        owner_contract: me(),
        owner_pubkey: key(),
        miner_pubkey: miner().verifying_key().to_bytes(),
        nonce: [0x43; 32],
        owner_sig: [0; 64],
        miner_sig: [0; 64],
    };
    sign(&mut b, &miner());
    b
}

fn sign(b: &mut OwnerBinding, k: &SigningKey) {
    let digest: [u8; 32] = sha2::Sha256::digest(b.preimage()).into();
    b.miner_sig = k.sign(&digest).to_bytes();
    b.owner_sig = owner().sign(&digest).to_bytes();
}

#[derive(Clone)]
struct VerifiedArgs {
    tee: TeeResult,
    submitter: Address,
    binding: OwnerBinding,
    evidence: u8,
    expires_at: u64,
    nitro_epoch: u64,
    /// `None`: SHA-256 of the binding preimage, as the real verifier sends it.
    binding_hash: Option<[u8; 32]>,
}

fn raw_hw(t: &TeeResult) -> Vec<u8> {
    match t.platform {
        platform::SNP => [t.hw_identity, t.hw_identity].concat(),
        platform::TDX => t.hw_identity[..22].to_vec(),
        _ => Vec::new(),
    }
}

fn proven(id: [u8; 32], p: u8) -> [u8; 32] {
    let t = TeeResult {
        platform: p,
        hw_identity: id,
        ..tee(p)
    };
    let raw = raw_hw(&t);
    let raw = if p == platform::TDX {
        raw[..16].to_vec()
    } else {
        raw
    };
    sha2::Sha256::digest(&raw).into()
}

impl VerifiedArgs {
    fn to_bytes(&self) -> Vec<u8> {
        let tee = common::wire::tee_json(&self.tee, &raw_hw(&self.tee), b"vcek", b"UpToDate");
        common::wire::verified_body(
            &tee,
            &self.submitter,
            &self.binding,
            &self
                .binding_hash
                .unwrap_or(sha256(&self.binding.preimage())),
            self.evidence,
            self.expires_at,
            self.nitro_epoch,
        )
    }
}

fn verified_args(p: u8, ev: u8) -> VerifiedArgs {
    VerifiedArgs {
        tee: tee(p),
        submitter: me(),
        binding: binding(),
        evidence: ev,
        expires_at: u64::from(NOW) + 86_400,
        nitro_epoch: 1_860_000_000,
        binding_hash: None,
    }
}

fn verified(s: &[u8], from: Address, v: &VerifiedArgs) -> MessageOutput {
    testing::call::<Wallet>(
        s,
        Call::new(
            avm(me()),
            Caller::Internal(avm(from)),
            method::TEE_VERIFIED,
            v.to_bytes(),
            NOW,
        ),
    )
}

const DEPLOY_OPERATOR: Hash = [0x12; 32];

fn deployment_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn deployment_body(order: u64, hw: Hash, epoch: u64, deployed_at: u64, success: bool) -> Vec<u8> {
    answer_body(order, hw, epoch, deployed_at, success, None, b"machine")
}

/// A TDA1 answer, or with `daughter = Some(mode)` a TDA2 answer of that mode.
fn answer_body(
    order: u64,
    hw: Hash,
    epoch: u64,
    deployed_at: u64,
    success: bool,
    daughter: Option<u8>,
    machine: &[u8],
) -> Vec<u8> {
    let key = miner().verifying_key().to_bytes();
    let release = [0x13; 32];
    let mut signed = if daughter.is_some() { b"TDA2" } else { b"TDA1" }.to_vec();
    signed.extend(key);
    signed.extend(release);
    signed.extend(me().0);
    signed.extend(order.to_be_bytes());
    signed.extend(1u32.to_be_bytes());
    if let Some(mode) = daughter {
        signed.extend(order_destination().0);
        signed.extend(1u16.to_be_bytes());
        signed.extend([0x14; 32]);
        signed.extend(2u64.to_be_bytes());
        signed.push(mode);
        signed.extend([u8::from(mode == 1) * 0x0a; 32]);
        signed.extend([u8::from(success) * 0x0b; 32]);
    }
    signed.extend([0, u8::from(!success)]);
    let (hardware, epoch_field) = if success {
        signed.extend(
            tee_market_api::DeployCertFields {
                module_pubkey: key,
                module_release_id: release,
                provider: *b"dummy\0\0\0\0\0\0\0\0\0\0\0",
                machine_id_sha256: sha256(machine),
                hw_identity: hw,
                deployed_at,
            }
            .preimage(),
        );
        signed.extend([0x42; 64]);
        for field in [machine, b"8.8.8.8", b"image"] {
            signed.push(field.len() as u8);
            signed.extend(field);
        }
        (
            format!(r#","hw_identity":"{}""#, deployment_hex(&hw)),
            format!(r#","nitro_epoch":{epoch}"#),
        )
    } else {
        let mut code = [0; 32];
        code[..14].copy_from_slice(b"provider_error");
        signed.extend(code);
        signed.extend([1, 0, 0]);
        (String::new(), String::new())
    };
    let signature = miner().sign(&sha256(&signed));
    k1::abi_bytes(format!(
        r#"{{"answer":"{2}","answer_sig":"{3}"{hardware},"module_pubkey":"{1}"{epoch_field},"operator":"{0}","order":{order}}}"#,
        deployment_hex(&DEPLOY_OPERATOR), deployment_hex(&key), deployment_hex(&signed), deployment_hex(&signature.to_bytes()),
    ).as_bytes())
}

fn order_success(hw: Hash, epoch: u64) -> Vec<u8> {
    deployment_body(7, hw, epoch, 10, true)
}

fn nitro_answer(s: &[u8], success: bool, body: Vec<u8>) -> MessageOutput {
    let method = if success {
        method::DEPLOY_ORDER_SUCCESS
    } else {
        method::DEPLOY_ORDER_FAILURE
    };
    testing::call::<Wallet>(
        s,
        Call::new(
            avm(me()),
            Caller::Internal(avm(verifier(platform::NITRO))),
            method,
            body,
            NOW,
        ),
    )
}

fn order_destination() -> Address {
    k1::order_of(&shared(), &DEPLOY_OPERATOR)
}

fn buy_machine(s: &[u8], nonce: u64) -> MessageOutput {
    let body = format!(r#"{{"provider":7,"release_id":"{}"}}"#, "13".repeat(32));
    let args = send_args(
        order_destination(),
        method::MINER_ORDER,
        k1::abi_bytes(body.as_bytes()),
    );
    send(s, Caller::External(key()), nonce, &args, NOW)
}

fn order_callback(s: &[u8], from: Address, nonce: u64, code: u32, body: Vec<u8>) -> MessageOutput {
    let mut call = Call::new(avm(me()), Caller::Internal(avm(from)), nonce, body, NOW);
    call.callback = Some(CallbackHeader {
        cause_msg_hash: [0x5a; 32],
        cause_address: avm(me()),
        status_code: code,
    });
    testing::call::<Wallet>(s, call)
}

fn with_machine(s: &[u8], hw: Hash, epoch: u64) -> Vec<u8> {
    let state = wallet(s);
    if let Some(paid) = state.paid_deployment {
        let body = deployment_body(0, hw, epoch, paid.deployed_at + 1, true);
        return testing::state(&nitro_answer(s, true, body));
    }
    let nonce = state.nonce + 1;
    let pending = testing::state(&buy_machine(s, nonce));
    let assigned = testing::state(&order_callback(
        &pending,
        order_destination(),
        nonce,
        0,
        7u64.to_le_bytes().to_vec(),
    ));
    testing::state(&nitro_answer(&assigned, true, order_success(hw, epoch)))
}

fn registered(ev: u8) -> Vec<u8> {
    let out = verified(
        &fresh(),
        verifier(platform::SNP),
        &verified_args(platform::SNP, ev),
    );
    testing::state(&out)
}

fn status(out: &MessageOutput) -> u32 {
    if out.status_code != 0 {
        assert!(out.state_update.is_none());
        assert!(out.outbound_intents.is_empty());
        assert!(out.event_intents.is_empty());
        assert!(out.callback_intents.is_empty());
        assert!(out.callback_result_body.is_empty());
        assert!(out.code_upgrade_intent.is_none());
    }
    out.status_code
}

#[test]
fn wallet_k2_publication_is_inert_and_new_owner_wallet_deploys_boosts() {
    // Guest-only structural fixture for the stock inline-code publication;
    // the separate native host fixture validates genuine code registration.
    let mut body = envelope(
        ids().packages.wallet,
        DAPP,
        WALLET_PUBLICATION_SALT,
        &k1::shared_init(&shared()),
    );
    let code = b"\0asm\x01\0\0\0";
    body[272..276].copy_from_slice(&(code.len() as u32).to_le_bytes());
    body.extend_from_slice(code);
    let publication_id = k1::account_id(
        &ids().packages.wallet,
        &DAPP,
        WALLET_PUBLICATION_SALT,
        &k1::shared_init(&shared()),
    );
    let publication = testing::init::<Wallet>(Call::new(
        avm(Address::new(publication_id, publication_id)),
        Caller::External(key()),
        0,
        body,
        NOW,
    ));
    assert_eq!(publication.status_code, 0);
    assert_eq!(
        testing::state(&publication),
        vec![tee_market_api::ROLE_PUBLICATION]
    );
    assert!(publication.outbound_intents.is_empty() && publication.event_intents.is_empty());
    for migrate in [false, true] {
        let (address, id, out) = owner_init_for(&shared(), migrate);
        assert_eq!(out.status_code, 0);
        let raw = testing::state(&out);
        assert_eq!(raw[0], wallet_account::ROLE_MULTISIG_WALLET);
        assert_eq!(wallet(&raw).key, id);
        assert_eq!(out.event_intents[0].event_name, event::WALLET_CREATED_V2);
        assert_eq!(
            testing::fields(&out.event_intents[0]),
            vec![("wallet_id".into(), id.to_vec())]
        );
        assert_eq!(wallet(&raw).migrate_boosts, migrate);
        assert_eq!(out.outbound_intents.len(), 1);
        assert_eq!(
            out.outbound_intents[0].destination,
            avm(k1::boosts(&shared(), &address))
        );
        assert_eq!(
            out.outbound_intents[0].method_id,
            k1::wallet_deploy_method(migrate)
        );
        assert_eq!(out.outbound_event_reads.len(), usize::from(migrate));
    }
}

/// A canonical signed external Init fixture with the public deterministic
/// test keys only. The guest SDK receives a host-verified Caller; verify the
/// actual synthetic signature locally as well, never send a network message.
fn fixed_package_signed_init(
    shared: &tee_market_api::Shared,
    signer: &SigningKey,
    method: u64,
    malformed_metadata: bool,
) -> (Vec<u8>, MessageOutput) {
    let signer_key = signer.verifying_key().to_bytes();
    let migrate = method == method::INIT_WITH_MIGRATION;
    let multisig = Address::new([0x51; 32], [0x52; 32]);
    let nonce = [0x53; 32];
    let salt = wallet_account::multisig_identity(multisig, &nonce, migrate);
    let to = k1::wallet(shared, &salt);
    let code = k1::child_code_in_package(&shared.ids.packages.wallet, &[0x41; 32], &[0x42; 32]);
    let mut body =
        wallet_account::multisig_deploy_body(&code, shared, multisig, &nonce, migrate).unwrap();
    let method = method::WALLET_INIT_MULTISIG;
    if malformed_metadata {
        // The declared metadata trailer is absent; the deploy shape is invalid.
        body[284..286].copy_from_slice(&1u16.to_le_bytes());
    }
    let mut msg = vec![0u8; 192];
    msg[0] = 1; // external
    msg[1] = 3; // signed + deploy
    msg[4..8].copy_from_slice(&(body.len() as u32).to_le_bytes());
    msg[8..16].copy_from_slice(&method.to_le_bytes());
    msg[16..32].copy_from_slice(&(12 * tee_market_api::FEE_UNIT).to_le_bytes());
    msg[32..40].copy_from_slice(&1u64.to_le_bytes());
    msg[40..44].copy_from_slice(&NOW.to_le_bytes());
    msg[44..48].copy_from_slice(&(NOW + 100).to_le_bytes());
    msg[48..112].copy_from_slice(&to.0);
    msg[112..144].copy_from_slice(&signer_key);
    msg[144..146].copy_from_slice(&64u16.to_le_bytes());
    msg.extend_from_slice(&body);
    // SDK external committed-code message signs the canonical unsigned bytes
    // with an explicit synthetic network id, not an actual network.
    let digest = tee_market_api::blake3::hash(
        &[
            b"AVM_EXTERNAL_SIGNED_PAYLOAD".as_slice(),
            &[0u8; 32],
            msg.as_slice(),
        ]
        .concat(),
    );
    let signature = signer.sign(&digest);
    signer
        .verifying_key()
        .verify_strict(&digest, &signature)
        .unwrap();
    msg.extend_from_slice(&signature.to_bytes());
    let mut input = b"ACMI".to_vec();
    input.extend_from_slice(&1u64.to_le_bytes());
    input.extend_from_slice(&NOW.to_le_bytes());
    input.extend_from_slice(&1u32.to_le_bytes());
    input.extend_from_slice(&[0; 32]);
    input.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]); // external Caller
    input.extend_from_slice(&[0; 64]);
    input.extend_from_slice(&signer_key);
    input.extend_from_slice(&to.0);
    input.extend_from_slice(&code.selected_code_id);
    input.extend_from_slice(&[0; 8]); // FullReplace
    input.extend_from_slice(&1u16.to_le_bytes());
    input.extend_from_slice(&SHELL_CURRENCY_ID.to_le_bytes());
    input.extend_from_slice(&(100 * tee_market_api::FEE_UNIT).to_le_bytes());
    input.extend_from_slice(&0u32.to_le_bytes()); // fresh state
    input.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    input.extend_from_slice(&msg);
    input.extend_from_slice(&0u32.to_le_bytes());
    let guest = avm_contract_sdk::decode_message_input(&input).unwrap();
    assert_eq!(guest.caller, Caller::External(signer_key));
    assert!(guest.message.is_deploy());
    let CanonicalMessage::External(decoded) = guest.message else {
        panic!("external Init");
    };
    assert_eq!(decoded.signature, signature.to_bytes());
    let out = Wallet::init(guest);
    (input, out)
}

#[test]
fn wallet_init_selects_pinned_boosts_version_in_original_k1_package() {
    // Exact original deployed Boosts package derived from the d8ac0fdc
    // artifact; other fields/owner keys are ordinary local test fixtures.
    let old_package = k1::hex32("4f78bf541aafd916a67bba7c261408fc4ce286d0fe66ce04c794d76627f99d31");
    let mut old = shared();
    old.ids.packages.boosts = old_package;
    old.ids.packages.wallet =
        k1::hex32("827f15cb3c6c878e0b0c89e87752e19922af020baa4553fe051bf0d4a7faa9be");
    assert_ne!(old_package, boosts_code().package_id);
    let fresh = shared();
    let mut vectors = String::new();
    for (name, shared) in [("fresh", fresh), ("fixed-old", old)] {
        let package = shared.ids.packages.boosts;
        let selection = tee_market_api::blake3::hash(
            &[
                b"AVM_CODE_SELECTION".as_slice(),
                package.as_slice(),
                BOOSTS_WASM_HASH.as_slice(),
                BOOSTS_DESCRIPTOR_HASH.as_slice(),
            ]
            .concat(),
        );
        let selected = boosts_code_for(&shared);
        assert_eq!(selected.package_id, package);
        assert_eq!(selected.selected_code_id, selection);
        if name == "fresh" {
            assert_eq!(selected, boosts_code());
        }
        for (mode, method) in [("ordinary", 0), ("migration", method::INIT_WITH_MIGRATION)] {
            let migrate = method == method::INIT_WITH_MIGRATION;
            let id = wallet_account::multisig_identity(
                Address::new([0x51; 32], [0x52; 32]),
                &[0x53; 32],
                migrate,
            );
            let wallet_address = k1::wallet(&shared, &id);
            let child_address = k1::boosts(&shared, &wallet_address);
            let mut expected = k1::deploy_envelope(
                &selected,
                &wallet_address.account_id(),
                &k1::boosts_salt(),
                &k1::boosts_init(&shared),
            );
            let metadata = common::event_fields(&[("wallet_key", EventValue::Data(id.to_vec()))]);
            expected[284..286].copy_from_slice(&(metadata.len() as u16).to_le_bytes());
            expected.extend_from_slice(&metadata);
            let (raw, out) = fixed_package_signed_init(&shared, &owner(), method, false);
            assert_eq!(out.status_code, 0, "{name}-{mode}");
            let [child] = out.outbound_intents.as_slice() else {
                panic!("one child");
            };
            assert_eq!(child.destination, avm(child_address));
            assert_eq!(child.body, expected);
            assert_eq!(&child.body[40..72], &package);
            assert_eq!(&child.body[8..40], &selection);
            assert_eq!(&child.body[72..104], &BOOSTS_WASM_HASH);
            assert_eq!(&child.body[104..136], &BOOSTS_DESCRIPTOR_HASH);
            assert_eq!(child.method_id, method);
            assert_eq!(
                child.extra,
                common::shell(tee_market_api::BOOSTS_DEPLOY_FUNDING)
            );
            assert_eq!(child.fuel_fee_shells, tee_market_api::BOOSTS_INIT_FUEL);
            assert!(out.callback_intents.is_empty());
            let state_bytes = testing::state(&out);
            let saved = wallet(&state_bytes);
            assert_eq!(saved.shared, shared);
            assert_eq!(saved.key, id);
            assert_eq!(saved.migrate_boosts, method == method::INIT_WITH_MIGRATION);
            if saved.migrate_boosts {
                assert_eq!(
                    out.outbound_event_reads,
                    vec![EventReadEntry {
                        outbound_index: 0,
                        reads: vec![InternalEventReadRequest {
                            source: avm(k1::mining_root(&shared)),
                            event_class: tee_market_api::BOOST_PUBLIC_KEY_EVENT_CLASS,
                        }],
                    }]
                );
            } else {
                assert!(out.outbound_event_reads.is_empty());
            }

            let (_, malformed) = fixed_package_signed_init(&shared, &owner(), method, true);
            assert_eq!(status(&malformed), status::MALFORMED);
            if std::env::var_os("WALLET_FIXED_PACKAGE_INIT_VECTORS").is_some() {
                let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
                let encoded = avm_contract_sdk::encode_message_output(&out).unwrap();
                vectors += &format!(
                    r#"{{"name":"wallet-{name}-{mode}","entrypoint":"init","input":"{}","output":"{}","vm_status":0,"fuel_budget":12000000,"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"12","route":"paid","remainder":"burn"}}}}"#,
                    hex(&raw),
                    hex(&encoded)
                );
                vectors.push('\n');
            }
        }
    }
    let mut zero = shared();
    zero.ids.packages.boosts = [0; 32];
    for method in [0, method::INIT_WITH_MIGRATION] {
        let (_, out) = fixed_package_signed_init(&zero, &owner(), method, false);
        assert_eq!(status(&out), status::MALFORMED);
    }
    if let Some(path) = std::env::var_os("WALLET_FIXED_PACKAGE_INIT_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}

#[test]
fn ordinary_forwarded_answer_plain_hex_and_generic_json_are_identical() {
    // All bodies come from the existing deterministic signed module fixture.
    // The alternate JSON spelling changes no field or signed answer byte.
    let pending = testing::state(&buy_machine(&fresh(), 1));
    for (success, daughter) in [
        (true, None),
        (false, None),
        (true, Some(0)),
        (true, Some(1)),
        (false, Some(0)),
    ] {
        let canonical = answer_body(7, HW, 17, 10, success, daughter, b"machine");
        let text = core::str::from_utf8(&canonical[4..]).unwrap();
        let escaped = text.replacen("\"answer\":\"5", "\"answer\":\"\\u0035", 1);
        let spaced = format!(" {{ {}", &text[1..]);
        let (_, plain) = deploy_answer_json(&canonical).unwrap();
        assert!(plain.is_some());
        let ordinary = nitro_answer(&pending, success, canonical.clone());
        assert_eq!(ordinary.status_code, 0);
        for alternate in [escaped, spaced] {
            let alternate = k1::abi_bytes(alternate.as_bytes());
            assert!(deploy_answer_json(&alternate).unwrap().1.is_none());
            assert_eq!(
                deploy_answer(&alternate, me(), success),
                deploy_answer(&canonical, me(), success)
            );
            assert_eq!(nitro_answer(&pending, success, alternate), ordinary);
        }
    }
}

#[test]
fn deploy_order_answers_come_only_from_the_nitro_verifier() {
    let s = registered(evidence::VLEK);
    for success in [true, false] {
        let m = if success {
            method::DEPLOY_ORDER_SUCCESS
        } else {
            method::DEPLOY_ORDER_FAILURE
        };
        let body = deployment_body(7, [0x31; 32], 1_860_000_000, 10, success);
        let call =
            |from: Address, body| Call::new(avm(me()), Caller::Internal(avm(from)), m, body, NOW);
        let out = testing::call::<Wallet>(&s, call(verifier(platform::NITRO), body.clone()));
        assert_eq!(testing::state(&out), s);
        assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
        for other in [verifier(platform::SNP), a(9)] {
            assert_eq!(
                status(&testing::call::<Wallet>(&s, call(other, body.clone()))),
                1001
            );
        }
        for bad in [
            k1::abi_bytes(b"{}"),
            k1::abi_bytes(br#"{"order":7}"#),
            k1::abi_bytes(b"x"),
            deployment_body(7, [0x31; 32], 1_860_000_000, 10, !success),
        ] {
            let out = testing::call::<Wallet>(&s, call(verifier(platform::NITRO), bad));
            assert_eq!(status(&out), 1002);
        }
    }
}

#[test]
fn r2_and_w6_join_the_original_order_in_either_arrival_order() {
    let original = fresh();
    let pending = testing::state(&buy_machine(&original, 1));
    assert_eq!(status(&buy_machine(&pending, 2)), status::UNAUTHORIZED);

    let r2 = |state: &[u8]| {
        order_callback(
            state,
            order_destination(),
            1,
            0,
            7u64.to_le_bytes().to_vec(),
        )
    };
    let nitro = |state: &[u8]| {
        let body = order_success(HW, 17);
        let json = core::str::from_utf8(&body[4..])
            .unwrap()
            .replace(",\"hw_identity\":", ",\"extra\":false,\"hw_identity\":");
        nitro_answer(state, true, k1::abi_bytes(json.as_bytes()))
    };
    let early = testing::state(&nitro(&pending));
    assert!(wallet(&early).machine.is_none());
    let assigned = testing::state(&r2(&pending));
    assert!(wallet(&assigned).machine.is_none());
    for last in [r2(&early), nitro(&assigned)] {
        let state = wallet(&testing::state(&last));
        assert_eq!(state.machine, Some((HW, 17)));
        assert!(state.pending_deployment.is_none());
        let paid = state.paid_deployment.unwrap();
        assert_eq!((paid.operator, paid.order), (DEPLOY_OPERATOR, 7));
        assert_eq!(paid.machine_id_sha256, sha256(b"machine"));
        assert_eq!(last.event_intents.len(), 1);
        assert_eq!(last.event_intents[0].event_name, event::MACHINE);
    }
}

/// W6, V12: the shared wallet's TDA2 delivery/recheck remains independent
/// of its ordinary machine, including the early-success/callback join.
#[test]
fn w6_daughter_notifications_do_not_displace_ordinary_success() {
    let pending = testing::state(&buy_machine(&fresh(), 1));
    let ordinary = order_success(HW, 17);
    let daughter =
        |mode, success| answer_body(8, [0x31; 32], 18, 11, success, Some(mode), b"daughter");
    for daughter_first in [false, true] {
        let mut state = pending.clone();
        let delivery = daughter(0, true);
        let answers = if daughter_first {
            [delivery, ordinary.clone()]
        } else {
            [ordinary.clone(), delivery]
        };
        for body in answers {
            let out = nitro_answer(&state, true, body);
            assert_eq!(out.status_code, 0);
            assert!(out.event_intents.is_empty());
            state = testing::state(&out);
        }
        let early = wallet(&state).pending_deployment.unwrap().early.unwrap();
        assert_eq!(early.order, 7);
        let out = order_callback(
            &state,
            order_destination(),
            1,
            0,
            7u64.to_le_bytes().to_vec(),
        );
        let ordinary_paid = testing::state(&out);
        let paid = wallet(&ordinary_paid);
        assert_eq!(paid.machine, Some((HW, 17)));
        assert_eq!(paid.paid_deployment.unwrap().order, 7);
        assert!(paid.pending_deployment.is_none());
        assert_eq!(out.event_intents[0].event_name, event::MACHINE);
        // Delivery, recheck and failure all retain ordinary state and emit no machine.
        for (success, body) in [
            (true, daughter(0, true)),
            (true, daughter(1, true)),
            (false, daughter(0, false)),
        ] {
            let out = nitro_answer(&ordinary_paid, success, body);
            assert_eq!(testing::state(&out), ordinary_paid);
            assert!(out.event_intents.is_empty());
        }
        assert_eq!(
            status(&nitro_answer(&ordinary_paid, false, daughter(1, false))),
            1002
        );
        // Keep validating the original forwarded TDA2 evidence even though it has no W6 effect.
        let mut body = daughter(1, true);
        let field = format!(r#""hw_identity":"{}""#, deployment_hex(&[0x31; 32]));
        let at = body
            .windows(field.len())
            .position(|w| w == field.as_bytes())
            .unwrap();
        let forged = format!(r#""hw_identity":"{}""#, deployment_hex(&[0x33; 32]));
        body[at..at + field.len()].copy_from_slice(forged.as_bytes());
        assert_eq!(status(&nitro_answer(&ordinary_paid, true, body)), 1002);
    }
}

#[test]
fn w6_checks_the_exact_callback_and_discards_an_unmatched_early_order() {
    let pending = testing::state(&buy_machine(&fresh(), 1));
    let early = testing::state(&nitro_answer(&pending, true, order_success(HW, 17)));
    let wrong = Address::new([0x22; 32], order_destination().account_id());
    for (from, nonce, body) in [
        (wrong, 1, 7u64.to_le_bytes().to_vec()),
        (order_destination(), 2, 7u64.to_le_bytes().to_vec()),
        (order_destination(), 1, 0u64.to_le_bytes().to_vec()),
        (order_destination(), 1, vec![7]),
        (order_destination(), 1, vec![7; 9]),
    ] {
        let out = order_callback(&early, from, nonce, 0, body);
        assert_eq!(testing::state(&out), early);
        assert!(out.event_intents.is_empty());
    }
    let failure = deployment_body(7, HW, 17, 10, false);
    assert_eq!(testing::state(&nitro_answer(&early, false, failure)), early);

    let out = order_callback(
        &early,
        order_destination(),
        1,
        0,
        8u64.to_le_bytes().to_vec(),
    );
    let assigned = testing::state(&out);
    let unresolved = wallet(&assigned).pending_deployment.unwrap();
    assert_eq!(unresolved.order, Some(8));
    assert!(unresolved.early.is_none());
    let after = nitro_answer(&assigned, true, order_success(HW, 17));
    assert_eq!(testing::state(&after), assigned);

    let refused = order_callback(
        &early,
        order_destination(),
        1,
        status::MALFORMED,
        Vec::new(),
    );
    let state = wallet(&testing::state(&refused));
    assert!(state.pending_deployment.is_none() && state.machine.is_none());
    assert_eq!(refused.event_intents[0].event_name, event::CALL_FAILED);
}

#[test]
fn w6_conflicting_early_certificates_leave_the_machine_unset() {
    let pending = testing::state(&buy_machine(&fresh(), 1));
    let early = testing::state(&nitro_answer(&pending, true, order_success(HW, 17)));
    let conflicting = testing::state(&nitro_answer(&early, true, order_success([0x42; 32], 17)));
    let out = order_callback(
        &conflicting,
        order_destination(),
        1,
        0,
        7u64.to_le_bytes().to_vec(),
    );
    let assigned = testing::state(&out);
    assert!(wallet(&assigned).machine.is_none());
    assert!(out.event_intents.is_empty());
    assert_eq!(
        testing::state(&nitro_answer(&assigned, true, order_success(HW, 17))),
        assigned
    );
    let newer = deployment_body(7, HW, 17, 11, true);
    let joined = nitro_answer(&assigned, true, newer);
    assert_eq!(wallet(&testing::state(&joined)).machine, Some((HW, 17)));
}

#[test]
fn w6_recheck_preserves_paid_lineage_and_requires_later_certification() {
    let s = with_machine(&fresh(), HW, 17);
    let original = wallet(&s).paid_deployment.unwrap();
    for body in [
        order_success(HW, 17),
        deployment_body(0, [0x41; 32], 18, 10, true),
        deployment_body(0, [0x41; 32], 16, 11, true),
    ] {
        let out = nitro_answer(&s, true, body);
        assert_eq!(testing::state(&out), s);
        assert!(out.event_intents.is_empty());
    }

    let recheck = deployment_body(0, [0x42; 32], 18, 11, true);
    let changed = testing::state(&nitro_answer(&s, true, recheck.clone()));
    let paid = wallet(&changed).paid_deployment.unwrap();
    assert_eq!(
        (
            paid.operator,
            paid.order,
            paid.provider,
            paid.machine_id_sha256
        ),
        (
            original.operator,
            original.order,
            original.provider,
            original.machine_id_sha256
        )
    );
    assert_eq!(wallet(&changed).machine, Some(([0x42; 32], 18)));
    let repeat = nitro_answer(&changed, true, recheck);
    assert_eq!(testing::state(&repeat), changed);
    assert!(repeat.event_intents.is_empty());
}

#[test]
fn w1_only_the_key_holder_sends_and_the_event_uses_the_ingress_nonce() {
    let s0 = fresh();
    let a1 = send_args(a(9), 0x1234, b"payload".to_vec());
    let unauthorized = status::UNAUTHORIZED;
    assert_eq!(
        status(&send(&s0, Caller::External([5; 32]), 1, &a1, NOW)),
        unauthorized
    );
    assert_eq!(
        status(&send(&s0, Caller::Internal(testing::at(9)), 1, &a1, NOW)),
        unauthorized
    );
    let out = send(&s0, Caller::External(key()), 1_700_000_000_123, &a1, NOW);
    let s1 = testing::state(&out);
    assert_eq!(wallet(&s1).nonce, 1_700_000_000_123);
    assert_eq!(
        testing::field(&out.event_intents[0], "nonce"),
        Some(1_700_000_000_123)
    );
    let o = &out.outbound_intents[0];
    assert_eq!(o.destination, avm(a(9)));
    assert_eq!((o.method_id, o.fuel_fee_shells), (0x1234, 33_000));
    assert_eq!(o.body, b"payload");
    assert_eq!(
        o.extra,
        vec![CurrencyAmount {
            currency_id: 2,
            amount: 500
        }]
    );
    testing::state(&send(
        &s1,
        Caller::External(key()),
        1_700_000_000_124,
        &a1,
        NOW,
    ));
}

#[test]
fn value_is_sorted_and_unique_and_may_be_zero() {
    let s = fresh();
    for value in [vec![(7, 1), (2, 1)], vec![(2, 1), (2, 1)]] {
        let mut x = send_args(a(9), 1, vec![]);
        x.value = value
            .into_iter()
            .map(|(currency_id, amount)| Amount {
                currency_id,
                amount,
            })
            .collect();
        assert_eq!(
            refusal(&send(&s, Caller::External(key()), 1, &x, NOW), 1),
            status::MALFORMED
        );
    }
    let mut none = send_args(a(9), 1, vec![]);
    none.value.clear();
    testing::state(&send(&s, Caller::External(key()), 1, &none, NOW));
    let mut zero = send_args(a(9), 1, vec![]);
    zero.value = vec![Amount {
        currency_id: 2,
        amount: 0,
    }];
    let out = send(&s, Caller::External(key()), 1, &zero, NOW);
    assert_eq!(out.outbound_intents[0].extra[0].amount, 0);
}

#[test]
fn offers_and_invoices_carry_the_stored_registration() {
    // W4: `sell` gets the key and the registration, `invoice` only the
    // registration (the stream knows its seller's wallet).
    for (m, key_len) in [(method::MARKET_SELL, 32), (method::STREAM_INVOICE, 0)] {
        let mut forged = vec![0xEE; key_len + REGISTRATION_LEN];
        let tail = if m == method::MARKET_SELL {
            sell_payload(ENDPOINT)[forged.len()..].to_vec()
        } else {
            b"offer-or-certificate".to_vec()
        };
        forged.extend_from_slice(&tail);
        let x = send_args(a(9), m, common::abi_bytes(&forged));
        assert_eq!(
            refusal(&send(&fresh(), Caller::External(key()), 1, &x, NOW), 1),
            status::NOT_ACTIVE
        );
        let s = registered(evidence::VLEK);
        let r = wallet(&s).registration.unwrap();
        let out = send(&s, Caller::External(key()), 1, &x, NOW);
        let body = &out.outbound_intents.last().unwrap().body;
        assert_eq!(body.len(), forged.len() + 4);
        assert_eq!(&body[4..4 + key_len], &key()[..key_len]);
        let written = key_len + REGISTRATION_LEN;
        assert_eq!(
            Registration::from_bytes(&body[4 + key_len..4 + written]).unwrap(),
            r
        );
        assert_eq!(&body[4 + written..], &forged[written..]);
        assert!(body.ends_with(&tail));
        let short = send_args(a(9), m, common::abi_bytes(&vec![0; written - 1]));
        assert_eq!(
            refusal(&send(&s, Caller::External(key()), 1, &short, NOW), 1),
            status::MALFORMED
        );
        let exact = send_args(a(9), m, common::abi_bytes(&vec![0; written]));
        let out = send(&s, Caller::External(key()), 1, &exact, NOW);
        if m == method::MARKET_SELL {
            // G12: a `sell` without its offer fields is malformed.
            assert_eq!(refusal(&out, 1), status::MALFORMED);
        } else {
            assert_eq!(status(&out), 0);
        }
        let late = r.expires_at as u32;
        assert_eq!(
            refusal(&send(&s, Caller::External(key()), 1, &x, late), 1),
            status::NOT_ACTIVE
        );
    }
    let s = registered(evidence::VLEK);
    let forged = vec![0xEE; 40];
    let other = send_args(a(9), method::STREAM_REFUSAL, forged.clone());
    let out = send(&s, Caller::External(key()), 1, &other, NOW);
    assert_eq!(out.outbound_intents.last().unwrap().body, forged);
}

#[test]
fn an_invoice_gets_only_the_registration_and_never_the_key() {
    // S1: the stream checks the invoice's
    // sender against its seller's wallet, so the key bytes are the caller's.
    let s = registered(evidence::VLEK);
    let r = wallet(&s).registration.unwrap().to_bytes();
    let mut body = vec![0x5A; REGISTRATION_LEN];
    let marker = [0xC3; 32];
    body.extend_from_slice(&marker);
    let x = send_args(a(9), method::STREAM_INVOICE, common::abi_bytes(&body));
    let out = send(&s, Caller::External(key()), 1, &x, NOW);
    let sent = &out.outbound_intents.last().unwrap().body;
    assert_eq!(&sent[4..4 + REGISTRATION_LEN], r.as_slice());
    assert_eq!(&sent[4 + REGISTRATION_LEN..], &marker);
    assert!(!sent.windows(32).any(|w| w == key()));
}

#[test]
fn market_sends_declare_the_exact_parameters_and_eligibility_reads() {
    let state = registered(evidence::VLEK);
    let book = k1::book(
        &shared(),
        &tee_market_api::ModelName::new(b"model").unwrap(),
        0,
    );
    let stream = Address::new(book.dapp_id(), [9; 32]);
    let boosts = k1::boosts(&shared(), &me());
    let parameters = k1::parameters(&shared());
    let class = tee_market_api::blake3::hash(event::PARAMS_MARKET.as_bytes());
    let class = u64::from_le_bytes(class[..8].try_into().unwrap());
    let order = OrderArgs {
        seller_wallet: me(),
        provider: vec![0xD1; 32],
        buyer_pubkey: [9; 32],
        buyer_box_pubkey: [7; 32],
        rates: deal_terms(me(), me()).seller.rates,
        covered: None,
        protected: None,
    };
    let receive = tee_market_api::RECEIVE_BODY.to_vec();
    for (to, method, body, has_read) in [
        (
            book,
            method::MARKET_SELL,
            common::abi_bytes(&sell_payload(ENDPOINT)),
            true,
        ),
        (book, method::MARKET_ORDER, order.to_body(), true),
        (book, method::RECEIVE, receive.clone(), true),
        (
            stream,
            method::STREAM_INVOICE,
            common::abi_bytes(&[0; REGISTRATION_LEN]),
            true,
        ),
        (stream, method::STREAM_REFUSAL, common::abi_bytes(&[]), true),
        (stream, method::RECEIVE, receive.clone(), false),
        (stream, method::STREAM_CLOSE, common::abi_bytes(&[]), false),
        (boosts, method::RECEIVE, receive.clone(), false),
        (parameters, method::RECEIVE, receive.clone(), false),
        (me(), method::RECEIVE, receive, false),
        (
            book,
            method::MARKET_WITHDRAW,
            WithdrawArgs {
                provider: vec![0xD1; 32],
            }
            .to_body(),
            false,
        ),
    ] {
        let args = send_args(to, method, body);
        let out = send(&state, Caller::External(key()), 1, &args, NOW);
        assert_eq!(out.status_code, 0);
        let index = out.outbound_intents.len() - 1;
        let sent = &out.outbound_intents[index];
        assert_eq!(
            (sent.destination, sent.method_id, sent.fuel_fee_shells),
            (avm(to), method, args.fuel)
        );
        if has_read {
            let mut reads = Vec::new();
            if to == book || matches!(method, method::STREAM_INVOICE | method::STREAM_REFUSAL) {
                reads.push(InternalEventReadRequest {
                    source: avm(parameters),
                    event_class: class,
                });
                reads.push(InternalEventReadRequest {
                    source: avm(parameters),
                    event_class: tee_market_api::BOOK_CODE_EVENT_CLASS,
                });
            }
            if matches!(
                method,
                method::MARKET_SELL | method::MARKET_ORDER | method::STREAM_INVOICE
            ) {
                reads.push(InternalEventReadRequest {
                    source: avm(k1::mining_root(&shared())),
                    event_class: tee_market_api::ELIGIBILITY_EVENT_CLASS,
                });
            }
            reads.sort_by_key(|r| (r.source.dapp_id, r.source.account_id, r.event_class));
            assert_eq!(
                out.outbound_event_reads,
                [EventReadEntry {
                    outbound_index: index as u32,
                    reads,
                }]
            );
        } else {
            assert!(out.outbound_event_reads.is_empty());
        }
    }
}

#[test]
fn verified_only_from_the_three_verifiers() {
    let s = fresh();
    let v = verified_args(platform::SNP, evidence::VLEK);
    let unauthorized = status::UNAUTHORIZED;
    assert_eq!(status(&verified(&s, a(9), &v)), unauthorized);
    for p in [platform::TDX, platform::NITRO] {
        testing::state(&verified(&s, verifier(p), &v));
    }
    let garbage = testing::call::<Wallet>(
        &s,
        Call::new(
            avm(me()),
            Caller::Internal(avm(a(9))),
            method::TEE_VERIFIED,
            b"x".to_vec(),
            NOW,
        ),
    );
    assert_eq!(status(&garbage), unauthorized);
    let mut bad = v.clone();
    bad.tee.platform = 9;
    assert_eq!(
        status(&verified(&s, verifier(platform::SNP), &bad)),
        status::MALFORMED
    );
    let ext = testing::call::<Wallet>(
        &s,
        Call::new(
            avm(me()),
            Caller::External(key()),
            method::TEE_VERIFIED,
            v.to_bytes(),
            NOW,
        ),
    );
    assert_eq!(status(&ext), unauthorized);
    for p in [platform::SNP, platform::TDX, platform::NITRO] {
        testing::state(&verified(
            &s,
            verifier(p),
            &verified_args(p, evidence::VLEK),
        ));
    }
    // W3: `none` registers the machine a deployment answer named (W6), and
    // only from that platform's own verifier contract.
    for p in [platform::SNP, platform::TDX] {
        let s = with_machine(&s, proven(HW, p), 1_860_000_000);
        let none = verified_args(p, evidence::NONE);
        let w = wallet(&testing::state(&verified(&s, verifier(p), &none)));
        assert_eq!(
            (w.registration.unwrap().platform, w.proven_hw),
            (p, Some((proven(HW, p), 1_860_000_000)))
        );
    }
}

#[test]
fn every_binding_check_refuses() {
    let s = fresh();
    let bad_binding = status::BAD_BINDING;
    let from = verifier(platform::SNP);
    let cases: Vec<fn(&mut VerifiedArgs)> = vec![
        |v| v.submitter = a(1),
        |v| {
            v.binding.owner_contract = a(1);
            sign(&mut v.binding, &miner());
        },
        |v| {
            v.binding.network = [0; 32];
            sign(&mut v.binding, &miner());
        },
        |v| v.tee.miner_pubkey = [3; 32],
        |v| v.binding.miner_sig[5] ^= 1,
        |v| v.binding.nonce[0] ^= 1,
        |v| sign(&mut v.binding, &SigningKey::from_bytes(&[8; 32])),
    ];
    for (i, mutate) in cases.into_iter().enumerate() {
        let mut v = verified_args(platform::SNP, evidence::VLEK);
        mutate(&mut v);
        assert_eq!(status(&verified(&s, from, &v)), bad_binding, "case {i}");
    }
    let mut other_owner = verified_args(platform::SNP, evidence::VLEK);
    other_owner.binding.owner_pubkey = [3; 32];
    sign(&mut other_owner.binding, &miner());
    assert_eq!(status(&verified(&s, from, &other_owner)), 0);
}

#[test]
fn the_binding_network_is_the_wallets_gosh() {
    // K1: no network constant; W3 compares the binding's `network` with
    // `gosh`, for a registration and for a module record alike.
    let s = fresh();
    let other_gosh = [3; 32];
    for p in [platform::SNP, platform::TDX, platform::NITRO] {
        let mut v = verified_args(p, evidence::VLEK);
        assert_eq!(v.binding.network, DAPP);
        v.binding.network = other_gosh;
        sign(&mut v.binding, &miner());
        assert_eq!(status(&verified(&s, verifier(p), &v)), status::BAD_BINDING);
    }
    let mut module = module_args();
    module.binding.network = other_gosh;
    sign(&mut module.binding, &owner());
    assert_eq!(
        status(&verified(&s, verifier(platform::NITRO), &module)),
        status::BAD_BINDING
    );
    // A wallet of another `gosh` takes that `gosh`'s bindings, from that
    // `gosh`'s verifiers, and refuses this one's.
    let theirs = k1::shared(&other_gosh, &ids());
    let s = historical_wallet(theirs, key(), false);
    let from = k1::verifier(&theirs, platform::SNP).unwrap();
    let ours = verified_args(platform::SNP, evidence::VLEK);
    assert_eq!(status(&verified(&s, from, &ours)), status::BAD_BINDING);
    let mut v = ours.clone();
    v.binding.network = other_gosh;
    sign(&mut v.binding, &miner());
    assert_eq!(status(&verified(&s, from, &v)), 0);
    assert_eq!(
        status(&verified(&s, verifier(platform::SNP), &v)),
        status::UNAUTHORIZED
    );
}

#[test]
fn attested_platforms_need_the_seller_keys_in_the_manifest() {
    let s = fresh();
    let bad = status::BAD_MANIFEST;
    for p in [platform::SNP, platform::TDX] {
        let mut v = verified_args(p, evidence::VLEK);
        v.tee.wallet_ed25519 = None;
        assert_eq!(status(&verified(&s, verifier(p), &v)), bad);
        v.tee.wallet_ed25519 = Some([4; 32]);
        assert_eq!(status(&verified(&s, verifier(p), &v)), bad);
        let mut v = verified_args(p, evidence::VLEK);
        v.tee.tls_spki_sha256 = None;
        assert_eq!(status(&verified(&s, verifier(p), &v)), bad);
    }
    let mut v = verified_args(platform::NITRO, evidence::NONE);
    v.tee.wallet_ed25519 = None;
    v.tee.tls_spki_sha256 = None;
    let w = wallet(&testing::state(&verified(
        &s,
        verifier(platform::NITRO),
        &v,
    )));
    assert_eq!(w.registration.unwrap().tls_spki_sha256, [0; 32]);
    assert_eq!(w.proven_hw, None);
}

#[test]
fn provider_evidence_or_the_proven_machine() {
    let none = status::NO_PROVIDER_EVIDENCE;
    let from = verifier(platform::SNP);
    assert_eq!(
        status(&verified(
            &fresh(),
            from,
            &verified_args(platform::SNP, evidence::NONE)
        )),
        none
    );
    assert_eq!(
        status(&verified(&fresh(), from, &verified_args(platform::SNP, 7))),
        none
    );
    // A `vlek` registration proves no machine for a later `none` (W3).
    let s = registered(evidence::VLEK);
    assert_eq!(wallet(&s).proven_hw, None);
    let none_args = verified_args(platform::SNP, evidence::NONE);
    assert_eq!(status(&verified(&s, from, &none_args)), none);
    // The machine of a deployment answer (W6), in its `nitro_epoch`.
    let epoch = 1_860_000_000;
    let s = with_machine(&fresh(), proven(HW, platform::SNP), epoch);
    let mut other = verified_args(platform::SNP, evidence::NONE);
    other.tee.hw_identity = [0x78; 32];
    assert_eq!(status(&verified(&s, from, &other)), none);
    let s = testing::state(&verified(&s, from, &none_args));
    assert_eq!(
        wallet(&s).proven_hw,
        Some((proven(HW, platform::SNP), epoch))
    );
    // A renewal on the proven machine needs no new answer.
    let renewed = testing::state(&verified(&s, from, &none_args));
    assert_eq!(
        wallet(&renewed).proven_hw,
        Some((proven(HW, platform::SNP), epoch))
    );
    // After a critical `nitro` change the machine needs a new answer (recheck).
    let mut later = verified_args(platform::SNP, evidence::NONE);
    later.nitro_epoch += 1;
    assert_eq!(status(&verified(&s, from, &later)), none);
    let s = with_machine(&s, proven(HW, platform::SNP), epoch + 1);
    let s = testing::state(&verified(&s, from, &later));
    assert_eq!(
        wallet(&s).proven_hw,
        Some((proven(HW, platform::SNP), epoch + 1))
    );
    // W3: VLEK replaces the registration and clears the proven hardware.
    let mut vlek = verified_args(platform::SNP, evidence::VLEK);
    vlek.tee.hw_identity = [0x78; 32];
    let s2 = testing::state(&verified(&s, from, &vlek));
    assert_eq!(wallet(&s2).proven_hw, None);
}

#[test]
fn registration_platform_is_ascii_data_for_every_platform() {
    for (p, name) in [
        (platform::SNP, b"snp".as_slice()),
        (platform::TDX, b"tdx".as_slice()),
        (platform::NITRO, b"nitro".as_slice()),
    ] {
        let out = verified(&fresh(), verifier(p), &verified_args(p, evidence::VLEK));
        let r = wallet(&testing::state(&out)).registration.unwrap();
        let e = &out.event_intents[0];
        assert_eq!(e.event_name, event::REGISTRATION);
        assert_eq!(
            e.fields_binary,
            common::event_fields(&[
                ("expires_at", EventValue::U64(r.expires_at)),
                ("issued_at", EventValue::U64(r.issued_at)),
                ("miner_pubkey", EventValue::Data(r.miner_pubkey.to_vec())),
                ("platform", EventValue::Data(name.to_vec())),
                ("release_id", EventValue::Data(r.release_id.to_vec())),
                (
                    "tls_spki_sha256",
                    EventValue::Data(r.tls_spki_sha256.to_vec())
                ),
                ("wallet_pubkey", EventValue::Data(key().to_vec())),
            ])
        );
        assert!(testing::event_size(e) <= common::MAX_EVENT_BYTES);
    }
}

#[test]
fn registration_is_stored_and_announced() {
    let out = verified(
        &fresh(),
        verifier(platform::TDX),
        &verified_args(platform::TDX, evidence::VLEK),
    );
    let w = wallet(&testing::state(&out));
    let r = w.registration.unwrap();
    let now = u64::from(NOW);
    assert_eq!(r.issued_at, now);
    assert_eq!(r.expires_at, now + 86_400);
    let mut given = verified_args(platform::TDX, evidence::VLEK);
    given.expires_at = now + 600;
    let w = wallet(&testing::state(&verified(
        &fresh(),
        verifier(platform::TDX),
        &given,
    )));
    assert_eq!(w.registration.unwrap().expires_at, now + 600);
    assert_eq!(
        (r.platform, r.release_id, r.tls_spki_sha256),
        (platform::TDX, [0x52; 32], [0x71; 32])
    );
    assert_eq!(out.event_intents.len(), 1);
    assert_eq!(out.event_intents[0].event_name, event::REGISTRATION);
    assert_eq!(out.event_intents[0].topics, vec![me().0.to_vec()]);
    let mut other_miner = verified_args(platform::TDX, evidence::VLEK);
    let k = SigningKey::from_bytes(&[9; 32]);
    other_miner.tee.miner_pubkey = k.verifying_key().to_bytes();
    other_miner.binding.miner_pubkey = other_miner.tee.miner_pubkey;
    sign(&mut other_miner.binding, &k);
    let s = testing::state(&out);
    let w = wallet(&testing::state(&verified(
        &s,
        verifier(platform::TDX),
        &other_miner,
    )));
    assert_eq!(
        w.registration.unwrap().miner_pubkey,
        other_miner.tee.miner_pubkey
    );
}

#[test]
fn receive_accepts_any_sender_with_an_empty_json_body_and_changes_no_state() {
    let s = registered(evidence::VLEK);
    for from in [Caller::Internal(testing::at(3)), Caller::External([6; 32])] {
        let mut c = Call::new(
            avm(me()),
            from,
            method::RECEIVE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            NOW,
        );
        c.value = vec![(2, 99), (7, 1)];
        assert_eq!(testing::state(&testing::call::<Wallet>(&s, c)), s);
    }
    for body in [
        vec![],
        vec![1, 2, 3],
        common::abi_bytes(b"{\"x\":1}"),
        common::abi_bytes(b"[]"),
    ] {
        let out = testing::call::<Wallet>(
            &s,
            Call::new(
                avm(me()),
                Caller::External(key()),
                method::RECEIVE,
                body,
                NOW,
            ),
        );
        assert_eq!(refusal(&out, 0), status::MALFORMED);
    }
    let unknown = testing::call::<Wallet>(
        &s,
        Call::new(avm(me()), Caller::External(key()), 0x55, vec![], NOW),
    );
    assert_eq!(status(&unknown), status::MALFORMED);
}

/// Native assertions and the same exact input/output bytes for the pinned SDK WASM.
#[test]
fn standard_wallet_receive_accepts_bridge_value_and_emits_existing_receipt() {
    let state = registered(evidence::VLEK);
    let sender = AccountAddress {
        dapp_id: [0xAB; 32],
        account_id: [0xCD; 32],
    };
    let mut vectors = String::new();
    for (name, method_id, body, value) in [
        ("bridge_shell", WALLET_RECEIVE, vec![], vec![(2, 123)]),
        ("bridge_nackl", WALLET_RECEIVE, vec![], vec![(1, 456)]),
        (
            "bridge_mixed",
            WALLET_RECEIVE,
            vec![],
            vec![(1, 123), (2, 456), (3, 789)],
        ),
        (
            "market_receive",
            method::RECEIVE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            vec![(2, 123)],
        ),
        (
            "bridge_arbitrary_body",
            WALLET_RECEIVE,
            vec![1],
            vec![(2, 123)],
        ),
        (
            "bridge_abi_body",
            WALLET_RECEIVE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            vec![(2, 123)],
        ),
    ] {
        let mut call = Call::new(avm(me()), Caller::Internal(sender), method_id, body, NOW);
        let expected = value
            .iter()
            .flat_map(|(id, amount): &(u32, u128)| {
                [id.to_le_bytes().as_slice(), amount.to_le_bytes().as_slice()].concat()
            })
            .collect::<Vec<_>>();
        call.value = value;
        call.fuel = 100_000;
        call.balance = vec![(2, 10_000_000_000)];
        let out = testing::call::<Wallet>(&state, call.clone());
        assert_eq!(status(&out), 0);
        assert_eq!(testing::state(&out), state);
        assert!(out.outbound_intents.is_empty());
        assert!(out.callback_intents.is_empty());
        assert_eq!(names(&out), [event::RECEIVED]);
        let receipt = &out.event_intents[0];
        assert_eq!(receipt.topics, vec![me().0.to_vec()]);
        let fields = testing::fields(receipt);
        assert_eq!(
            fields.iter().find(|f| f.0 == "from").unwrap().1,
            addr(sender).0.to_vec()
        );
        assert_eq!(
            fields.iter().find(|f| f.0 == "amounts").unwrap().1,
            expected
        );
        vectors.push_str(&testing::vector::<Wallet>(name, &state, &call));
    }
    if let Some(path) = std::env::var_os("WALLET_BRIDGE_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}

#[test]
fn fuel_is_whatever_the_key_holder_signs() {
    let mut x = send_args(a(9), 1, vec![]);
    x.fuel = FUEL * 7;
    let out = send(&fresh(), Caller::External(key()), 1, &x, NOW);
    assert_eq!(out.outbound_intents[0].fuel_fee_shells, FUEL * 7);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(500))]

    #[test]
    fn garbage_never_panics(body in proptest::collection::vec(any::<u8>(), 0..700),
                            state in proptest::collection::vec(any::<u8>(), 0..900),
                            m in prop_oneof![Just(method::WALLET_SEND), Just(method::TEE_VERIFIED),
                                             Just(method::RECEIVE), any::<u64>()],
                            internal in any::<bool>()) {
        let from = if internal { Caller::Internal(avm(verifier(platform::SNP))) } else { Caller::External(key()) };
        for s in [state.clone(), fresh()] {
            let out = testing::call::<Wallet>(&s, Call::new(avm(me()), from, m, body.clone(), NOW));
            prop_assert!(status(&out) != 0 || out.state_update.is_some());
        }
    }

    #[test]
    fn a_flipped_binding_byte_never_registers(at in prop_oneof![0usize..192, 256usize..320], bit in 0u8..8) {
        let mut v = verified_args(platform::SNP, evidence::VLEK);
        let mut raw = v.binding.to_bytes();
        raw[at] ^= 1 << bit;
        v.binding = OwnerBinding::from_bytes(&raw).unwrap();
        let out = verified(&fresh(), verifier(platform::SNP), &v);
        prop_assert_ne!(status(&out), 0);
    }
}

#[test]
fn the_declared_key_slot_holds_the_wallet_key_in_every_state() {
    let slot = tee_market_api::WALLET_KEY_OFFSET;
    // The descriptor declares the same slot (gen_abi.py writes it).
    assert!(include_str!("../avm-contract.toml")
        .lines()
        .any(|l| l == format!("owner_key_offset = {slot}")));
    let s0 = fresh();
    assert_eq!(owner_key(&s0, slot), Some(key()));
    let s1 = testing::state(&send(
        &s0,
        Caller::External(key()),
        1,
        &send_args(a(9), 0x1234, b"payload".to_vec()),
        NOW,
    ));
    assert_eq!(owner_key(&s1, slot), Some(key()));
    let s2 = registered(evidence::VLEK);
    assert_eq!(owner_key(&s2, slot), Some(key()));
    assert_eq!(owner_key(&[tee_market_api::ROLE_PUBLICATION], slot), None);
}

const MODEL: [u8; 32] = [
    147, 114, 196, 112, 238, 173, 213, 236, 217, 195, 199, 76, 43, 60, 182, 51, 248, 226, 242, 250,
    215, 153, 37, 10, 15, 112, 214, 82, 182, 184, 37, 228,
];

fn book() -> Address {
    k1::book(
        &shared(),
        &tee_market_api::ModelName::new(b"model").unwrap(),
        0,
    )
}

fn deal_terms(buyer: Address, seller: Address) -> StreamTerms {
    StreamTerms {
        model_hash: MODEL,
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        buyer_wallet: buyer,
        buyer_pubkey: [0xb0; 32],
        buyer_box_pubkey: [0xbc; 32],
        seller: tee_market_api::Seller {
            wallet: seller,
            miner_pubkey: [3; 32],
            tls_spki_sha256: [7; 32],
            rates: one_row(2_000_000, 500_000, 8_000_000, 4_096),

            provider: ENDPOINT.to_vec(),
        },
        commission_bp: 50,
        deal_money: 50_000_000,
        handover_backing: 50_000_000,
        covered: None,
        protected: None,
    }
}

/// The deal's stream: in its book's DApp, owner the book, salt the counter.
fn stream_of(terms: &StreamTerms) -> Address {
    let book = k1::book(&shared(), &terms.model_name, terms.flags);
    k1::stream(&book, &testing::stream_code().package_id, 7, terms)
}

fn opened_body(role: u8, terms: &StreamTerms, money: u128) -> Vec<u8> {
    DealOpenedArgs {
        role,
        model_hash: terms.model_hash,
        model_name: terms.model_name,
        flags: terms.flags,
        money,
        rates: terms.seller.rates.clone(),
    }
    .to_body()
}

fn ended_body(role: u8, terms: &StreamTerms, refunded: u128, paid_total: u128) -> Vec<u8> {
    DealEndedArgs {
        role,
        model_hash: terms.model_hash,
        model_name: terms.model_name,
        flags: terms.flags,
        refunded,
        paid_total,
        opened: true,
    }
    .to_body()
}

fn from_stream(s: &[u8], from: Address, method: u64, body: Vec<u8>) -> MessageOutput {
    // G6: the wallet funds one Boosts message, which AVM debits within its
    // DApp too.
    let mut c = Call::new(avm(me()), Caller::Internal(avm(from)), method, body, NOW);
    c.balance = vec![(SHELL_CURRENCY_ID, tee_market_api::BOOSTS_CREDIT_ROUTE)];
    testing::call::<Wallet>(s, c)
}

#[test]
fn an_order_sent_through_the_wallet_is_announced() {
    let book = a(40);
    let seller = a(41);
    let order = OrderArgs {
        seller_wallet: seller,
        provider: vec![0xD1; 32],
        buyer_pubkey: [9; 32],
        buyer_box_pubkey: [0xbc; 32],
        rates: one_row(1, 1, 1, 4_096),

        covered: None,
        protected: None,
    };
    let out = send(
        &fresh(),
        Caller::External(key()),
        1,
        &send_args(book, method::MARKET_ORDER, order.to_body()),
        NOW,
    );
    assert_eq!(status(&out), 0);
    // Owner decision of 24.11.2026: the order goes as signed.
    assert_eq!(out.outbound_intents[0].body, order.to_body());
    // Canon 3.1: no tee.deal.ordered; the send is the wallet's only event.
    let e = &out.event_intents;
    assert_eq!((e.len(), e[0].event_name.as_str()), (1, event::WALLET_SENT));
    let broken = send(
        &fresh(),
        Caller::External(key()),
        1,
        &send_args(book, method::MARKET_ORDER, vec![1, 2, 3]),
        NOW,
    );
    assert_eq!(refusal(&broken, 1), status::MALFORMED);
    let other = send(
        &fresh(),
        Caller::External(key()),
        1,
        &send_args(book, method::STREAM_FUND, Vec::new()),
        NOW,
    );
    assert_eq!(names(&other), [event::WALLET_SENT]);
}

#[test]
fn deal_open_and_end_are_taken_only_from_a_stream_in_the_books_dapp() {
    let s = fresh();
    let other = a(50);
    for (role, terms) in [
        (DEAL_BUYER, deal_terms(me(), other)),
        (DEAL_SELLER, deal_terms(other, me())),
    ] {
        let stream = stream_of(&terms);
        assert_eq!(stream.dapp_id(), book().dapp_id());
        let out = from_stream(
            &s,
            stream,
            method::WALLET_DEAL_OPENED,
            opened_body(role, &terms, 1_000),
        );
        assert_eq!(status(&out), 0);
        // Only a seller's deal counts for its Boosts.
        let mut counted = wallet(&s);
        counted.boosts_deals = u32::from(role == DEAL_SELLER);
        assert_eq!(wallet(&testing::state(&out)), counted);
        assert!(out.event_intents.is_empty());
        let opened = testing::state(&out);
        let out = from_stream(
            &opened,
            stream,
            method::WALLET_DEAL_ENDED,
            ended_body(role, &terms, 300, 600),
        );
        assert_eq!(out.status_code, 0);
        assert_eq!(wallet(&testing::state(&out)).boosts_deals, 0);
        let e = &out.event_intents[0];
        assert_eq!(e.event_name, event::DEAL_ENDED);
        assert_eq!(e.topics, vec![me().0.to_vec()]);
        assert_eq!(
            testing::fields(e),
            vec![
                ("refunded".into(), 300u128.to_le_bytes().to_vec()),
                ("stream".into(), stream.0.to_vec()),
            ]
        );
        // K1 line 11: any sender in the book's DApp other than the book is
        // one of its streams (only the book deploys there).
        let sibling = k1::stream(&book(), &testing::stream_code().package_id, 8, &terms);
        let mut other_model = terms.clone();
        other_model.model_name = tee_market_api::ModelName::new(b"other").unwrap();
        other_model.model_hash = common::crypto::sha256(other_model.model_name.as_bytes());
        let foreign = stream_of(&other_model);
        let mut mismatched = terms.clone();
        mismatched.model_name = other_model.model_name;
        for method in [method::WALLET_DEAL_OPENED, method::WALLET_DEAL_ENDED] {
            let body = |t: &StreamTerms, r: u8| {
                if method == method::WALLET_DEAL_OPENED {
                    opened_body(r, t, 1_000)
                } else {
                    ended_body(r, t, 300, 600)
                }
            };
            assert_eq!(
                status(&from_stream(&s, sibling, method, body(&terms, role))),
                0
            );
            for (from, body, code) in [
                (other, body(&terms, role), status::UNAUTHORIZED),
                (me(), body(&terms, role), status::UNAUTHORIZED),
                (book(), body(&terms, role), status::UNAUTHORIZED),
                (foreign, body(&terms, role), status::UNAUTHORIZED),
                (stream, body(&other_model, role), status::UNAUTHORIZED),
                (stream, body(&mismatched, role), status::UNAUTHORIZED),
                (stream, body(&terms, 2), status::MALFORMED),
                (stream, vec![1, 2, 3], status::MALFORMED),
            ] {
                let out = from_stream(&s, from, method, body);
                assert_eq!(status(&out), code);
                assert!(out.event_intents.is_empty() && out.state_update.is_none());
            }
        }
    }
}

#[test]
fn a_deal_signal_from_another_dapp_or_from_the_book_itself_is_refused() {
    // The DApp proof (K1 line 11): `sender.dapp_id == book.dapp_id` and
    // `sender != book`. Same account ids in another DApp prove nothing.
    let s = fresh();
    let terms = deal_terms(a(50), me());
    let stream = stream_of(&terms);
    let book = book();
    let senders = [
        book,
        Address::new([7; 32], stream.account_id()),
        Address::new(stream.account_id(), stream.account_id()),
        Address::new(me().dapp_id(), stream.account_id()),
        Address::new([7; 32], book.account_id()),
        k1::stream(&a(60), &testing::stream_code().package_id, 7, &terms),
    ];
    let funding = 0; // The stream paid carries no money.
    for from in senders {
        for (method, body) in [
            (
                method::WALLET_DEAL_OPENED,
                opened_body(DEAL_SELLER, &terms, 1),
            ),
            (
                method::WALLET_DEAL_ENDED,
                ended_body(DEAL_SELLER, &terms, 0, 5),
            ),
        ] {
            let out = from_stream(&s, from, method, body);
            assert_eq!(status(&out), status::UNAUTHORIZED, "{from:?}");
        }
        let out = testing::call::<Wallet>(
            &s,
            paid_call(
                from,
                paid_body(&terms, 5),
                NOW + 100,
                funding,
                10u128.pow(12),
            ),
        );
        assert_eq!(status(&out), status::UNAUTHORIZED, "{from:?}");
    }
    let out = testing::call::<Wallet>(
        &s,
        paid_call(
            stream,
            paid_body(&terms, 5),
            NOW + 100,
            funding,
            10u128.pow(12),
        ),
    );
    assert_eq!(status(&out), 0);
}

#[test]
fn wallet_deploys_canonical_local_boosts_and_owner_can_address_it() {
    let (address, id, deployed) = owner_init_for(&shared(), false);
    assert!(deployed.callback_intents.is_empty());
    let child = k1::boosts(&shared(), &address);
    let intent = &deployed.outbound_intents[0];
    assert_eq!(intent.destination, avm(child));
    assert_eq!(intent.fuel_fee_shells, tee_market_api::BOOSTS_INIT_FUEL);
    assert_eq!(
        intent.extra,
        common::shell(tee_market_api::BOOSTS_DEPLOY_FUNDING)
    );
    let mut expected = k1::deploy_envelope(
        &boosts_code(),
        &address.account_id(),
        &k1::boosts_salt(),
        &k1::boosts_init(&shared()),
    );
    let metadata = common::event_fields(&[("wallet_key", EventValue::Data(id.to_vec()))]);
    expected[284..286].copy_from_slice(&(metadata.len() as u16).to_le_bytes());
    expected.extend_from_slice(&metadata);
    assert_eq!(intent.body, expected);
    // Existing historical account scope of the following command checks.
    let boosts = k1::boosts(&shared(), &me());
    let out = send(
        &fresh(),
        Caller::External(key()),
        1,
        &send_args(boosts, method::BOOSTS_WITHDRAW, Vec::new()),
        NOW,
    );
    assert_eq!(out.status_code, 0);
    assert_eq!(out.outbound_intents[0].destination, avm(boosts));
    assert_eq!(
        out.outbound_intents.last().unwrap().fuel_fee_shells,
        MINING_FUEL
    );
    for method in [method::BOOSTS_COUNTS, method::BOOSTS_PAID] {
        let out = send(
            &fresh(),
            Caller::External(key()),
            1,
            &send_args(boosts, method, Vec::new()),
            NOW,
        );
        assert_eq!(refusal(&out, 1), status::UNAUTHORIZED);
    }
}

#[test]
fn only_k1_book_can_forward_offer_counters_to_local_boosts() {
    let s = fresh();
    let notice = OfferNotice {
        model_hash: [
            147, 114, 196, 112, 238, 173, 213, 236, 217, 195, 199, 76, 43, 60, 182, 51, 248, 226,
            242, 250, 215, 153, 37, 10, 15, 112, 214, 82, 182, 184, 37, 228,
        ],
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        earned_from: 0,
        earned_to: 0,
        endpoint: [0x9d; 32],
    };
    let book = k1::book(&shared(), &notice.model_name, 0);
    for (method, offers) in [(method::WALLET_OFFER_ON, 1), (method::WALLET_OFFER_OFF, 0)] {
        for caller in [
            a(9),
            me(),
            k1::book(
                &shared(),
                &tee_market_api::ModelName::new(b"other").unwrap(),
                0,
            ),
            Address::new([7; 32], book.account_id()),
        ] {
            let out = from_stream(&s, caller, method, notice.to_body());
            assert_eq!(out.status_code, status::UNAUTHORIZED);
            assert!(out.outbound_intents.is_empty());
        }
        let out = from_stream(&s, book, method, notice.to_body());
        assert_eq!(out.status_code, 0);
        let target = &out.outbound_intents[0];
        assert_eq!(target.destination, avm(k1::boosts(&shared(), &me())));
        assert_eq!(target.method_id, method::BOOSTS_COUNTS);
        assert_eq!(target.fuel_fee_shells, tee_market_api::BOOSTS_CREDIT_FUEL);
        assert_eq!(target.body, counts(offers, 0));
        assert!(target.extra.is_empty());
        assert_eq!(wallet(&testing::state(&out)).boosts_offers, offers);
    }
}

#[test]
fn local_boosts_calls_combine_only_accrued_rent_with_the_actual_message() {
    let s = fresh();
    let notice = OfferNotice {
        model_hash: [
            147, 114, 196, 112, 238, 173, 213, 236, 217, 195, 199, 76, 43, 60, 182, 51, 248, 226,
            242, 250, 215, 153, 37, 10, 15, 112, 214, 82, 182, 184, 37, 228,
        ],
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        earned_from: 0,
        earned_to: 0,
        endpoint: [0x9d; 32],
    };
    let book = k1::book(&shared(), &notice.model_name, 0);
    let rate = tee_market_api::BOOSTS_RENT_BYTES;
    let mut c = Call::new(
        avm(me()),
        Caller::Internal(avm(book)),
        method::WALLET_OFFER_ON,
        notice.to_body(),
        NOW + 100,
    );
    c.balance = vec![(
        SHELL_CURRENCY_ID,
        tee_market_api::BOOSTS_CREDIT_ROUTE + rate * 100,
    )];
    let out = testing::call::<Wallet>(&s, c.clone());
    assert_eq!(out.status_code, 0);
    assert_eq!(out.outbound_intents.len(), 1);
    let top_up = &out.outbound_intents[0];
    assert_eq!(top_up.method_id, method::BOOSTS_COUNTS);
    assert_eq!(top_up.extra[0].amount, rate * 100);
    assert_eq!(top_up.fuel_fee_shells, tee_market_api::BOOSTS_CREDIT_FUEL);
    // The first real notification itself funds native precharge. No extra
    // receive or advance is emitted; the paid-through clock is in the state.
    assert!(out.event_intents.is_empty());
    let raw = testing::state(&out);
    assert_eq!(wallet(&raw).boosts_at, u64::from(NOW + 100));
    let second = testing::call::<Wallet>(&raw, c.clone());
    assert_eq!(
        second.outbound_intents.len(),
        1,
        "no repeated rent for the same second"
    );
    // Review 24.11: a Boosts in rent debt runs no message, and a partial
    // top-up is itself an unpaid attempt. A balance short of the rent up to
    // now sends the Boosts nothing; the counts wait for a funded operation.
    for balance in [rate * 99 + 7, 0] {
        c.balance = vec![(SHELL_CURRENCY_ID, balance)];
        let out = testing::call::<Wallet>(&s, c.clone());
        assert_eq!(out.status_code, 0);
        assert!(out.outbound_intents.is_empty());
        assert!(out.event_intents.is_empty());
        let w = wallet(&testing::state(&out));
        assert_eq!((w.boosts_at, w.boosts_offers), (u64::from(NOW), 1));
        assert!(w.boosts_counts_due);
    }
    // G6: the counts message's own fixed funding comes on top of the rent.
    c.balance = vec![(
        SHELL_CURRENCY_ID,
        rate * 100 + tee_market_api::BOOSTS_CREDIT_ROUTE,
    )];
    let out = testing::call::<Wallet>(&s, c.clone());
    assert_eq!(out.outbound_intents[0].extra[0].amount, rate * 100);
    assert_eq!(out.outbound_intents[0].method_id, method::BOOSTS_COUNTS);
    assert_eq!(
        wallet(&testing::state(&out)).boosts_at,
        u64::from(NOW + 100)
    );
    // An owner command to the wallet's own Boosts keeps its attached SHELL
    // and callback fee. The rest is available to pay rent.
    let mut args = send_args(
        k1::boosts(&shared(), &me()),
        method::BOOSTS_GET_REWARD,
        common::abi_bytes(&[]),
    );
    args.value = vec![Amount {
        currency_id: SHELL_CURRENCY_ID,
        amount: 50_000,
    }];
    let mut c = Call::new(
        avm(me()),
        Caller::External(key()),
        method::WALLET_SEND,
        args.to_body(),
        NOW + 100,
    );
    // The separate Boosts rent allocation preserves the fixed reserve.
    let kept = 50_000 + CALLBACK_FEE + tee_market_api::MINING_ROUTE;
    c.balance = vec![(SHELL_CURRENCY_ID, kept + rate * 110)];
    let out = testing::call::<Wallet>(&s, c.clone());
    assert_eq!(out.status_code, 0);
    assert_eq!(out.outbound_intents.len(), 1);
    let cmd = &out.outbound_intents[0];
    assert_eq!(cmd.method_id, method::BOOSTS_GET_REWARD);
    assert!(
        common::empty_body(&cmd.body).is_ok(),
        "no key is appended any more"
    );
    assert_eq!(cmd.extra[0].amount, 50_000 + rate * 100);
    assert_eq!(out.callback_intents[0].outbound_index, 0);
    // The extra ten seconds of available balance are not prepaid as rent.
    // Review of 37e6515: when the rest does not reach now, the command is a
    // refused send, so an underfunded wallet sends its Boosts nothing.
    c.balance = vec![(SHELL_CURRENCY_ID, kept + rate * 99)];
    let out = testing::call::<Wallet>(&s, c);
    assert_eq!(refusal(&out, 1), status::NOT_COVERED);
}

#[test]
fn a_boosts_operation_after_a_long_idle_gap_pays_only_accrued_rent() {
    // The first operation after an idle gap pays exactly the accrued rent.
    // Same-second operations have no rent advance or repeated payment.
    let rate = tee_market_api::BOOSTS_RENT_BYTES;
    let notice = OfferNotice {
        model_hash: [
            147, 114, 196, 112, 238, 173, 213, 236, 217, 195, 199, 76, 43, 60, 182, 51, 248, 226,
            242, 250, 215, 153, 37, 10, 15, 112, 214, 82, 182, 184, 37, 228,
        ],
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        earned_from: 0,
        earned_to: 0,
        endpoint: [0x9d; 32],
    };
    let book = k1::book(&shared(), &notice.model_name, 0);
    let call = |state: &[u8], at: u32, m: u64| {
        let mut c = Call::new(
            avm(me()),
            Caller::Internal(avm(book)),
            m,
            notice.to_body(),
            at,
        );
        c.balance = vec![(SHELL_CURRENCY_ID, 10u128.pow(12))];
        let out = testing::call::<Wallet>(state, c);
        assert_eq!(out.status_code, 0);
        out
    };
    let first = call(&fresh(), NOW, method::WALLET_OFFER_ON);
    assert_eq!(rent_of(&first), 0);
    let paid = testing::state(&first);
    assert_eq!(wallet(&paid).boosts_at, u64::from(NOW));
    // Thirty idle days: all thirty days are due.
    let gap = 30 * 86_400;
    let late = call(&paid, NOW + gap, method::WALLET_OFFER_OFF);
    let top_up = &late.outbound_intents[0];
    assert_eq!(top_up.method_id, method::BOOSTS_COUNTS);
    assert_eq!(top_up.fuel_fee_shells, tee_market_api::BOOSTS_CREDIT_FUEL);
    assert_eq!(top_up.extra[0].amount, rate * u128::from(gap));
    assert_eq!(late.outbound_intents.len(), 1);
    let after = testing::state(&late);
    assert_eq!(wallet(&after).boosts_at, u64::from(NOW + gap));
    // Ten minutes later only those ten minutes are due.
    let soon = call(&after, NOW + gap + 600, method::WALLET_OFFER_ON);
    assert_eq!(soon.outbound_intents[0].extra[0].amount, rate * 600);
}

#[test]
fn boosts_rent_is_sized_to_the_bounded_fixed_state() {
    assert_eq!(tee_market_api::BOOSTS_RENT_BYTES, 640);
    assert_eq!(tee_market_api::BOOSTS_PORTION_BYTES, 49);
}

fn paid_body(terms: &StreamTerms, amount: u128) -> Vec<u8> {
    PaidArgs {
        model_hash: terms.model_hash,
        model_name: terms.model_name,
        flags: terms.flags,
        totals: tee_market_api::EpochTotals {
            epoch: 9,
            input: 100,
            cached: 0,
            output: 10,
            amount,
            commission: 1,
            paid_n: 1,
            refused_n: 0,
        },
        provider_id: [0x9d; 32],
    }
    .to_body()
}

fn paid_call(from: Address, body: Vec<u8>, at: u32, value: u128, balance: u128) -> Call {
    let mut c = Call::new(
        avm(me()),
        Caller::Internal(avm(from)),
        method::WALLET_PAID,
        body,
        at,
    );
    if value > 0 {
        c.value = vec![(SHELL_CURRENCY_ID, value)];
    }
    c.balance = vec![(SHELL_CURRENCY_ID, balance)];
    c
}

#[test]
fn a_delivery_combines_fixed_funding_and_only_pre_operation_accrued_rent() {
    let rate = tee_market_api::BOOSTS_RENT_BYTES;
    let s = fresh();
    let terms = deal_terms(a(50), me());
    let stream = stream_of(&terms);
    let boosts = k1::boosts(&shared(), &me());
    let gap = 9 * 86_400;
    let out = testing::call::<Wallet>(
        &s,
        paid_call(stream, paid_body(&terms, 500), NOW + gap, 0, 10u128.pow(12)),
    );
    assert_eq!(out.status_code, 0);
    assert_eq!(out.outbound_intents.len(), 1);
    let work = &out.outbound_intents[0];
    assert_eq!(work.destination, avm(boosts));
    assert_eq!(work.method_id, method::BOOSTS_PAID);
    assert_eq!(work.fuel_fee_shells, tee_market_api::BOOSTS_PAID_FUEL);
    assert_eq!(work.extra.len(), 1);
    // New portion bytes have no elapsed rent or separate deposit yet.
    assert_eq!(
        work.extra[0].amount,
        tee_market_api::BOOSTS_PAID_ATTACHMENT + rate * u128::from(gap)
    );
    assert!(out.callback_intents.is_empty());
    let p = BoostsPaidArgs::from_body(&work.body).unwrap();
    assert_eq!(
        (p.stream, p.model_hash, p.wallet_key),
        (stream, terms.model_hash, key())
    );
    assert_eq!(
        (p.totals.amount, p.totals.paid_n, p.totals.epoch),
        (500, 1, 9)
    );
    assert!(out.event_intents.is_empty());
    let raw = testing::state(&out);
    assert_eq!(wallet(&raw).boosts_at, u64::from(NOW + gap));
    assert_eq!(wallet(&raw).boosts_portions, [1, 0, 0]);
    let out = testing::call::<Wallet>(
        &raw,
        paid_call(
            stream,
            paid_body(&terms, 5),
            NOW + gap + 60,
            0,
            10u128.pow(12),
        ),
    );
    assert_eq!(out.outbound_intents.len(), 1);
    assert_eq!(
        out.outbound_intents[0].extra[0].amount,
        tee_market_api::BOOSTS_PAID_ATTACHMENT + (rate + tee_market_api::BOOSTS_PORTION_BYTES) * 60
    );
    let out = testing::call::<Wallet>(
        &s,
        paid_call(stream, paid_body(&terms, 5), NOW + 10, 0, 10u128.pow(12)),
    );
    assert_eq!(out.status_code, 0);
    assert_eq!(out.outbound_intents.len(), 1);
    assert_eq!(out.outbound_intents[0].method_id, method::BOOSTS_PAID);
    assert_eq!(
        out.outbound_intents[0].extra[0].amount,
        tee_market_api::BOOSTS_PAID_ATTACHMENT + rate * 10
    );
}

/// Rent component in these fixtures, which carry no optional earned-interval
/// funding or arbitrary owner value except the fixed purchase amount.
fn rent_component(o: &OutboundIntent) -> u128 {
    let shell: u128 = o
        .extra
        .iter()
        .filter(|v| v.currency_id == SHELL_CURRENCY_ID)
        .map(|v| v.amount)
        .sum();
    shell.saturating_sub(match o.method_id {
        method::BOOSTS_PAID => tee_market_api::BOOSTS_PAID_ATTACHMENT,
        method::BOOSTS_BUY => tee_market_api::BOOSTS_BUY_ATTACHMENT,
        _ => 0,
    })
}

fn rent_of(out: &MessageOutput) -> u128 {
    out.outbound_intents
        .iter()
        .filter(|o| o.destination == avm(k1::boosts(&shared(), &me())))
        .map(rent_component)
        .sum()
}

fn seller_ended(terms: &StreamTerms, at: u32, seq: u32, balance: u128) -> Call {
    let stream = stream_of(terms);
    let mut c = Call::new(
        avm(me()),
        Caller::Internal(avm(stream)),
        method::WALLET_DEAL_ENDED,
        ended_body(DEAL_SELLER, terms, 0, 5),
        at,
    );
    c.balance = vec![(SHELL_CURRENCY_ID, balance)];
    c.seq_no = seq;
    c
}

#[test]
fn the_rent_covers_the_portions_the_boosts_still_holds_until_it_deletes_them() {
    let rate = tee_market_api::BOOSTS_RENT_BYTES;
    let bytes = tee_market_api::BOOSTS_PORTION_BYTES;
    let epoch = u32::try_from(tee_market_api::REWARD_EPOCH_BLOCKS).unwrap();
    let terms = deal_terms(a(50), me());
    let stream = stream_of(&terms);
    let funding = 0; // The stream paid carries no money.
    let deliver = |s: &[u8], at: u32, seq: u32| {
        let mut c = paid_call(stream, paid_body(&terms, 5), at, funding, 10u128.pow(12));
        c.seq_no = seq;
        let out = testing::call::<Wallet>(s, c);
        assert_eq!(out.status_code, 0);
        assert_eq!(
            out.outbound_intents.last().unwrap().method_id,
            method::BOOSTS_PAID
        );
        (testing::state(&out), rent_of(&out))
    };
    let mut s = fresh();
    for i in 0..10 {
        (s, _) = deliver(&s, NOW + 60 * i, 5 + i);
    }
    let w = wallet(&s);
    assert_eq!((w.boosts_portions, w.boosts_epoch), ([10, 0, 0], 0));
    let at = w.boosts_at;
    assert_eq!(at, u64::from(NOW + 540));
    // Six idle hours: the Boosts held all ten portions until this delivery
    // reaches it. No storage for the new eleventh portion is prepaid.
    let late = NOW + 6 * 3_600;
    let (held, rent) = deliver(&s, late, 20);
    assert_eq!(rent, (rate + 10 * bytes) * u128::from(u64::from(late) - at));
    assert_eq!(wallet(&held).boosts_portions, [11, 0, 0]);
    // Two epochs later the Boosts still holds them (a portion may reach it an
    // epoch after it was sent); only the minute is due.
    let out = testing::call::<Wallet>(
        &held,
        seller_ended(&terms, late + 60, 2 * epoch + 20, 10u128.pow(12)),
    );
    assert_eq!(out.status_code, 0);
    assert_eq!(rent_of(&out), (rate + 11 * bytes) * 60);
    assert_eq!(out.outbound_intents.len(), 1);
    assert_eq!(out.outbound_intents[0].method_id, method::BOOSTS_COUNTS);
    let ended = testing::state(&out);
    assert_eq!(
        (wallet(&ended).boosts_portions, wallet(&ended).boosts_epoch),
        ([0, 0, 11], u64::from(2 * epoch))
    );
    // The deleting delivery first pays the elapsed minute at the old rate.
    let (cleared, rent) = deliver(&ended, late + 120, 3 * epoch);
    assert_eq!(rent, (rate + 11 * bytes) * 60);
    assert_eq!(wallet(&cleared).boosts_portions, [1, 0, 0]);
    assert_eq!(wallet(&cleared).boosts_at, u64::from(late + 120));
}

#[test]
fn a_delivery_from_anyone_but_a_stream_in_the_books_dapp_is_refused() {
    let s = fresh();
    let other = a(50);
    let terms = deal_terms(other, me());
    let stream = stream_of(&terms);
    let mut other_model = terms.clone();
    other_model.model_name = tee_market_api::ModelName::new(b"other").unwrap();
    other_model.model_hash = common::crypto::sha256(other_model.model_name.as_bytes());
    let foreign = stream_of(&other_model);
    let mut mismatched = terms.clone();
    mismatched.model_name = other_model.model_name;
    let foreign_book = k1::stream(&a(60), &testing::stream_code().package_id, 7, &terms);
    let boosts = k1::boosts(&shared(), &me());
    let funding = 0; // The stream paid carries no money.
    let no_work = |paid_n: u32| {
        let mut p = PaidArgs::from_body(&paid_body(&terms, 5)).unwrap();
        p.totals.paid_n = paid_n;
        p.to_body()
    };
    for (from, body, code) in [
        (other, paid_body(&terms, 5), status::UNAUTHORIZED),
        (boosts, paid_body(&terms, 5), status::UNAUTHORIZED),
        (me(), paid_body(&terms, 5), status::UNAUTHORIZED),
        (book(), paid_body(&terms, 5), status::UNAUTHORIZED),
        (foreign, paid_body(&terms, 5), status::UNAUTHORIZED),
        (stream, paid_body(&other_model, 5), status::UNAUTHORIZED),
        (stream, paid_body(&mismatched, 5), status::UNAUTHORIZED),
        (foreign_book, paid_body(&terms, 5), status::UNAUTHORIZED),
        (stream, paid_body(&terms, 0), status::MALFORMED),
        (stream, no_work(0), status::MALFORMED),
        (stream, vec![1, 2, 3], status::MALFORMED),
    ] {
        let out = testing::call::<Wallet>(
            &s,
            paid_call(from, body, NOW + 100, funding, 10u128.pow(12)),
        );
        assert_eq!(status(&out), code);
        assert!(out.outbound_intents.is_empty() && out.state_update.is_none());
    }
    // The owner cannot forge a delivery to its Boosts either.
    let out = send(
        &s,
        Caller::External(key()),
        1,
        &send_args(boosts, method::BOOSTS_PAID, paid_body(&terms, 5)),
        NOW,
    );
    assert_eq!(refusal(&out, 1), status::UNAUTHORIZED);
}

#[test]
fn a_paid_signal_requires_exact_length_framing_and_has_no_tag() {
    let s = fresh();
    let terms = deal_terms(a(50), me());
    let stream = stream_of(&terms);
    let funding = 0; // The stream paid carries no money.
    let body = paid_body(&terms, 5);
    let raw = body[4..].to_vec();
    let mut tagged = vec![1];
    tagged.extend_from_slice(&raw);
    let mut trailing = body.clone();
    trailing.push(0);
    for malformed in [raw, common::abi_bytes(&tagged), trailing, vec![0, 0, 0]] {
        // From the genuine stream and from anyone else alike.
        for from in [stream, a(9)] {
            let out = testing::call::<Wallet>(
                &s,
                paid_call(from, malformed.clone(), NOW + 100, funding, 10u128.pow(12)),
            );
            assert_eq!(status(&out), status::MALFORMED);
        }
    }
    let out = testing::call::<Wallet>(
        &s,
        paid_call(stream, body, NOW + 100, funding, 10u128.pow(12)),
    );
    assert_eq!(status(&out), 0);
}

#[test]
fn deal_open_emits_nothing_and_deal_end_retains_only_consumed_fields() {
    let terms = deal_terms(me(), a(50));
    let stream = stream_of(&terms);
    let s = fresh();
    let out = from_stream(
        &s,
        stream,
        method::WALLET_DEAL_OPENED,
        opened_body(DEAL_BUYER, &terms, u128::MAX),
    );
    let out2 = from_stream(
        &s,
        stream,
        method::WALLET_DEAL_ENDED,
        ended_body(DEAL_BUYER, &terms, u128::MAX, u128::MAX),
    );
    assert!(out.event_intents.is_empty());
    assert_eq!(out2.event_intents.len(), 1);
    assert_eq!(testing::field(&out2.event_intents[0], "paid_total"), None);
    for e in out.event_intents.iter().chain(&out2.event_intents) {
        assert!(testing::event_size(e) <= common::MAX_EVENT_BYTES);
    }
}

#[test]
fn every_received_currency_can_be_recovered_by_the_key_holder() {
    let s = fresh();
    let value = vec![(2, 99), (7, 123), (11, 456)];
    let mut c = Call::new(
        avm(me()),
        Caller::Internal(testing::at(3)),
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
        NOW,
    );
    c.value = value.clone();
    let received = testing::state(&testing::call::<Wallet>(&s, c));
    let mut a = send_args(a(9), method::RECEIVE, vec![]);
    a.value = value
        .iter()
        .map(|&(currency_id, amount)| Amount {
            currency_id,
            amount,
        })
        .collect();
    let mut c = Call::new(
        avm(me()),
        Caller::External(key()),
        method::WALLET_SEND,
        a.to_body(),
        NOW,
    );
    c.balance = value.clone();
    c.balance[0].1 += a.fuel + common::DELIVERY_FEE + CALLBACK_FEE;
    let out = testing::call::<Wallet>(&received, c);
    assert_eq!(out.status_code, 0);
    assert_eq!(
        out.outbound_intents[0]
            .extra
            .iter()
            .map(|a| (a.currency_id, a.amount))
            .collect::<Vec<_>>(),
        value
    );
}

#[test]
fn signed_receive_transfer_to_an_arbitrary_address_keeps_plain_transfer_working() {
    let destination = Address::new([0x91; 32], [0x27; 32]);
    let mut args = send_args(
        destination,
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
    );
    args.value = vec![Amount {
        currency_id: SHELL_CURRENCY_ID,
        amount: 99,
    }];
    args.fuel = 0;
    let s = fresh();
    let transfer = |balance| {
        let mut call = Call::new(
            avm(me()),
            Caller::External(key()),
            method::WALLET_SEND,
            args.to_body(),
            NOW,
        );
        call.nonce = 1;
        call.balance = vec![(SHELL_CURRENCY_ID, balance)];
        testing::call::<Wallet>(&s, call)
    };
    // W5: the contract emits the same signed intent; only AVM checks funds.
    assert_eq!(
        transfer(99 - 1).outbound_intents,
        transfer(99).outbound_intents
    );
    let out = transfer(99);
    assert_eq!(status(&out), 0);
    assert_eq!(out.outbound_intents.len(), 1);
    assert!(out.callback_intents.is_empty());
    assert_eq!(out.outbound_intents[0].destination, avm(destination));
    assert_eq!(
        out.outbound_intents[0].extra,
        args.value
            .iter()
            .map(|a| CurrencyAmount {
                currency_id: a.currency_id,
                amount: a.amount,
            })
            .collect::<Vec<_>>()
    );
    assert_eq!(testing::field(&out.event_intents[0], "value"), Some(99));
}

#[test]
fn a_deploy_refuses_foreign_value() {
    let mut c = Call::new(
        avm(me()),
        Caller::External(key()),
        0,
        envelope(
            ids().packages.wallet,
            DAPP,
            &key(),
            &k1::shared_init(&shared()),
        ),
        NOW,
    );
    c.value = vec![(2, 1), (7, 1)];
    let out = testing::init::<Wallet>(c);
    assert_eq!(status(&out), status::MALFORMED);
}

#[test]
fn only_seller_deals_stop_boosts_accrual() {
    let s = fresh();
    let other = a(50);
    for (role, terms, counted) in [
        (DEAL_BUYER, deal_terms(me(), other), false),
        (DEAL_SELLER, deal_terms(other, me()), true),
    ] {
        let stream = stream_of(&terms);
        let open = from_stream(
            &s,
            stream,
            method::WALLET_DEAL_OPENED,
            opened_body(role, &terms, 1),
        );
        assert!(open.event_intents.is_empty());
        let opened = testing::state(&open);
        assert_eq!(wallet(&opened).boosts_deals, u32::from(counted));
        let end = from_stream(
            &opened,
            stream,
            method::WALLET_DEAL_ENDED,
            ended_body(role, &terms, 0, 0),
        );
        assert_eq!(wallet(&testing::state(&end)).boosts_deals, 0);
        assert_eq!(end.event_intents.len(), 1);
        assert_eq!(end.event_intents[0].event_name, event::DEAL_ENDED);
        for (out, deals) in [(&open, 1), (&end, 0)] {
            assert_eq!(out.status_code, 0);
            let sent: Vec<_> = out
                .outbound_intents
                .iter()
                .filter(|o| o.method_id == method::BOOSTS_COUNTS)
                .map(|o| o.body.clone())
                .collect();
            let expected = if counted {
                vec![counts(0, deals)]
            } else {
                vec![]
            };
            assert_eq!(sent, expected, "role {role}");
        }
    }
}

#[test]
fn sales_and_invoices_without_an_actual_boosts_message_do_not_pay_or_advance_rent() {
    let initial = registered(evidence::VLEK);
    let boosts = avm(k1::boosts(&shared(), &me()));
    for (m, body) in [
        (method::STREAM_INVOICE, common::abi_bytes(&vec![0; 400])),
        (
            method::MARKET_SELL,
            common::abi_bytes(&sell_payload(ENDPOINT)),
        ),
    ] {
        let mut c = Call::new(
            avm(me()),
            Caller::External(key()),
            method::WALLET_SEND,
            send_args(a(77), m, body).to_body(),
            NOW + 10,
        );
        c.balance = vec![(
            SHELL_CURRENCY_ID,
            10_000_000_000 + tee_market_api::BOOSTS_CREDIT_ROUTE,
        )];
        let out = testing::call::<Wallet>(&initial, c.clone());
        assert_eq!(out.status_code, 0);
        assert_eq!(out.outbound_intents.len(), 1);
        assert_eq!(out.outbound_intents[0].method_id, m);
        assert_ne!(out.outbound_intents[0].destination, boosts);
        assert_eq!(wallet(&testing::state(&out)).boosts_at, u64::from(NOW));
        // Already-due counts are a real message; they alone carry the rent.
        let mut pending = wallet(&initial);
        pending.boosts_counts_due = true;
        let pending = Account::Wallet(Box::new(pending)).to_bytes();
        let out = testing::call::<Wallet>(&pending, c);
        assert_eq!(out.status_code, 0);
        assert_eq!(out.outbound_intents.len(), 2);
        let counts = &out.outbound_intents[0];
        assert_eq!(
            (counts.destination, counts.method_id),
            (boosts, method::BOOSTS_COUNTS)
        );
        assert_eq!(
            counts.extra,
            common::shell(tee_market_api::BOOSTS_RENT_BYTES * 10)
        );
        assert_eq!(out.outbound_intents[1].method_id, m);
        assert_eq!(wallet(&testing::state(&out)).boosts_at, u64::from(NOW + 10));
    }
}

#[test]
fn steady_deliveries_count_only_the_portions_the_boosts_can_still_hold() {
    // Review 23.11: the count used to fall only after three epochs without a
    // delivery, so a seller delivering every 300 s paid for up to 2,048
    // portions while its Boosts never held more than three. The wallet now
    // keeps a count per reward epoch and drops an epoch's portions once the
    // Boosts has deleted them.
    let rate = tee_market_api::BOOSTS_RENT_BYTES;
    let bytes = tee_market_api::BOOSTS_PORTION_BYTES;
    let terms = deal_terms(a(50), me());
    let stream = stream_of(&terms);
    let funding = 0; // The stream paid carries no money.
    let mut s = fresh();
    let mut total = 0u128;
    for i in 0..288u32 {
        // One delivery per 300 s mining epoch, 900 blocks apart.
        let mut c = paid_call(
            stream,
            paid_body(&terms, 5),
            NOW + 300 * (i + 1),
            funding,
            10u128.pow(13),
        );
        c.seq_no = 5 + 900 * i;
        let out = testing::call::<Wallet>(&s, c);
        assert_eq!(out.status_code, 0);
        total += rent_of(&out);
        s = testing::state(&out);
        let counted: u32 = wallet(&s).boosts_portions.iter().sum();
        // Three 1000-block epochs hold at most four deliveries 900 blocks apart.
        assert!((1..=4).contains(&counted), "{i}: {counted}");
    }
    // Only the elapsed time is paid, with at most four tracked portions.
    let span = 300 * 288;
    assert!(total <= (rate + 4 * bytes) * span, "{total}");
    assert!(total >= rate * span + bytes * (span - 300), "{total}");
}

/// The runtime's rent on a Boosts, mirroring `contracts/boosts` `roll` and
/// `send_old`: rent is charged before WASM at the size the state had since
/// the last charge, then the message rolls the epochs and adds its portion.
/// A `strict` model also keeps the rule measured on the SDK 0.6.5 stand: the
/// charge is taken from a rent-only slice of the Boosts' balance (the actual
/// message also carries its operation funding), and an account
/// left in debt runs no message; an unpaid attempt, a top-up included, counts
/// towards the freeze from the third in a row.
struct BoostsModel {
    epoch_start: u64,
    epoch_start_old: u64,
    taps: u128,
    old_taps: u128,
    at: u64,
    charged: u128,
    strict: bool,
    balance: u128,
    debt: u128,
    unpaid: u32,
    worst: u32,
    offers: u32,
    deals: u32,
    delivered: u32,
    lost: u32,
}

impl BoostsModel {
    fn new(strict: bool) -> Self {
        BoostsModel {
            epoch_start: 0,
            epoch_start_old: 0,
            taps: 0,
            old_taps: 0,
            at: u64::from(NOW),
            charged: 0,
            strict,
            balance: 0,
            debt: 0,
            unpaid: 0,
            worst: 0,
            offers: 0,
            deals: 0,
            delivered: 0,
            lost: 0,
        }
    }

    fn rate(&self) -> u128 {
        tee_market_api::BOOSTS_RENT_BYTES
            + tee_market_api::BOOSTS_PORTION_BYTES * (self.taps + self.old_taps)
    }

    fn send_old(&mut self, cur: u64) {
        if self.epoch_start_old + tee_market_api::REWARD_EPOCH_BLOCKS < cur {
            self.old_taps = 0;
        }
    }

    fn roll(&mut self, block: u64) {
        let cur = block - block % tee_market_api::REWARD_EPOCH_BLOCKS;
        self.send_old(cur);
        if self.epoch_start < cur {
            self.old_taps = core::mem::take(&mut self.taps);
            self.epoch_start_old = self.epoch_start;
            self.epoch_start = cur;
            self.send_old(cur);
        }
    }

    /// Charges the rent up to `time` for a message carrying `rent`; returns
    /// whether the message runs.
    fn charge(&mut self, time: u64, rent: u128) -> bool {
        let due = self.rate() * u128::from(time - self.at);
        self.charged += due;
        self.at = time;
        if !self.strict {
            return true;
        }
        self.debt += due;
        self.balance += rent;
        let take = self.debt.min(self.balance);
        self.debt -= take;
        self.balance -= take;
        if self.debt > 0 {
            self.unpaid += 1;
            self.worst = self.worst.max(self.unpaid);
            return false;
        }
        self.unpaid = 0;
        true
    }

    /// One wallet call's messages to its Boosts, in order, arriving at `time`
    /// in block `block`.
    fn receive(&mut self, out: &MessageOutput, time: u64, block: u64) {
        let boosts = avm(k1::boosts(&shared(), &me()));
        for o in out
            .outbound_intents
            .iter()
            .filter(|o| o.destination == boosts)
        {
            let top_up = o.method_id == method::RECEIVE;
            let rent = rent_component(o);
            if !self.charge(time, rent) {
                if o.method_id == method::BOOSTS_PAID {
                    self.lost += 1;
                }
                continue;
            }
            if top_up {
                continue;
            }
            self.roll(block);
            if o.method_id == method::BOOSTS_COUNTS {
                let c = BoostsCounts::from_body(&o.body).unwrap();
                (self.offers, self.deals) = (c.offers, c.deals);
            } else if o.method_id == method::BOOSTS_PAID {
                self.taps += 1;
                self.delivered += 1;
            }
        }
    }

    /// The rent charged through `until`, at the state the Boosts now holds.
    fn through(&self, until: u64) -> u128 {
        self.charged + self.rate() * u128::from(until.saturating_sub(self.at))
    }
}

/// Sends `out`'s messages to `b` at the call's time and block.
fn reach(b: &mut BoostsModel, out: &MessageOutput, time: u32, block: u32) {
    assert_eq!(out.status_code, 0);
    b.receive(out, time.into(), block.into());
}

fn book_call(m: u64, at: u32, seq: u32, balance: u128) -> Call {
    let notice = OfferNotice {
        model_hash: [
            147, 114, 196, 112, 238, 173, 213, 236, 217, 195, 199, 76, 43, 60, 182, 51, 248, 226,
            242, 250, 215, 153, 37, 10, 15, 112, 214, 82, 182, 184, 37, 228,
        ],
        model_name: tee_market_api::ModelName::new(b"model").unwrap(),
        flags: 0,
        earned_from: 0,
        earned_to: 0,
        endpoint: [0x9d; 32],
    };
    let book = k1::book(&shared(), &notice.model_name, 0);
    let mut c = Call::new(
        avm(me()),
        Caller::Internal(avm(book)),
        m,
        notice.to_body(),
        at,
    );
    c.balance = vec![(SHELL_CURRENCY_ID, balance)];
    c.seq_no = seq;
    c
}

fn seller_opened(terms: &StreamTerms, at: u32, seq: u32, balance: u128) -> Call {
    let stream = stream_of(terms);
    let mut c = Call::new(
        avm(me()),
        Caller::Internal(avm(stream)),
        method::WALLET_DEAL_OPENED,
        opened_body(DEAL_SELLER, terms, 1),
        at,
    );
    c.balance = vec![(SHELL_CURRENCY_ID, balance)];
    c.seq_no = seq;
    c
}

fn owner_call(s: &[u8], to_boosts: SendArgs, at: u32, seq: u32, balance: u128) -> MessageOutput {
    let mut c = Call::new(
        avm(me()),
        Caller::External(key()),
        method::WALLET_SEND,
        to_boosts.to_body(),
        at,
    );
    c.nonce = u64::from(at);
    c.seq_no = seq;
    c.balance = vec![(SHELL_CURRENCY_ID, balance)];
    testing::call::<Wallet>(s, c)
}

fn to_boosts(m: u64, body: Vec<u8>) -> SendArgs {
    let body =
        if (m == method::BOOSTS_GET_REWARD || m == method::BOOSTS_WITHDRAW) && body.is_empty() {
            common::abi_bytes(&body)
        } else {
            body
        };
    SendArgs {
        to: k1::boosts(&shared(), &me()),
        method: m,
        value: vec![],
        fuel: 0,
        body,
    }
}

#[test]
fn a_short_wallet_drops_work_and_later_repairs_counts_without_replaying_it() {
    // Review 24.11: a Boosts in rent debt runs no message (status 56, frozen
    // from the third unpaid attempt). The short wallet used to send the
    // signal anyway, roll its own count and lose the signal, so the counters
    // diverged, the next operations underpaid and the Boosts froze. Here the
    // short wallet sends nothing, keeps the counts due and drops the work.
    // The first fully funded operation repairs the absolute counts only.
    let epoch = u32::try_from(tee_market_api::REWARD_EPOCH_BLOCKS).unwrap();
    let terms = deal_terms(a(50), me());
    let stream = stream_of(&terms);
    let funding = 0; // The stream paid carries no money.
    let rich = 10u128.pow(13);
    let mut b = BoostsModel::new(true);
    let mut s = fresh();
    let step = |s: &mut Vec<u8>, b: &mut BoostsModel, c: Call| {
        let (at, seq) = (c.time, c.seq_no);
        let out = testing::call::<Wallet>(s, c);
        reach(b, &out, at, seq);
        *s = testing::state(&out);
        out
    };
    step(
        &mut s,
        &mut b,
        book_call(method::WALLET_OFFER_ON, NOW, 2, rich),
    );
    step(&mut s, &mut b, seller_opened(&terms, NOW + 10, 3, rich));
    assert_eq!((b.offers, b.deals), (1, 1));
    let mut last = 0;
    for i in 0..10u32 {
        last = NOW + 60 * (i + 1);
        let mut c = paid_call(stream, paid_body(&terms, 5), last, funding, rich);
        c.seq_no = 5 + i;
        step(&mut s, &mut b, c);
    }
    assert_eq!((b.taps, b.delivered), (10, 10));
    let w0 = wallet(&s);
    // Six idle hours; the deal ends three epochs on with 1M SHELL in the
    // wallet, short of the gap's rent at eleven held portions.
    let t1 = last + 6 * 3_600;
    let out = step(
        &mut s,
        &mut b,
        seller_ended(&terms, t1, 3 * epoch + 20, 1_000_000),
    );
    assert!(
        out.outbound_intents.is_empty(),
        "nothing the Boosts cannot run"
    );
    assert_eq!(names(&out), [event::DEAL_ENDED]);
    let w = wallet(&s);
    assert_eq!((w.boosts_offers, w.boosts_deals), (1, 0));
    assert!(w.boosts_counts_due);
    assert_eq!(
        (w.boosts_at, w.boosts_portions, w.boosts_epoch),
        (w0.boosts_at, w0.boosts_portions, w0.boosts_epoch),
        "nothing paid, nothing rolled"
    );
    // The last work arrives just as short and is dropped immediately.
    let mut c = paid_call(
        stream,
        paid_body(&terms, 7),
        t1 + 30,
        funding,
        1_000_000 + funding,
    );
    c.seq_no = 3 * epoch + 25;
    let out = step(&mut s, &mut b, c);
    assert!(out.outbound_intents.is_empty());
    let e = &out.event_intents[0];
    assert_eq!(e.event_name, event::WALLET_BOOSTS_DROPPED);
    assert_eq!(e.topics, vec![me().0.to_vec()]);
    assert_eq!(
        testing::fields(e)
            .into_iter()
            .find(|f| f.0 == "stream")
            .unwrap()
            .1,
        stream.0.to_vec()
    );
    assert_eq!(
        ["amount", "counts", "queued"].map(|f| testing::field(e, f)),
        [Some(7), None, None]
    );
    assert_eq!(testing::fields(e).len(), 2);
    assert_eq!((b.worst, b.lost), (0, 0), "no unpaid attempt so far");
    // A minute later the owner tops the Boosts up through the wallet: the
    // first funded operation pays the whole gap and sends the counts. The
    // dropped delivery cannot reappear.
    let out = owner_call(
        &s,
        to_boosts(method::RECEIVE, tee_market_api::RECEIVE_BODY.to_vec()),
        t1 + 60,
        3 * epoch + 30,
        rich,
    );
    reach(&mut b, &out, t1 + 60, 3 * epoch + 30);
    s = testing::state(&out);
    let sent: Vec<_> = out.outbound_intents.iter().map(|o| o.method_id).collect();
    assert_eq!(sent, [method::BOOSTS_COUNTS, method::RECEIVE]);
    let w = wallet(&s);
    assert!(!w.boosts_counts_due);
    assert_eq!((b.offers, b.deals, b.delivered), (1, 0, 10));
    assert_eq!((b.debt, b.worst, b.lost), (0, 0, 0));
    // The wallet's ledger rolled with the Boosts: its rate is never below
    // what the runtime charges.
    assert!(boosts_rate(&w) >= b.rate());
    // Twelve quiet hours, then the offer is withdrawn: one funded signal.
    let t2 = t1 + 60 + 12 * 3_600;
    step(
        &mut s,
        &mut b,
        book_call(method::WALLET_OFFER_OFF, t2, 40 * epoch, rich),
    );
    // Short again after another twelve hours, then funded five minutes on.
    let t3 = t2 + 12 * 3_600;
    step(
        &mut s,
        &mut b,
        book_call(method::WALLET_OFFER_ON, t3, 60 * epoch, 1_000),
    );
    let mut c = paid_call(stream, paid_body(&terms, 9), t3 + 10, funding, funding);
    c.seq_no = 60 * epoch + 5;
    step(&mut s, &mut b, c);
    assert_eq!((b.offers, b.delivered), (0, 10));
    step(
        &mut s,
        &mut b,
        book_call(method::WALLET_OFFER_OFF, t3 + 300, 60 * epoch + 400, rich),
    );
    let w = wallet(&s);
    assert_eq!((w.boosts_offers, w.boosts_deals), (0, 0));
    assert!(!w.boosts_counts_due);
    assert_eq!((b.offers, b.deals, b.delivered), (0, 0, 10));
    assert_eq!((b.debt, b.worst, b.lost), (0, 0, 0), "never in debt");
    assert_eq!(w.boosts_at, u64::from(t3 + 300));
}

#[test]
fn underfunded_paid_delivery_is_dropped_without_a_queue() {
    let terms = deal_terms(a(50), me());
    let stream = stream_of(&terms);
    let later = NOW + 86_400;
    let mut c = paid_call(stream, paid_body(&terms, 5), later, 0, 1);
    c.seq_no = 5;
    let out = testing::call::<Wallet>(&fresh(), c);
    assert_eq!(out.status_code, 0);
    assert!(out.outbound_intents.is_empty());
    assert_eq!(names(&out), [event::WALLET_BOOSTS_DROPPED]);
    let e = &out.event_intents[0];
    assert_eq!(testing::field(e, "amount"), Some(5));
    assert_eq!(testing::fields(e).len(), 2);
    assert_eq!(
        testing::fields(e)
            .into_iter()
            .find(|f| f.0 == "stream")
            .unwrap()
            .1,
        stream.0.to_vec()
    );
    assert_eq!(testing::state(&out), fresh());
}

#[test]
fn paid_needs_only_accrued_rent_and_actual_delivery_funding() {
    assert_eq!(tee_market_api::BOOSTS_ROOT_FUNDING, 30_000_000);
    let s = fresh();
    let terms = deal_terms(a(50), me());
    let stream = stream_of(&terms);
    let gap = 100;
    let later = NOW + gap;
    let rent = tee_market_api::BOOSTS_RENT_BYTES * u128::from(gap);
    let attached = rent + tee_market_api::BOOSTS_PAID_ATTACHMENT;
    // Paid reports fund only the immediate Root tap and fixed business tariff.
    // Future claims are reserved from separately funded Boosts working balance.
    assert_eq!(
        attached,
        rent + tee_market_api::ROOT_GET_TAP_ROUTE + 30_000_000
    );
    // G6: the delivery's own fixed funding, debited within the DApp too.
    let needed = attached + tee_market_api::BOOSTS_PAID_ROUTE;
    // The rent and the actual delivery funding must both be covered.
    for balance in [0, tee_market_api::BOOSTS_PAID_ATTACHMENT, needed - 1] {
        let out = testing::call::<Wallet>(
            &s,
            paid_call(stream, paid_body(&terms, 5), later, 0, balance),
        );
        assert_eq!(out.status_code, 0);
        assert!(out.outbound_intents.is_empty());
        assert_eq!(names(&out), [event::WALLET_BOOSTS_DROPPED]);
        assert_eq!(testing::state(&out), s);
    }
    let out = testing::call::<Wallet>(
        &s,
        paid_call(stream, paid_body(&terms, 5), later, 0, needed),
    );
    assert_eq!(out.status_code, 0);
    assert!(out.event_intents.is_empty());
    assert_eq!(out.outbound_intents.len(), 1);
    let paid = &out.outbound_intents[0];
    assert_eq!(paid.method_id, method::BOOSTS_PAID);
    assert_eq!(paid.extra[0].amount, attached);
    // G6: the fixed funding covers the reserve and the delivery fee if AVM
    // selects a paid route after a split.
    assert_eq!(paid.fuel_fee_shells, tee_market_api::BOOSTS_PAID_FUEL);
    let local = attached + paid.fuel_fee_shells;
    assert_eq!(local, needed - common::DELIVERY_FEE);
    assert_eq!(local + common::DELIVERY_FEE, needed);
    let w = wallet(&testing::state(&out));
    assert_eq!(w.boosts_at, u64::from(later));
    assert_eq!(w.boosts_portions, [1, 0, 0]);
}

#[test]
fn an_owner_reward_request_rolls_the_wallets_count_like_the_boosts() {
    // Review 24.11: `boosts.get_reward` rolls the Boosts' epochs and deletes
    // old portions; the wallet counted it as
    // reaching nothing and paid for 1,000 deleted portions for 30 days (42x).
    let epoch = u32::try_from(tee_market_api::REWARD_EPOCH_BLOCKS).unwrap();
    let terms = deal_terms(a(50), me());
    let stream = stream_of(&terms);
    let rich = 10u128.pow(15);
    let mut s = fresh();
    let mut b = BoostsModel::new(true);
    let mut paid = 0u128;
    let n = 1000u32;
    for i in 0..n {
        let mut c = paid_call(
            stream,
            paid_body(&terms, 5),
            NOW + i,
            0, // The stream paid carries no money.
            rich,
        );
        c.seq_no = 5;
        let out = testing::call::<Wallet>(&s, c);
        reach(&mut b, &out, NOW + i, 5);
        paid += rent_of(&out);
        s = testing::state(&out);
    }
    let t1 = NOW + n + 600;
    let seq = 3 * epoch + 5;
    // A body or a foreign currency lets the Boosts refuse the command: the
    // wallet cannot count on it and keeps its count.
    let mut nackl = to_boosts(method::BOOSTS_GET_REWARD, vec![]);
    nackl.value = vec![Amount {
        currency_id: 1,
        amount: 1,
    }];
    for args in [to_boosts(method::BOOSTS_GET_REWARD, vec![0]), nackl] {
        let mut call = Call::new(
            avm(me()),
            Caller::External(key()),
            method::WALLET_SEND,
            args.to_body(),
            t1,
        );
        call.nonce = t1.into();
        call.seq_no = seq;
        call.balance = vec![(1, 1), (SHELL_CURRENCY_ID, rich)];
        let out = testing::call::<Wallet>(&s, call);
        if args.value.iter().any(|c| c.currency_id == 1) {
            assert_eq!(out.status_code, status::MALFORMED);
            assert!(out.outbound_intents.is_empty());
        } else {
            assert_eq!(out.status_code, 0);
            assert_eq!(wallet(&testing::state(&out)).boosts_portions, [n, 0, 0]);
        }
    }
    // Withdrawal can refuse at the maximum generation. The wallet cannot
    // observe that generation, so even an empty SHELL withdrawal keeps the
    // rent bound until a guaranteed signal arrives.
    let withdrawn = owner_call(
        &s,
        to_boosts(method::BOOSTS_WITHDRAW, vec![]),
        t1,
        seq,
        rich,
    );
    assert_eq!(withdrawn.status_code, 0);
    assert_eq!(
        wallet(&testing::state(&withdrawn)).boosts_portions,
        [n, 0, 0]
    );
    let out = owner_call(
        &s,
        to_boosts(method::BOOSTS_GET_REWARD, vec![]),
        t1,
        seq,
        rich,
    );
    reach(&mut b, &out, t1, seq);
    paid += rent_of(&out);
    s = testing::state(&out);
    assert_eq!(b.taps + b.old_taps, 0);
    // Thirty idle days, then the next signal.
    let t2 = t1 + 30 * 86_400;
    let out = testing::call::<Wallet>(&s, seller_ended(&terms, t2, seq + 7_776_000, rich));
    reach(&mut b, &out, t2, seq + 7_776_000);
    paid += rent_of(&out);
    let w = wallet(&testing::state(&out));
    let owed = b.through(w.boosts_at);
    assert!(paid >= owed);
    // This same-block run pays exactly the accrued rent.
    assert!(paid * 100 <= owed * 101, "paid {paid} owed {owed}");
    assert_eq!((b.debt, b.worst, b.delivered), (0, 0, n));
}

struct RentRun {
    state: Vec<u8>,
    terms: StreamTerms,
    boosts: BoostsModel,
    paid: u128,
    time: u32,
    seq: u32,
    arrival: u64,
    n: u32,
    works: u32,
}

impl RentRun {
    /// One seller operation `dt` seconds and `blocks` blocks after the last,
    /// whose messages reach the Boosts `delay % 1000` blocks later.
    fn op(&mut self, portion: bool, dt: u32, blocks: u32, delay: u32, balance: u128) {
        self.time += dt;
        self.seq += blocks;
        self.n += 1;
        let c = if portion {
            self.works += 1;
            let stream = stream_of(&self.terms);
            let mut c = paid_call(
                stream,
                paid_body(&self.terms, 5),
                self.time,
                0, // The stream paid carries no money.
                balance,
            );
            c.seq_no = self.seq;
            c
        } else {
            seller_ended(&self.terms, self.time, self.seq, balance)
        };
        let out = testing::call::<Wallet>(&self.state, c);
        assert_eq!(out.status_code, 0);
        self.paid += rent_of(&out);
        self.state = testing::state(&out);
        self.arrival = self.arrival.max(u64::from(self.seq + delay % 1_000));
        self.boosts
            .receive(&out, u64::from(self.time), self.arrival);
        let w = wallet(&self.state);
        if w.boosts_at >= u64::from(self.time) {
            // Funded: everything the runtime has charged, and the state the
            // Boosts now holds through the time the wallet has paid.
            let owed = self.boosts.through(w.boosts_at);
            assert!(
                self.paid >= owed,
                "op {}: paid {} < {owed}",
                self.n,
                self.paid
            );
        }
    }
}

/// A day of steady deliveries with deal signals, gaps of hours, a short
/// wallet refilled a minute later, and a quiet day; returns the run and what
/// the runtime charged through the time the wallet has paid.
fn rent_run(strict: bool) -> (RentRun, u128) {
    let mut run = RentRun {
        state: fresh(),
        terms: deal_terms(a(50), me()),
        boosts: BoostsModel::new(strict),
        paid: 0,
        time: NOW,
        seq: 1,
        arrival: 1,
        n: 0,
        works: 0,
    };
    let rich = 10u128.pow(13);
    // A day of steady deliveries, one per 300 s and 900 blocks, each reaching
    // the Boosts up to 999 blocks later, with a deal signal now and then.
    for i in 0..288u32 {
        run.op(true, 300, 900, i * 397, rich);
        if i % 7 == 3 {
            run.op(false, 20, 60, i * 131, rich);
        }
    }
    // Gaps of hours between single deliveries and signals.
    for (hours, portion) in [(3, true), (7, false), (1, true), (12, true), (2, false)] {
        run.op(portion, hours * 3_600, hours * 10_800, 500, rich);
        run.op(true, 300, 900, 999, rich);
    }
    // Six hours idle, then a delivery the wallet cannot pay up to now: it
    // is dropped, while a funded signal restores the counters a minute later.
    run.op(true, 300, 900, 0, rich);
    run.op(true, 300, 900, 0, rich);
    run.op(true, 6 * 3_600, 64_800, 10, 1_000_000);
    assert!(wallet(&run.state).boosts_at < u64::from(run.time));
    assert_eq!(run.boosts.delivered + 1, run.works);
    run.op(false, 60, 180, 0, rich);
    // Another hour of steady work, and a final signal after a quiet day.
    for i in 0..12u32 {
        run.op(true, 300, 900, i * 211, rich);
    }
    run.op(false, 86_400, 259_200, 0, rich);
    let w = wallet(&run.state);
    let owed = run.boosts.through(w.boosts_at);
    assert!(run.paid >= owed);
    assert_eq!(
        run.boosts.delivered + 1,
        run.works,
        "only the underfunded work is dropped"
    );
    (run, owed)
}

#[test]
fn the_wallet_pays_what_the_runtime_charges_its_boosts_and_little_more() {
    let (run, owed) = rent_run(false);
    // The excess is the delivery margin: the wallet keeps one epoch's
    // portions longer than a Boosts reached without delay holds them.
    assert!(
        run.paid * 100 <= owed * 112,
        "paid {} owed {owed}",
        run.paid
    );
}

#[test]
fn a_boosts_that_runs_nothing_in_debt_is_never_in_debt() {
    // The same run against the runtime rule of the SDK 0.6.5 stand: the
    // Boosts pays its rent only from the wallet's top-ups and runs no message
    // while in debt. Every message runs and the counts arrive.
    let (run, _) = rent_run(true);
    let b = &run.boosts;
    assert_eq!((b.debt, b.worst, b.lost), (0, 0, 0));
    let w = wallet(&run.state);
    assert_eq!((b.offers, b.deals), (w.boosts_offers, w.boosts_deals));
}

#[test]
fn every_executed_send_and_every_receive_is_announced() {
    // Design record 87: `tee.wallet.sent` for an executed send, `tee.received` for
    // value paid in, both with the wallet as the only topic.
    let x = send_args(a(9), 0x1234, b"payload".to_vec());
    let out = send(
        &fresh(),
        Caller::External(key()),
        1_700_000_000_123,
        &x,
        NOW,
    );
    assert_eq!(out.outbound_intents.len(), 1);
    let e = out.event_intents.last().unwrap();
    assert_eq!(e.event_name, event::WALLET_SENT);
    assert_eq!(e.topics, vec![me().0.to_vec()]);
    assert_eq!(testing::field(e, "method"), Some(0x1234));
    assert!(testing::fields(e).contains(&("body_sha256".into(), sha256(b"payload").to_vec())));
    assert_eq!(testing::field(e, "nonce"), Some(1_700_000_000_123));
    assert_eq!(testing::field(e, "value"), Some(500));
    assert_eq!(
        testing::fields(e)
            .into_iter()
            .find(|f| f.0 == "to")
            .unwrap()
            .1,
        a(9).0.to_vec()
    );
    assert_eq!(
        out.callback_intents,
        [CallbackIntent {
            outbound_index: 0,
            handler_method_id: 1_700_000_000_123,
        }]
    );
    // Refusal publishes no success event and commits no wallet state.
    let refused = refused_sell();
    assert!(refused.event_intents.is_empty());
    assert!(refused.state_update.is_none());
    for (from, who) in [
        (Caller::Internal(testing::at(3)), a(3).0.to_vec()),
        (Caller::External([6; 32]), vec![0; 64]),
    ] {
        let mut c = Call::new(
            avm(me()),
            from,
            method::RECEIVE,
            tee_market_api::RECEIVE_BODY.to_vec(),
            NOW,
        );
        c.value = vec![(2, 99), (7, 1)];
        let out = testing::call::<Wallet>(&fresh(), c);
        assert_eq!(names(&out), [event::RECEIVED]);
        let e = &out.event_intents[0];
        assert_eq!(e.topics, vec![me().0.to_vec()]);
        let f = testing::fields(e);
        assert_eq!(f.iter().find(|f| f.0 == "from").unwrap().1, who);
        let mut amounts = 2u32.to_le_bytes().to_vec();
        amounts.extend(99u128.to_le_bytes());
        amounts.extend(7u32.to_le_bytes());
        amounts.extend(1u128.to_le_bytes());
        assert_eq!(f.iter().find(|f| f.0 == "amounts").unwrap().1, amounts);
    }
    // Many currencies: one event per 16, each within 500 bytes.
    let mut c = Call::new(
        avm(me()),
        Caller::Internal(testing::at(3)),
        method::RECEIVE,
        tee_market_api::RECEIVE_BODY.to_vec(),
        NOW,
    );
    c.value = (1..=40).map(|i| (i, u128::MAX)).collect();
    let out = testing::call::<Wallet>(&fresh(), c);
    assert_eq!(names(&out), [event::RECEIVED; 3]);
    assert!(out
        .event_intents
        .iter()
        .all(|e| testing::event_size(e) <= common::MAX_EVENT_BYTES));
}

fn refused_sell() -> MessageOutput {
    let x = send_args(a(9), method::MARKET_SELL, vec![0; 32 + REGISTRATION_LEN]);
    let out = send(&fresh(), Caller::External(key()), 1, &x, NOW);
    assert_eq!(refusal(&out, 1), status::NOT_ACTIVE);
    out
}

#[test]
fn the_real_verifiers_tee_verified_registers() {
    // contracts/tee-verifier forwards the binding with `binding_hash` (nine
    // fields) and adds `nitro_epoch`; serde_json writes keys in sorted order.
    let v = verified_args(platform::SNP, evidence::VLEK);
    let b = &v.binding;
    let hex = |x: &[u8]| x.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let tee = common::wire::tee_json(&v.tee, &raw_hw(&v.tee), b"vcek", b"UpToDate");
    let addr_json = |a: &Address| {
        format!(
            r#"{{"account_id":"{}","dapp_id":"{}"}}"#,
            hex(&a.account_id()),
            hex(&a.dapp_id())
        )
    };
    let binding = format!(
        r#"{{"binding_hash":"{}","miner_pubkey":"{}","miner_sig":"{}","network":"{}","nonce":"{}","owner_contract":{},"owner_pubkey":"{}","owner_sig":"{}","v":1}}"#,
        hex(&sha256(&b.preimage())),
        hex(&b.miner_pubkey),
        hex(&b.miner_sig),
        hex(&b.network),
        hex(&b.nonce),
        addr_json(&b.owner_contract),
        hex(&b.owner_pubkey),
        hex(&b.owner_sig),
    );
    let body = format!(
        r#"{{"binding":{binding},"evidence":"vlek","expires_at":{},"nitro_epoch":1860000000,"submitter":{},"tee":{}}}"#,
        v.expires_at,
        addr_json(&v.submitter),
        String::from_utf8(tee).unwrap(),
    );
    let mut wire = (body.len() as u32).to_le_bytes().to_vec();
    wire.extend(body.as_bytes());
    let call = |body: Vec<u8>| {
        testing::call::<Wallet>(
            &fresh(),
            Call::new(
                avm(me()),
                Caller::Internal(avm(verifier(platform::SNP))),
                method::TEE_VERIFIED,
                body,
                NOW,
            ),
        )
    };
    let out = call(wire);
    assert_eq!(status(&out), 0);
    assert!(wallet(&testing::state(&out)).registration.is_some());
    // A binding_hash that is not the binding's digest is a bad binding; a
    // binding without it, or a body without nitro_epoch, is malformed.
    let mut wrong = v.clone();
    wrong.binding_hash = Some([0x11; 32]);
    assert_eq!(status(&call(wrong.to_bytes())), status::BAD_BINDING);
    let short = body.replace(
        &format!(r#""binding_hash":"{}","#, hex(&sha256(&b.preimage()))),
        "",
    );
    let mut wire = (short.len() as u32).to_le_bytes().to_vec();
    wire.extend(short.as_bytes());
    assert_eq!(status(&call(wire)), status::MALFORMED);
    let short = body.replace(r#""nitro_epoch":1860000000,"#, "");
    let mut wire = (short.len() as u32).to_le_bytes().to_vec();
    wire.extend(short.as_bytes());
    assert_eq!(status(&call(wire)), status::MALFORMED);
}

fn callback_call(
    s: &[u8],
    from: Address,
    method: u64,
    code: u32,
    mode: StateOutputMode,
) -> MessageOutput {
    let mut c = Call::new(
        avm(me()),
        Caller::Internal(avm(from)),
        method,
        Vec::new(),
        NOW,
    );
    c.callback = Some(CallbackHeader {
        cause_msg_hash: [0x5a; 32],
        cause_address: avm(me()),
        status_code: code,
    });
    c.value = vec![(SHELL_CURRENCY_ID, 32_999)];
    c.mode = mode;
    testing::call::<Wallet>(s, c)
}

#[test]
fn a_send_with_a_reserve_asks_for_a_callback_and_a_failed_call_is_announced() {
    // G11: a `wallet.send` with a FUEL reserve asks for a callback whose
    // handler is its ingress nonce; the unused reserve and a refused call's
    // value come back in it.
    let x = send_args(
        a(9),
        method::MARKET_WITHDRAW,
        WithdrawArgs {
            provider: vec![0xD1; 32],
        }
        .to_body(),
    );
    assert_ne!(x.fuel, 0);
    let out = send(&fresh(), Caller::External(key()), 7, &x, NOW);
    let sent = out.outbound_intents.last().unwrap();
    assert_eq!(sent.method_id, method::MARKET_WITHDRAW);
    assert_eq!(sent.fuel_fee_shells, x.fuel);
    assert_eq!(
        out.callback_intents,
        [CallbackIntent {
            outbound_index: (out.outbound_intents.len() - 1) as u32,
            handler_method_id: 7,
        }]
    );
    let s = testing::state(&out);
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        // The callee refused: the wallet names the method, the status and
        // the callee, and changes nothing.
        let out = callback_call(&s, a(9), 7, 1006, mode);
        assert_eq!(status(&out), 0);
        assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
        assert_eq!(names(&out), [event::CALL_FAILED]);
        let e = &out.event_intents[0];
        assert_eq!(e.topics, vec![me().0.to_vec()]);
        assert_eq!(
            testing::fields(e),
            vec![
                ("nonce".into(), 7u64.to_le_bytes().to_vec()),
                ("status".into(), 1006u64.to_le_bytes().to_vec()),
                ("to".into(), a(9).0.to_vec()),
            ]
        );
        assert!(testing::event_size(e) <= common::MAX_EVENT_BYTES);
        match &out.state_update {
            Some(StateUpdate::FullReplace(state)) => assert_eq!(state, &s),
            Some(StateUpdate::DataPatchList(p)) => assert!(p.is_empty()),
            None => panic!("no state"),
        }
        // A successful call: its unused reserve is credited, nothing else.
        let out = callback_call(&s, a(9), 7, 0, mode);
        assert_eq!(status(&out), 0);
        assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
    }
    // A VM status (below 1000) is announced the same way.
    let out = callback_call(&s, a(9), 7, 56, StateOutputMode::FullReplace);
    assert_eq!(testing::field(&out.event_intents[0], "status"), Some(56));
    // The callback handler is the original ingress nonce.
    let out = send(
        &s,
        Caller::External(key()),
        8,
        &send_args(a(9), 0, b"ACDP".to_vec()),
        NOW,
    );
    assert_eq!(out.outbound_intents.last().unwrap().method_id, 0);
    assert_eq!(
        out.callback_intents,
        [CallbackIntent {
            outbound_index: (out.outbound_intents.len() - 1) as u32,
            handler_method_id: 8,
        }]
    );
    let out = callback_call(&s, a(9), 8, 63, StateOutputMode::FullReplace);
    assert_eq!(testing::field(&out.event_intents[0], "nonce"), Some(8));
    assert_eq!(testing::field(&out.event_intents[0], "status"), Some(63));
}

#[test]
fn a_refused_code_upgrade_uses_an_ordinary_callback_and_announces_failure() {
    let x = send_args(a(9), CODE_UPGRADE_METHOD_ID, b"upgrade".to_vec());
    let out = send(&fresh(), Caller::External(key()), 1, &x, NOW);
    assert_eq!(status(&out), 0);
    let sent = out.outbound_intents.last().unwrap();
    assert_eq!(sent.method_id, CODE_UPGRADE_METHOD_ID);
    assert_eq!(sent.body, x.body);
    assert_eq!(sent.fuel_fee_shells, x.fuel);
    let handler = out.callback_intents[0].handler_method_id;
    assert_eq!(handler, 1);
    let s = testing::state(&out);
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        for code in [56, status::UNAUTHORIZED] {
            let out = callback_call(&s, a(9), handler, code, mode);
            assert_eq!(status(&out), 0);
            assert_eq!(names(&out), [event::CALL_FAILED]);
            assert_eq!(testing::field(&out.event_intents[0], "nonce"), Some(1));
            assert_eq!(
                testing::field(&out.event_intents[0], "status"),
                Some(code.into())
            );
            assert_eq!(
                testing::fields(&out.event_intents[0]).last(),
                Some(&("to".into(), a(9).0.to_vec()))
            );
            assert_eq!(testing::applied(&s, &out), s);
            assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
            assert!(out.code_upgrade_intent.is_none());
            assert!(encode_message_output(&out).is_ok());
        }
        let out = callback_call(&s, a(9), handler, 0, mode);
        assert_eq!(status(&out), 0);
        assert!(out.event_intents.is_empty());
        assert_eq!(testing::applied(&s, &out), s);
        assert!(out.code_upgrade_intent.is_none());
        assert!(encode_message_output(&out).is_ok());
    }
}

#[test]
fn a_send_requests_a_callback_only_for_a_reserve_or_an_order() {
    // G11: a callback for a useful unused-reserve return or the R2/W6 result.
    let x = send_args(a(9), 0x1234, b"payload".to_vec());
    let out = send(&fresh(), Caller::External(key()), 1, &x, NOW);
    assert_eq!(out.outbound_intents[0].fuel_fee_shells, x.fuel);
    assert_eq!(out.callback_intents.len(), 1);
    assert_eq!(out.callback_intents[0].handler_method_id, 1);
    let mut free = x.clone();
    free.fuel = 0;
    let out = send(&fresh(), Caller::External(key()), 2, &free, NOW);
    assert_eq!(out.status_code, 0);
    assert_eq!(out.outbound_intents.len(), 1);
    assert!(out.callback_intents.is_empty());
}

#[test]
fn signed_send_leaves_native_affordability_to_avm() {
    let state = fresh();
    let remote = common::addr(AccountAddress {
        dapp_id: [0x42; 32],
        account_id: [9; 32],
    });
    let local = Address::new(me().dapp_id(), [9; 32]);
    // W5, G6: the contract forwards the signed value and reserve and the
    // required callback. These are intents, not committed native transfers.
    for to in [local, remote] {
        let mut args = send_args(to, 0x1234, b"payload".to_vec());
        args.value.push(Amount {
            currency_id: 7,
            amount: 123,
        });
        let mut call = Call::new(
            avm(me()),
            Caller::External(key()),
            method::WALLET_SEND,
            args.to_body(),
            NOW,
        );
        call.nonce = 7;
        let cost = 500 + args.fuel + CALLBACK_FEE;
        call.balance = vec![(SHELL_CURRENCY_ID, cost - 1), (7, 123)];
        let unfunded = testing::call::<Wallet>(&state, call.clone());
        assert_eq!(unfunded.status_code, 0);
        call.balance = vec![(SHELL_CURRENCY_ID, cost), (7, 123)];
        let out = testing::call::<Wallet>(&state, call);
        assert_eq!(unfunded.outbound_intents, out.outbound_intents);
        assert_eq!(unfunded.callback_intents, out.callback_intents);
        assert_eq!(out.status_code, 0);
        assert_eq!(wallet(&testing::state(&out)).nonce, 7);
        assert_eq!(out.outbound_intents.len(), 1);
        assert_eq!(out.outbound_intents[0].destination, avm(to));
        assert_eq!(out.outbound_intents[0].fuel_fee_shells, args.fuel);
        assert_eq!(out.outbound_intents[0].extra[1].amount, 123);
        assert_eq!(out.callback_intents.len(), 1);
        assert_eq!(names(&out), [event::WALLET_SENT]);
    }
}

#[test]
fn signed_send_leaves_native_debit_overflow_to_avm() {
    let state = fresh();
    let mut args = send_args(a(9), 0x1234, Vec::new());
    args.value[0].amount = u128::MAX;
    let mut call = Call::new(
        avm(me()),
        Caller::External(key()),
        method::WALLET_SEND,
        args.to_body(),
        NOW,
    );
    call.balance = vec![(SHELL_CURRENCY_ID, u128::MAX)];
    let out = testing::call::<Wallet>(&state, call);
    assert_eq!(out.status_code, 0);
    assert_eq!(out.outbound_intents[0].extra[0].amount, u128::MAX);
    assert_eq!(out.outbound_intents[0].fuel_fee_shells, args.fuel);
}

#[test]
fn an_underfunded_wallet_refuses_owner_commands_to_its_boosts() {
    // Review of 37e6515: three owner commands the wallet cannot cover were
    // three unpaid attempts and a frozen Boosts. Now each is a refused send:
    // no message, no effect, and the wallet's nonce stays.
    let s = fresh();
    let mut b = BoostsModel::new(true);
    for (i, m) in [
        method::BOOSTS_GET_REWARD,
        method::BOOSTS_WITHDRAW,
        method::BOOSTS_GET_REWARD,
    ]
    .into_iter()
    .enumerate()
    {
        let t = NOW + 86_400 + i as u32;
        let out = owner_call(&s, to_boosts(m, vec![]), t, 5 + i as u32, 100_000);
        assert_eq!(out.status_code, status::NOT_COVERED);
        assert!(out.outbound_intents.is_empty() && out.state_update.is_none());
        b.receive(&out, t.into(), 5 + i as u64);
        assert_eq!(wallet(&s).nonce, 0);
    }
    assert_eq!((b.debt, b.worst), (0, 0), "nothing reached the Boosts");
    // With enough SHELL for the rent up to now, the same command passes.
    let t = NOW + 86_400 + 3;
    let out = owner_call(
        &s,
        to_boosts(method::BOOSTS_GET_REWARD, vec![]),
        t,
        8,
        10_000_000_000,
    );
    assert_eq!(out.status_code, 0);
    assert_eq!(
        out.outbound_intents.len(),
        1,
        "the command itself carries all accrued rent"
    );
    b.receive(&out, t.into(), 8);
    assert_eq!((b.debt, b.worst), (0, 0));
}

/// `verified` with `evidence = module` (W3, design record 87): the binding names the
/// module operator, whose address has `dapp_id = account_id`, and this
/// wallet's key as the miner key.
fn module_args() -> VerifiedArgs {
    let operator = Address::new([0x44; 32], [0x44; 32]);
    let mut v = verified_args(platform::NITRO, evidence::MODULE);
    v.tee.miner_pubkey = key();
    v.tee.wallet_ed25519 = None;
    v.tee.tls_spki_sha256 = None;
    v.submitter = operator;
    v.binding.owner_contract = operator;
    v.binding.miner_pubkey = key();
    sign(&mut v.binding, &owner());
    v
}

#[test]
fn a_module_registration_is_stored_and_announced_only_from_nitro() {
    let s = fresh();
    let v = module_args();
    for p in [platform::SNP, platform::TDX] {
        assert_eq!(status(&verified(&s, verifier(p), &v)), status::UNAUTHORIZED);
    }
    let out = verified(&s, verifier(platform::NITRO), &v);
    assert_eq!(status(&out), 0);
    let w = wallet(&testing::state(&out));
    assert_eq!(
        w.module,
        Some(ModuleRegistration {
            operator: [0x44; 32],
            release_id: [0x52; 32],
            nitro_epoch: 1_860_000_000,
        })
    );
    assert_eq!(
        w.registration, None,
        "a module record is not a registration"
    );
    assert_eq!(names(&out), ["tee.module.active"]);
    assert_eq!(testing::event_size(&out.event_intents[0]), 227);
    assert_eq!(
        testing::field(&out.event_intents[0], "nitro_epoch"),
        Some(1_860_000_000)
    );
    // Every binding check refuses with bad_binding and leaves the record.
    let s = testing::state(&out);
    let cases: Vec<fn(&mut VerifiedArgs)> = vec![
        |v| v.tee.miner_pubkey = [3; 32],
        |v| {
            v.binding.miner_pubkey = [3; 32];
            sign(&mut v.binding, &owner());
        },
        |v| v.submitter = a(1),
        |v| {
            let other = Address::new([0x44; 32], [0x45; 32]);
            v.submitter = other;
            v.binding.owner_contract = other;
            sign(&mut v.binding, &owner());
        },
        |v| {
            v.binding.network = [0; 32];
            sign(&mut v.binding, &owner());
        },
        |v| v.binding.miner_sig[3] ^= 1,
        |v| sign(&mut v.binding, &miner()),
    ];
    for (i, mutate) in cases.into_iter().enumerate() {
        let mut bad = module_args();
        mutate(&mut bad);
        assert_eq!(
            status(&verified(&s, verifier(platform::NITRO), &bad)),
            status::BAD_BINDING,
            "case {i}"
        );
    }
}

#[test]
fn a_historical_module_registration_survives_unrelated_sends() {
    let answer = k1::abi_bytes(br#"{"order":1}"#);
    let mut body = vec![0xee; MODULE_REGISTRATION_LEN];
    body.extend_from_slice(&answer);
    let s = testing::state(&verified(
        &fresh(),
        verifier(platform::NITRO),
        &module_args(),
    ));
    let module = wallet(&s).module;
    assert!(module.is_some());
    // An ordinary unrelated send still preserves the caller's body and the
    // historical module record; no new V1 work is required to read it.
    let other = send_args(
        verifier(platform::NITRO),
        method::VERIFIER_VERIFY,
        body.clone(),
    );
    let out = send(&s, Caller::External(key()), 2, &other, NOW);
    assert_eq!(status(&out), 0);
    assert_eq!(out.outbound_intents[0].body, body);
    assert_eq!(wallet(&testing::state(&out)).module, module);
}

#[test]
fn boosts_purchase_forwards_actual_funding_and_the_authoritative_wallet_key() {
    assert_eq!(tee_market_api::BOOSTS_BUY_FUNDING, 30_000_000);
    let s = fresh();
    let boosts = k1::boosts(&shared(), &me());
    let mut a = send_args(
        boosts,
        method::BOOSTS_BUY,
        tee_market_api::BoostsBuyArgs {
            wallet_key: [0xee; 32],
            levels: 2,
            expected_level: 23,
            expected_generation: 0x1234_5678,
        }
        .to_body(),
    );
    a.fuel = 0;
    for amount in [
        0,
        tee_market_api::BOOSTS_ROUTE,
        tee_market_api::BOOSTS_BUY_ATTACHMENT - 1,
    ] {
        a.value[0].amount = amount;
        // The Boosts knows whether this is a replay or a real transition.
        // The wallet forwards the chosen amount without a hypothetical bundle.
        let out = send(&s, Caller::External(key()), 1, &a, NOW);
        assert_eq!(out.status_code, 0);
        assert_eq!(wallet(&testing::state(&out)).nonce, 1);
        assert!(out
            .outbound_intents
            .iter()
            .any(|o| o.method_id == method::BOOSTS_BUY));
    }
    a.value[0].amount = tee_market_api::BOOSTS_BUY_ATTACHMENT;
    let mut c = Call::new(
        avm(me()),
        Caller::External(key()),
        method::WALLET_SEND,
        a.to_body(),
        NOW,
    );
    c.balance = vec![(SHELL_CURRENCY_ID, 2 * tee_market_api::BOOSTS_BUY_ATTACHMENT)];
    let out = testing::call::<Wallet>(&s, c.clone());
    assert_eq!(out.status_code, 0);
    assert_eq!(wallet(&testing::state(&out)).nonce, 1);
    let (sent_index, sent) = out
        .outbound_intents
        .iter()
        .enumerate()
        .find(|(_, o)| o.method_id == method::BOOSTS_BUY)
        .unwrap();
    assert_eq!(sent.fuel_fee_shells, MINING_FUEL);
    assert_eq!(
        tee_market_api::BoostsBuyArgs::from_body(&sent.body).unwrap(),
        tee_market_api::BoostsBuyArgs {
            wallet_key: key(),
            levels: 2,
            expected_level: 23,
            expected_generation: 0x1234_5678,
        }
    );
    assert_eq!(sent.extra[0].amount, tee_market_api::BOOSTS_BUY_ATTACHMENT);
    let source = avm(k1::mamaboard_catalog(&shared()));
    let mut reads = [1, 2]
        .map(|series| InternalEventReadRequest {
            source,
            event_class: series_class(series),
        })
        .to_vec();
    reads.push(prepared_read(k1::mining_root(&shared())));
    reads.sort_by_key(|r| (r.source.dapp_id, r.source.account_id, r.event_class));
    assert_eq!(
        out.outbound_event_reads,
        [EventReadEntry {
            outbound_index: sent_index as u32,
            reads
        }]
    );
    // Wrong destination, malformed body, non-SHELL or nonlocal reserve are refused too.
    for mode in 0..4 {
        let mut bad = a.clone();
        match mode {
            0 => bad.to = common::testing::a(9),
            1 => bad.body.push(0),
            2 => bad.value[0].currency_id = tee_market_api::NACKL_CURRENCY_ID,
            _ => bad.fuel = 1,
        }
        c.body = bad.to_body();
        assert!(refusal(&testing::call::<Wallet>(&s, c.clone()), 1) != 0);
    }
}

#[test]
fn series_iv_receipt_rent_is_reserved_only_for_series_iv_and_survives_retries() {
    let boosts = k1::boosts(&shared(), &me());
    let buy = |expected_level| SendArgs {
        to: boosts,
        method: method::BOOSTS_BUY,
        value: vec![Amount {
            currency_id: SHELL_CURRENCY_ID,
            amount: tee_market_api::BOOSTS_BUY_ATTACHMENT,
        }],
        fuel: 0,
        body: tee_market_api::BoostsBuyArgs {
            wallet_key: key(),
            levels: 1,
            expected_level,
            expected_generation: 7,
        }
        .to_body(),
    };
    let initial = fresh();
    let earlier = send(&initial, Caller::External(key()), 1, &buy(71), NOW);
    assert_eq!(earlier.status_code, 0);
    let earlier_wallet = wallet(&testing::state(&earlier));
    assert_eq!(earlier_wallet.boosts_purchase_receipts, 0);
    assert_eq!(
        boosts_rate(&earlier_wallet),
        tee_market_api::BOOSTS_RENT_BYTES
    );

    let at = NOW + 100;
    let first = send(&initial, Caller::External(key()), 1, &buy(72), at);
    assert_eq!(first.status_code, 0);
    let first_state = testing::state(&first);
    let w = wallet(&first_state);
    let first_rate = tee_market_api::BOOSTS_RENT_BYTES + tee_market_api::BOOSTS_RECEIPT_BYTES;
    assert_eq!(w.boosts_purchase_receipts, 1);
    assert_eq!(boosts_rate(&w), first_rate);
    assert_eq!(
        first.outbound_intents[0].extra[0].amount,
        tee_market_api::BOOSTS_BUY_ATTACHMENT + tee_market_api::BOOSTS_RENT_BYTES * 100
    );
    let repeat = send(&first_state, Caller::External(key()), 2, &buy(72), at);
    assert_eq!(repeat.status_code, 0);
    assert_eq!(repeat.outbound_intents.len(), 1);
    assert_eq!(wallet(&testing::state(&repeat)).boosts_purchase_receipts, 1);

    // A same-second attempt updates the receipt bound without prepaid rent.
    // The wallet cannot know whether either asynchronous purchase succeeded.
    let next = send(&first_state, Caller::External(key()), 2, &buy(73), at);
    assert_eq!(next.status_code, 0);
    let next_state = testing::state(&next);
    let w = wallet(&next_state);
    assert_eq!(w.boosts_purchase_receipts, 2);
    assert_eq!(rent_of(&next), 0);
    assert_eq!(next.outbound_intents.len(), 1);
    let maximum = send(&next_state, Caller::External(key()), 3, &buy(95), at);
    assert_eq!(maximum.status_code, 0);
    let maximum_state = testing::state(&maximum);
    assert_eq!(wallet(&maximum_state).boosts_purchase_receipts, 24);
    assert_eq!(
        boosts_rate(&wallet(&maximum_state)),
        tee_market_api::BOOSTS_RENT_BYTES + 24 * tee_market_api::BOOSTS_RECEIPT_BYTES
    );
    let withdraw = send_args(boosts, method::BOOSTS_WITHDRAW, common::abi_bytes(&[]));
    let withdrawn = send(&maximum_state, Caller::External(key()), 4, &withdraw, at);
    assert_eq!(withdrawn.status_code, 0);
    assert_eq!(
        wallet(&testing::state(&withdrawn)).boosts_purchase_receipts,
        24
    );

    // A newly created receipt has no elapsed rent. Both transitions can
    // therefore use the same balance at the current second.
    let mut c = Call::new(
        avm(me()),
        Caller::External(key()),
        method::WALLET_SEND,
        buy(72).to_body(),
        NOW,
    );
    // The separate Boosts rent allocation preserves the purchase reserve.
    c.balance = vec![(
        SHELL_CURRENCY_ID,
        tee_market_api::BOOSTS_BUY_ATTACHMENT + CALLBACK_FEE + MINING_FUEL,
    )];
    let out = testing::call::<Wallet>(&initial, c.clone());
    assert_eq!(out.status_code, 0);
    assert_eq!(rent_of(&out), 0);
    c.body = buy(71).to_body();
    assert_eq!(testing::call::<Wallet>(&initial, c).status_code, 0);
}

#[test]
fn w1_admitted_send_and_upgrade_ignore_the_legacy_state_nonce() {
    let mut previous = wallet(&fresh());
    previous.nonce = u64::MAX;
    let state = Account::Wallet(Box::new(previous)).to_bytes();
    let args = send_args(a(9), 0x1234, b"native ingress".to_vec());

    let sent = send(&state, Caller::External(key()), 7, &args, NOW);
    assert_eq!(sent.status_code, 0);
    assert_eq!(sent.outbound_intents.len(), 1);
    assert_eq!(testing::field(&sent.event_intents[0], "nonce"), Some(7));

    let mut upgrade = Call::new(
        avm(me()),
        Caller::External(key()),
        method::CODE_UPGRADE,
        acug(9, 7),
        NOW,
    );
    upgrade.nonce = 8;
    let upgraded = testing::call::<Wallet>(&state, upgrade);
    assert_eq!(upgraded.status_code, 0);
    assert!(upgraded.code_upgrade_intent.is_some());
}

#[test]
fn the_terminal_ingress_nonce_is_preserved_in_state_and_the_event() {
    let args = send_args(a(9), 0x1234, b"terminal nonce".to_vec());
    let out = send(&fresh(), Caller::External(key()), u64::MAX, &args, NOW);
    let state = testing::state(&out);
    assert_eq!(wallet(&state).nonce, u64::MAX);
    assert_eq!(out.outbound_intents.len(), 1);
    assert_eq!(
        testing::field(&out.event_intents[0], "nonce"),
        Some(u128::from(u64::MAX))
    );
    let receive = testing::call::<Wallet>(
        &state,
        Call::new(
            avm(me()),
            Caller::External([9; 32]),
            method::RECEIVE,
            common::abi_bytes(b"{}"),
            NOW,
        ),
    );
    assert_eq!(wallet(&testing::state(&receive)).nonce, u64::MAX);
}

#[test]
fn registration_and_deployment_answers_require_the_verifiers_full_address() {
    let s = fresh();
    let v = verified_args(platform::SNP, evidence::VLEK);
    let failure = common::abi_bytes(
        format!(
            r#"{{"answer":"failure","answer_sig":"{1}","module_pubkey":"{0}","order":7}}"#,
            "11".repeat(32),
            "22".repeat(64)
        )
        .as_bytes(),
    );
    for (method_id, authority, body) in [
        (method::TEE_VERIFIED, verifier(platform::SNP), v.to_bytes()),
        (
            method::DEPLOY_ORDER_SUCCESS,
            verifier(platform::NITRO),
            order_success(HW, 1),
        ),
        (
            method::DEPLOY_ORDER_FAILURE,
            verifier(platform::NITRO),
            failure,
        ),
    ] {
        for caller in [
            Caller::Internal(avm(Address::new([0xaa; 32], authority.account_id()))),
            Caller::Internal(avm(k1::wallet(&shared(), &[99; 32]))),
            Caller::External(authority.account_id()),
        ] {
            let out = testing::call::<Wallet>(
                &s,
                Call::new(avm(me()), caller, method_id, body.clone(), NOW),
            );
            assert_eq!(refusal(&out, 0), status::UNAUTHORIZED);
        }
    }
}

#[test]
fn every_wallet_notice_rejects_external_and_foreign_address_impersonation() {
    let state = fresh();
    let terms = deal_terms(a(50), me());
    let stream = stream_of(&terms);
    let notice = OfferNotice {
        model_hash: terms.model_hash,
        model_name: terms.model_name,
        flags: 0,
        earned_from: 0,
        earned_to: 0,
        endpoint: [0x9d; 32],
    };
    let book = k1::book(&shared(), &terms.model_name, terms.flags);
    for (method_id, authority, body) in [
        (method::WALLET_OFFER_ON, book, notice.to_body()),
        (method::WALLET_OFFER_OFF, book, notice.to_body()),
        (
            method::WALLET_DEAL_OPENED,
            stream,
            opened_body(DEAL_SELLER, &terms, 1),
        ),
        (
            method::WALLET_DEAL_ENDED,
            stream,
            ended_body(DEAL_SELLER, &terms, 0, 5),
        ),
        (method::WALLET_PAID, stream, paid_body(&terms, 5)),
    ] {
        for caller in [
            Caller::External(authority.account_id()),
            Caller::Internal(avm(Address::new([0xaa; 32], authority.account_id()))),
            Caller::Internal(avm(k1::wallet(&shared(), &[99; 32]))),
        ] {
            let out = testing::call::<Wallet>(
                &state,
                Call::new(avm(me()), caller, method_id, body.clone(), NOW),
            );
            assert_eq!(refusal(&out, 0), status::UNAUTHORIZED);
        }
    }
    // K1 deliberately authenticates stream notices by their book's DApp and
    // non-root role; it does not require one particular stream account id.
}

#[test]
fn an_invoice_forwards_a_sandbox_delivery_trailer_unchanged() {
    // GOSH Sandbox §4: W4 stamps only the registration; the subject, the
    // SBC3 certificate and the length-prefixed Delivery opening follow as sent.
    let s = registered(evidence::VLEK);
    let r = wallet(&s).registration.unwrap().to_bytes();
    let delivery = br#"{"attestation_challenge":"01"}"#;
    let mut tail = vec![0u8; 8];
    tail.extend_from_slice(b"SBC3\x01");
    tail.resize(8 + 187, 0x6B);
    tail.extend_from_slice(&(delivery.len() as u32).to_le_bytes());
    tail.extend_from_slice(delivery);
    let mut body = vec![0x5A; REGISTRATION_LEN];
    body.extend_from_slice(&tail);
    let x = send_args(a(9), method::STREAM_INVOICE, common::abi_bytes(&body));
    let out = send(&s, Caller::External(key()), 1, &x, NOW);
    let sent = &out.outbound_intents.last().unwrap().body;
    assert_eq!(
        sent[..4],
        ((REGISTRATION_LEN + tail.len()) as u32).to_le_bytes()
    );
    assert_eq!(&sent[4..4 + REGISTRATION_LEN], r.as_slice());
    assert_eq!(&sent[4 + REGISTRATION_LEN..], tail.as_slice());
}

#[test]
fn g12_withdraw_and_order_name_the_digest_and_sell_the_canonical_endpoint() {
    // G12: in withdraw/order `provider` is exactly 32 raw digest bytes with
    // the length prefix 32; in sell it is the canonical HTTPS URL of T section 4.
    let s = registered(evidence::VLEK);
    let book = a(40);
    let order = |provider: Vec<u8>| OrderArgs {
        seller_wallet: a(41),
        provider,
        buyer_pubkey: [9; 32],
        buyer_box_pubkey: [7; 32],
        rates: one_row(1, 1, 1, 4_096),

        covered: None,
        protected: None,
    };
    let withdraw = |provider: Vec<u8>| WithdrawArgs { provider }.to_body();
    for (method, body, ok) in [
        (method::MARKET_WITHDRAW, withdraw(vec![0xD1; 32]), true),
        (
            method::MARKET_WITHDRAW,
            withdraw(b"openrouter".to_vec()),
            false,
        ),
        (method::MARKET_WITHDRAW, withdraw(vec![0xD1; 31]), false),
        (method::MARKET_WITHDRAW, withdraw(vec![0xD1; 33]), false),
        (method::MARKET_WITHDRAW, withdraw(ENDPOINT.to_vec()), false),
        (method::MARKET_ORDER, order(vec![0xD1; 32]).to_body(), true),
        (
            method::MARKET_ORDER,
            order(b"openrouter".to_vec()).to_body(),
            false,
        ),
        (
            method::MARKET_ORDER,
            order(ENDPOINT.to_vec()).to_body(),
            false,
        ),
        (
            method::MARKET_SELL,
            common::abi_bytes(&sell_payload(ENDPOINT)),
            true,
        ),
        (
            method::MARKET_SELL,
            common::abi_bytes(&sell_payload(b"https://api.example.com:8443/a/b-c_d.e~f")),
            true,
        ),
        (
            method::MARKET_SELL,
            common::abi_bytes(&sell_payload(b"openrouter")),
            false,
        ),
        (
            method::MARKET_SELL,
            common::abi_bytes(&sell_payload(&[0xD1; 32])),
            false,
        ),
        (
            method::MARKET_SELL,
            common::abi_bytes(&sell_payload(b"https://api.example.com/v1/")),
            false,
        ),
        (
            method::MARKET_SELL,
            common::abi_bytes(&sell_payload(b"https://API.example.com")),
            false,
        ),
        (
            method::MARKET_SELL,
            common::abi_bytes(&sell_payload(b"https://api.example.com:443")),
            false,
        ),
        (
            method::MARKET_SELL,
            common::abi_bytes(&sell_payload(b"http://api.example.com")),
            false,
        ),
        (
            method::MARKET_SELL,
            common::abi_bytes(&sell_payload(b"https://10.0.0.1")),
            false,
        ),
    ] {
        let out = send(
            &s,
            Caller::External(key()),
            1,
            &send_args(book, method, body),
            NOW,
        );
        if ok {
            assert_eq!(status(&out), 0, "{method}");
        } else {
            assert_eq!(refusal(&out, 1), status::MALFORMED, "{method}");
        }
    }
}

fn acug(target: u8, hash: u8) -> Vec<u8> {
    [b"ACUG".as_slice(), &[target; 32], &[hash; 32], &[0; 4]].concat()
}

#[test]
fn k4_the_owner_key_upgrades_its_wallet_with_the_w1_nonce() {
    // K4/W1: AVM admits the native message, then the wallet authorizes its owner.
    let s = registered(evidence::VLEK);
    let upgrade = |s: &[u8], from: Caller, nonce: u64, body: Vec<u8>| {
        let mut c = Call::new(avm(me()), from, method::CODE_UPGRADE, body, NOW);
        c.nonce = nonce;
        testing::call::<Wallet>(s, c)
    };
    let before = wallet(&s);
    let out = upgrade(&s, Caller::External(key()), before.nonce + 5, acug(9, 7));
    assert_eq!(status(&out), 0);
    assert_eq!(
        out.code_upgrade_intent,
        Some(CodeUpgradeIntent {
            target_selected_code_id: [9; 32],
            expected_code_hash: [7; 32],
        })
    );
    let after = wallet(&testing::state(&out));
    assert_eq!(after.nonce, before.nonce + 5);
    assert_eq!(
        WalletState {
            nonce: before.nonce,
            ..after.clone()
        },
        before
    );
    let s2 = testing::state(&out);
    for (from, nonce, body, code) in [
        (
            Caller::External([0x33; 32]),
            after.nonce + 1,
            acug(9, 7),
            status::UNAUTHORIZED,
        ),
        (
            Caller::Internal(avm(a(9))),
            after.nonce + 1,
            acug(9, 7),
            status::UNAUTHORIZED,
        ),
        (
            Caller::External(key()),
            after.nonce + 1,
            acug(8, 7),
            status::MALFORMED,
        ),
        (
            Caller::External(key()),
            after.nonce + 1,
            acug(9, 0),
            status::MALFORMED,
        ),
        (
            Caller::External(key()),
            after.nonce + 1,
            acug(9, 7)[..71].to_vec(),
            status::MALFORMED,
        ),
    ] {
        let out = upgrade(&s2, from, nonce, body);
        assert_eq!(out.status_code, code);
        assert!(out.state_update.is_none() && out.code_upgrade_intent.is_none());
    }
}

#[test]
fn k4_the_owner_upgrades_its_boosts_through_an_ordinary_send() {
    // K4: Boosts accepts the native upgrade only from its own wallet, which
    // forwards the owner-signed body unchanged.
    let s = fresh();
    let boosts = k1::boosts(&shared(), &me());
    let x = send_args(boosts, method::CODE_UPGRADE, acug(9, 7));
    let out = send(&s, Caller::External(key()), 1, &x, NOW);
    assert_eq!(status(&out), 0);
    let sent = out.outbound_intents.last().unwrap();
    assert_eq!(
        (sent.destination, sent.method_id, sent.body.as_slice()),
        (avm(boosts), method::CODE_UPGRADE, acug(9, 7).as_slice())
    );
}

#[test]
fn x11_a_covered_order_carries_the_signed_w1_nonce_and_goes_out_unchanged() {
    // Sandbox X11.1: B4 may end, or carry version 1 and mask 1..=3 with its
    // extension in bit order; W1 checks expected_w1_nonce against the
    // authenticated ingress nonce and forwards the body unchanged.
    let s = registered(evidence::VLEK);
    let book = a(40);
    let ordinary = OrderArgs {
        seller_wallet: a(41),
        provider: vec![0xD1; 32],
        buyer_pubkey: [9; 32],
        buyer_box_pubkey: [7; 32],
        rates: one_row(1, 1, 1, 4_096),

        covered: None,
        protected: None,
    }
    .to_body()[4..]
        .to_vec();
    let nonce = wallet(&s).nonce + 3;
    let protected = [[0x61; 32], [0x62; 32]].concat();
    let covered = [[0x71; 32].as_slice(), &nonce.to_le_bytes()].concat();
    let with = |tail: &[&[u8]]| {
        let mut payload = ordinary.clone();
        for t in tail {
            payload.extend_from_slice(t);
        }
        common::abi_bytes(&payload)
    };
    let stale = [[0x71; 32].as_slice(), &(nonce - 1).to_le_bytes()].concat();
    for (body, code) in [
        (with(&[]), 0),
        (with(&[&[1, 1], &protected]), 0),
        (with(&[&[1, 2], &covered]), 0),
        (with(&[&[1, 3], &protected, &covered]), 0),
        (with(&[&[1, 2], &stale]), status::UNAUTHORIZED),
        (with(&[&[1, 3], &covered, &protected]), status::UNAUTHORIZED),
        (with(&[&[2, 2], &covered]), status::MALFORMED),
        (with(&[&[1, 0]]), status::MALFORMED),
        (with(&[&[1, 4], &covered]), status::MALFORMED),
        (with(&[&[1, 2], &covered, &[0]]), status::MALFORMED),
        (with(&[&[1, 2], &covered[..39]]), status::MALFORMED),
        (with(&[&[1]]), status::MALFORMED),
    ] {
        let x = send_args(book, method::MARKET_ORDER, body.clone());
        let out = send(&s, Caller::External(key()), nonce, &x, NOW);
        if code == 0 {
            assert_eq!(status(&out), 0);
            let sent = out.outbound_intents.last().unwrap();
            assert_eq!((sent.method_id, &sent.body), (method::MARKET_ORDER, &body));
        } else {
            assert_eq!(refusal(&out, nonce), code);
        }
    }
}

#[test]
fn g11_each_business_send_is_reconciled_by_its_own_ingress_nonce() {
    // M G11, W1: the owner-requested business send asks for the callback
    // whose handler is its strictly increasing ingress nonce; a refusal of
    // that exact effect emits `tee.call.failed{to, nonce, status}` (172
    // aggregate bytes) and changes nothing else; a success emits nothing.
    let book = a(40);
    let order = OrderArgs {
        seller_wallet: a(41),
        provider: vec![0xD1; 32],
        buyer_pubkey: [9; 32],
        buyer_box_pubkey: [7; 32],
        rates: one_row(1, 1, 1, 4_096),

        covered: None,
        protected: None,
    };
    let mut s = fresh();
    for (nonce, (method, body)) in [
        (method::MARKET_ORDER, order.to_body()),
        (method::MARKET_NEXT, a(42).to_body()),
        (
            method::MARKET_WITHDRAW,
            WithdrawArgs {
                provider: vec![0xD1; 32],
            }
            .to_body(),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let nonce = 10 + nonce as u64;
        let out = send(
            &s,
            Caller::External(key()),
            nonce,
            &send_args(book, method, body),
            NOW,
        );
        assert_eq!(out.status_code, 0);
        let business = out
            .outbound_intents
            .iter()
            .position(|o| o.method_id == method)
            .unwrap();
        assert_eq!(
            out.callback_intents,
            [CallbackIntent {
                outbound_index: business as u32,
                handler_method_id: nonce,
            }]
        );
        s = testing::state(&out);
        for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
            for code in [56, status::NOT_COVERED, status::TERMS_CHANGED] {
                let out = callback_call(&s, book, nonce, code, mode);
                assert_eq!(status(&out), 0);
                assert_eq!(names(&out), [event::CALL_FAILED]);
                let e = &out.event_intents[0];
                assert_eq!(testing::event_size(e), 172);
                assert_eq!(
                    testing::fields(e),
                    vec![
                        ("nonce".into(), nonce.to_le_bytes().to_vec()),
                        ("status".into(), u64::from(code).to_le_bytes().to_vec()),
                        ("to".into(), book.0.to_vec()),
                    ]
                );
                assert_eq!(testing::applied(&s, &out), s);
                assert!(out.outbound_intents.is_empty() && out.callback_intents.is_empty());
            }
            let out = callback_call(&s, book, nonce, 0, mode);
            assert_eq!(status(&out), 0);
            assert!(out.event_intents.is_empty() && out.outbound_intents.is_empty());
            assert_eq!(testing::applied(&s, &out), s);
        }
    }
    assert_eq!(wallet(&s).nonce, 12);
}

#[test]
fn a_refused_combined_purchase_keeps_native_paid_rent_without_double_charging_refunds() {
    // Pinned native11451 failure settles rent from prior receiver SHELL first.
    // These are boundary inputs to Wallet, not a replacement AVM execution.
    let boosts = k1::boosts(&shared(), &me());
    let rent = tee_market_api::BOOSTS_RENT_BYTES * 100;
    let fixed = tee_market_api::BOOSTS_BUY_ATTACHMENT;
    let buy = SendArgs {
        to: boosts,
        method: method::BOOSTS_BUY,
        value: vec![Amount {
            currency_id: SHELL_CURRENCY_ID,
            amount: fixed,
        }],
        fuel: 0,
        body: tee_market_api::BoostsBuyArgs {
            wallet_key: key(),
            levels: 1,
            expected_level: 72,
            expected_generation: 7,
        }
        .to_body(),
    };
    let out = send(&fresh(), Caller::External(key()), 5, &buy, NOW + 100);
    assert_eq!(out.status_code, 0);
    assert_eq!(out.outbound_intents.len(), 1);
    let purchase = &out.outbound_intents[0];
    assert_eq!(
        (purchase.destination, purchase.method_id),
        (avm(boosts), method::BOOSTS_BUY)
    );
    assert_eq!(purchase.extra, common::shell(fixed + rent));
    assert_eq!(
        out.callback_intents,
        [CallbackIntent {
            outbound_index: 0,
            handler_method_id: 5
        }]
    );
    let s = testing::state(&out);
    assert_eq!(wallet(&s).boosts_at, u64::from(NOW + 100));
    // Freeze the independently audited old-first native outcomes. Native has
    // already collected rent; callback principal may include the whole rent
    // attachment when prior Boosts funds covered it. Local unused FUEL is0.
    for (prior, receiver_after, principal_refund) in [
        (0, 0, fixed),
        (rent / 2, 0, fixed + rent / 2),
        (rent, 0, fixed + rent),
        (rent + 11, 11, fixed + rent),
    ] {
        assert_eq!(
            prior + fixed + rent,
            receiver_after + rent + principal_refund
        );
        for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
            let mut c = Call::new(
                avm(me()),
                Caller::Internal(avm(boosts)),
                5,
                Vec::new(),
                NOW + 100,
            );
            c.callback = Some(CallbackHeader {
                cause_msg_hash: [0x5a; 32],
                cause_address: avm(me()),
                status_code: status::UNAUTHORIZED,
            });
            c.value = vec![(SHELL_CURRENCY_ID, principal_refund)];
            c.balance = vec![(SHELL_CURRENCY_ID, principal_refund)];
            c.mode = mode;
            let failed = testing::call::<Wallet>(&s, c);
            assert_eq!(names(&failed), [event::CALL_FAILED]);
            assert!(failed.outbound_intents.is_empty());
            let after = testing::applied(&s, &failed);
            assert_eq!(after, s);
            // Spend precisely the actual callback balance minus its new send's
            // callback fee: neither rent nor prepaid input fuel is deducted twice.
            let payout = SendArgs {
                to: a(9),
                method: method::RECEIVE,
                fuel: 0,
                value: vec![Amount {
                    currency_id: SHELL_CURRENCY_ID,
                    amount: principal_refund - CALLBACK_FEE,
                }],
                body: tee_market_api::RECEIVE_BODY.to_vec(),
            };
            let mut spend = Call::new(
                avm(me()),
                Caller::External(key()),
                method::WALLET_SEND,
                payout.to_body(),
                NOW + 100,
            );
            spend.nonce = 6;
            spend.balance = vec![(SHELL_CURRENCY_ID, principal_refund)];
            let spent = testing::call::<Wallet>(&after, spend);
            assert_eq!(spent.status_code, 0);
            assert_eq!(spent.outbound_intents.len(), 1);
            assert_eq!(
                spent.outbound_intents[0].extra,
                common::shell(principal_refund - CALLBACK_FEE)
            );
            // A separately funded same-second owner retry adds no rent again.
            let mut retry = Call::new(
                avm(me()),
                Caller::External(key()),
                method::WALLET_SEND,
                buy.to_body(),
                NOW + 100,
            );
            retry.nonce = 6;
            // The separate Boosts rent allocation preserves the purchase reserve.
            retry.balance = vec![(SHELL_CURRENCY_ID, fixed + CALLBACK_FEE + MINING_FUEL)];
            let retried = testing::call::<Wallet>(&after, retry);
            assert_eq!(retried.status_code, 0);
            assert_eq!(retried.outbound_intents.len(), 1);
            assert_eq!(retried.outbound_intents[0].extra, common::shell(fixed));
        }
    }
}

/// The wallet supplies its own key and declares both native proposal reads.
#[test]
fn boosts_vote_and_reclaim_carry_the_wallets_own_key() {
    let s = fresh();
    let boosts = k1::boosts(&shared(), &me());
    let root = k1::mining_root(&shared());
    let proposal = Address::new(root.dapp_id(), [0xc1; 32]);
    let vote = tee_market_api::BoostsVote {
        id: 3,
        proposal,
        choice: 1,
        amount: 5,
        wallet_key: [0xee; 32],
    };
    let reclaim = tee_market_api::BoostsVoteReclaim {
        id: 3,
        wallet_key: [0xee; 32],
    };
    for (method, body) in [
        (method::BOOSTS_VOTE, vote.to_body()),
        (method::BOOSTS_VOTE_RECLAIM, reclaim.to_body()),
    ] {
        let mut a = send_args(boosts, method, body);
        a.fuel = 0;
        let out = send(&s, Caller::External(key()), 1, &a, NOW);
        assert_eq!(out.status_code, 0);
        let sent = out
            .outbound_intents
            .iter()
            .find(|o| o.method_id == method)
            .unwrap();
        if method == method::BOOSTS_VOTE {
            let [entry] = out.outbound_event_reads.as_slice() else {
                panic!("vote reads")
            };
            assert_eq!(
                out.outbound_intents[entry.outbound_index as usize].destination,
                avm(boosts)
            );
            let mut reads = vec![
                InternalEventReadRequest {
                    source: avm(root),
                    event_class: tee_market_api::ROOT_VOTE_FACTORY_CLASS,
                },
                InternalEventReadRequest {
                    source: avm(proposal),
                    event_class: tee_market_api::MINING_VOTE_OPENED_EVENT_CLASS,
                },
                prepared_read(root),
            ];
            reads.sort_by_key(|r| (r.source.dapp_id, r.source.account_id, r.event_class));
            assert_eq!(entry.reads, reads);
            assert_eq!(
                tee_market_api::BoostsVote::from_body(&sent.body).unwrap(),
                tee_market_api::BoostsVote {
                    wallet_key: key(),
                    ..vote
                }
            );
        } else {
            let [entry] = out.outbound_event_reads.as_slice() else {
                panic!("reclaim prepared proof")
            };
            assert_eq!(entry.reads, vec![prepared_read(root)]);
            assert_eq!(
                tee_market_api::BoostsVoteReclaim::from_body(&sent.body).unwrap(),
                tee_market_api::BoostsVoteReclaim {
                    wallet_key: key(),
                    ..reclaim
                }
            );
        }
    }
}

#[test]
fn governance_and_eligibility_sends_use_the_fixed_receiver_reserve() {
    let state = fresh();
    let boosts = k1::boosts(&shared(), &me());
    let root = k1::mining_root(&shared());
    let proposal = Address::new(root.dapp_id(), [0xc1; 32]);
    let cases = [
        send_args(
            boosts,
            method::BOOSTS_PROPOSE,
            tee_market_api::Propose {
                endpoint: ENDPOINT.to_vec(),
                action: tee_market_api::ACTION_ADMIT,
                choice: tee_market_api::CHOICE_YES,
                wallet_key: key(),
                amount: tee_market_api::MIN_BALLOT,
                request_id: 0,
            }
            .to_body(),
        ),
        send_args(
            boosts,
            method::BOOSTS_VOTE,
            tee_market_api::BoostsVote {
                id: 3,
                proposal,
                choice: tee_market_api::CHOICE_YES,
                amount: tee_market_api::MIN_BALLOT,
                wallet_key: key(),
            }
            .to_body(),
        ),
        send_args(
            boosts,
            method::BOOSTS_VOTE_RECLAIM,
            tee_market_api::BoostsVoteReclaim {
                id: 3,
                wallet_key: key(),
            }
            .to_body(),
        ),
        to_boosts(method::BOOSTS_WITHDRAW, Vec::new()),
        to_boosts(method::BOOSTS_GET_REWARD, Vec::new()),
        to_boosts(method::BOOSTS_MIGRATION_CHECK_KEY, common::abi_bytes(&[])),
        to_boosts(method::BOOSTS_MIGRATION_SET, common::abi_bytes(&[0; 429])),
        SendArgs {
            value: vec![Amount {
                currency_id: tee_market_api::NACKL_CURRENCY_ID,
                amount: 1,
            }],
            ..to_boosts(method::BOOSTS_MIGRATION_FUND, common::abi_bytes(&[]))
        },
        to_boosts(method::BOOSTS_MIGRATION_CANCEL, common::abi_bytes(&[])),
        send_args(
            proposal,
            method::MINING_VOTE_FINALIZE,
            common::abi_bytes(&[]),
        ),
        send_args(a(7), method::BOOK_ELIGIBILITY_SYNC, common::abi_bytes(&[])),
    ];
    for mut command in cases {
        for signed_reserve in [0, 1, MINING_FUEL * 7] {
            command.fuel = signed_reserve;
            let out = send(&state, Caller::External(key()), 4, &command, NOW);
            assert_eq!(out.status_code, 0, "method {:#x}", command.method);
            let [sent] = out.outbound_intents.as_slice() else {
                panic!("one signed send expected");
            };
            assert_eq!(sent.method_id, command.method);
            assert_eq!(
                sent.fuel_fee_shells,
                if command.method == method::BOOK_ELIGIBILITY_SYNC {
                    tee_market_api::BOOK_ELIGIBILITY_SYNC_FUEL
                } else if matches!(
                    command.method,
                    method::BOOSTS_BUY
                        | method::BOOSTS_GET_REWARD
                        | method::BOOSTS_VOTE
                        | method::BOOSTS_VOTE_RECLAIM
                        | method::BOOSTS_WITHDRAW
                ) {
                    signed_reserve.max(MINING_FUEL)
                } else {
                    MINING_FUEL
                },
                "method {:#x}",
                command.method
            );
            assert_eq!(out.callback_intents.len(), usize::from(signed_reserve != 0));
        }
    }
}

#[test]
fn migration_check_key_declares_the_root_read_on_its_own_message_after_counts() {
    let mut wallet = wallet(&fresh());
    wallet.migrate_boosts = true;
    wallet.boosts_counts_due = true;
    let root = avm(k1::mining_root(&wallet.shared));
    let boosts = k1::boosts(&wallet.shared, &me());
    let state = Account::Wallet(Box::new(wallet)).to_bytes();
    for fuel in [0, 1] {
        let command = SendArgs {
            to: boosts,
            method: method::BOOSTS_MIGRATION_CHECK_KEY,
            value: Vec::new(),
            fuel,
            body: common::abi_bytes(&[]),
        };
        let out = owner_call(
            &state,
            command,
            NOW + 100,
            5,
            10_000_000_000 + tee_market_api::BOOSTS_CREDIT_ROUTE,
        );
        assert_eq!(out.status_code, 0);
        let [counts, check] = out.outbound_intents.as_slice() else {
            panic!("counts and key check expected");
        };
        assert_eq!(counts.method_id, method::BOOSTS_COUNTS);
        assert_eq!(check.method_id, method::BOOSTS_MIGRATION_CHECK_KEY);
        assert_eq!(check.destination, avm(boosts));
        assert_eq!(check.fuel_fee_shells, MINING_FUEL);
        assert_eq!(out.callback_intents.len(), usize::from(fuel != 0));
        assert_eq!(
            out.outbound_event_reads,
            [
                EventReadEntry {
                    outbound_index: 0,
                    reads: vec![InternalEventReadRequest {
                        source: root,
                        event_class: tee_market_api::ROOT_EPOCH_PREPARED_CLASS
                    }]
                },
                EventReadEntry {
                    outbound_index: 1,
                    reads: vec![InternalEventReadRequest {
                        source: root,
                        event_class: tee_market_api::BOOST_PUBLIC_KEY_EVENT_CLASS,
                    }],
                }
            ]
        );
    }
}

#[test]
fn pending_counts_carry_rent_before_a_purchase_without_changing_its_fixed_funding() {
    let mut w = wallet(&fresh());
    w.boosts_counts_due = true;
    w.boosts_offers = 1;
    let s = Account::Wallet(Box::new(w)).to_bytes();
    let rent = tee_market_api::BOOSTS_RENT_BYTES * 100;
    let fixed = tee_market_api::BOOSTS_BUY_ATTACHMENT;
    let buy = SendArgs {
        to: k1::boosts(&shared(), &me()),
        method: method::BOOSTS_BUY,
        value: vec![Amount {
            currency_id: SHELL_CURRENCY_ID,
            amount: fixed,
        }],
        fuel: 0,
        body: tee_market_api::BoostsBuyArgs {
            wallet_key: key(),
            levels: 1,
            expected_level: 0,
            expected_generation: 0,
        }
        .to_body(),
    };
    // The separate Boosts rent allocation preserves the purchase reserve and
    // the counts message's own fixed funding (G6).
    let counts_funding = tee_market_api::BOOSTS_CREDIT_ROUTE;
    for (balance, succeeds) in [
        (
            fixed + CALLBACK_FEE + tee_market_api::MINING_ROUTE + counts_funding + rent - 1,
            false,
        ),
        (
            fixed + CALLBACK_FEE + tee_market_api::MINING_ROUTE + counts_funding + rent,
            true,
        ),
    ] {
        let out = owner_call(&s, buy.clone(), NOW + 100, 5, balance);
        if !succeeds {
            assert_eq!(out.status_code, status::NOT_COVERED);
            assert!(out.outbound_intents.is_empty() && out.state_update.is_none());
            continue;
        }
        assert_eq!(out.status_code, 0);
        assert_eq!(out.outbound_intents.len(), 2);
        let counts = &out.outbound_intents[0];
        assert_eq!(counts.method_id, method::BOOSTS_COUNTS);
        assert_eq!(BoostsCounts::from_body(&counts.body).unwrap().offers, 1);
        assert_eq!(counts.extra, common::shell(rent));
        let purchase = &out.outbound_intents[1];
        assert_eq!(purchase.method_id, method::BOOSTS_BUY);
        assert_eq!(purchase.extra, common::shell(fixed));
        assert_eq!(out.callback_intents[0].outbound_index, 1);
        let w = wallet(&testing::state(&out));
        assert_eq!(w.boosts_at, u64::from(NOW + 100));
        assert!(!w.boosts_counts_due);
    }
}

#[test]
fn owner_cannot_deploy_another_boosts_or_fund_another_wallets_migration() {
    let mut w = wallet(&fresh());
    w.migrate_boosts = true;
    w.boosts_counts_due = true;
    let wallet = me();
    let code = boosts_code();
    let salt = b"another Boosts";
    let init = k1::boosts_init(&w.shared);
    let another_boosts = Address::new(
        wallet.dapp_id(),
        k1::account_id(&code.package_id, &wallet.account_id(), salt, &init),
    );
    let other_wallet = k1::wallet(&w.shared, &miner().verifying_key().to_bytes());
    let other_boosts = k1::boosts(&w.shared, &other_wallet);
    let state = Account::Wallet(Box::new(w)).to_bytes();
    for command in [
        SendArgs {
            to: another_boosts,
            method: method::INIT_WITH_MIGRATION,
            value: Vec::new(),
            fuel: 0,
            body: k1::deploy_envelope(&code, &wallet.account_id(), salt, &init),
        },
        SendArgs {
            to: other_boosts,
            method: method::BOOSTS_MIGRATION_FUND,
            value: vec![Amount {
                currency_id: tee_market_api::NACKL_CURRENCY_ID,
                amount: 1,
            }],
            fuel: 0,
            body: common::abi_bytes(&[]),
        },
    ] {
        let out = owner_call(&state, command, NOW + 100, 5, 10_000_000_000);
        assert_eq!(out.status_code, status::UNAUTHORIZED);
        assert!(out.outbound_intents.is_empty() && out.event_intents.is_empty());
        assert!(out.state_update.is_none());
    }
}

#[test]
fn nackl_deposits_to_boosts_are_refused_before_any_outbound_or_rent_payment() {
    let rent = tee_market_api::BOOSTS_RENT_BYTES * 100;
    for (method, body) in [
        (method::RECEIVE, tee_market_api::RECEIVE_BODY.to_vec()),
        (method::BOOSTS_VOTE, tee_market_api::RECEIVE_BODY.to_vec()),
        (method::BOOSTS_GET_REWARD, common::abi_bytes(&[])),
        (method::BOOSTS_MIGRATION_CHECK_KEY, common::abi_bytes(&[])),
        (method::BOOSTS_MIGRATION_SET, common::abi_bytes(&[0; 429])),
        (method::BOOSTS_MIGRATION_CANCEL, common::abi_bytes(&[])),
    ] {
        let mut command = to_boosts(method, body);
        command.value = vec![Amount {
            currency_id: 1,
            amount: 900,
        }];
        let mut c = Call::new(
            avm(me()),
            Caller::External(key()),
            method::WALLET_SEND,
            command.to_body(),
            NOW + 100,
        );
        c.balance = vec![(1, 900), (SHELL_CURRENCY_ID, rent + CALLBACK_FEE)];
        let out = testing::call::<Wallet>(&fresh(), c);
        assert_eq!(out.status_code, status::MALFORMED);
        assert!(out.outbound_intents.is_empty());
        assert!(out.state_update.is_none());
    }
}

/// GOSH Sandbox S8.4: the largest state of a dedicated ordering wallet, which registers no miner or
/// module; `sandbox-order/tests/storage_footprint.py` takes its rent from this length.
#[test]
fn the_largest_state_of_an_ordering_wallet() {
    let paid = Some(PaidDeployment {
        operator: [0xff; 32],
        order: u64::MAX,
        provider: [0xff; 16],
        machine_id_sha256: [0xff; 32],
        deployed_at: u64::MAX,
        hw_identity: [0xff; 32],
        nitro_epoch: u64::MAX,
    });
    let largest = WalletState {
        shared: shared(),
        key: key(),
        nonce: u64::MAX,
        registration: None,
        machine: Some(([0xff; 32], u64::MAX)),
        proven_hw: None,
        module: None,
        boosts_at: u64::MAX,
        boosts_portions: [u32::MAX; 3],
        boosts_epoch: u64::MAX,
        boosts_offers: u32::MAX,
        boosts_deals: u32::MAX,
        boosts_counts_due: true,
        boosts_purchase_receipts: 24,
        pending_deployment: Some(PendingDeployment {
            nonce: u64::MAX,
            destination: a(0xff),
            order: Some(u64::MAX),
            early: paid,
            conflict: true,
        }),
        paid_deployment: paid,
        migrate_boosts: true,
    };
    let state = Account::Wallet(Box::new(largest)).to_bytes();
    assert_eq!(state.len(), 897);
}

#[test]
fn paid_forward_declares_root_reward_readiness_on_the_exact_outbound() {
    let s = fresh();
    let terms = deal_terms(a(50), me());
    let out = testing::call::<Wallet>(
        &s,
        paid_call(
            stream_of(&terms),
            paid_body(&terms, 500),
            NOW + 100,
            0,
            10u128.pow(12),
        ),
    );
    assert_eq!(out.status_code, 0);
    let (index, paid) = out
        .outbound_intents
        .iter()
        .enumerate()
        .find(|(_, send)| send.method_id == method::BOOSTS_PAID)
        .unwrap();
    assert_eq!(paid.destination, avm(k1::boosts(&shared(), &me())));
    let root = k1::mining_root(&shared());
    let mut reads = vec![
        InternalEventReadRequest {
            source: avm(root),
            event_class: tee_market_api::ROOT_REWARD_READY_CLASS,
        },
        prepared_read(root),
    ];
    reads.sort_by_key(|r| (r.source.dapp_id, r.source.account_id, r.event_class));
    assert_eq!(
        out.outbound_event_reads,
        vec![EventReadEntry {
            outbound_index: index as u32,
            reads,
        }]
    );
}

#[cfg(feature = "provider-eligibility-prototype")]
#[test]
fn paid_provider_read_binds_the_actual_authenticated_delivery_after_counts() {
    use tee_market_api::{
        provider_admission::EVENT_CLASS,
        provider_admission::PROVIDER_ELIGIBILITY_PACKAGE,
        provider_minutes::{MinuteBuckets, MinuteTotals, PaidMinutes, PaidPacket},
    };
    let mut w = wallet(&fresh());
    w.boosts_counts_due = true;
    let state = Account::Wallet(Box::new(w)).to_bytes();
    let root = k1::mining_root(&shared());
    let mut previous_source = None;
    for endpoint in [
        b"https://provider-a.example".as_slice(),
        b"https://provider-b.example".as_slice(),
    ] {
        let mut terms = deal_terms(a(50), me());
        terms.seller.provider = endpoint.to_vec();
        let provider_id = sha256(endpoint);
        let mut args = PaidArgs::from_body(&paid_body(&terms, 500)).unwrap();
        args.provider_id = provider_id;
        let original_totals = args.totals;
        let start = u64::from(args.totals.epoch) * tee_market_api::MINING_EPOCH_S;
        let covered_through = u32::try_from(start + tee_market_api::MINING_EPOCH_S).unwrap();
        let mut minutes = MinuteBuckets::default();
        minutes
            .record(
                args.totals.epoch,
                start + 1,
                MinuteTotals::from_epoch(&args.totals),
            )
            .unwrap();
        let packet = PaidMinutes::new(args, covered_through, minutes).unwrap();
        let out = testing::call::<Wallet>(
            &state,
            paid_call(
                stream_of(&terms),
                packet.to_body(),
                NOW + 100,
                0,
                10u128.pow(12),
            ),
        );
        assert_eq!(out.status_code, 0);
        let [counts, paid] = out.outbound_intents.as_slice() else {
            panic!("existing counts and paid only");
        };
        assert_eq!(counts.method_id, method::BOOSTS_COUNTS);
        assert_eq!(paid.method_id, method::BOOSTS_PAID);
        assert_eq!(paid.destination, avm(k1::boosts(&shared(), &me())));
        assert_eq!(paid.fuel_fee_shells, tee_market_api::BOOSTS_PAID_FUEL);
        assert_eq!(paid.extra, common::shell(BOOSTS_PAID_ATTACHMENT));
        let PaidPacket::Minutes(delivered) =
            PaidPacket::<BoostsPaidArgs>::from_body(&paid.body).unwrap()
        else {
            panic!("minute envelope must be preserved");
        };
        assert_eq!(delivered.report.provider_id, provider_id);
        assert_eq!(delivered.report.stream, stream_of(&terms));
        assert_eq!(delivered.report.totals, original_totals);
        assert_eq!(delivered.covered_through, covered_through);
        assert_eq!(delivered.minutes, minutes);
        let provider_source = avm(k1::provider_eligibility(
            &root,
            &PROVIDER_ELIGIBILITY_PACKAGE,
            &provider_id,
        ));
        assert_ne!(previous_source, Some(provider_source));
        previous_source = Some(provider_source);
        let [counts_entry, entry] = out.outbound_event_reads.as_slice() else {
            panic!("existing counts and paid each declare reads");
        };
        assert_eq!(counts_entry.outbound_index, 0);
        assert_eq!(counts_entry.reads, vec![prepared_read(root)]);
        assert_eq!(entry.outbound_index, 1);
        let mut expected = vec![
            InternalEventReadRequest {
                source: avm(root),
                event_class: tee_market_api::ROOT_REWARD_READY_CLASS,
            },
            InternalEventReadRequest {
                source: provider_source,
                event_class: EVENT_CLASS,
            },
            prepared_read(root),
        ];
        expected.sort_by_key(|r| (r.source.dapp_id, r.source.account_id, r.event_class));
        assert_eq!(entry.reads, expected);
    }
}

#[test]
fn transfer_order_to_an_unrelated_contract_keeps_signed_value_and_fuel() {
    let target = Address::new([0x42; 32], [0x57; 32]);
    let mut args = send_args(
        target,
        method::MINER_ORDER_TRANSFER,
        common::abi_bytes(br#"{"order":7}"#),
    );
    args.value[0].amount = 5;
    args.fuel = 900_000;
    let output = send(&fresh(), Caller::External(key()), 7, &args, NOW);
    assert_eq!(output.status_code, 0, "{output:?}");
    assert_eq!(output.outbound_intents.len(), 1);
    let sent = &output.outbound_intents[0];
    assert_eq!(sent.destination, avm(target));
    assert_eq!(sent.body, args.body);
    assert_eq!(
        sent.extra,
        vec![CurrencyAmount {
            currency_id: SHELL_CURRENCY_ID,
            amount: 5
        }]
    );
    assert_eq!(sent.fuel_fee_shells, 900_000);
    assert_eq!(output.callback_intents.len(), 1);
    assert_eq!(output.callback_intents[0].handler_method_id, 7);
}

#[test]
fn generic_transfer_forms_keep_the_owner_signed_send_semantics() {
    let target = Address::new(shared().gosh, [0x57; 32]);
    for (selector, body) in [
        (method::MINER_ORDER_TRANSFER, br#"{"amount":7}"#.as_slice()),
        (
            method::MINER_ORDER_TRANSFER,
            br#"{"module_generation":1,"order":7}"#.as_slice(),
        ),
        (method::MINER_ORDER_TRANSFER, br#"{"order":"7"}"#.as_slice()),
        (0x1234, br#"{"order":7}"#.as_slice()),
    ] {
        for fuel in [0, 123] {
            let mut args = send_args(target, selector, common::abi_bytes(body));
            args.fuel = fuel;
            let output = send(&fresh(), Caller::External(key()), 9, &args, NOW);
            assert_eq!(output.status_code, 0, "{output:?}");
            let sent = &output.outbound_intents[0];
            assert_eq!(sent.body, args.body);
            assert_eq!(sent.extra[0].amount, args.value[0].amount);
            assert_eq!(sent.fuel_fee_shells, fuel);
            assert_eq!(output.callback_intents.len(), usize::from(fuel != 0));
        }
    }
}

mod authority;
mod batch_invoice;
mod boosts_deployment;
mod business_records;
mod deployment_answer;
mod exact_forms;
mod offer_off;
mod purchase_lineage;
mod registration_stamp;
mod whole_cases;

/// Reproduce the pinned SDK external ACMI frame for direct production-WASM
/// guest replay. Native execution authenticates W1 before passing this frame;
/// the zero signature here is a synthetic guest-only fixture, not ingress.
fn capture_pricing_wallet(name: &str, state: &[u8], nonce: u64, args: &SendArgs) {
    let Some(path) = std::env::var_os("WALLET_PRICING_VECTORS") else {
        return;
    };
    use std::io::Write;
    let to = me();
    let body = args.to_body();
    let mut msg = vec![0u8; 192];
    msg[0] = 1;
    msg[1] = 1;
    msg[4..8].copy_from_slice(&(body.len() as u32).to_le_bytes());
    msg[8..16].copy_from_slice(&method::WALLET_SEND.to_le_bytes());
    msg[32..40].copy_from_slice(&nonce.to_le_bytes());
    msg[40..44].copy_from_slice(&NOW.to_le_bytes());
    msg[44..48].copy_from_slice(&(NOW + 100).to_le_bytes());
    msg[48..112].copy_from_slice(&to.0);
    msg[112..144].copy_from_slice(&key());
    msg[144..146].copy_from_slice(&64u16.to_le_bytes());
    msg.extend_from_slice(&body);
    msg.extend_from_slice(&[0; 64]);
    let mut input = b"ACMI".to_vec();
    input.extend_from_slice(&1u64.to_le_bytes());
    input.extend_from_slice(&NOW.to_le_bytes());
    input.extend_from_slice(&1u32.to_le_bytes());
    input.extend_from_slice(&[0; 32]);
    input.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    input.extend_from_slice(&[0; 64]);
    input.extend_from_slice(&key());
    input.extend_from_slice(&to.0);
    input.extend_from_slice(&[8; 32]);
    input.extend_from_slice(&[0; 8]);
    input.extend_from_slice(&1u16.to_le_bytes());
    input.extend_from_slice(&SHELL_CURRENCY_ID.to_le_bytes());
    input.extend_from_slice(&1_000_000_000_000u128.to_le_bytes());
    input.extend_from_slice(&(state.len() as u32).to_le_bytes());
    input.extend_from_slice(state);
    input.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    input.extend_from_slice(&msg);
    input.extend_from_slice(&0u32.to_le_bytes());
    let result = Wallet::process_message(avm_contract_sdk::decode_message_input(&input).unwrap());
    let output = avm_contract_sdk::encode_message_output(&result).unwrap();
    let hex = |b: &[u8]| {
        b.iter()
            .map(|x| alloc::format!("{x:02x}"))
            .collect::<alloc::string::String>()
    };
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)
        .unwrap();
    writeln!(f,"{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1031871955,\"output_cap\":1048576,\"direct\":true}}",hex(&input),hex(&output)).unwrap();
}

#[test]
fn v4_orders_are_forwarded_exactly_and_validate_the_original_covered_nonce() {
    use tee_market_api::{CoveredOrder, OrderArgs, Prices, Protected, RateRow, Rates};
    let s = registered(evidence::VLEK);
    let nonce = wallet(&s).nonce + 3;
    let mut args = OrderArgs {
        seller_wallet: a(41),
        provider: vec![0xd1; 32],
        buyer_pubkey: [9; 32],
        buyer_box_pubkey: [7; 32],
        rates: Rates::from_chat(vec![RateRow {
            up_to: 4096,
            prices: Prices {
                input: 4,
                cached: 1,
                write_short: 5,
                write_long: 10,
                output: 20,
            },
        }]),
        protected: Some(Protected {
            tee_profile_sha256: [0x61; 32],
            offer_evidence_sha256: [0x62; 32],
        }),
        covered: Some(CoveredOrder {
            authorization_id: [0x71; 32],
            expected_w1_nonce: nonce,
        }),
    };
    for row in 1..=3 {
        if row > 1 {
            args.rates = Rates::from_chat(
                (1..=row)
                    .map(|i| RateRow {
                        up_to: 4096 * i,
                        prices: Prices {
                            input: 4,
                            cached: 1,
                            write_short: 5,
                            write_long: 10,
                            output: 20,
                        },
                    })
                    .collect(),
            );
        }
        let body = args.to_body();
        capture_pricing_wallet(
            &alloc::format!("v4_order_{row}"),
            &s,
            nonce,
            &send_args(a(40), method::MARKET_ORDER, body.clone()),
        );
        let out = send(
            &s,
            Caller::External(key()),
            nonce,
            &send_args(a(40), method::MARKET_ORDER, body.clone()),
            NOW,
        );
        assert_eq!(status(&out), 0);
        assert_eq!(out.outbound_intents.last().unwrap().body, body);
        let mut wrong = args.clone();
        wrong.covered.as_mut().unwrap().expected_w1_nonce = nonce - 1;
        capture_pricing_wallet(
            &alloc::format!("v4_wrong_nonce_{row}"),
            &s,
            nonce,
            &send_args(a(40), method::MARKET_ORDER, wrong.to_body()),
        );
        let out = send(
            &s,
            Caller::External(key()),
            nonce,
            &send_args(a(40), method::MARKET_ORDER, wrong.to_body()),
            NOW,
        );
        assert_eq!(refusal(&out, nonce), status::UNAUTHORIZED);
    }
    args.rates.lines.insert(0, args.rates.lines[0]);
    capture_pricing_wallet(
        "v5_order_reject_duplicate",
        &s,
        nonce,
        &send_args(a(40), method::MARKET_ORDER, args.to_body()),
    );
    let out = send(
        &s,
        Caller::External(key()),
        nonce,
        &send_args(a(40), method::MARKET_ORDER, args.to_body()),
        NOW,
    );
    assert_eq!(refusal(&out, nonce), status::MALFORMED);
}

#[test]
fn v4_sell_stamps_only_actual_key_and_registration_and_preserves_rates_and_signature() {
    use tee_market_api::{Offer, Prices, RateRow, Rates, SellArgs};
    let s = registered(evidence::VLEK);
    let state = wallet(&s);
    let mut sell = SellArgs {
        wallet_pubkey: [0xff; 32],
        registration: state.registration.unwrap(),
        offer: Offer {
            rates: Rates::from_chat(vec![RateRow {
                up_to: 4096,
                prices: Prices {
                    input: 10,
                    cached: 1,
                    write_short: 15,
                    write_long: 25,
                    output: 50,
                },
            }]),
            text: Vec::new(),
            provider: ENDPOINT.to_vec(),
        },
        signed_at: NOW.into(),
        boost_previous_signed_at: 0,
        boost_through: 0,
        add_slots: 1,
        slot_backing: 1,
        expires_at: (NOW + 100).into(),
        offer_sig: [0x77; 64],
        protected: None,
    };
    sell.registration.miner_pubkey = [0xee; 32];
    let raw = sell.to_body();
    capture_pricing_wallet(
        "v4_sell_stamp",
        &s,
        1,
        &send_args(a(40), method::MARKET_SELL, raw.clone()),
    );
    let out = send(
        &s,
        Caller::External(key()),
        1,
        &send_args(a(40), method::MARKET_SELL, raw.clone()),
        NOW,
    );
    assert_eq!(status(&out), 0);
    let body = &out.outbound_intents.last().unwrap().body;
    assert_eq!(
        &body[4 + 32 + REGISTRATION_LEN..],
        &raw[4 + 32 + REGISTRATION_LEN..]
    );
    let stamped = SellArgs::from_body(body).unwrap();
    assert_eq!(stamped.wallet_pubkey, key());
    assert_eq!(stamped.registration, state.registration.unwrap());
    assert_eq!(stamped.offer, sell.offer);
    assert_eq!(stamped.offer_sig, sell.offer_sig);
}

#[test]
fn only_an_exact_machine_order_callback_can_resolve_the_purchase() {
    let pending = testing::state(&buy_machine(&fresh(), 41));
    let source = order_destination();
    let number = [7, 0, 0, 0, 0, 0, 0, 0];
    let accepted = order_callback(&pending, source, 41, 0, number.to_vec());
    let mut expected = wallet(&pending).pending_deployment.unwrap();
    expected.order = Some(7);
    assert_eq!(
        wallet(&testing::state(&accepted)).pending_deployment,
        Some(expected)
    );

    for (from, nonce, body) in [
        (source, 41, number[..7].to_vec()),
        (source, 41, [number.as_slice(), &[0]].concat()),
        (source, 41, vec![0; 8]),
        (a(77), 41, number.to_vec()),
        (source, 42, number.to_vec()),
    ] {
        let out = order_callback(&pending, from, nonce, 0, body);
        assert_eq!(testing::state(&out), pending);
        assert!(out.outbound_intents.is_empty());
    }
    let failure = order_callback(&pending, source, 41, status::MALFORMED, vec![]);
    let released = testing::state(&failure);
    assert!(wallet(&released).pending_deployment.is_none());
    assert_eq!(status(&buy_machine(&released, 42)), 0);
}

#[test]
fn the_two_live_wallet_notifications_require_the_full_model_name() {
    let terms = deal_terms(a(50), me());
    let stream = stream_of(&terms);
    let book = k1::book(&shared(), &terms.model_name, terms.flags);
    let opened = testing::state(&testing::call::<Wallet>(
        &fresh(),
        seller_opened(&terms, NOW, 1, 1_000_000_000),
    ));
    let notice = OfferNotice {
        model_hash: terms.model_hash,
        model_name: terms.model_name,
        flags: 0,
        earned_from: 0,
        earned_to: 0,
        endpoint: [0x9d; 32],
    };
    let stored = from_stream(&opened, book, method::WALLET_OFFER_ON, notice.to_body());
    let state = testing::state(&stored);
    assert_eq!(wallet(&state).boosts_offers, 1);
    for (sender, method, body) in [
        (stream, method::WALLET_PAID, paid_body(&terms, 5)),
        (book, method::WALLET_OFFER_ON, notice.to_body()),
    ] {
        let mut old = body[4..].to_vec();
        assert_eq!(&old[32..37], b"model");
        old.drain(32..160);
        let emit = |body| {
            if method == method::WALLET_PAID {
                testing::call::<Wallet>(&state, paid_call(sender, body, NOW + 1, 0, 10u128.pow(12)))
            } else {
                from_stream(&state, sender, method, body)
            }
        };
        let refused = emit(common::abi_bytes(&old));
        assert_eq!(refused.status_code, status::MALFORMED);
        assert!(refused.state_update.is_none());
        assert!(refused.outbound_intents.is_empty());
        let valid = emit(body);
        assert_eq!(valid.status_code, 0);
        assert!(!valid.outbound_intents.is_empty());
    }
}

#[test]
fn refusal_after_a_paid_send_cannot_publish_or_commit_a_second_intent() {
    let payment = send_args(a(9), 0x1234, b"prior".to_vec());
    let sent = send(&fresh(), Caller::External(key()), 71, &payment, NOW);
    let history = testing::state(&sent);
    let foreign = Caller::External([5; 32]);
    let denied = send(&history, foreign, 72, &payment, NOW + 1);
    assert_eq!(denied.status_code, status::UNAUTHORIZED);
    assert!(denied.state_update.is_none());
    assert!(denied.outbound_intents.is_empty());
    assert!(denied.callback_intents.is_empty());
    assert!(denied.event_intents.is_empty());
    let again = send(&history, Caller::External(key()), 73, &payment, NOW + 2);
    assert_eq!(again.status_code, 0);
    assert_eq!(again.outbound_intents.len(), 1);
    assert_eq!(wallet(&testing::state(&again)).nonce, 73);
}

/// #337: even a one-way Boosts command carries the external nonce, but W1
/// commits the exact signed body before its field rewrite and nonce stamp.
#[test]
fn one_way_boosts_command_stamps_nonce_without_adding_callbacks() {
    let boosts = k1::boosts(&shared(), &me());
    let original = common::abi_bytes(&[]);
    let nonce = 12_345u64;
    for requested_fuel in [0, 1] {
        let args = SendArgs {
            to: boosts,
            method: method::BOOSTS_WITHDRAW,
            value: vec![],
            fuel: requested_fuel,
            body: original.clone(),
        };
        if requested_fuel == 0 {
            capture_pricing_wallet("337-wallet-one-way-stamp", &fresh(), nonce, &args);
        }
        let out = send(&fresh(), Caller::External(key()), nonce, &args, NOW);
        assert_eq!(out.status_code, 0, "{out:?}");
        let messages: Vec<_> = out
            .outbound_intents
            .iter()
            .filter(|m| m.method_id == method::BOOSTS_WITHDRAW)
            .collect();
        assert_eq!(messages.len(), 1);
        assert_eq!(
            messages[0].body,
            [key().to_body(), nonce.to_le_bytes().to_vec()].concat()
        );
        let record = out
            .event_intents
            .iter()
            .find(|e| e.event_name == event::WALLET_SENT)
            .unwrap();
        assert_eq!(testing::field(record, "nonce"), Some(nonce.into()));
        assert!(
            testing::fields(record).contains(&("body_sha256".into(), sha256(&original).to_vec()))
        );
        assert_eq!(out.callback_intents.len(), usize::from(requested_fuel != 0));
        if let Some(cb) = out.callback_intents.first() {
            assert_eq!(cb.handler_method_id, nonce);
        }
    }
}

#[test]
fn pricing_method_is_part_of_every_native_book_and_stream_authority() {
    use tee_market_api::{RateLine, Rates};
    let original = fresh();
    for (flags, kind) in [
        (0, 4),
        (1, 15),
        (2, 17),
        (3, 19),
        (4, 21),
        (5, 22),
        (6, 23),
        (7, 24),
    ] {
        let mut terms = deal_terms(a(41), me());
        terms.flags = flags;
        terms.seller.rates = Rates {
            text_sha256: sha256(&[]),
            lines: vec![RateLine {
                kind,
                size: 0,
                variant: 0,
                up_to: u32::MAX,
                price: 1_000_000,
            }],
        };
        let correct_book = k1::book(&shared(), &terms.model_name, flags);
        let stream = stream_of(&terms);
        let wrong_book = k1::book(&shared(), &terms.model_name, (flags + 1) % 8);
        let wrong_stream = Address::new(wrong_book.dapp_id(), stream.account_id());
        let notice = OfferNotice {
            model_name: terms.model_name,
            model_hash: terms.model_hash,
            flags,
            earned_from: 0,
            earned_to: 0,
            endpoint: [0; 32],
        };
        for method in [method::WALLET_OFFER_ON, method::WALLET_OFFER_OFF] {
            assert_eq!(
                from_stream(&original, correct_book, method, notice.to_body()).status_code,
                0
            );
            assert_eq!(
                from_stream(&original, wrong_book, method, notice.to_body()).status_code,
                status::UNAUTHORIZED
            );
        }
        let opened = from_stream(
            &original,
            stream,
            method::WALLET_DEAL_OPENED,
            opened_body(DEAL_SELLER, &terms, 1_000),
        );
        assert_eq!(opened.status_code, 0);
        let opened = testing::state(&opened);
        assert_eq!(wallet(&opened).boosts_deals, 1);
        let paid = from_stream(&opened, stream, method::WALLET_PAID, paid_body(&terms, 100));
        assert_eq!(paid.status_code, 0);
        let ended = from_stream(
            &opened,
            stream,
            method::WALLET_DEAL_ENDED,
            ended_body(DEAL_SELLER, &terms, 0, 100),
        );
        assert_eq!(ended.status_code, 0);
        assert_eq!(wallet(&testing::state(&ended)).boosts_deals, 0);
        for (method, body) in [
            (
                method::WALLET_DEAL_OPENED,
                opened_body(DEAL_SELLER, &terms, 1000),
            ),
            (method::WALLET_PAID, paid_body(&terms, 100)),
            (
                method::WALLET_DEAL_ENDED,
                ended_body(DEAL_SELLER, &terms, 0, 100),
            ),
        ] {
            for sender in [wrong_stream, correct_book] {
                let rejected = from_stream(&opened, sender, method, body.clone());
                assert_eq!(rejected.status_code, status::UNAUTHORIZED);
                assert!(rejected.state_update.is_none() && rejected.outbound_intents.is_empty());
            }
        }
        let mut false_notice = notice;
        false_notice.flags = 8;
        assert_eq!(
            from_stream(
                &original,
                correct_book,
                method::WALLET_OFFER_ON,
                false_notice.to_body()
            )
            .status_code,
            status::MALFORMED
        );
        let mut false_terms = terms.clone();
        false_terms.flags = 8;
        for (method, body) in [
            (
                method::WALLET_DEAL_OPENED,
                opened_body(DEAL_SELLER, &false_terms, 1000),
            ),
            (method::WALLET_PAID, paid_body(&false_terms, 100)),
            (
                method::WALLET_DEAL_ENDED,
                ended_body(DEAL_SELLER, &false_terms, 0, 100),
            ),
        ] {
            assert_ne!(from_stream(&opened, stream, method, body).status_code, 0);
        }
    }
}

#[cfg(feature = "provider-eligibility-prototype")]
#[test]
fn idle_provider_read_binds_existing_authenticated_book_counts_only() {
    use tee_market_api::provider_admission::PROVIDER_ELIGIBILITY_PACKAGE;
    let root = k1::mining_root(&shared());
    let model_name = tee_market_api::ModelName::new(b"model").unwrap();
    let book = k1::book(&shared(), &model_name, 0);
    let mut previous_source = None;
    for provider_id in [[0x9d; 32], [0x9e; 32]] {
        let notice = OfferNotice {
            model_hash: sha256(model_name.as_bytes()),
            model_name,
            flags: 0,
            earned_from: u64::from(NOW),
            earned_to: u64::from(NOW + 100),
            endpoint: provider_id,
        };
        let mut call = Call::new(
            avm(me()),
            Caller::Internal(avm(book)),
            method::WALLET_OFFER_ON,
            notice.to_body(),
            NOW + 100,
        );
        call.balance = vec![(SHELL_CURRENCY_ID, 10u128.pow(12))];
        let out = testing::call::<Wallet>(&fresh(), call.clone());
        assert_eq!(out.status_code, 0);
        let [counts] = out.outbound_intents.as_slice() else {
            panic!("only the existing counters message is sent");
        };
        assert_eq!(counts.destination, avm(k1::boosts(&shared(), &me())));
        assert_eq!(counts.method_id, method::BOOSTS_COUNTS);
        assert_eq!(counts.fuel_fee_shells, tee_market_api::BOOSTS_CREDIT_FUEL);
        assert_eq!(
            counts.extra,
            common::shell(100 * tee_market_api::BOOSTS_RENT_BYTES)
        );
        let body = BoostsCounts::from_body(&counts.body).unwrap();
        assert_eq!(body.endpoint, provider_id);
        assert_eq!(
            (body.earned_from, body.earned_to),
            (notice.earned_from, notice.earned_to)
        );
        assert_eq!(body.wallet_key, key());
        assert_eq!(body.offers, 1);
        let source = avm(k1::provider_eligibility(
            &root,
            &PROVIDER_ELIGIBILITY_PACKAGE,
            &provider_id,
        ));
        assert_ne!(previous_source, Some(source));
        previous_source = Some(source);
        let mut reads = vec![
            InternalEventReadRequest {
                source,
                event_class: tee_market_api::provider_admission::EVENT_CLASS,
            },
            InternalEventReadRequest {
                source: avm(root),
                event_class: tee_market_api::provider_code_approval::EVENT_CLASS,
            },
            prepared_read(root),
        ];
        reads.sort_by_key(|r| (r.source.dapp_id, r.source.account_id, r.event_class));
        assert_eq!(
            out.outbound_event_reads,
            vec![EventReadEntry {
                outbound_index: 0,
                reads
            }]
        );

        // No real interval => no provider read, even when endpoint is present.
        call.body = OfferNotice {
            earned_from: 0,
            earned_to: 0,
            ..notice
        }
        .to_body();
        let no_idle = testing::call::<Wallet>(&fresh(), call.clone());
        assert_eq!(no_idle.status_code, 0);
        assert_eq!(no_idle.outbound_intents.len(), 1);
        assert_eq!(
            no_idle.outbound_event_reads,
            vec![EventReadEntry {
                outbound_index: 0,
                reads: vec![prepared_read(root)]
            }]
        );
        // Unauthenticated Book-like source cannot introduce a provider read.
        call.from = Caller::Internal(avm(Address::new([7; 32], book.account_id())));
        let denied = testing::call::<Wallet>(&fresh(), call);
        assert_eq!(denied.status_code, status::UNAUTHORIZED);
        assert!(denied.outbound_intents.is_empty());
        assert!(denied.outbound_event_reads.is_empty());
    }
}

#[test]
fn anchored_wallet_keeps_root_and_native_signer_slot_in_fresh_state() {
    let initial = shared();
    let configured = k1::shared_with_root(&initial.gosh, &initial.ids, &[0x73; 32]);
    let (dest, id, output) = owner_init_for(&configured, false);
    let raw = testing::state(&output);
    assert_eq!(wallet(&raw).shared, configured);
    assert_eq!(wallet(&raw).key, id);
    assert_eq!(owner_key(&raw, tee_market_api::WALLET_KEY_OFFSET), None);
    assert_eq!(
        output.outbound_intents[0].destination,
        avm(k1::boosts(&configured, &dest))
    );
}
