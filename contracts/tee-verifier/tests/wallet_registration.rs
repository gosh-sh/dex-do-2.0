//! One registration from its challenge to its use, between the real verifier contract and the real
//! seller wallet at their K1 addresses in one GOSH DApp. Each step (V3, V5 with V6, W3, W4) is
//! observed on its own, and the message that arrives is the one that the verifier contract sent.
mod support;

use avm_contract_sdk::{Caller, Contract, MessageOutput, OutboundIntent};
use common::testing::{self, Call};
use common::{addr, avm};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use support::{abi, binding_on, json_bytes, NOW, PAID};
use tee_market_api::{
    k1, method, platform, status, Address, Amount, Encode, Hash, Offer, Prices, RateRow, Rates,
    Registration, SellArgs, SendArgs, Shared, MODULE_REGISTRATION_V2_LEN, REGISTRATION_LEN,
};
use tee_verifier_contract::TeeVerifier;
use wallet::Wallet;

const PLATFORM: u8 = if cfg!(feature = "snp") {
    platform::SNP
} else if cfg!(feature = "tdx") {
    platform::TDX
} else {
    platform::NITRO
};
const TLS: [u8; 32] = [0x71; 32];
/// The `registration_s` of a new verifier contract (V5).
#[cfg(not(feature = "tdx"))]
const REGISTRATION_S: u32 = 86_400;

fn public(seed: u8) -> Hash {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

/// The wallet's key: a seller's own, and for a deployment module the key that its reports carry.
fn key() -> Hash {
    public(if PLATFORM == platform::NITRO {
        0x11
    } else {
        0x44
    })
}

struct Market {
    shared: Shared,
    proof: avm_contract_sdk::EventIntent,
    verifier: Vec<u8>,
    wallet: Vec<u8>,
    now: u32,
    /// Every event that the two contracts committed, in order: its name, and its expiry or its code.
    events: Vec<(String, Option<u128>)>,
}

impl Market {
    /// K1: both contracts take one set of package ids, and the wallet's names its Boosts.
    fn deployed() -> Self {
        fn deploy<C: Contract>(
            to: Address,
            from: Caller,
            package: Hash,
            salt: &[u8],
            s: &Shared,
        ) -> Vec<u8> {
            let body = testing::envelope(package, s.gosh, salt, &k1::shared_init(s));
            testing::state(&testing::init::<C>(Call::new(avm(to), from, 0, body, NOW)))
        }
        let mut ids = testing::ids();
        ids.packages.boosts = wallet::boosts_code().package_id;
        let s = k1::shared(&testing::DAPP, &ids);
        let package =
            [ids.packages.tdx, ids.packages.snp, ids.packages.nitro][usize::from(PLATFORM) - 1];
        let mut wallet =
            support::owner::Module::with_owner(s, Address::new([0x66; 32], [0x66; 32]), [0x61; 32]);
        let proof = wallet.rotate(key(), NOW);
        Self {
            proof,
            shared: s,
            verifier: deploy::<TeeVerifier>(
                k1::verifier(&s, PLATFORM).unwrap(),
                Caller::Internal(avm(k1::multisig(&s))),
                package,
                &k1::verifier_salt(PLATFORM).unwrap(),
                &s,
            ),
            wallet: wallet.state,
            now: NOW,
            events: Vec::new(),
        }
    }

    fn wallet_id(&self) -> Hash {
        tee_market_api::wallet_account::multisig_identity(
            Address::new([0x66; 32], [0x66; 32]),
            &[0x61; 32],
            false,
        )
    }
    fn wallet(&self) -> Address {
        k1::wallet(&self.shared, &self.wallet_id())
    }

    /// The owner that the binding names: the seller's wallet, or the module's operator.
    fn owner(&self) -> Address {
        if PLATFORM == platform::NITRO {
            Address::new([0x66; 32], [0x66; 32])
        } else {
            self.wallet()
        }
    }

    fn call(&self, from: Address, method: u64, body: &Value) -> MessageOutput {
        let to = avm(k1::verifier(&self.shared, PLATFORM).unwrap());
        let body = abi(&json_bytes(body).unwrap());
        let mut call = Call::new(to, Caller::Internal(avm(from)), method, body, self.now);
        call.value = vec![(2, PAID)];
        call.balance = vec![(2, PAID)];
        if method == method::VERIFIER_VERIFY && PLATFORM == platform::NITRO {
            testing::call_with_events::<TeeVerifier>(
                &self.verifier,
                call,
                &[(self.wallet(), self.proof.clone())],
            )
        } else {
            testing::call::<TeeVerifier>(&self.verifier, call)
        }
    }

    fn verifier(&mut self, from: Address, method: u64, body: &Value) -> MessageOutput {
        let output = self.call(from, method, body);
        self.verifier = testing::applied(&self.verifier, &output);
        self.committed(&output);
        output
    }

    fn committed(&mut self, output: &MessageOutput) {
        for event in &output.event_intents {
            let value = testing::field(event, "expires_at").or(testing::field(event, "code"));
            self.events.push((event.event_name.clone(), value));
        }
    }

    /// V3 and V5: the verifier contract's one decision on a report for the owner's fresh challenge,
    /// or for `another`.
    fn judged(
        &mut self,
        manifest: &Value,
        network: Hash,
        vlek: bool,
        another: bool,
    ) -> MessageOutput {
        let owner = self.owner();
        let issued = self.verifier(self.wallet(), method::VERIFIER_CHALLENGE, &json!({}));
        assert!(issued.outbound_intents.is_empty());
        let nonce = testing::fields(&issued.event_intents[0]);
        let mut nonce: Hash = nonce.iter().find(|field| field.0 == "nonce").unwrap().1[..]
            .try_into()
            .unwrap();
        nonce[0] ^= u8::from(another);
        let (mut admit, mut verify) = report(nonce, manifest);
        admit["module"] = json!(PLATFORM == platform::NITRO);
        // V10: the admitted CSP identity of the report's VLEK, on SNP only.
        let vlek = vlek && PLATFORM == platform::SNP;
        admit["csp_ids"] = if vlek {
            json!(["tee-test-csp"])
        } else {
            json!([])
        };
        verify["binding"] = binding_on(network, avm(owner));
        if PLATFORM == platform::NITRO {
            let module = support::owner::Module::with_owner(self.shared, owner, [0x61; 32]);
            assert_eq!(module.address, self.wallet());
            support::owner::bind(&module, 0x11, nonce, &mut verify);
        }
        let store = k1::code_store(&self.shared);
        self.verifier(store, method::TEE_ADMIT, &admit);
        let output = self.verifier(self.wallet(), method::VERIFIER_VERIFY, &verify);
        let again = self.call(self.wallet(), method::VERIFIER_VERIFY, &verify);
        support::refused(&again, status::NO_CHALLENGE);
        output
    }

    /// V3, V5 and V6: the report passes, and the message that V6 sent for it is returned.
    /// The wallet takes part in none of these steps.
    fn verified(&mut self, manifest: &Value, network: Hash, vlek: bool) -> OutboundIntent {
        let mut output = self.judged(manifest, network, vlek, false);
        let result = &output.event_intents[0];
        assert_eq!(result.event_name, "tee.verify.result");
        assert_eq!(testing::field(result, "code"), Some(0));
        assert_eq!(output.outbound_intents.len(), 1);
        output.outbound_intents.remove(0)
    }

    /// W3: the wallet's own answer to the verifier contract's message, at `now`.
    fn receive(&mut self, sent: &OutboundIntent) -> Result<(), u32> {
        assert_eq!(addr(sent.destination), self.wallet());
        let from = Caller::Internal(avm(k1::verifier(&self.shared, PLATFORM).unwrap()));
        let call = Call::new(
            sent.destination,
            from,
            sent.method_id,
            sent.body.clone(),
            self.now,
        );
        let output = testing::call::<Wallet>(&self.wallet, call);
        if output.status_code != 0 {
            support::refused(&output, output.status_code);
            return Err(output.status_code);
        }
        self.wallet = testing::applied(&self.wallet, &output);
        self.committed(&output);
        Ok(())
    }

    /// W4: the body that the wallet sends for the key holder's `method`, or its refusal.
    fn send(&self, method: u64, body: &[u8]) -> Result<Vec<u8>, u32> {
        let args = SendArgs {
            to: if matches!(
                method,
                method::TEE_DEPLOY_ANSWER_V2 | method::TEE_DEPLOY_ANSWER
            ) {
                k1::verifier(&self.shared, platform::NITRO).unwrap()
            } else {
                testing::a(9)
            },
            method,
            value: vec![Amount {
                currency_id: 2,
                amount: PAID,
            }],
            fuel: tee_market_api::VERIFIER_NOTIFY_FUEL,
            body: body.to_vec(),
        };
        let to = avm(self.wallet());
        let mut call = Call::new(
            to,
            Caller::External(key()),
            method::WALLET_SEND,
            args.to_body(),
            self.now,
        );
        call.nonce = u64::from(self.now) * 1000;
        call.balance = vec![(2, 2 * PAID)];
        let output = testing::call::<Wallet>(&self.wallet, call);
        if output.status_code != 0 {
            support::refused(&output, output.status_code);
            return Err(output.status_code);
        }
        Ok(output
            .outbound_intents
            .iter()
            .find(|m| m.method_id == method)
            .unwrap()
            .body
            .clone())
    }

    /// W4 for `sell`, `invoice` and `tee.deploy_answer_v2`: the fields that the wallet wrote into
    /// each body over the caller's own, or its refusal.
    fn uses(&self) -> [Result<Vec<u8>, u32>; 3] {
        let offer = SellArgs {
            wallet_pubkey: [0xee; 32],
            registration: Registration {
                miner_pubkey: [0xee; 32],
                tls_spki_sha256: [0xee; 32],
                platform: 0xee,
                release_id: [0xee; 32],
                issued_at: u64::MAX,
                expires_at: u64::MAX,
            },
            offer: Offer {
                text: Vec::new(),
                rates: Rates::from_chat(vec![RateRow {
                    up_to: 4_096,
                    prices: Prices {
                        input: 1,
                        cached: 1,
                        write_short: 1,
                        write_long: 1,
                        output: 1,
                    },
                }]),
                provider: b"https://api.example.com/v1".to_vec(),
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
        let cases = [
            (
                method::MARKET_SELL,
                offer.to_body(),
                4,
                32 + REGISTRATION_LEN,
            ),
            (
                method::STREAM_INVOICE,
                abi(&[0xee; REGISTRATION_LEN + 9]),
                4,
                REGISTRATION_LEN,
            ),
            (
                method::TEE_DEPLOY_ANSWER_V2,
                [
                    vec![0xee; MODULE_REGISTRATION_V2_LEN],
                    abi(&json_bytes(&json!({"answer":"aa","answer_sig":"51".repeat(64)})).unwrap()),
                ]
                .concat(),
                0,
                MODULE_REGISTRATION_V2_LEN,
            ),
        ];
        cases.map(|(method, body, at, written)| {
            let sent = self.send(method, &body)?;
            assert_eq!(
                (&sent[..at], &sent[at + written..]),
                (&body[..at], &body[at + written..])
            );
            Ok(sent[at..at + written].to_vec())
        })
    }
}

/// The key manifest of the reports, whose seller program registered the wallet key `seller`.
fn manifest(seller: Option<Hash>) -> Value {
    let mut manifest: Value = serde_json::from_slice(&support::manifest()).unwrap();
    if let Some(key) = seller {
        manifest["tools"] = json!({"seller":{"tls_spki_sha256":hex::encode(TLS),"wallet_ed25519":hex::encode(key)}});
    }
    manifest
}

/// The platform's passing report for `nonce`: the `admit` of its release and its `verify`.
fn report(nonce: Hash, manifest: &Value) -> (Value, Value) {
    let mut sample = match PLATFORM {
        platform::SNP => {
            json!({"admit":{"release_id":hex::encode(support::RELEASE),"measurements":support::snp_measurements()},
            "verify":support::vlek_verify_with(nonce, json_bytes(manifest).unwrap())})
        }
        platform::TDX => support::tdx_fixture_with(nonce, json!({"key_manifest":manifest})),
        _ => support::nitro_fixture(nonce, support::WALLET),
    };
    (sample["admit"].take(), sample["verify"].take())
}

/// V6, W3, W4: V6 sends the registration but only its arrival gives the wallet one; `issued_at` is
/// the arrival, `expires_at` stays the one that V6 computed, so a late arrival gets no longer use,
/// and one after the end is kept without any. A deployment module's registration has no end.
#[cfg(not(feature = "tdx"))]
#[test]
fn v6_w3_w4_a_registration_counts_from_its_arrival_to_the_expiry_of_v6() {
    use tee_market_api::{Decode, ModuleRegistration};
    use wallet::Account;

    let expires_at = NOW + REGISTRATION_S;
    let unusable = [
        Err(status::NOT_ACTIVE),
        Err(status::NOT_ACTIVE),
        Err(status::NOT_ACTIVE),
    ];
    for arrives_at in [
        NOW,
        NOW + 3_600,
        expires_at - 1,
        expires_at,
        expires_at + 3_600,
    ] {
        let mut market = Market::deployed();
        let gosh = market.shared.gosh;
        assert_eq!(market.uses(), unusable);
        let sent = market.verified(&manifest(Some(key())), gosh, true);
        market.now = arrives_at;
        assert_eq!(market.uses(), unusable, "sent and not yet arrived");
        market.receive(&sent).unwrap();
        let stored = Account::from_bytes(&market.wallet)
            .unwrap()
            .wallet()
            .clone();

        if PLATFORM == platform::NITRO {
            let module = ModuleRegistration {
                operator: [0x66; 32],
                release_id: testing::verified_of(&sent).tee.release_id,
                nitro_epoch: 0,
            };
            assert_eq!((stored.module, stored.registration), (Some(module), None));
            let written = [
                [0x66; 32].as_slice(),
                &module.release_id,
                &[0; 8],
                &market.wallet_id(),
                &1u64.to_le_bytes(),
            ]
            .concat();
            for now in [arrives_at, expires_at, NOW + 3_650 * REGISTRATION_S] {
                market.now = now;
                let refused = Err(status::NOT_ACTIVE);
                assert_eq!(
                    market.uses(),
                    [refused.clone(), refused, Ok(written.clone())]
                );
            }
            continue;
        }
        let registration = Registration {
            miner_pubkey: public(0x11),
            tls_spki_sha256: TLS,
            platform: 2,
            release_id: support::RELEASE,
            issued_at: arrives_at.into(),
            expires_at: expires_at.into(),
        };
        assert_eq!(
            (stored.registration, stored.module),
            (Some(registration), None)
        );
        let written = [
            public(0x11).as_slice(),
            &TLS,
            &[2],
            &support::RELEASE,
            &u64::from(arrives_at).to_le_bytes(),
            &u64::from(expires_at).to_le_bytes(),
        ]
        .concat();
        for now in [arrives_at, expires_at - 1, expires_at, expires_at + 1] {
            market.now = now.max(arrives_at);
            let usable = market.now < expires_at;
            let expected = if usable {
                let offer = [market.wallet_id().as_slice(), &written].concat();
                [Ok(offer), Ok(written.clone()), Err(status::NOT_ACTIVE)]
            } else {
                unusable.clone()
            };
            assert_eq!(market.uses(), expected, "at {now}");
        }
    }
}

/// W3: the wallet judges a passed report by its own rules, whatever V5 and V6 accepted: a binding
/// of another network, a manifest that does not name this wallet, and a machine that nobody vouches
/// for leave the wallet as it was, an earlier registration included.
#[test]
fn w3_refuses_a_report_that_v5_accepted_and_v6_sent() {
    let mut market = Market::deployed();
    let gosh = market.shared.gosh;
    if PLATFORM == platform::SNP {
        let sent = market.verified(&manifest(Some(key())), gosh, true);
        market.receive(&sent).unwrap();
    }
    let mut cases = vec![(manifest(Some(key())), [0x67; 32], true, status::BAD_BINDING)];
    if PLATFORM != platform::NITRO {
        let nobody = status::NO_PROVIDER_EVIDENCE;
        cases.extend([
            (manifest(None), gosh, true, status::BAD_MANIFEST),
            (manifest(Some([0x45; 32])), gosh, true, status::BAD_MANIFEST),
            (manifest(Some(key())), gosh, false, nobody),
        ]);
    }
    let before = (market.wallet.clone(), market.uses());
    for (manifest, network, vlek, refusal) in cases {
        let sent = market.verified(&manifest, network, vlek);
        assert_eq!(market.receive(&sent), Err(refusal));
        assert_eq!((market.wallet.clone(), market.uses()), before);
    }
}

/// K3, V2, V6: a release retired after its report passed keeps the registration that was issued from
/// it: until the expiry that V6 computed the wallet uses it as before, and not from then on.
#[cfg(not(feature = "tdx"))]
#[test]
fn v2_v6_a_retirement_after_v6_leaves_the_issued_registration_its_expiry() {
    let mut market = Market::deployed();
    let gosh = market.shared.gosh;
    let sent = market.verified(&manifest(Some(key())), gosh, true);
    market.receive(&sent).unwrap();
    let issued = (market.wallet.clone(), market.uses());
    let retire_at = NOW + 3_600;
    let release = hex::encode(testing::verified_of(&sent).tee.release_id);
    let retired = market.verifier(
        k1::code_store(&market.shared),
        method::TEE_RETIRE,
        &json!({"release_id":release,"retire_at":retire_at}),
    );
    assert!(retired.event_intents.is_empty() && retired.outbound_intents.is_empty());
    for now in [NOW, retire_at, retire_at + 1, NOW + REGISTRATION_S - 1] {
        market.now = now;
        assert_eq!((market.wallet.clone(), market.uses()), issued, "at {now}");
    }
    market.now = NOW + REGISTRATION_S;
    if PLATFORM == platform::NITRO {
        assert_eq!(
            market.uses(),
            issued.1,
            "a module's registration has no end"
        );
    } else {
        assert_eq!(
            market.uses(),
            [
                Err(status::NOT_ACTIVE),
                Err(status::NOT_ACTIVE),
                Err(status::NOT_ACTIVE)
            ]
        );
    }
}

/// Test specification SSSC-03: over a whole history the events of both contracts name each report
/// that passed and each registration that the wallet took exactly once, and nothing else. Every
/// step adds a report that fails and a second use of each challenge; W3 refuses the registration of
/// the second step, and that of the third never arrives.
#[cfg(feature = "snp")]
#[test]
fn the_events_of_a_whole_history_name_each_registration_exactly_once() {
    let mut market = Market::deployed();
    let gosh = market.shared.gosh;
    let named = manifest(Some(key()));
    for (step, network, arrives, taken) in [
        (0, gosh, true, true),
        (1, [0x67; 32], true, false),
        (2, gosh, false, false),
        (3, gosh, true, true),
    ] {
        market.now = NOW + 10 * step;
        let failed = market.judged(&named, gosh, true, true);
        assert!(failed.outbound_intents.is_empty());
        let sent = market.verified(&named, network, true);
        let before = market.wallet.clone();
        if arrives {
            assert_eq!(market.receive(&sent).is_ok(), taken, "step {step}");
        }
        assert_eq!(market.wallet != before, taken, "step {step}");
    }
    let expiry = |step: u32| u128::from(NOW + 10 * step + REGISTRATION_S);
    let named = |name: &str| -> Vec<u128> {
        let events = market.events.iter().filter(|event| event.0 == name);
        events.map(|event| event.1.unwrap()).collect()
    };
    assert_eq!(named("tee.verify.result"), [[1206, 0]; 4].concat());
    assert_eq!(named("tee.verified"), [0, 1, 2, 3].map(expiry));
    assert_eq!(named("tee.registration_v2"), [0, 3].map(expiry));
}

#[test]
fn a_new_wallet_refuses_the_key_derived_constructor() {
    let market = Market::deployed();
    let body = testing::envelope(
        market.shared.ids.packages.wallet,
        market.shared.gosh,
        &key(),
        &k1::shared_init(&market.shared),
    );
    let init = Call::new(
        avm(k1::wallet(&market.shared, &key())),
        Caller::External(key()),
        0,
        body,
        NOW,
    );
    let out = testing::init::<Wallet>(init);
    support::refused(&out, status::MALFORMED);
}

#[cfg(feature = "nitro")]
#[test]
fn the_account_wallet_refuses_the_old_answer_method() {
    let mut market = Market::deployed();
    let sent = market.verified(&manifest(Some(key())), market.shared.gosh, true);
    market.receive(&sent).unwrap();
    let before = market.wallet.clone();
    let payload = abi(&json_bytes(&json!({"answer":"aa","answer_sig":"51".repeat(64)})).unwrap());
    let v2 = [vec![0; MODULE_REGISTRATION_V2_LEN], payload.clone()].concat();
    assert!(market.send(method::TEE_DEPLOY_ANSWER_V2, &v2).is_ok());
    let legacy = [vec![0; tee_market_api::MODULE_REGISTRATION_LEN], payload].concat();
    assert_eq!(
        market.send(method::TEE_DEPLOY_ANSWER, &legacy),
        Err(status::NOT_READY)
    );
    assert_eq!(market.wallet, before);
}
