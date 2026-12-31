use super::*;
use tee_market_api::wallet_account::{
    Authority, MultisigAuthority, OWNER_KEY_OFFSET, ROLE_MULTISIG_WALLET,
};

fn operational(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

#[derive(Clone, Copy)]
struct Fixture {
    owner: Address,
    deploy_nonce: Hash,
    migrate: bool,
    root_account: Hash,
}

impl Fixture {
    fn new(n: u8, migrate: bool) -> Self {
        Self {
            owner: Address::new([0x51; 32], [0x52; 32]),
            deploy_nonce: [n; 32],
            migrate,
            root_account: [0; 32],
        }
    }
    fn market(self) -> Shared {
        let original = shared();
        k1::shared_with_root(&original.gosh, &original.ids, &self.root_account)
    }
    fn identity(self) -> Hash {
        wallet_account::multisig_identity(self.owner, &self.deploy_nonce, self.migrate)
    }
    fn address(self) -> Address {
        wallet_account::multisig_wallet(
            &self.market(),
            self.owner,
            &self.deploy_nonce,
            self.migrate,
        )
    }
    fn body(self) -> Vec<u8> {
        let code =
            k1::child_code_in_package(&self.market().ids.packages.wallet, &[0x41; 32], &[0x42; 32]);
        wallet_account::multisig_deploy_body(
            &code,
            &self.market(),
            self.owner,
            &self.deploy_nonce,
            self.migrate,
        )
        .unwrap()
    }
    fn signed_init(self, signer: &SigningKey) -> (Vec<u8>, MessageOutput) {
        let raw = signed_frame(
            &[],
            signer,
            (self.address(), method::WALLET_INIT_MULTISIG),
            &self.body(),
            (1, NOW, NOW),
            true,
            StateOutputMode::FullReplace,
        );
        let out = native(&raw, true);
        (raw, out)
    }
    fn init(self) -> Vec<u8> {
        let (_, out) = self.signed_init(&operational(41));
        assert_eq!(out.status_code, 0, "{out:?}");
        testing::state(&out)
    }
    fn internal(
        self,
        state: &[u8],
        from: Address,
        method: u64,
        body: Vec<u8>,
        mode: StateOutputMode,
    ) -> Vec<u8> {
        let mut c = Call::new(
            avm(self.address()),
            Caller::Internal(avm(from)),
            method,
            body,
            NOW + 1,
        );
        c.mode = mode;
        c.fuel = 12 * tee_market_api::FEE_UNIT;
        c.balance = vec![(SHELL_CURRENCY_ID, 1000 * tee_market_api::FEE_UNIT)];
        testing::raw_input(state, &c)
    }
    fn rotate(
        self,
        state: &[u8],
        key: PublicKey,
        mode: StateOutputMode,
    ) -> (Vec<u8>, MessageOutput) {
        let raw = self.internal(
            state,
            self.owner,
            method::WALLET_SET_OPERATIONAL_KEY,
            key.to_body(),
            mode,
        );
        let out = native(&raw, false);
        assert_eq!(out.status_code, 0, "{out:?}");
        (raw, out)
    }
    fn command(
        self,
        state: &[u8],
        signer: &SigningKey,
        method: u64,
        body: &[u8],
        nonce: u64,
        time: u32,
    ) -> (Vec<u8>, MessageOutput) {
        let raw = signed_frame(
            state,
            signer,
            (self.address(), method),
            body,
            (nonce, (nonce / 1000) as u32, time),
            false,
            StateOutputMode::FullReplace,
        );
        let out = native(&raw, false);
        (raw, out)
    }
    fn send(
        self,
        state: &[u8],
        signer: &SigningKey,
        nonce: u64,
        time: u32,
        command: &SendArgs,
    ) -> (Vec<u8>, MessageOutput) {
        self.command(
            state,
            signer,
            method::WALLET_SEND,
            &command.to_body(),
            nonce,
            time,
        )
    }
}
fn authority(raw: &[u8]) -> MultisigAuthority {
    let Authority::Multisig(auth) = Account::from_bytes(raw).unwrap().authority() else {
        panic!("multisig")
    };
    auth
}
fn upgrade() -> Vec<u8> {
    let mut b = b"ACUG".to_vec();
    b.extend([33; 32]);
    b.extend([44; 32]);
    b.extend([0; 4]);
    b
}

// Canonical external frame signed by public deterministic fixture key only.
// This proves guests' exact native ABI, not real network host admission.
fn signed_frame(
    state: &[u8],
    signer: &SigningKey,
    target: (Address, u64),
    body: &[u8],
    times: (u64, u32, u32),
    deploy: bool,
    mode: StateOutputMode,
) -> Vec<u8> {
    let (nonce, timestamp, block_time) = times;
    let (destination, method) = target;
    let signer_key = signer.verifying_key().to_bytes();
    let code = k1::child_code_in_package(&shared().ids.packages.wallet, &[0x41; 32], &[0x42; 32]);
    let mut msg = vec![0u8; 192];
    msg[0] = 1;
    msg[1] = if deploy { 3 } else { 1 };
    msg[4..8].copy_from_slice(&(body.len() as u32).to_le_bytes());
    msg[8..16].copy_from_slice(&method.to_le_bytes());
    msg[16..32].copy_from_slice(&(12 * tee_market_api::FEE_UNIT).to_le_bytes());
    msg[32..40].copy_from_slice(&nonce.to_le_bytes());
    msg[40..44].copy_from_slice(&timestamp.to_le_bytes());
    msg[44..48].copy_from_slice(&timestamp.saturating_add(300).to_le_bytes());
    msg[48..112].copy_from_slice(&destination.0);
    msg[112..144].copy_from_slice(&signer_key);
    msg[144..146].copy_from_slice(&64u16.to_le_bytes());
    msg.extend_from_slice(body);
    let digest = tee_market_api::blake3::hash(
        &[b"AVM_EXTERNAL_SIGNED_PAYLOAD".as_slice(), &[0u8; 32], &msg].concat(),
    );
    let sig = signer.sign(&digest);
    signer.verifying_key().verify_strict(&digest, &sig).unwrap();
    msg.extend_from_slice(&sig.to_bytes());
    let mut input = b"ACMI".to_vec();
    input.extend_from_slice(&1u64.to_le_bytes());
    input.extend_from_slice(&block_time.to_le_bytes());
    input.extend_from_slice(&2u32.to_le_bytes());
    input.extend_from_slice(&[0; 32]);
    input.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]);
    input.extend_from_slice(&[0; 64]);
    input.extend_from_slice(&signer_key);
    input.extend_from_slice(&destination.0);
    input.extend_from_slice(&code.selected_code_id);
    input.push(u8::from(mode == StateOutputMode::DataPatchList));
    input.extend_from_slice(&[0; 7]);
    input.extend_from_slice(&1u16.to_le_bytes());
    input.extend_from_slice(&SHELL_CURRENCY_ID.to_le_bytes());
    input.extend_from_slice(&(1000 * tee_market_api::FEE_UNIT).to_le_bytes());
    input.extend_from_slice(&(state.len() as u32).to_le_bytes());
    input.extend_from_slice(state);
    input.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    input.extend_from_slice(&msg);
    input.extend_from_slice(&0u32.to_le_bytes());
    let guest = decode_message_input(&input).unwrap();
    let CanonicalMessage::External(decoded) = guest.message else {
        panic!("external")
    };
    assert_eq!(decoded.signature, sig.to_bytes());
    assert_eq!(guest.caller, Caller::External(signer_key));
    input
}

fn native(raw: &[u8], deploy: bool) -> MessageOutput {
    let guest = decode_message_input(raw).unwrap();
    if deploy {
        Wallet::init(guest)
    } else {
        Wallet::process_message(guest)
    }
}

fn record(rows: &mut String, name: &str, raw: &[u8], out: &MessageOutput, is_init: bool) {
    let hex = |b: &[u8]| {
        b.iter()
            .map(|x| alloc::format!("{x:02x}"))
            .collect::<String>()
    };
    let encoded = encode_message_output(out).unwrap();
    let entry = if is_init { "init" } else { "process_message" };
    rows.push_str(&format!(r#"{{"name":"{name}","entrypoint":"{entry}","input":"{}","output":"{}","vm_status":0,"fuel_budget":12000000,"output_cap":1048576,"direct":true,"memory_payment":{{"reserve_shells":"12","route":"paid","remainder":"burn"}}}}"#,hex(raw),hex(&encoded)));
    rows.push('\n');
}

#[test]
fn same_full_owner_many_independent_keyless_wallets() {
    let submitter = operational(41);
    let first = operational(42);
    let next = operational(43);
    let fixtures = [
        Fixture::new(1, false),
        Fixture::new(2, false),
        Fixture::new(1, true),
        Fixture {
            root_account: [0x73; 32],
            ..Fixture::new(1, false)
        },
    ];
    assert_ne!(fixtures[0].address(), fixtures[1].address());
    assert_ne!(fixtures[0].address(), fixtures[2].address());
    assert_ne!(fixtures[0].address(), fixtures[3].address());
    assert_eq!(fixtures[0].identity(), fixtures[3].identity());
    let mut vectors = String::new();
    for (i, f) in fixtures.into_iter().enumerate() {
        let (raw, out) = f.signed_init(&submitter);
        assert_eq!(out.status_code, 0, "{out:?}");
        record(&mut vectors, &format!("keyless-init-{i}"), &raw, &out, true);
        let s = testing::state(&out);
        assert_eq!(s[0], ROLE_MULTISIG_WALLET);
        assert_eq!(
            avm_contract_sdk::owner_key(&s, OWNER_KEY_OFFSET as u32),
            None
        );
        assert_eq!(wallet(&s).key, f.identity());
        assert_eq!(wallet(&s).shared, f.market());
        assert_eq!(wallet(&s).migrate_boosts, f.migrate);
        assert_eq!(
            s.len(),
            Account::Wallet(Box::new(wallet(&s))).to_bytes().len() + 106
        );
        assert_eq!(
            authority(&s),
            MultisigAuthority {
                owner: f.owner,
                deployment_nonce: f.deploy_nonce,
                operational_key: [0; 32],
                registration_current: false,
                key_generation: 0,
                module_current: false,
            }
        );
        assert_eq!(k1::wallet(&wallet(&s).shared, &wallet(&s).key), f.address());
        assert_eq!(
            out.outbound_intents[0].destination,
            avm(k1::boosts(&f.market(), &f.address()))
        );
        assert_eq!(
            out.outbound_intents[0].body,
            boosts_deploy_body(&wallet(&s), f.address())
        );
        assert_eq!(
            out.outbound_intents[0].method_id,
            k1::wallet_deploy_method(f.migrate)
        );
        assert_eq!(Account::from_bytes(&s).unwrap().to_bytes(), s);
        let nonce = u64::from(NOW) * 1000 + 1;
        let payment = send_args(a(9), WALLET_RECEIVE, vec![]);
        let (raw, denied) = f.send(&s, &submitter, nonce, NOW, &payment);
        assert_eq!(refusal(&denied, nonce), status::UNAUTHORIZED);
        record(&mut vectors, "submitter-no-authority", &raw, &denied, false);
        let (_, denied_receive) = f.command(&s, &submitter, WALLET_RECEIVE, &[], nonce, NOW);
        assert_eq!(refusal(&denied_receive, nonce), status::UNAUTHORIZED);
        let receipt = f.internal(
            &s,
            a(9),
            WALLET_RECEIVE,
            vec![],
            StateOutputMode::DataPatchList,
        );
        let receipt = native(&receipt, false);
        assert_eq!(receipt.status_code, 0);
        assert_eq!(testing::applied(&s, &receipt), s);
        let initial_key = if i == 1 { &next } else { &first };
        let (raw, set) = f.rotate(
            &s,
            initial_key.verifying_key().to_bytes(),
            StateOutputMode::DataPatchList,
        );
        record(&mut vectors, "owner-set-key", &raw, &set, false);
        let enabled = testing::applied(&s, &set);
        assert_eq!(wallet(&enabled), wallet(&s));
        assert_eq!(authority(&enabled).owner, f.owner);
        assert_eq!(authority(&enabled).key_generation, 1);
        assert!(set
            .event_intents
            .iter()
            .any(|e| e.kind == EventKind::Internal
                && e.event_class == wallet_account::OPERATIONAL_KEY_EVENT_CLASS));
        assert_eq!(
            avm_contract_sdk::owner_key(&enabled, OWNER_KEY_OFFSET as u32),
            Some(initial_key.verifying_key().to_bytes())
        );
        let (raw, sent) = f.send(&enabled, initial_key, nonce, NOW, &payment);
        assert_eq!(sent.status_code, 0);
        record(&mut vectors, "current-key-payment", &raw, &sent, false);
        let wrong = if i == 1 { &first } else { &next };
        assert_eq!(
            refusal(&f.send(&enabled, wrong, nonce, NOW, &payment).1, nonce),
            status::UNAUTHORIZED
        );
    }
    if let Some(path) = std::env::var_os("MULTISIG_WALLET_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}
#[test]
fn only_exact_owner_sets_key_and_address_commitment_is_inert() {
    let f = Fixture::new(3, false);
    let s = f.init();
    let first = operational(44);
    let key = first.verifying_key().to_bytes();
    for from in [
        a(9),
        Address::new(f.owner.dapp_id(), [9; 32]),
        Address::new([9; 32], f.owner.account_id()),
        f.address(),
    ] {
        let raw = f.internal(
            &s,
            from,
            method::WALLET_SET_OPERATIONAL_KEY,
            key.to_body(),
            StateOutputMode::DataPatchList,
        );
        assert_eq!(refusal(&native(&raw, false), 1), status::UNAUTHORIZED);
    }
    let mut cb = Call::new(
        avm(f.address()),
        Caller::Internal(avm(f.owner)),
        method::WALLET_SET_OPERATIONAL_KEY,
        key.to_body(),
        NOW,
    );
    cb.callback = Some(CallbackHeader {
        cause_msg_hash: [0x39; 32],
        cause_address: avm(f.address()),
        status_code: 0,
    });
    let callback = testing::call::<Wallet>(&s, cb);
    assert_eq!(testing::applied(&s, &callback), s);
    assert!(callback.code_upgrade_intent.is_none());
    let (_, set) = f.rotate(&s, key, StateOutputMode::FullReplace);
    let s = testing::applied(&s, &set);
    let nonce = u64::from(NOW) * 1000 + 1;
    let (_, denied) = f.command(
        &s,
        &first,
        method::WALLET_SET_OPERATIONAL_KEY,
        &key.to_body(),
        nonce,
        NOW,
    );
    assert_eq!(refusal(&denied, nonce), status::UNAUTHORIZED);
    let raw = f.internal(
        &s,
        f.owner,
        method::CODE_UPGRADE,
        upgrade(),
        StateOutputMode::DataPatchList,
    );
    assert_eq!(refusal(&native(&raw, false), 1), status::UNAUTHORIZED);
    let raw = f.internal(
        &s,
        f.owner,
        method::WALLET_SEND,
        send_args(a(9), WALLET_RECEIVE, vec![]).to_body(),
        StateOutputMode::DataPatchList,
    );
    assert_eq!(refusal(&native(&raw, false), 1), status::UNAUTHORIZED);
    let mut weak = [0u8; 32];
    weak[0] = 1;
    let raw = f.internal(
        &s,
        f.owner,
        method::WALLET_SET_OPERATIONAL_KEY,
        weak.to_body(),
        StateOutputMode::FullReplace,
    );
    assert_eq!(refusal(&native(&raw, false), 1), status::MALFORMED);
    // Exact constructor metadata describes the target salt and immutable K1
    // package; a different owner/nonce/salt/target cannot initialize it.
    let submitter = operational(45);
    for other in [
        Fixture::new(4, false),
        Fixture { owner: a(7), ..f },
        Fixture { migrate: true, ..f },
    ] {
        let raw = signed_frame(
            &[],
            &submitter,
            (f.address(), method::WALLET_INIT_MULTISIG),
            &other.body(),
            (1, NOW, NOW),
            true,
            StateOutputMode::FullReplace,
        );
        assert_eq!(refusal(&native(&raw, true), 1), status::MALFORMED);
    }
    let mut other_owner = Fixture { owner: a(7), ..f }.body();
    // Select the original target salt but contradict its owner metadata.
    other_owner[288..320].copy_from_slice(&f.identity());
    let raw = signed_frame(
        &[],
        &submitter,
        (f.address(), method::WALLET_INIT_MULTISIG),
        &other_owner,
        (1, NOW, NOW),
        true,
        StateOutputMode::FullReplace,
    );
    assert_eq!(refusal(&native(&raw, true), 1), status::MALFORMED);
    let mut wrong_package = f.body();
    wrong_package[40..72].copy_from_slice(&[0x89; 32]);
    let raw = signed_frame(
        &[],
        &submitter,
        (f.address(), method::WALLET_INIT_MULTISIG),
        &wrong_package,
        (1, NOW, NOW),
        true,
        StateOutputMode::FullReplace,
    );
    assert_eq!(refusal(&native(&raw, true), 1), status::MALFORMED);
    // Native avm.account.init already owns the field `owner`. Custom
    // deployment metadata must use the distinct canonical wallet_owner name.
    let mut reserved_name = f.body();
    let name = reserved_name
        .windows(b"wallet_owner".len())
        .position(|bytes| bytes == b"wallet_owner")
        .unwrap();
    assert_eq!(&reserved_name[name - 5..name - 3], &12u16.to_le_bytes());
    reserved_name[name - 5..name - 3].copy_from_slice(&5u16.to_le_bytes());
    reserved_name.splice(name..name + 12, b"owner".iter().copied());
    let meta_len = u16::from_le_bytes(reserved_name[284..286].try_into().unwrap());
    reserved_name[284..286].copy_from_slice(&(meta_len - 7).to_le_bytes());
    let raw = signed_frame(
        &[],
        &submitter,
        (f.address(), method::WALLET_INIT_MULTISIG),
        &reserved_name,
        (1, NOW, NOW),
        true,
        StateOutputMode::FullReplace,
    );
    assert_eq!(refusal(&native(&raw, true), 1), status::MALFORMED);
    let mut malformed = f.body();
    malformed[284..286].copy_from_slice(&0u16.to_le_bytes());
    let raw = signed_frame(
        &[],
        &submitter,
        (f.address(), method::WALLET_INIT_MULTISIG),
        &malformed,
        (1, NOW, NOW),
        true,
        StateOutputMode::FullReplace,
    );
    assert_eq!(refusal(&native(&raw, true), 1), status::MALFORMED);
    // Same owner cannot be self at that canonical target; empty owner refused
    // by the common constructor builder.
    let code = k1::child_code_in_package(&shared().ids.packages.wallet, &[0x41; 32], &[0x42; 32]);
    assert!(wallet_account::multisig_deploy_body(
        &code,
        &shared(),
        Address::new([0; 32], [2; 32]),
        &[1; 32],
        false
    )
    .is_none());
}
#[test]
fn rotation_preserves_state_and_working_key_has_normal_code_upgrade() {
    let f = Fixture::new(5, false);
    let first = operational(46);
    let next = operational(47);
    let s = f.init();
    let (_, set) = f.rotate(
        &s,
        first.verifying_key().to_bytes(),
        StateOutputMode::DataPatchList,
    );
    let s = testing::applied(&s, &set);
    let pay = send_args(a(9), WALLET_RECEIVE, vec![]);
    let nonce = u64::from(NOW) * 1000 + 1;
    let (_, sent) = f.send(&s, &first, nonce, NOW, &pay);
    assert_eq!(sent.status_code, 0);
    let used = testing::applied(&s, &sent);
    let mut vectors = String::new();
    for mode in [StateOutputMode::FullReplace, StateOutputMode::DataPatchList] {
        let (raw, rot) = f.rotate(&used, next.verifying_key().to_bytes(), mode);
        record(&mut vectors, "rotate", &raw, &rot, false);
        let rotated = testing::applied(&used, &rot);
        assert_eq!(wallet(&rotated), wallet(&used));
        assert_eq!(authority(&rotated).owner, f.owner);
        assert_eq!(authority(&rotated).key_generation, 2);
        assert_eq!(
            refusal(&f.send(&rotated, &first, nonce + 1, NOW, &pay).1, nonce + 1),
            status::UNAUTHORIZED
        );
        assert_eq!(
            refusal(&f.send(&rotated, &next, nonce, NOW, &pay).1, nonce),
            status::UNAUTHORIZED
        );
        let (raw, up) = f.command(
            &rotated,
            &next,
            method::CODE_UPGRADE,
            &upgrade(),
            nonce + 1,
            NOW,
        );
        assert_eq!(up.status_code, 0);
        assert!(up.code_upgrade_intent.is_some());
        record(&mut vectors, "working-key-upgrade", &raw, &up, false);
        let updated = testing::applied(&rotated, &up);
        assert_eq!(wallet(&updated).nonce, nonce + 1);
        assert_eq!(authority(&updated), authority(&rotated));
        let (_, denied) = f.command(
            &rotated,
            &first,
            method::CODE_UPGRADE,
            &upgrade(),
            nonce + 1,
            NOW,
        );
        assert_eq!(refusal(&denied, nonce + 1), status::UNAUTHORIZED);
        let (raw, disable) = f.rotate(&updated, [0; 32], mode);
        record(&mut vectors, "disable-external", &raw, &disable, false);
        let disabled = testing::applied(&updated, &disable);
        assert_eq!(authority(&disabled).key_generation, 3);
        assert_eq!(
            avm_contract_sdk::owner_key(&disabled, OWNER_KEY_OFFSET as u32),
            None
        );
        assert_eq!(
            refusal(&f.send(&disabled, &next, nonce + 2, NOW, &pay).1, nonce + 2),
            status::UNAUTHORIZED
        );
        let (_, restore) = f.rotate(&disabled, first.verifying_key().to_bytes(), mode);
        let revived = testing::applied(&disabled, &restore);
        assert_eq!(authority(&revived).key_generation, 4);
        assert_eq!(
            f.send(&revived, &first, nonce + 2, NOW, &pay).1.status_code,
            0
        );
    }
    if let Some(path) = std::env::var_os("MULTISIG_ROTATION_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}
#[test]
fn timestamp_bound_and_pending_callback_survive_owner_change() {
    let f = Fixture::new(6, false);
    let first = operational(48);
    let next = operational(49);
    let s = f.init();
    let (_, set) = f.rotate(
        &s,
        first.verifying_key().to_bytes(),
        StateOutputMode::DataPatchList,
    );
    let s = testing::applied(&s, &set);
    let payment = send_args(a(9), WALLET_RECEIVE, vec![]);
    let nonce = (u64::from(NOW) + wallet_account::OPERATIONAL_NONCE_FUTURE_S) * 1000 + 999;
    let (_, sent) = f.send(&s, &first, nonce, NOW, &payment);
    assert_eq!(sent.status_code, 0);
    let used = testing::applied(&s, &sent);
    assert_eq!(
        refusal(
            &f.send(&used, &first, nonce + 1, NOW, &payment).1,
            nonce + 1
        ),
        status::MALFORMED
    );
    let (_, rot) = f.rotate(
        &used,
        next.verifying_key().to_bytes(),
        StateOutputMode::DataPatchList,
    );
    let state = testing::applied(&used, &rot);
    let body = format!(r#"{{"provider":7,"release_id":"{}"}}"#, "13".repeat(32));
    let order = send_args(
        order_destination(),
        method::MINER_ORDER,
        common::abi_bytes(body.as_bytes()),
    );
    let (_, sent) = f.send(&state, &next, nonce + 1, NOW + 1, &order);
    assert_eq!(sent.status_code, 0);
    let pending = testing::applied(&state, &sent);
    assert_eq!(
        wallet(&pending).pending_deployment.unwrap().nonce,
        nonce + 1
    );
    let (_, disable) = f.rotate(&pending, [0; 32], StateOutputMode::DataPatchList);
    let disabled = testing::applied(&pending, &disable);
    assert_eq!(wallet(&disabled), wallet(&pending));
    let mut call = Call::new(
        avm(f.address()),
        Caller::Internal(avm(order_destination())),
        nonce + 1,
        7u64.to_le_bytes().to_vec(),
        NOW + 2,
    );
    call.callback = Some(CallbackHeader {
        cause_msg_hash: [0x5a; 32],
        cause_address: avm(f.address()),
        status_code: 0,
    });
    let receipt = testing::call::<Wallet>(&disabled, call);
    assert_eq!(receipt.status_code, 0);
    let after = testing::applied(&disabled, &receipt);
    assert_eq!(authority(&after).operational_key, [0; 32]);
    assert_eq!(wallet(&after).pending_deployment.unwrap().order, Some(7));
    assert_eq!(wallet(&after).nonce, nonce + 1);
    assert_eq!(wallet(&after).key, f.identity());
}

fn current_report(f: Fixture, op: &SigningKey, p: u8) -> VerifiedArgs {
    let mut report = verified_args(p, evidence::VLEK);
    report.submitter = f.address();
    report.binding.owner_contract = f.address();
    report.binding.owner_pubkey = op.verifying_key().to_bytes();
    report.tee.wallet_ed25519 = Some(op.verifying_key().to_bytes());
    let digest = sha256(&report.binding.preimage());
    report.binding.owner_sig = op.sign(&digest).to_bytes();
    report.binding.miner_sig = miner().sign(&digest).to_bytes();
    report
}
fn report_call(f: Fixture, state: &[u8], p: u8, report: &VerifiedArgs) -> (Vec<u8>, MessageOutput) {
    let raw = f.internal(
        state,
        verifier(p),
        method::TEE_VERIFIED,
        report.to_bytes(),
        StateOutputMode::FullReplace,
    );
    let out = native(&raw, false);
    (raw, out)
}
#[test]
fn approval_requires_current_key_but_existing_invoice_keeps_prior_certificate() {
    let f = Fixture::new(7, false);
    let first = operational(50);
    let next = operational(51);
    let s = f.init();
    let mut vectors = String::new();
    let report = current_report(f, &first, platform::SNP);
    let (raw, denied) = report_call(f, &s, platform::SNP, &report);
    assert_eq!(refusal(&denied, 1), status::NOT_READY);
    record(
        &mut vectors,
        "keyless-approval-refused",
        &raw,
        &denied,
        false,
    );
    let (_, set) = f.rotate(
        &s,
        first.verifying_key().to_bytes(),
        StateOutputMode::DataPatchList,
    );
    let s = testing::applied(&s, &set);
    for p in [platform::SNP, platform::TDX, platform::NITRO] {
        let old = current_report(f, &first, p);
        let (raw, approval) = report_call(f, &s, p, &old);
        assert_eq!(approval.status_code, 0, "{approval:?}");
        record(&mut vectors, "current-key-approval", &raw, &approval, false);
        let active = testing::applied(&s, &approval);
        assert!(authority(&active).registration_current);
        let (_, rot) = f.rotate(
            &active,
            next.verifying_key().to_bytes(),
            StateOutputMode::DataPatchList,
        );
        let stale = testing::applied(&active, &rot);
        assert!(!authority(&stale).registration_current);
        assert_eq!(wallet(&stale).registration, wallet(&active).registration);
        let nonce = u64::from(NOW) * 1000 + 1;
        let sell = send_args(
            a(9),
            method::MARKET_SELL,
            common::abi_bytes(&sell_payload(ENDPOINT)),
        );
        let (raw, continued) = f.send(&stale, &next, nonce, NOW, &sell);
        assert_eq!(continued.status_code, 0, "{continued:?}");
        assert_eq!(&continued.outbound_intents[0].body[4..36], &f.identity());
        assert_eq!(
            &continued.outbound_intents[0].body[36..36 + REGISTRATION_LEN],
            wallet(&active).registration.unwrap().to_bytes()
        );
        record(
            &mut vectors,
            "current-key-sale-with-existing-valid-registration",
            &raw,
            &continued,
            false,
        );
        // Existing authenticated Stream checks and certificate remain unchanged.
        let invoice = send_args(
            a(8),
            method::STREAM_INVOICE,
            common::abi_bytes(&[0; REGISTRATION_LEN + 48]),
        );
        let (raw, invoiced) = f.send(&stale, &next, nonce, NOW, &invoice);
        assert_eq!(invoiced.status_code, 0);
        record(
            &mut vectors,
            "existing-invoice-keeps-registration",
            &raw,
            &invoiced,
            false,
        );
        let (raw, denied) = report_call(f, &stale, p, &old);
        assert_ne!(denied.status_code, 0);
        record(
            &mut vectors,
            "former-key-approval-refused",
            &raw,
            &denied,
            false,
        );
        let fresh = current_report(f, &next, p);
        let (raw, approval) = report_call(f, &stale, p, &fresh);
        assert_eq!(approval.status_code, 0);
        record(
            &mut vectors,
            "new-key-renewed-approval",
            &raw,
            &approval,
            false,
        );
        let renewed = testing::applied(&stale, &approval);
        assert!(authority(&renewed).registration_current);
        let (raw, new_sell) = f.send(&renewed, &next, nonce, NOW, &sell);
        record(&mut vectors, "new-key-sell", &raw, &new_sell, false);
        assert_eq!(new_sell.status_code, 0, "{new_sell:?}");
        assert_eq!(&new_sell.outbound_intents[0].body[4..36], &f.identity());
    }
    if let Some(path) = std::env::var_os("MULTISIG_TEE_VECTORS") {
        std::fs::write(path, vectors).unwrap();
    }
}

#[test]
fn fresh_registration_event_identifies_stable_wallet_and_attested_key() {
    let f = Fixture::new(8, false);
    let first = operational(50);
    let s = f.init();
    let (_, set) = f.rotate(
        &s,
        first.verifying_key().to_bytes(),
        StateOutputMode::DataPatchList,
    );
    let s = testing::applied(&s, &set);
    let report = current_report(f, &first, platform::SNP);
    let (_, out) = report_call(f, &s, platform::SNP, &report);
    assert_eq!(out.status_code, 0);
    let e = out
        .event_intents
        .iter()
        .find(|e| e.event_name == event::REGISTRATION_V2)
        .unwrap();
    let fields = testing::fields(e);
    assert_eq!(
        fields.iter().find(|f| f.0 == "wallet_id").unwrap().1,
        f.identity()
    );
    assert_eq!(
        fields.iter().find(|f| f.0 == "miner_pubkey").unwrap().1,
        report.tee.miner_pubkey
    );
    assert!(!fields.iter().any(|f| f.0 == "wallet_pubkey"));
}

#[test]
fn fresh_module_wallet_self_registers_under_its_immutable_operator() {
    // The operator is an actual full canonical GOSH owner address, not the
    // operational signer. The owner selects the synthetic test module key.
    let f = Fixture {
        owner: k1::multisig(&shared()),
        ..Fixture::new(0x71, false)
    };
    let signer = operational(0x72);
    let key = signer.verifying_key().to_bytes();
    let initial = f.init();
    let (_, set) = f.rotate(&initial, key, StateOutputMode::FullReplace);
    let registered_key = testing::applied(&initial, &set);
    let verifier = k1::verifier(&f.market(), platform::NITRO).unwrap();
    let time = NOW + 1;
    let nonce = u64::from(time) * 1000;
    let mut challenge = send_args(
        verifier,
        method::VERIFIER_CHALLENGE,
        common::abi_bytes(b"{}"),
    );
    challenge.value = vec![];
    let (_, asked) = f.send(&registered_key, &signer, nonce + 1, time, &challenge);
    assert_eq!(asked.status_code, 0);
    let [intent] = asked.outbound_intents.as_slice() else {
        panic!("one challenge")
    };
    assert_eq!(
        (intent.destination, intent.method_id),
        (avm(verifier), method::VERIFIER_CHALLENGE)
    );
    let after_challenge = testing::applied(&registered_key, &asked);
    let mut v = module_args();
    v.submitter = f.address();
    v.binding.owner_contract = f.owner;
    v.binding.network = f.market().gosh;
    v.tee.miner_pubkey = key;
    v.binding.miner_pubkey = key;
    sign(&mut v.binding, &signer);
    let digest = sha256(&v.binding.preimage());
    let challenge_digest = sha256(&[v.binding.nonce.as_slice(), digest.as_slice()].concat());
    let signed = sha256(&tee_market_api::module_identity::preimage(
        tee_market_api::module_identity::REGISTRATION,
        &f.market(),
        &f.identity(),
        1,
        &challenge_digest,
    ));
    let signature = signer.sign(&signed).to_bytes();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    // This is a Wallet routing fixture. The verifier's own integration
    // tests supply the attestation/collateral and validate the signatures.
    let mut packet = b"{\"binding\":".to_vec();
    common::wire::binding_json(&v.binding, &digest, &mut packet);
    packet.extend_from_slice(
        format!(
            ",\"module_wallet\":{{\"generation\":1,\"signature\":\"{}\",\"wallet_id\":\"{}\"}}}}",
            hex(&signature),
            hex(&f.identity())
        )
        .as_bytes(),
    );
    let mut verify = send_args(
        verifier,
        method::VERIFIER_VERIFY,
        common::abi_bytes(&packet),
    );
    verify.value = vec![
        (Amount {
            currency_id: SHELL_CURRENCY_ID,
            amount: tee_market_api::CALL_FEE,
        }),
    ];
    verify.fuel = 350 * tee_market_api::FEE_UNIT;
    let (verify_raw, sent) = f.send(&after_challenge, &signer, nonce + 2, time, &verify);
    assert_eq!(sent.status_code, 0);
    let [intent] = sent.outbound_intents.as_slice() else {
        panic!("one verify")
    };
    assert_eq!(
        (intent.destination, intent.method_id),
        (avm(verifier), method::VERIFIER_VERIFY)
    );
    assert_eq!(intent.body, verify.body);
    let [read] = sent.outbound_event_reads.as_slice() else {
        panic!("one proof read")
    };
    assert_eq!(read.outbound_index, 0);
    assert_eq!(
        read.reads,
        vec![common::wallet_authority::request(
            &f.market(),
            &f.identity()
        )]
    );
    let after_verify = testing::applied(&after_challenge, &sent);
    let mut callback = v.to_bytes();
    let marker = b",\"nitro_epoch\":";
    let at = callback
        .windows(marker.len())
        .position(|w| w == marker)
        .unwrap();
    callback.splice(
        at..at,
        format!(
            ",\"module_wallet\":{{\"generation\":1,\"wallet_id\":\"{}\"}}",
            hex(&f.identity())
        )
        .into_bytes(),
    );
    let n = (callback.len() - 4) as u32;
    callback[..4].copy_from_slice(&n.to_le_bytes());
    let raw = f.internal(
        &after_verify,
        verifier,
        method::TEE_VERIFIED,
        callback,
        StateOutputMode::FullReplace,
    );
    let result = native(&raw, false);
    assert_eq!(result.status_code, 0, "{result:?}");
    let state = testing::applied(&after_verify, &result);
    assert!(authority(&state).module_current);
    assert_eq!(authority(&state).owner, f.owner);
    assert_eq!(authority(&state).operational_key, key);
    assert_eq!(wallet(&state).key, f.identity());
    assert_eq!(
        wallet(&state).module,
        Some(ModuleRegistration {
            operator: f.owner.account_id(),
            release_id: v.tee.release_id,
            nitro_epoch: v.nitro_epoch
        })
    );
    let [event] = result.event_intents.as_slice() else {
        panic!("one active event")
    };
    assert_eq!(event.event_name, "tee.module.active_v2");
    assert_eq!(
        event.fields_binary,
        common::event_fields(&[
            ("generation", EventValue::U64(1)),
            ("module_pubkey", EventValue::Data(key.to_vec())),
            ("nitro_epoch", EventValue::U64(v.nitro_epoch)),
            ("operator", EventValue::Data(f.owner.account_id().to_vec())),
            ("release_id", EventValue::Data(v.tee.release_id.to_vec())),
            ("wallet_id", EventValue::Data(f.identity().to_vec())),
        ])
    );
    if let Some(path) = std::env::var_os("WALLET_MODULE_SELF_VECTORS") {
        let mut rows = String::new();
        record(
            &mut rows,
            "module-self-proof-route",
            &verify_raw,
            &sent,
            false,
        );
        record(
            &mut rows,
            "module-self-verified-callback",
            &raw,
            &result,
            false,
        );
        std::fs::write(path, rows).unwrap();
    }
}

#[test]
fn explicit_proposal_finalize_declares_the_canonical_root_locked_read() {
    let f = Fixture::new(61, false);
    let working = operational(46);
    let initial = f.init();
    let (_, set) = f.rotate(
        &initial,
        working.verifying_key().to_bytes(),
        StateOutputMode::DataPatchList,
    );
    let enabled = testing::applied(&initial, &set);
    let market = f.market();
    let root = k1::mining_root(&market);
    let terms = tee_market_api::MiningVoteInit {
        root_account: market.root_account,
        initial_ballot: None,
        ids: market.ids,
        endpoint: ENDPOINT.to_vec(),
        action: tee_market_api::ACTION_ADMIT,
        closes_at: NOW + 100,
    };
    let proposal = k1::mining_vote(&root, &[0x41; 32], 1, &terms);
    let attached = tee_market_api::ROOT_FEE
        + tee_market_api::provider_funding::DECISION_RECEIVER_FUEL
        + tee_market_api::DELIVERY_FEE
        + CALLBACK_FEE;
    let command = SendArgs {
        to: proposal,
        method: method::MINING_VOTE_FINALIZE,
        value: vec![Amount {
            currency_id: SHELL_CURRENCY_ID,
            amount: attached,
        }],
        fuel: 0,
        body: common::abi_bytes(&[]),
    };
    let nonce = u64::from(NOW) * 1000 + 1;
    let (_, sent) = f.send(&enabled, &working, nonce, NOW, &command);
    assert_eq!(sent.status_code, 0, "{sent:?}");
    let [message] = sent.outbound_intents.as_slice() else {
        panic!("one ordinary signed finalize")
    };
    assert_eq!(message.destination, avm(proposal));
    assert_eq!(message.method_id, method::MINING_VOTE_FINALIZE);
    assert_eq!(message.extra, common::shell(attached));
    assert_eq!(message.fuel_fee_shells, MINING_FUEL);
    assert_eq!(
        sent.outbound_event_reads,
        [EventReadEntry {
            outbound_index: 0,
            reads: vec![InternalEventReadRequest {
                source: avm(root),
                event_class: tee_market_api::ROOT_TOTAL_LOCKED_CLASS
            }],
        }]
    );
}
