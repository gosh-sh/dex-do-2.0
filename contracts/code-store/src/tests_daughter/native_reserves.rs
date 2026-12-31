//! `miner.order.daughter_delivered` and the turnover request on small, grown and
//! largest accounts, as inputs for `tests/measure_receiver_fuel.py`, which replays
//! them on the built WASM and prints their FUEL and memory cost.
use super::*;
use tee_market_api::RetireArgs;

/// The order number of the measured calls, above every pending one.
const ORDER: u64 = 1_000_000;

/// The release of version `v`; the first byte tells the versions apart.
fn daughter_id(v: u8) -> Hash {
    let mut id = DAUGHTER;
    id[0] = v;
    id
}

fn operator(n: u64) -> Hash {
    common::crypto::sha256(&n.to_le_bytes())
}

/// The measurements of an SNP release: one row for each launch configuration.
fn six_rows(id: &Hash) -> Vec<u8> {
    let row = |n: u8| {
        format!(
            r#"{{"firmware_sha256":"{0}","guest_features":1,"guest_policy":196608,"measurement":"{1}","release_id":"{2}","vcpu_type":"EPYC-Turin","vcpus":{n}}}"#,
            hexs(&[0x81; 32]),
            hexs(&[n; 48]),
            hexs(id)
        )
    };
    let rows: Vec<_> = (1..=6).map(row).collect();
    format!(r#"{{"os_images":[],"uki":[{}]}}"#, rows.join(",")).into_bytes()
}

fn mode(state: &[u8]) -> StateOutputMode {
    if state.len() + 128 <= 65_536 {
        StateOutputMode::FullReplace
    } else {
        StateOutputMode::DataPatchList
    }
}

fn step(state: &mut Vec<u8>, from: AccountAddress, m: u64, body: Vec<u8>) {
    let mut c = funded_call(avm(me()), Caller::Internal(from), m, body, NOW);
    c.mode = mode(state);
    let out = testing::call::<CodeStore>(state, c);
    assert_eq!(out.status_code, 0, "method {m:#x} at {} bytes", state.len());
    *state = testing::applied(state, &out);
}

/// `versions` published in order, each with its module, SNP miner and daughter
/// release, the previous miner release retired, and the daughter release allowed
/// to each of `operators`; `pending` deliveries still wait for their receipt.
fn market(versions: u8, operators: u64, pending: u64) -> Vec<u8> {
    let mut s = fresh();
    for v in 1..=versions {
        let mut a = publication(v, &[(platform::SNP, 100 + v)]);
        a.miner_releases[0].release.measurements = six_rows(&[100 + v; 32]);
        step(&mut s, multisig(), method::CODE_STORE_ADD, a.to_body());
        if v > 1 {
            let old = RetireArgs {
                release_id: [99 + v; 32],
                retire_at: u64::from(NOW) + 86_400,
            };
            step(&mut s, multisig(), method::CODE_STORE_RETIRE, old.to_body());
        }
        let id = daughter_id(v);
        let body = add_daughter_body(&id, "snp", None);
        step(&mut s, multisig(), crate::CODE_STORE_ADD_DAUGHTER, body);
        for n in 1..=operators {
            let body = allow_at(&id, &operator(n), &binding(), v, v.into());
            step(
                &mut s,
                multisig(),
                crate::CODE_STORE_ALLOW_DAUGHTER_ORDER,
                body,
            );
        }
    }
    for order in 1..=pending {
        let body = delivered_body(&delivery(versions, operators, order), None);
        step(&mut s, nitro(), crate::ORDER_DAUGHTER_DELIVERED, body);
    }
    s
}

fn delivery(v: u8, n: u64, order: u64) -> Fields {
    Fields {
        order_contract: order_of(&operator(n)),
        order,
        release_id: daughter_id(v),
        module: [v; 32],
        generation: v.into(),
        submitting: [v; 32],
        ..fields()
    }
}

/// The delivery of `f` as a module wallet with a receipt sends it through Nitro.
fn receipted_body(f: &Fields) -> Vec<u8> {
    let mut v = common::json::parse(&delivered_body(f, None)[4..]).unwrap();
    let common::json::Kind::Obj(fields) = &mut v.kind else {
        unreachable!("constructed object")
    };
    let id = hexs(&[0x95; 32]).into_bytes();
    let kind = common::json::Kind::Str(id);
    fields.push((b"receipt_id".to_vec(), common::json::Value { kind }));
    k1::abi_bytes(&v.canonical())
}

/// The input of `c`, whose sender asks for a callback at `handler`.
fn requested(state: &[u8], c: &Call, handler: u64) -> Vec<u8> {
    let mut raw = testing::raw_input(state, c);
    let length = 176 + 20 * c.value.len() + c.body.len();
    let at = raw.len() - 4 - length;
    raw[at + 1] |= 4;
    raw[at - 4..at].copy_from_slice(&(length as u32 + 8).to_le_bytes());
    raw.splice(at + 176..at + 176, handler.to_le_bytes());
    raw
}

/// The two measured calls on `s`: a delivery at the serving pair and the turnover
/// of an order of the generation before, both of operator `n`.
fn cases(state: &str, s: &[u8], v: u8, n: u64, out: &mut String) {
    let (module, generation) = serving(s).unwrap();
    let delivery = Fields {
        module,
        generation,
        submitting: module,
        ..delivery(v, n, ORDER)
    };
    let mut delivered = funded_call(
        avm(me()),
        Caller::Internal(nitro()),
        crate::ORDER_DAUGHTER_DELIVERED,
        receipted_body(&delivery),
        NOW,
    );
    delivered.value[0].1 += tee_market_api::MODULE_TERMINAL_ROUTE;
    let mut turnover = funded_call(
        avm(me()),
        Caller::Internal(avm(order_of(&operator(n)))),
        crate::ORDER_TRANSFER,
        abi(&format!(
            r#"{{"module_generation":{},"order":{ORDER}}}"#,
            generation - 1
        )),
        NOW,
    );
    turnover.value = vec![(
        tee_market_api::SHELL_CURRENCY_ID,
        tee_market_api::MINER_ORDER_TURNOVER_REPLY_FUNDING,
    )];
    let ticket = common::daughter_ticket::handler(1, crate::ORDER_DAUGHTER_DELIVERED).unwrap();
    for (reserve, name, mut call, handler) in [
        (
            "VERIFIER_NOTIFY_FUEL",
            "code store daughter_delivered",
            delivered,
            ticket,
        ),
        (
            "MINER_ORDER_TURNOVER_FUEL",
            "code store transfer",
            turnover,
            crate::ORDER_TRANSFER,
        ),
    ] {
        call.mode = mode(s);
        let raw = requested(s, &call, handler);
        let done = CodeStore::process_message(decode_message_input(&raw).unwrap());
        assert_eq!(
            (done.status_code, done.outbound_intents.len()),
            (0, 1),
            "{name}: {state}"
        );
        let shape = if call.mode == StateOutputMode::FullReplace {
            "full"
        } else {
            "patch"
        };
        out.push_str(&format!(
            r#"{{"name":"{reserve}|{name}|{state}|{}|{shape}","entrypoint":"process_message","input":"{}","output":"{}","vm_status":0,"fuel_budget":1031871955,"output_cap":1048576,"direct":true}}"#,
            s.len(),
            hexs(&raw),
            hexs(&encode_message_output(&done).unwrap())
        ));
        out.push('\n');
    }
}

#[test]
fn deliveries_and_turnovers_of_a_grown_store() {
    let Some(path) = std::env::var_os("RECEIVER_FUEL_VECTORS") else {
        return;
    };
    let mut out = String::new();
    // A pending row lives from the delivery to the receipt that R7 returns.
    for (versions, operators, pending) in [
        (2, 1, 0),
        (5, 10, 1),
        (10, 30, 1),
        (30, 30, 1),
        (100, 15, 1),
        (100, 15, 100),
    ] {
        let s = market(versions, operators, pending);
        let state = format!(
            "{versions} versions, {} associations, {pending} pending",
            u64::from(versions) * operators
        );
        cases(&state, &s, versions, operators, &mut out);
    }
    std::fs::write(path, out).unwrap();
}
