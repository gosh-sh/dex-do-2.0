//! Independently constructed callback regressions: real AVL edits retain
//! height eight in 54/55 offers at the FullReplace account boundary, the
//! tallest index that the 763-byte fresh offer records permit there.
use super::*;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write as _;
use tee_market_api::codec::Fixed;

// Wire offsets without the book's leading role byte, including the 32-byte root anchor. Keep the fixture's
// checks independent of the product's book codec.
const CONTROL_OFFERS: usize = 634;
const CONTROL_SELLER_ROOT: usize = 638;
const CONTROL_EXPIRY_ROOT: usize = 642;
const CONTROL_LIABILITIES: usize = 646;
const CONTROL_FAILURES: usize = 662;
const CONTROL_END: usize = 674;
const MIN_HEADER_END: usize = 5352;
const MIN_BOOSTS_CAPACITY: usize = 4674;
// Independent BK10 wire calculation: a sparse payload beyond minimum padding
// rounds up in 80-byte retained-record steps.
fn header_end(raw_without_role: &[u8]) -> usize {
    let len = u32::from_le_bytes(
        raw_without_role[CONTROL_END..CONTROL_END + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    MIN_HEADER_END + len.saturating_sub(MIN_BOOSTS_CAPACITY).div_ceil(80) * 80
}
const RECORD: usize = 763;

fn rng(n: &mut u32) -> u32 {
    *n = n.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
    *n
}
fn apply(s: State<'_>, raw: &[u8], c: &Call) -> Vec<u8> {
    let bytes = testing::raw_input(raw, c);
    let input = avm_contract_sdk::decode_message_input(&bytes).unwrap();
    testing::applied(raw, &s.finish(&input, Out::new()).unwrap())
}
fn build(base: &BookState, offers: &[StoredOffer], ids: &[usize], c: &Call) -> Vec<u8> {
    let mut raw = encode(base).0;
    for chunk in ids.chunks(40) {
        let mut s = State::open(&raw).unwrap();
        for &id in chunk {
            let mut o = offers[id].clone();
            o.eligible = true;
            s.insert(o).unwrap();
        }
        raw = apply(s, &raw, c);
    }
    raw
}
fn validate(raw: &[u8]) -> (u32, u32) {
    let raw = &raw[1..];
    let word = |at: usize| u32::from_le_bytes(raw[at..at + 4].try_into().unwrap());
    let count = word(CONTROL_OFFERS) as usize;
    fn tree(
        raw: &[u8],
        n: u32,
        parent: u32,
        index: usize,
        count: usize,
        seen: &mut BTreeSet<u32>,
    ) -> (u32, Vec<Vec<u8>>) {
        if n == u32::MAX {
            return (0, vec![]);
        }
        assert!((n as usize) < count && seen.insert(n));
        let base = header_end(raw) + n as usize * RECORD;
        let at = base + index * 16;
        let word = |p: usize| u32::from_le_bytes(raw[p..p + 4].try_into().unwrap());
        assert_eq!(word(at + 8), parent);
        let (lh, mut keys) = tree(raw, word(at), n, index, count, seen);
        let (rh, rest) = tree(raw, word(at + 4), n, index, count, seen);
        assert!(lh.abs_diff(rh) <= 1);
        assert_eq!(word(at + 12) & 0x7fff_ffff, 1 + lh.max(rh));
        let mut key = vec![];
        if index == 1 {
            key.extend_from_slice(
                &u64::from_le_bytes(raw[base + 381..base + 389].try_into().unwrap()).to_be_bytes(),
            );
        }
        key.extend_from_slice(&raw[base + 32..base + 96]);
        let provider_len = word(base + 273) as usize;
        key.extend_from_slice(&raw[base + 277..base + 277 + provider_len]);
        keys.push(key);
        keys.extend(rest);
        (1 + lh.max(rh), keys)
    }
    let mut heights = vec![];
    for (index, root) in [(0, CONTROL_SELLER_ROOT), (1, CONTROL_EXPIRY_ROOT)] {
        let mut seen = BTreeSet::new();
        let (height, keys) = tree(raw, word(root), u32::MAX, index, count, &mut seen);
        assert_eq!(seen.len(), count);
        assert!(keys.windows(2).all(|w| w[0] < w[1]));
        heights.push(height);
    }
    let mut sum = 0u128;
    for n in 0..count {
        sum += u128::from_le_bytes(
            raw[header_end(raw) + n * RECORD + 389..header_end(raw) + n * RECORD + 405]
                .try_into()
                .unwrap(),
        )
    }
    let end = header_end(raw) + count * RECORD;
    for n in 0..word(CONTROL_FAILURES) as usize {
        sum += u128::from_le_bytes(
            raw[end + n * 80 + 64..end + n * 80 + 80]
                .try_into()
                .unwrap(),
        )
    }
    assert_eq!(
        sum,
        u128::from_le_bytes(
            raw[CONTROL_LIABILITIES..CONTROL_FAILURES]
                .try_into()
                .unwrap()
        )
    );
    (heights[0], heights[1])
}
fn hex(data: &[u8]) -> String {
    let mut h = String::with_capacity(data.len() * 2);
    for b in data {
        write!(&mut h, "{b:02x}").unwrap()
    }
    h
}
fn earliest_variant(raw: &[u8], c: &Call, n: u32, expiry: u64) -> Vec<u8> {
    let mut s = State::open(raw).unwrap();
    let mut o = s.offer(n).unwrap();
    o.expires_at = expiry;
    o.eligible = true;
    s.replace(n, o).unwrap();
    apply(s, raw, c)
}
fn vector(
    file: &mut Option<std::fs::File>,
    name: &str,
    initial: &[u8],
    c: &Call,
    target: u32,
    expiry: u64,
) {
    let mut raw = earliest_variant(initial, c, target, expiry);
    let chosen = State::open(&raw).unwrap().offer(target).unwrap();
    let mut s = State::open(&raw).unwrap();
    let me = common::addr(c.to);
    let stream = Address::new(me.dapp_id(), [7; 32]);
    s.insert_group(stream.account_id(), 1, OFFER_DEAL_FEE, &[], None)
        .unwrap();
    // Runtime account wrapper plus one currency is 59 bytes. This fills the
    // actual 64 KiB FullReplace input boundary as closely as fixed records permit.
    let capacity = (65_536 - 59 - raw.len() - RetainedBookRecord::LEN) / FailedDeploy::LEN;
    for _ in 0..capacity {
        s.keep_failure(FailedDeploy {
            stream: testing::a(8),
            amount: 9,
        })
        .unwrap();
    }
    raw = apply(s, &raw, c);
    assert!(raw.len() + 59 <= 65_536);
    let heights = validate(&raw);
    let mut cb = c.clone();
    cb.mode = StateOutputMode::FullReplace;
    cb.method = tee_market_api::method::MARKET_DEPLOYED;
    cb.from = Caller::Internal(avm(stream));
    cb.body.clear();
    cb.time = (expiry + 1) as u32;
    cb.balance = vec![(2, 10_000_000_000_000_000_000)];
    cb.value = vec![(2, 123_456)];
    cb.callback = Some(CallbackHeader {
        status_code: 63,
        cause_address: avm(me),
        cause_msg_hash: [1; 32],
    });
    let mut bytes = testing::raw_input(&raw, &cb);
    let length_at = 260 + 2 + 20 * cb.balance.len() + 4 + raw.len();
    let message_at = length_at + 4;
    bytes[message_at + 1] = 1;
    let mut header = vec![1; 32];
    header.extend_from_slice(&me.dapp_id());
    header.extend_from_slice(&me.account_id());
    header.extend_from_slice(&63u32.to_le_bytes());
    let length = u32::from_le_bytes(bytes[length_at..message_at].try_into().unwrap());
    bytes[length_at..message_at].copy_from_slice(&(length + header.len() as u32).to_le_bytes());
    bytes.splice(message_at + 176..message_at + 176, header);
    let out = Book::process_message(avm_contract_sdk::decode_message_input(&bytes).unwrap());
    assert_eq!(out.status_code, 0);
    assert_eq!(out.outbound_intents.len(), 2);
    assert_eq!(out.event_intents.len(), 2);
    let result = testing::applied(&raw, &out);
    validate(&result);
    let after = BookState::from_bytes(&result[1..]).unwrap();
    let before = BookState::from_bytes(&raw[1..]).unwrap();
    assert_eq!(after.offers.len() + 1, before.offers.len());
    assert_eq!(after.failed.0.len(), before.failed.0.len() + 1);
    assert_eq!(after.deploying, 0);
    assert!(!after
        .offers
        .iter()
        .any(|o| o.seller_wallet == chosen.seller_wallet));
    assert_eq!(
        common::addr(out.outbound_intents[0].destination),
        chosen.seller_wallet
    );
    assert_eq!(
        out.outbound_intents[0].extra[0].amount,
        chosen.funds - tee_market_api::PAYOUT_FEE
    );
    assert_eq!(
        &raw[1 + CONTROL_END..1 + header_end(&raw[1..])],
        &result[1 + CONTROL_END..1 + header_end(&result[1..])],
        "opaque Boosts bytes"
    );
    let output = avm_contract_sdk::encode_message_output(&out).unwrap();
    if let Some(file) = file {
        writeln!(file,"{{\"name\":\"{name}\",\"entrypoint\":\"process_message\",\"input\":\"{}\",\"output\":\"{}\",\"vm_status\":0,\"fuel_budget\":1000000,\"output_cap\":1048576,\"direct\":true,\"memory_payment\":{{\"reserve_shells\":\"1\",\"route\":\"paid\",\"remainder\":\"burn\"}}}}",hex(&bytes),hex(&output)).unwrap();
    }
    println!("{name} state={} account={} offers={} heights={:?} deleted_physical={target} failed={capacity}",raw.len(),raw.len()+59,before.offers.len(),heights);
}

/// Append four fixtures to the ordinary 64-case callback corpus: the root
/// deletion and the deletion that touches the most records of each shape.
pub(super) fn append(maximum: &BookState, vectors: &mut Option<std::fs::File>) {
    let mut base = maximum.clone();
    let templates = base.offers.clone();
    base.offers.clear();
    base.failed = FailedDeploys::default();
    base.deploying = 0;
    base.retained
        .retain(|record| !matches!(record, RetainedBookRecord::Deploy { .. }));
    let mut c = to(wallet(STRANGER), method::RECEIVE, Vec::new(), 0, NOW);
    c.mode = StateOutputMode::DataPatchList;
    c.balance = vec![(SHELL_CURRENCY_ID, 10_000_000_000_000_000_000)];
    let expiry = templates.iter().map(|o| o.expires_at).min().unwrap() - 1;
    // Sorted insertions first build 255 nodes of height eight. Deletions
    // use the real index implementation and preserve that height; no links
    // are manufactured by a test codec.
    let ids: Vec<usize> = (0..255).collect();
    let mut raw = build(&base, &templates, &ids, &c);
    assert_eq!(validate(&raw).0, 8);
    let mut random = 0xabc0_1234;
    let mut saved55 = None;
    while State::open(&raw).unwrap().offers > 54 {
        let count = State::open(&raw).unwrap().offers;
        if count == 55 {
            saved55 = Some(raw.clone());
        }
        let start = rng(&mut random) % count;
        let mut selected = None;
        for offset in 0..count {
            let n = (start + offset) % count;
            let mut state = State::open(&raw).unwrap();
            state.remove(n).unwrap();
            let next = apply(state, &raw, &c);
            // Independent physical height rather than the product's cache.
            let root_at = 1 + CONTROL_SELLER_ROOT;
            let root = u32::from_le_bytes(next[root_at..root_at + 4].try_into().unwrap()) as usize;
            let at = 1 + header_end(&next[1..]) + root * RECORD + 12;
            let height = u32::from_le_bytes(next[at..at + 4].try_into().unwrap());
            if height == 8 {
                selected = Some(next);
                break;
            }
        }
        raw = selected.expect("height-eight shrink must reach 54 offers");
    }
    assert_eq!(State::open(&raw).unwrap().offers, 54);
    for (name, raw, count) in [
        ("height8-55", saved55.unwrap(), 55),
        ("height8-minimal", raw, 54),
    ] {
        assert_eq!(State::open(&raw).unwrap().offers, count);
        assert_eq!(validate(&raw).0, 8);
        let root = State::open(&raw).unwrap().seller_root;
        let touched_max = (0..count)
            .max_by_key(|&n| {
                let mut state = State::open(&raw).unwrap();
                state.remove(n).unwrap();
                let next = apply(state, &raw, &c);
                (0..count as usize)
                    .filter(|&m| {
                        let at = 1 + header_end(&raw[1..]) + m * RECORD;
                        next.get(at..at + RECORD) != raw.get(at..at + RECORD)
                    })
                    .count()
            })
            .unwrap();
        vector(
            vectors,
            &format!("small-{name}-root"),
            &raw,
            &c,
            root,
            expiry,
        );
        vector(
            vectors,
            &format!("small-{name}-touched-max"),
            &raw,
            &c,
            touched_max,
            expiry,
        );
    }
}
