//! K4: the executable that a verifier runs is read from the block that published it.
use super::{account, account_payload, data, field, links, row, Fake, Link, GOSH, PACKAGES};
use base64::Engine as _;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tee_seller::{
    avm_events::Event, daughter_chain::package, k1, network::code::Selected, Chain as _,
};

/// The code of a block of Shellnet (`crates/tee-seller/src/network/code.rs`).
const REAL: &[u8] = include_bytes!("../data/published_code_block.zst");
const REAL_CODE: &str = "37a19aa04e7e75689d12c18c64fd9f0e8486bb25f005838cb65b772969d53537";

fn verifier() -> [u8; 64] {
    k1::verifier(&PACKAGES, &GOSH, "snp").unwrap()
}

fn hash(code: &[u8]) -> [u8; 32] {
    tee_market_api::blake3::hash(code)
}

fn real() -> [u8; 32] {
    hex::decode(REAL_CODE).unwrap().try_into().unwrap()
}

/// A block that publishes `code`, in one raw frame of zstd.
fn block(code: &[u8]) -> Vec<u8> {
    let size = code.len() as u32;
    let lengths = [(size + 4).to_le_bytes(), size.to_le_bytes()].concat();
    let block = [&b"block"[..], &hash(code), &lengths, code, b"end"].concat();
    let size = block.len() as u32;
    let head = [&[0x28, 0xb5, 0x2f, 0xfd, 0xa0][..], &size.to_le_bytes()].concat();
    [&head[..], &(size << 3 | 1).to_le_bytes()[..3], &block].concat()
}

/// The selected code id of `code`.
fn id(code: &[u8; 32]) -> [u8; 32] {
    hash(code)
}

/// The deployment of `code` at `order`, in the block `block`, by an account of another DApp, whose
/// Init names the package of `line`.
fn deployed_as(order: &str, block: &str, code: &[u8; 32], line: &[u8; 32]) -> Value {
    let fields = json!([
        field("package", "data", data(&package(line))),
        field("selected_code", "data", data(&id(code))),
    ]);
    row(order, [0x99; 64], "avm.account.init", block, 5, fields)
}

fn deployed(order: &str, block: &str, code: &[u8; 32]) -> Value {
    deployed_as(order, block, code, code)
}

fn chosen(code: &[u8; 32], at: u64) -> Selected {
    Selected {
        package: package(code),
        id: id(code),
        at,
    }
}

fn init(order: &str, code: &[u8; 32]) -> Value {
    let fields = json!([
        field("package", "data", data(&package(code))),
        field("selected_code", "data", data(&id(code))),
    ]);
    row(order, verifier(), "avm.account.init", "b-own", 6, fields)
}

fn selected(order: &str, code: &[u8; 32]) -> Value {
    let fields = json!([
        field("code_hash", "data", data(code)),
        field("selected_code_id", "data", data(&id(code))),
    ]);
    row(order, verifier(), "tee.code.selected", "b-new", 8, fields)
}

fn state(code: &[u8; 32]) -> BTreeMap<String, String> {
    BTreeMap::from([(account(&verifier()), running(verifier(), code))])
}

/// The state of the verifier `contract` that runs `code`.
pub(super) fn running(contract: [u8; 64], code: &[u8; 32]) -> String {
    let base64 = &base64::engine::general_purpose::STANDARD;
    let payload = account_payload(contract, b"state");
    let mut boc = base64.decode(payload).unwrap();
    for at in [4 + 64 + 25 + 1, 4 + 64 + 25 + 33 + 4 + 1] {
        boc[at..at + 32].copy_from_slice(code);
    }
    base64.encode(boc)
}

/// A Block Manager of the network whose verifier runs `code`, with these blocks.
fn manager(code: &[u8; 32], rows: Vec<Value>, blocks: &[(&str, &[u8])]) -> Fake {
    let base64 = &base64::engine::general_purpose::STANDARD;
    let blocks = blocks.iter();
    Fake {
        rows,
        accounts: state(code),
        blocks: blocks
            .map(|(id, data)| (id.to_string(), base64.encode(data)))
            .collect(),
        ..Fake::default()
    }
}

fn events(rows: &[Value]) -> Vec<Event> {
    let events = rows.iter().cloned().map(serde_json::from_value);
    events.collect::<Result<_, _>>().unwrap()
}

async fn codes(link: &Link, rows: &[Value], files: &[&[u8]]) -> Vec<Vec<u8>> {
    let codes = link.chain.codes(&verifier(), &events(rows), files).await;
    let codes = codes.unwrap_or_default();
    codes.iter().map(|code| code.to_vec()).collect()
}

fn asked(fake: &Arc<Mutex<Fake>>) -> usize {
    fake.lock().unwrap().code_requests
}

#[tokio::test]
async fn k4_the_running_code_comes_from_its_block_once_and_without_a_file() {
    let code = real();
    let own = [init("0000000300", &code)];
    // A later deployment of the same code does not carry it.
    let rows = vec![
        deployed("0000000100", "b-first", &code),
        deployed("0000000200", "b-again", &code),
        own[0].clone(),
    ];
    let blocks: [(&str, &[u8]); 2] = [("b-first", REAL), ("b-again", &block(b"\0asm other"))];
    let (link, second) = links(
        manager(&code, rows.clone(), &blocks),
        manager(&code, rows, &blocks),
    )
    .await;
    let read = codes(&link, &own, &[]).await;
    assert_eq!(read.len(), 1);
    assert_eq!((read[0].len(), hash(&read[0])), (65_093, code));
    let requests = asked(&link.fake) + asked(&second);
    assert_eq!(codes(&link, &own, &[]).await, read);
    assert_eq!(asked(&link.fake) + asked(&second), requests);
}

#[tokio::test]
async fn k4_the_search_goes_back_over_the_pages_of_the_deployments() {
    let code = real();
    let own = [init("0000000300", &code)];
    let mut rows = vec![deployed("0000000100", "b-first", &code)];
    rows.extend((101..120).map(|at| deployed(&format!("{at:010}"), "b-x", &[at as u8; 32])));
    rows.push(own[0].clone());
    let mut fake = manager(&code, rows, &[("b-first", REAL)]);
    fake.page = 3;
    let (link, _) = links(fake, Fake::default()).await;
    assert_eq!(hash(&codes(&link, &own, &[]).await[0]), code);
}

#[tokio::test]
async fn k4_a_block_that_one_block_manager_lacks_or_falsifies_comes_from_the_other() {
    let code = real();
    let own = [init("0000000300", &code)];
    let rows = vec![deployed("0000000100", "b1", &code), own[0].clone()];
    let mut wrong = REAL.to_vec();
    let middle = wrong.len() / 2;
    wrong[middle] ^= 1;
    let short = block(b"\0asm\x01\0\0\0");
    let empty: [(&str, &[u8]); 0] = [];
    for first in [&empty[..], &[("b1", &wrong[..])], &[("b1", &short[..])]] {
        let (link, _) = links(
            manager(&code, rows.clone(), first),
            manager(&code, rows.clone(), &[("b1", REAL)]),
        )
        .await;
        assert_eq!(hash(&codes(&link, &own, &[]).await[0]), code);
    }
}

#[tokio::test]
async fn k4_a_file_replaces_a_missing_block_only_as_the_code_of_the_contract() {
    let file = b"\0asm\x01\0\0\0 the released code";
    let other = b"\0asm\x01\0\0\0 another code";
    let code = hash(file);
    let own = [init("0000000300", &code)];
    let rows = vec![deployed("0000000100", "b1", &code), own[0].clone()];
    let foreign = block(other);
    let link = async |state| {
        let fake = || manager(state, rows.clone(), &[("b1", &foreign[..])]);
        links(fake(), fake()).await.0
    };
    let found = link(&code).await;
    assert_eq!(codes(&found, &own, &[other]).await, Vec::<Vec<u8>>::new());
    assert_eq!(codes(&found, &own, &[]).await, Vec::<Vec<u8>>::new());
    assert_eq!(codes(&found, &own, &[other, file]).await, [file.to_vec()]);
    // The finalized state names another code than the selection that was read.
    let stale = link(&hash(other)).await;
    assert_eq!(codes(&stale, &own, &[file]).await, Vec::<Vec<u8>>::new());
}

/// 3.1: a request without an answer holds up no reader that has the file.
#[tokio::test]
async fn k4_a_block_that_no_block_manager_answers_holds_up_nothing() {
    let file = b"\0asm\x01\0\0\0 the released code";
    let code = hash(file);
    let own = [init("0000000300", &code)];
    let fake = || {
        let rows = vec![deployed("0000000100", "b1", &code), own[0].clone()];
        let mut fake = manager(&code, rows, &[]);
        fake.silent_blocks = true;
        fake
    };
    let (link, second) = links(fake(), fake()).await;
    let files = [&file[..]];
    let read = codes(&link, &own, &files);
    let read = tokio::time::timeout(Duration::from_secs(20), read).await;
    assert_eq!(read.unwrap(), [file.to_vec()]);
    // A reader that waits for nothing goes on without the code.
    let none = link.chain.selected_code(verifier(), chosen(&code, 6));
    let none = tokio::time::timeout(Duration::from_secs(20), none).await;
    assert_eq!(none.unwrap(), None);
    // The request goes there again beside the one without an answer, and its answer counts.
    for fake in [&link.fake, &second] {
        let mut fake = fake.lock().unwrap();
        fake.silent_blocks = false;
        let data = base64::engine::general_purpose::STANDARD.encode(block(file));
        fake.blocks.insert("b1".into(), data);
    }
    let read = codes(&link, &own, &[]);
    let read = tokio::time::timeout(Duration::from_secs(20), read).await;
    assert_eq!(read.unwrap(), [file.to_vec()]);
}

/// K4: a policy change by `CODE_UPGRADE` publishes its code with a deployment of its own, whose Init
/// names the package of the first code, as the one of Shellnet at the time 1797757433 does. The
/// program that runs finds it by the selected code id.
#[tokio::test]
async fn k4_the_code_of_an_upgrade_is_read_while_the_program_runs() {
    let new = b"\0asm\x01\0\0\0 the next policy";
    let (old, next) = (real(), hash(new));
    let own = init("0000000300", &old);
    let rows = vec![deployed("0000000100", "b1", &old), own.clone()];
    let (link, second) = links(
        manager(&old, rows.clone(), &[("b1", REAL)]),
        manager(&old, rows, &[("b1", REAL)]),
    )
    .await;
    assert_eq!(
        hash(&codes(&link, std::slice::from_ref(&own), &[]).await[0]),
        old
    );

    let upgrade = selected("0000000500", &next);
    for fake in [&link.fake, &second] {
        let mut fake = fake.lock().unwrap();
        let mut published = deployed_as("0000000400", "b2", &next, &old);
        published["time"] = json!(7);
        fake.rows.extend([published, upgrade.clone()]);
        fake.accounts = state(&next);
        let data = base64::engine::general_purpose::STANDARD.encode(block(new));
        fake.blocks.insert("b2".into(), data);
    }
    // The whole history opens, as the epoch of the Nitro verifier needs it.
    let both = codes(&link, &[own, upgrade], &[]).await;
    let both: Vec<_> = both.iter().map(|code| hash(code)).collect();
    assert_eq!(both, [old, next]);
    // The seller program asks with each pass and waits for none.
    let selected = link.chain.selected_code(verifier(), chosen(&next, 8));
    assert_eq!(selected.await.as_deref(), Some(&new[..]));
}

/// K4, P17: a seller program that starts after an upgrade reads also the code that the contract ran
/// before, which its state names no more.
#[tokio::test]
async fn k4_the_code_before_an_upgrade_is_read_after_it() {
    let (old, next) = (real(), hash(b"the next policy"));
    let rows = vec![deployed("0000000100", "b1", &old), init("0000000300", &old)];
    let fake = || manager(&next, rows.clone(), &[("b1", REAL)]);
    let (link, _) = links(fake(), fake()).await;
    let read = async {
        loop {
            if let Some(code) = link.chain.earlier_code(chosen(&old, 6)).await {
                return code;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let read = tokio::time::timeout(Duration::from_secs(20), read);
    assert_eq!(hash(&read.await.expect("the earlier code")), old);
    // The contract does not run it.
    let current = link.chain.selected_code(verifier(), chosen(&old, 6));
    assert_eq!(current.await, None);
}

/// X6: the buyer's view begins the reading, and a later view has the code.
#[tokio::test]
async fn k4_a_view_of_events_reads_the_code_of_the_verifiers_beside_it() {
    let code = real();
    let own = init("0000000300", &code);
    let rows = vec![deployed("0000000100", "b1", &code), own];
    let fake = || manager(&code, rows.clone(), &[("b1", REAL)]);
    let (link, _) = links(fake(), fake()).await;
    link.chain.follow(verifier());
    let events = link.chain.next_events().await.unwrap().events;
    assert!(events.iter().any(|event| event.source == verifier()));
    let read = async {
        while link.chain.verifier_code(&package(&code)).is_none() {
            link.chain.read_verifiers(&events).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let read = tokio::time::timeout(Duration::from_secs(20), read);
    read.await.expect("the code of the verifier");
    assert_eq!(link.chain.verifier_error(), None);
}

/// The check after a publication: each Block Manager answers for itself.
#[tokio::test]
async fn k4_the_check_of_a_publication_names_the_block_manager_without_the_code() {
    let code = real();
    let rows = vec![
        deployed("0000000100", "b1", &code),
        init("0000000300", &code),
    ];
    let (link, second) = links(
        manager(&code, rows.clone(), &[("b1", REAL)]),
        manager(&code, rows, &[]),
    )
    .await;
    let read = link.chain.published_code(&verifier()).await.unwrap();
    let found = read[0].1.as_ref().unwrap();
    assert_eq!(
        (hash(&found.code), &found.block[..], found.height),
        (code, "b1", 7)
    );
    assert!(read[1].1.is_none());
    assert_ne!(read[0].0, read[1].0);
    for fake in [&link.fake, &second] {
        fake.lock().unwrap().accounts = state(&hash(b"another code"));
    }
    assert!(link.chain.published_code(&verifier()).await.is_err());
}

/// 3.1: a state that no Block Manager gives fails the read, also of a reader that has the file; the
/// next read has the code.
#[tokio::test]
async fn k4_a_failed_read_of_the_verifier_state_is_no_answer_about_its_code() {
    let file = b"\0asm\x01\0\0\0 the released code";
    let own = [init("0000000300", &hash(file))];
    let fake = || {
        let mut fake = manager(&hash(file), own.to_vec(), &[]);
        fake.unavailable_state = Some(account(&verifier()));
        fake
    };
    let (link, second) = links(fake(), fake()).await;
    let (rows, files) = (events(&own), [&file[..]]);
    let read = async || link.chain.codes(&verifier(), &rows, &files).await;
    assert!(read().await.is_err());
    for fake in [&link.fake, &second] {
        fake.lock().unwrap().unavailable_state = None;
    }
    assert_eq!(read().await.unwrap()[0][..], file[..]);
}

/// 3.1: a code that no Block Manager gives is asked for again after a block production time, not
/// at once with every pass.
#[tokio::test]
async fn k4_a_missing_code_is_asked_for_again_after_a_block_production_time() {
    let code = hash(b"nobody has it");
    let own = [init("0000000300", &code)];
    let fake = || manager(&code, own.to_vec(), &[]);
    let (link, _) = links(fake(), fake()).await;
    let started = std::time::Instant::now();
    for _ in 0..4 {
        assert!(link
            .chain
            .codes(&verifier(), &events(&own), &[])
            .await
            .is_err());
    }
    // `links` has a block production time of 20 ms.
    assert!(started.elapsed() >= Duration::from_millis(60));
}
