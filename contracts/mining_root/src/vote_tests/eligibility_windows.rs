//! The eligibility windows of the root and the list it sends to a Book (`TEE_Boosts_NACKL_Vote.md` §5).
use super::vote::Listed;
use super::*;
use tee_market_api::{EligibilityList, EligibilityPage};

fn window(n: u8, from: u64, to: Option<u64>) -> Listed {
    Listed {
        endpoint: hash(n),
        admitted_epoch: from,
        admitted_at: T0,
        removed: to.map(|epoch| (epoch, T0)),
    }
}

/// Newest first, every window of endpoint 1 is a half-open interval that ends before the next newer
/// one starts, so only the newest can be open.
fn disjoint(listed: &[Listed]) -> bool {
    let mut newer = u64::MAX;
    let mut windows = listed.iter().rev().filter(|w| w.endpoint == hash(1));
    windows.all(|w| {
        let end = w.removed.map_or(u64::MAX, |(epoch, _)| epoch);
        let fits = w.admitted_epoch <= end && end <= newer;
        newer = w.admitted_epoch;
        fits
    })
}

/// A proposal whose accepted result the root has not received yet.
type Open = (u64, Address, MiningVoteInit);

/// Goes through every order of openings, accepted results and epoch starts, eight steps long, and
/// says whether one of them left an empty window.
fn explore(root: &[u8], open: &[Open], epoch: u32, step: u32) -> bool {
    let listed = st(root).votes.listed;
    assert!(disjoint(&listed), "{listed:?}");
    assert_eq!(listed[0], window(2, 1_000, None));
    let empty = |w: &Listed| w.removed.is_some_and(|(end, _)| end == w.admitted_epoch);
    let mut met = listed.iter().any(empty);
    if step == 8 {
        return met;
    }
    let (seq, time) = (epoch * 1_000 + 10, T0 + (step + 1) * VOTE_PERIOD_S);
    for action in [ACTION_ADMIT, ACTION_REMOVE] {
        let mut request = propose(1, action, time);
        request.seq_no = seq;
        let opened = dispatch(root, request);
        // The root refuses an admission of a listed endpoint and a removal of an unlisted one.
        let Some(deploy) = opened.outbound_intents.first() else {
            assert_eq!(opened.status_code, status::MALFORMED);
            continue;
        };
        let id = u64::from_le_bytes(deploy.body[288..296].try_into().unwrap());
        let terms = MiningVoteInit::from_bytes(&deploy.body[296..]).unwrap();
        let open = [open, &[(id, addr(deploy.destination), terms)]].concat();
        met |= explore(&testing::applied(root, &opened), &open, epoch, step + 1);
    }
    for n in 0..open.len() {
        let mut rest = open.to_vec();
        let (id, child, terms) = rest.remove(n);
        let result = MiningVoteDecision {
            terms,
            id,
            accepted: true,
            yes: 7,
            no: 1,
            supply: 10,
        };
        let result = at(
            child,
            method::ROOT_VOTE_DECIDED,
            result.to_body(),
            seq,
            time,
        );
        met |= explore(&ok(root, result).0, &rest, epoch, step + 1);
    }
    met | explore(root, open, epoch + 1, step + 1)
}

/// MK-12.184.05: the windows stay valid and disjoint after every prefix of results. The check takes
/// an empty window before a readmission in its epoch, and refuses an overlap, a second open window
/// and an inverted interval.
#[test]
fn the_windows_of_an_endpoint_are_disjoint_after_every_prefix_of_results() {
    for (older, newer, valid) in [
        (Some(6_000), window(1, 6_000, None), true),
        (Some(8_000), window(1, 7_000, None), false),
        (None, window(1, 7_000, None), false),
        (Some(5_000), window(1, 7_000, None), false),
    ] {
        assert_eq!(disjoint(&[window(1, 6_000, older), newer]), valid);
    }
    let mut root = st(&fresh());
    root.votes.listed = vec![window(2, 1_000, None)];
    assert!(explore(&root.to_bytes(), &[], 5, 0));
}

/// V §5: the list goes only to the canonical Book of its model and flags, in pages of at most 64
/// windows, and the request pays 0.01 SHELL for each page and for at least one.
#[test]
fn a_book_pays_for_every_page_of_64_windows_and_for_at_least_one() {
    let listing = |windows| {
        let mut root = st(&fresh());
        root.votes.listed = (0..windows).map(|n| window(n, 1_000, None)).collect();
        root.to_bytes()
    };
    let name = |model: &str| tee_market_api::ModelName::new(model.as_bytes()).unwrap();
    let asked = |book, flags, shell| {
        let list = EligibilityList {
            model_hash: common::crypto::sha256(b"model"),
            model_name: name("model"),
            flags,
        };
        let mut request = at(book, method::ROOT_ELIGIBILITY_LIST, list.to_body(), 10, T0);
        request.value = vec![(SHELL_CURRENCY_ID, shell)];
        request
    };
    let book = |model, flags| k1::book(&shared(), &name(model), flags);
    for (other, flags) in [
        (book("other", 0), 0),
        (book("model", 1), 0),
        (book("model", 0), 1),
    ] {
        let request = asked(other, flags, 10_000_000);
        refused(&listing(0), request, status::UNAUTHORIZED);
    }
    for (windows, pages) in [
        (0, &[(0, false)][..]),
        (64, &[(64, false)]),
        (65, &[(64, true), (1, false)]),
    ] {
        let price = tee_market_api::BOOK_ELIGIBILITY_PAGE_FUNDING * pages.len() as u128;
        let root = listing(windows);
        refused(
            &root,
            asked(book("model", 0), 0, price - 1),
            status::NOT_COVERED,
        );
        let (_, out) = ok(&root, asked(book("model", 0), 0, price));
        let sent = out.outbound_intents.iter().map(|message| {
            let page = EligibilityPage::from_body(&message.body).unwrap();
            (page.windows.len(), page.more)
        });
        assert_eq!(sent.collect::<Vec<_>>(), pages);
    }
}
