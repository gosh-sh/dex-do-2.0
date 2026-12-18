//! B §2 and §5. The witnessed endpoint windows in the canonical mining root's account data.

use tee_market_api::{
    k1, DecodeError, Reader, RewardConfig, StreamCode, MAMABOARD_LEVELS, MAMABOARD_VECTOR_SIZE,
    MAX_BOOSTS_CODES, ROLE_MINING_ROOT,
};

// The role byte of `mining_root::State` with the catalog ID in its K1 tuple.
const ROLE_CATALOG_MINING_ROOT: u8 = 12;
const HAS_VOTES: u8 = 0x80;
const HAS_ROOT_META: u8 = 0x40;
const TAP_EPOCH_BYTES: usize = 8 + 16 + 8 * (MAMABOARD_LEVELS + MAMABOARD_VECTOR_SIZE);

pub(crate) fn covers_idle_interval(
    state: &[u8],
    endpoint: &[u8; 32],
    from: u64,
    through: u64,
) -> bool {
    from < through && read_windows(state, endpoint, from, through).unwrap_or(false)
}

fn read_windows(
    state: &[u8],
    endpoint: &[u8; 32],
    from: u64,
    through: u64,
) -> Result<bool, DecodeError> {
    // The vote section follows the fixed root fields and variable tap epochs.
    let mut root = Reader::new(state);
    let role: u8 = root.get()?;
    let has_meta = role & HAS_ROOT_META != 0;
    let ids_len = match role & !HAS_ROOT_META {
        role if role == ROLE_MINING_ROOT | HAS_VOTES => k1::LEGACY_IDS_LEN,
        role if role == ROLE_CATALOG_MINING_ROOT | HAS_VOTES => k1::IDS_LEN,
        _ => return Ok(false),
    };
    root.bytes(32 + k1::LEGACY_IDS_LEN)?;
    if ids_len == k1::IDS_LEN && root.get::<[u8; 32]>()? == [0; 32] {
        return Err(DecodeError::Invalid);
    }
    if has_meta {
        root.get::<[u8; 32]>()?;
    }
    root.get::<bool>()?;
    root.get::<RewardConfig>()?;
    root.get::<u64>()?;
    let taps: u16 = root.get()?;
    root.bytes(usize::from(taps) * TAP_EPOCH_BYTES + MAMABOARD_LEVELS * 8)?;
    let len: u32 = root.get()?;
    let mut votes = Reader::new(root.bytes(len as usize)?);

    let mut covers = false;
    for _ in 0..votes.get::<u32>()? {
        let provider: [u8; 32] = votes.get()?;
        votes.get::<u64>()?; // Admission epoch. Idle accrual uses witnessed times.
        let admitted_at: u32 = votes.get()?;
        let removed_epoch: Option<u64> = votes.get()?;
        let removed_at: Option<u32> = votes.get()?;
        if removed_epoch.is_some() != removed_at.is_some() {
            return Err(DecodeError::Invalid);
        }
        covers |= provider == *endpoint
            && admitted_at != u32::MAX
            && from >= u64::from(admitted_at)
            && removed_at.is_none_or(|at| through <= u64::from(at));
    }
    votes.get::<Option<u64>>()?; // First gated epoch.
    let proposals: u32 = votes.get()?;
    votes.bytes(proposals as usize)?;
    if !votes.is_empty() {
        let codes = usize::from(votes.get::<u8>()?);
        if !(1..=MAX_BOOSTS_CODES).contains(&codes) {
            return Err(DecodeError::Invalid);
        }
        votes.bytes(codes * (32 + 8 + 4))?;
    }
    if !votes.is_empty() {
        return Err(DecodeError::Invalid);
    }
    read_root_tail(&mut root, has_meta)?;
    Ok(covers)
}

fn read_root_tail(root: &mut Reader<'_>, has_meta: bool) -> Result<(), DecodeError> {
    if has_meta || root.peek(4) == Some(b"FACT") {
        if root.bytes(4)? != b"FACT" {
            return Err(DecodeError::Invalid);
        }
        root.get::<StreamCode>()?;
    }
    if has_meta || root.peek(4) == Some(b"LOCK") {
        if root.bytes(4)? != b"LOCK" {
            return Err(DecodeError::Invalid);
        }
        root.get::<u128>()?;
    }
    if has_meta && !root.is_empty() {
        return Err(DecodeError::Invalid);
    }
    // Historical Roots could end with a minter address and a reward queue or owed list.
    if !root.is_empty() {
        root.bytes(64)?;
    }
    if !root.is_empty() {
        let count = usize::from(root.get::<u16>()?);
        if count == 0 {
            let owed = usize::from(root.get::<u16>()?);
            if owed == 0 {
                return Err(DecodeError::Invalid);
            }
            root.bytes(owed * (64 + 16))?;
        } else {
            root.bytes(count * (64 + 16 + 8 + 2))?;
            if matches!(root.peek(1), Some([1 | 2])) {
                root.bytes(1)?;
            }
        }
    }
    if !root.is_empty() {
        return Err(DecodeError::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tee_market_api::Encode;

    const ENDPOINT: [u8; 32] = [7; 32];

    fn root_state(catalog: bool, windows: &[(u32, Option<u32>)]) -> Vec<u8> {
        let (role, ids_len) = if catalog {
            (ROLE_CATALOG_MINING_ROOT, k1::IDS_LEN)
        } else {
            (ROLE_MINING_ROOT, k1::LEGACY_IDS_LEN)
        };
        let mut root = vec![role | HAS_VOTES];
        root.extend(vec![1; 32 + ids_len]);
        true.encode(&mut root);
        RewardConfig::genesis(0).encode(&mut root);
        0u64.encode(&mut root);
        1u16.encode(&mut root);
        root.extend(vec![0; TAP_EPOCH_BYTES + MAMABOARD_LEVELS * 8]);

        let mut votes = (windows.len() as u32).to_bytes();
        for &(from, through) in windows {
            ENDPOINT.encode(&mut votes);
            1_000u64.encode(&mut votes);
            from.encode(&mut votes);
            through.map(|_| 2_000u64).encode(&mut votes);
            through.encode(&mut votes);
        }
        Some(0u64).encode(&mut votes);
        0u32.encode(&mut votes);
        (votes.len() as u32).encode(&mut root);
        root.extend(votes);
        root
    }

    #[test]
    fn b2_current_root_witnesses_default_and_configured_state() {
        use common::avm;
        use common::testing::{self, Call};
        use mining_root::{vote::Listed, MiningRoot, State};
        use tee_market_api::RootStart;

        let default = testing::shared();
        let start = RootStart {
            reward: RewardConfig::genesis(5),
            locked_nackl: 0,
        };
        for configured in [None, Some(&start)] {
            let shared = k1::root_shared(&default.gosh, &default.ids, configured);
            let root = k1::mining_root(&shared);
            let call = Call::new(
                avm(root),
                avm_contract_sdk::Caller::Internal(avm(k1::multisig(&shared))),
                0,
                testing::envelope(
                    shared.ids.packages.mining_root,
                    shared.gosh,
                    k1::MINING_ROOT_SALT,
                    &k1::root_init(&shared, configured),
                ),
                10,
            );
            let bytes = testing::state(&testing::init::<MiningRoot>(call));
            let mut state = State::from_bytes(&bytes).unwrap();
            assert_eq!(state.shared.root_account, shared.root_account);
            state.votes.listed.push(Listed {
                endpoint: ENDPOINT,
                admitted_epoch: 1000,
                admitted_at: 10,
                removed: Some((2000, 20)),
            });
            let bytes = state.to_bytes();
            assert!(
                covers_idle_interval(&bytes, &ENDPOINT, 10, 20),
                "configured: {configured:?}"
            );
            assert!(!covers_idle_interval(&bytes, &ENDPOINT, 10, 21));
            assert!(!covers_idle_interval(
                &bytes[..bytes.len() - 1],
                &ENDPOINT,
                10,
                20,
            ));
            let mut damaged = bytes;
            damaged[0] |= 0x20;
            assert!(!covers_idle_interval(&damaged, &ENDPOINT, 10, 20));
        }
    }

    #[test]
    fn b2_only_a_wholly_covered_interval_of_the_endpoint_is_eligible() {
        for catalog in [false, true] {
            let state = root_state(catalog, &[(10, Some(20)), (30, None)]);
            assert!(covers_idle_interval(&state, &ENDPOINT, 10, 20));
            assert!(covers_idle_interval(&state, &ENDPOINT, 30, 40));
            assert!(!covers_idle_interval(&state, &ENDPOINT, 9, 20));
            assert!(!covers_idle_interval(&state, &ENDPOINT, 19, 21));
            assert!(!covers_idle_interval(&state, &ENDPOINT, 15, 35));
            assert!(!covers_idle_interval(&state, &[8; 32], 10, 20));
        }
    }

    #[test]
    fn b2_unwitnessed_or_missing_eligibility_gives_no_credit() {
        let state = root_state(true, &[(u32::MAX, None)]);
        assert!(!covers_idle_interval(&state, &ENDPOINT, 10, 20));
        let state = root_state(true, &[(10, None)]);
        assert!(!covers_idle_interval(
            &state[..state.len() - 1],
            &ENDPOINT,
            10,
            20
        ));
        assert!(!covers_idle_interval(&state, &ENDPOINT, 10, 10));
        let mut before_votes = state;
        before_votes[0] &= !HAS_VOTES;
        assert!(!covers_idle_interval(&before_votes, &ENDPOINT, 10, 20));
    }
}
