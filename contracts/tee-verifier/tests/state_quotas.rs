//! V7 isolates public cache/challenges from the release store's 33 reserved admissions.
mod support;
use serde_json::{json, Value};
use support::*;

const STATE_BYTES: usize = 4_194_304;
const ADMIT_JSON_BYTES: usize = 65_532;

fn admitted_ids(f: &Fixture) -> Vec<[u8; 32]> {
    let (mut cursor, end) = admission_records(&f.state);
    let mut ids = Vec::new();
    while cursor < end {
        ids.push(f.state[cursor..cursor + 32].try_into().unwrap());
        let len = u32::from_le_bytes(f.state[cursor + 32..cursor + 36].try_into().unwrap());
        cursor += 36 + len as usize;
    }
    assert_eq!(cursor, end);
    ids
}

/// The SNP case attains both the native body-derived record bound and the maximum
/// 191 UKI index entries. Other platforms fill their legal measurement list.
fn largest_admission(release: [u8; 32], indexed: bool) -> Vec<u8> {
    let mut body = json!({"release_id":hex::encode(release), "measurements":measurements(),
        "csp_ids":[], "module":true});
    if cfg!(feature = "snp") {
        if indexed {
            let entries: Vec<Value> = (0..191u64).map(|index| {
                let mut measurement = [0; 48];
                measurement[..32].copy_from_slice(&release);
                measurement[32..40].copy_from_slice(&index.to_be_bytes());
                json!({"release_id":hex::encode(release), "measurement":hex::encode(measurement),
                    "guest_policy":0, "firmware_sha256":"00".repeat(32), "vcpus":0,
                    "vcpu_type":"", "guest_features":0})
            }).collect();
            body["measurements"]["uki"] = json!(entries);
        }
        body["csp_ids"] = json!([""]);
        let room = ADMIT_JSON_BYTES - json_bytes(&body).unwrap().len();
        body["csp_ids"] = json!(["x".repeat(room)]);
    } else {
        let (name, entry) = if cfg!(feature = "tdx") {
            (
                "os_images",
                json!({"kind":"tdx_lite", "os_image_hash":"00".repeat(32)}),
            )
        } else {
            body["measurements"]["pcr0"] = json!([]);
            ("pcr0", json!("55".repeat(48)))
        };
        body["measurements"][name] = json!([entry.clone()]);
        let first = json_bytes(&body).unwrap().len();
        body["measurements"][name] = json!([entry.clone(), entry.clone()]);
        let step = json_bytes(&body).unwrap().len() - first;
        let count = 1 + (ADMIT_JSON_BYTES - first) / step;
        body["measurements"][name] = json!(vec![entry; count]);
    }
    let mut bytes = json_bytes(&body).unwrap();
    assert!(bytes.len() <= ADMIT_JSON_BYTES);
    bytes.resize(ADMIT_JSON_BYTES, b' ');
    abi(&bytes)
}

fn copy_fixture(f: &Fixture) -> Fixture {
    Fixture {
        state: f.state.clone(),
        now: f.now,
        patch: f.patch,
    }
}

/// Observe the n-th insertion from real contract statuses. Active reuse is not
/// an insertion and deliberately remains legal above a subsequently reduced
/// quota, so it cannot be used to discover cache capacity.
fn fill_observed_cache(f: &mut Fixture) {
    if let Some(body) = preparation() {
        let before = f.state.len();
        assert_eq!(
            f.call(OTHER, "tee.prepare_collateral", &body).status_code,
            0
        );
        let record_bytes = f.state.len() - before;
        let (_, cache_start) = admission_records(&f.state);
        let real_key = f.state[cache_start + 4..cache_start + 36].to_vec();
        let base = copy_fixture(f);
        let insertion_fixture = |count: usize| {
            let mut probe = copy_fixture(&base);
            add_cache(&mut probe, count - 1);
            let cache_end = cache_start + 4 + count * record_bytes;
            let records: Vec<_> = probe.state[cache_start + 4..cache_end]
                .chunks_exact(record_bytes)
                .filter(|record| record[..32] != real_key)
                .collect();
            assert_eq!(
                records.len(),
                count - 1,
                "the authenticated key is absent before insertion"
            );
            let mut state = probe.state[..cache_start].to_vec();
            state.extend_from_slice(&((count - 1) as u32).to_le_bytes());
            for record in records {
                state.extend_from_slice(record);
            }
            state.extend_from_slice(&probe.state[cache_end..]);
            let length = (state.len() - 4) as u32;
            state[..4].copy_from_slice(&length.to_le_bytes());
            probe.state = state;
            probe
        };
        let mut low = 1;
        let mut high = (STATE_BYTES - cache_start - 8) / record_bytes + 1;
        let mut accepted = copy_fixture(f);
        while low + 1 < high {
            let count = low + (high - low) / 2;
            let mut probe = insertion_fixture(count);
            match probe
                .call(OTHER, "tee.prepare_collateral", &body)
                .status_code
            {
                0 => {
                    low = count;
                    accepted = probe;
                }
                1004 => high = count,
                status => panic!("unexpected cache boundary status {status}"),
            }
        }
        *f = accepted;
        let full = f.state.clone();
        assert_eq!(
            f.call(OTHER, "tee.prepare_collateral", &body).status_code,
            0
        );
        assert_eq!(
            f.state, full,
            "a full cache still reuses its prepared entry"
        );
        let mut overflow = insertion_fixture(low + 1);
        let before = overflow.state.clone();
        refused(&overflow.call(OTHER, "tee.prepare_collateral", &body), 1004);
        assert_eq!(
            overflow.state, before,
            "cache refusal preserves exact state"
        );
    }
}

/// Bulk fixtures retain the existing one-call encoding witness. Only logarithmic
/// probes and the actual last acceptance/first refusal are contract executions.
fn fill_observed_challenges(f: &mut Fixture) -> usize {
    assert_eq!(&f.state[f.state.len() - 4..], &[0; 4]);
    let base = copy_fixture(f);
    let mut low = 0;
    let mut high = (STATE_BYTES - f.state.len()) / CHALLENGE_BYTES + 1;
    let mut accepted = None;
    while low + 1 < high {
        let count = low + (high - low) / 2;
        let mut probe = copy_fixture(&base);
        if count > 1 {
            let callers: Vec<_> = (0..(count - 1) as u64).map(challenge_caller).collect();
            append_challenge_fixture(&mut probe, &callers);
        }
        match probe
            .call(
                challenge_caller((count - 1) as u64),
                "tee.challenge",
                &json!({}),
            )
            .status_code
        {
            0 => {
                low = count;
                accepted = Some(probe);
            }
            1004 => high = count,
            status => panic!("unexpected challenge boundary status {status}"),
        }
    }
    assert!(low > 0);
    *f = accepted.unwrap();
    let before = f.state.clone();
    refused(
        &f.call(challenge_caller(low as u64), "tee.challenge", &json!({})),
        1004,
    );
    assert_eq!(f.state, before, "challenge refusal preserves exact state");
    low
}

#[test]
fn v7_admit_of_a_larger_release_at_full_cache_and_full_challenges() {
    let mut f = Fixture::patched();
    assert_eq!(f.admit(RELEASE, measurements(), vec![]).status_code, 0);
    add_admissions(&mut f, 32);
    let ids = admitted_ids(&f);
    assert_eq!(ids.len(), 33);
    fill_observed_cache(&mut f);
    let capacity = fill_observed_challenges(&mut f);
    let (_, cache_start) = admission_records(&f.state);
    let public_partitions = f.state[cache_start..].to_vec();
    for id in &ids {
        let body = largest_admission(*id, true);
        assert_eq!(
            f.raw(store(), "tee.admit", &body).status_code,
            0,
            "public partitions must not refuse any of the 33 largest admissions"
        );
        let (_, cache_start) = admission_records(&f.state);
        assert_eq!(
            &f.state[cache_start..],
            public_partitions.as_slice(),
            "admission preserves every cache and challenge record"
        );
        assert!(cache_start <= RELEASE_RESERVE_BYTES);
        assert!(f.state.len() <= STATE_BYTES);
    }
    let (start, end) = admission_records(&f.state);
    if cfg!(feature = "snp") {
        assert_eq!(end - start, 33 * 65_521, "native-body-sized records");
        let uki_count_offset = ADMISSION_COUNT_OFFSET + 8 + 33 * 4;
        let uki_count = u32::from_le_bytes(
            f.state[uki_count_offset..uki_count_offset + 4]
                .try_into()
                .unwrap(),
        );
        assert_eq!(
            uki_count,
            33 * 191,
            "every release's largest index remains distinct"
        );
    }
    assert_eq!(
        f.call(challenge_caller(0), "tee.challenge", &json!({}))
            .status_code,
        0,
        "a renewal keeps its existing slot at full occupancy"
    );
    let before = f.state.clone();
    refused(
        &f.call(
            challenge_caller(capacity as u64),
            "tee.challenge",
            &json!({}),
        ),
        1004,
    );
    assert_eq!(f.state, before);
    if let Some(body) = preparation() {
        assert_eq!(
            f.call(OTHER, "tee.prepare_collateral", &body).status_code,
            0
        );
    }
    assert_eq!(
        f.call(
            OWNER,
            "tee.set_times",
            &json!({"challenge_s":600,"registration_s":86400})
        )
        .status_code,
        0
    );
    let (_, cache_start) = admission_records(&f.state);
    f.now = u32::MAX;
    assert_eq!(
        f.call(
            OWNER,
            "tee.set_times",
            &json!({"challenge_s":600,"registration_s":86400})
        )
        .status_code,
        0
    );
    assert_eq!(
        f.state.len(),
        cache_start + 8,
        "expiry clears only the two public partitions"
    );
    assert_eq!(admitted_ids(&f), ids);
    assert_eq!(f.call(WALLET, "tee.challenge", &json!({})).status_code, 0);
}

#[test]
fn v7_33_is_reserved_capacity_not_a_release_count_limit() {
    for patch in [false, true] {
        let mut f = Fixture::new();
        f.patch = patch;
        assert_eq!(f.admit(RELEASE, measurements(), vec![]).status_code, 0);
        add_admissions(&mut f, 32);
        assert_eq!(f.admit([0xfe; 32], measurements(), vec![]).status_code, 0);
        assert_eq!(admitted_ids(&f).len(), 34);
        assert_eq!(
            partition_bytes(&f.state),
            (STATE_BYTES - RELEASE_RESERVE_BYTES) / 2
        );
    }
}

#[test]
fn v7_releases_above_the_reserve_reduce_only_new_public_capacity() {
    let mut f = Fixture::patched();
    let body = largest_admission(RELEASE, false);
    assert_eq!(f.raw(store(), "tee.admit", &body).status_code, 0);
    add_admissions(&mut f, 33);
    assert_eq!(f.raw(store(), "tee.admit", &body).status_code, 0);
    let (_, release_bytes) = admission_records(&f.state);
    assert!(release_bytes > RELEASE_RESERVE_BYTES);
    let quota = partition_bytes(&f.state);
    assert_eq!(quota, (STATE_BYTES - release_bytes) / 2);
    assert!(quota < (STATE_BYTES - RELEASE_RESERVE_BYTES) / 2);
    let capacity = near_full_challenges(&mut f);
    fill_last_challenges(&mut f, capacity);
    let before = f.state.clone();
    assert_eq!(f.raw(store(), "tee.admit", &body).status_code, 0);
    assert_eq!(f.state, before);
    assert_eq!(
        f.call(challenge_caller(0), "tee.challenge", &json!({}))
            .status_code,
        0
    );
}

#[cfg(any(feature = "snp", feature = "tdx"))]
fn cache_records(f: &Fixture) -> (std::ops::Range<usize>, Vec<Vec<u8>>) {
    let (_, start) = admission_records(&f.state);
    let count = u32::from_le_bytes(f.state[start..start + 4].try_into().unwrap());
    let mut cursor = start + 4;
    let mut records = Vec::new();
    for _ in 0..count {
        let header = tee_market_api::VERIFIER_CACHE_HEADER_BYTES;
        let length = header
            + u32::from_le_bytes(f.state[cursor + 40..cursor + header].try_into().unwrap())
                as usize;
        records.push(f.state[cursor..cursor + length].to_vec());
        cursor += length;
    }
    (start..cursor, records)
}

#[cfg(feature = "snp")]
fn different_preparation() -> Value {
    let mut sample = snp_verify([0x55; 32], synthetic::ReportCase::MicrocodeTwo);
    sample["collateral"] = serde_json::to_value(synthetic::collateral_microcode_2()).unwrap();
    json!({"evidence":sample["evidence"], "collateral":sample["collateral"]})
}

#[cfg(feature = "tdx")]
fn different_preparation() -> Value {
    tdx_preparation(1)
}

#[cfg(any(feature = "snp", feature = "tdx"))]
#[test]
fn v7_active_cache_reuse_survives_release_growth_without_admitting_new_entries() {
    use avm_contract_sdk::EventValue;

    let active = preparation().unwrap();
    let fresh = different_preparation();
    // Both requests must authenticate and produce different actual cache keys.
    let mut active_control = Fixture::patched();
    assert_eq!(
        active_control
            .call(OTHER, "tee.prepare_collateral", &active)
            .status_code,
        0
    );
    let (_, active_records) = cache_records(&active_control);
    assert_eq!(active_records.len(), 1);
    let active_key = active_records[0][..32].to_vec();
    let active_expires = u64::from_le_bytes(active_records[0][32..40].try_into().unwrap());
    let record_bytes = active_records[0].len();
    let mut fresh_control = Fixture::patched();
    assert_eq!(
        fresh_control
            .call(OTHER, "tee.prepare_collateral", &fresh)
            .status_code,
        0,
        "fresh-key refusal below must be a quota result, not bad collateral"
    );
    let (_, fresh_records) = cache_records(&fresh_control);
    assert_eq!(fresh_records.len(), 1);
    let fresh_key = fresh_records[0][..32].to_vec();
    assert_ne!(active_key, fresh_key);
    let fresh_record_bytes = fresh_records[0].len();

    let mut f = Fixture::patched();
    let body = largest_admission(RELEASE, false);
    assert_eq!(f.raw(store(), "tee.admit", &body).status_code, 0);
    add_admissions(&mut f, 32);
    assert_eq!(f.raw(store(), "tee.admit", &body).status_code, 0);
    assert!(admission_records(&f.state).1 <= RELEASE_RESERVE_BYTES);
    fill_observed_cache(&mut f);
    assert_eq!(f.call(WALLET, "tee.challenge", &json!({})).status_code, 0);
    let (cache_span, records) = cache_records(&f);
    let full_cache = f.state[cache_span].to_vec();
    assert!(records.iter().all(|record| record.len() == record_bytes));
    assert!(records.iter().any(|record| record[..32] == active_key));
    assert!(!records.iter().any(|record| record[..32] == fresh_key));
    // Later expire enough synthetic fixture records to make a fresh insertion
    // reduce total cache bytes. It must still be refused if its result is over
    // the reduced quota; a net-byte-growth check would incorrectly admit it.
    let expiring = fresh_record_bytes / record_bytes + 1;
    assert!(records.len() > expiring + 1);
    let after_cleanup_and_insert = full_cache.len() - expiring * record_bytes + fresh_record_bytes;
    assert!(after_cleanup_and_insert < full_cache.len());
    let mut index = 0u64;
    while after_cleanup_and_insert <= partition_bytes(&f.state) {
        let mut release = [0xfd; 32];
        release[..8].copy_from_slice(&index.to_be_bytes());
        let body = largest_admission(release, false);
        assert_eq!(
            f.raw(store(), "tee.admit", &body).status_code,
            0,
            "release growth remains inside the native account-data limit"
        );
        index += 1;
    }
    assert!(admission_records(&f.state).1 > RELEASE_RESERVE_BYTES);
    let (cache_span, _) = cache_records(&f);
    assert_eq!(&f.state[cache_span], full_cache.as_slice());
    assert!(full_cache.len() > partition_bytes(&f.state));
    assert!(f.state.len() < STATE_BYTES);

    let before = f.state.clone();
    let output = f.call(OTHER, "tee.prepare_collateral", &active);
    assert_eq!(
        output.status_code, 0,
        "an active authenticated cache hit inserts nothing"
    );
    assert_eq!(
        f.state, before,
        "active reuse preserves every state byte above the new quota"
    );
    event(
        &output,
        "tee.collateral",
        vec![
            ("caller", EventValue::Data(address_bytes(OTHER))),
            ("cache_key", EventValue::Data(active_key.clone())),
            ("expires_at", EventValue::U64(active_expires)),
        ],
    );
    refused(&f.call(OTHER, "tee.prepare_collateral", &fresh), 1004);
    assert_eq!(
        f.state, before,
        "a genuinely new authenticated key must still obey the quota"
    );
    assert_eq!(
        f.call(WALLET, "tee.challenge", &json!({})).status_code,
        0,
        "an existing challenge can still renew after release growth"
    );
    let (cache_span, _) = cache_records(&f);
    assert_eq!(&f.state[cache_span], full_cache.as_slice());

    let mut cleanup = copy_fixture(&f);
    let (cache_span, mut records) = cache_records(&cleanup);
    let mut expired = 0;
    for record in &mut records {
        if record[..32] != active_key && expired < expiring {
            record[32..40].copy_from_slice(&u64::from(cleanup.now).to_le_bytes());
            expired += 1;
        }
    }
    assert_eq!(expired, expiring);
    records.sort_by_key(|record| {
        (
            u64::from_le_bytes(record[32..40].try_into().unwrap()),
            record[..32].to_vec(),
        )
    });
    cleanup.state[cache_span.start + 4..cache_span.end].copy_from_slice(&records.concat());
    assert!(after_cleanup_and_insert > partition_bytes(&cleanup.state));
    let before = cleanup.state.clone();
    refused(&cleanup.call(OTHER, "tee.prepare_collateral", &fresh), 1004);
    assert_eq!(
        cleanup.state, before,
        "cleanup cannot bypass new-entry quota or commit on refusal"
    );
}

/// V7 near-full state for the platforms in scope: 33 native-body-sized releases, the cache and
/// the challenge set each at its quota.
#[cfg(any(feature = "snp", feature = "nitro"))]
mod near_full {
    use super::*;
    use avm_contract_sdk::{encode_message_output, MessageOutput, StateUpdate};

    /// Patch bytes, patch ranges and encoded SDK output bytes of one successful transition.
    fn measure(name: &str, output: &MessageOutput, state_after: usize) {
        let (bytes, ranges) = match output.state_update.as_ref() {
            Some(StateUpdate::DataPatchList(patches)) => (
                patches.iter().map(|p| p.new_bytes.len()).sum::<usize>(),
                patches.len(),
            ),
            Some(StateUpdate::FullReplace(bytes)) => (bytes.len(), 0),
            None => (0, 0),
        };
        let encoded = encode_message_output(output).unwrap().len();
        eprintln!(
            "v7-measure {name}: status={} patch_bytes={bytes} patch_ranges={ranges} \
             output_bytes={encoded} state_bytes={state_after}",
            output.status_code
        );
    }

    /// The platform's `admit` body of the release that verifies, and a passing `verify` body for `nonce`.
    fn verify_release(nonce: [u8; 32]) -> (Value, Value) {
        #[cfg(feature = "snp")]
        let sample = json!({"admit":{"release_id":hex::encode(RELEASE),"measurements":snp_measurements(),
            "csp_ids":[],"module":false},"verify":snp_verify(nonce, synthetic::ReportCase::Good)});
        #[cfg(feature = "nitro")]
        let sample = module_report(nonce);
        (sample["admit"].clone(), sample["verify"].clone())
    }

    /// `body` grown to the native-body-sized admission without changing its verifying measurement.
    fn maximal_admission(mut body: Value) -> Vec<u8> {
        let size = |body: &Value| json_bytes(body).unwrap().len();
        if cfg!(feature = "snp") {
            body["csp_ids"] = json!([""]);
            let room = ADMIT_JSON_BYTES - size(&body);
            body["csp_ids"] = json!(["x".repeat(room)]);
        } else {
            let filler = json!("55".repeat(48));
            let first = size(&body);
            body["measurements"]["pcr0"]
                .as_array_mut()
                .unwrap()
                .push(filler.clone());
            let step = size(&body) - first;
            let extra = (ADMIT_JSON_BYTES - size(&body)) / step;
            body["measurements"]["pcr0"]
                .as_array_mut()
                .unwrap()
                .extend(vec![filler; extra]);
        }
        let mut bytes = json_bytes(&body).unwrap();
        assert!(bytes.len() <= ADMIT_JSON_BYTES);
        bytes.resize(ADMIT_JSON_BYTES, b' ');
        abi(&bytes)
    }

    /// V7 near-full state built by real calls: 33 native-body-sized releases (the first verifies), the
    /// cache filled to its quota where the platform prepares collateral, and the challenge set filled
    /// to its quota. Both quotas follow the V7 formula: half of the account data left after the
    /// 33-release reserve, each including its own count.
    fn near_full_state() -> (Fixture, usize) {
        let mut f = Fixture::patched();
        let admit = verify_release([0; 32]).0;
        assert_eq!(
            f.raw(store(), "tee.admit", &maximal_admission(admit))
                .status_code,
            0
        );
        for index in 1..33u8 {
            let mut release = [0x0c; 32];
            release[0] = index;
            let body = largest_admission(release, true);
            assert_eq!(f.raw(store(), "tee.admit", &body).status_code, 0);
        }
        assert_eq!(admitted_ids(&f).len(), 33);
        let (start, end) = admission_records(&f.state);
        if cfg!(feature = "snp") {
            assert_eq!(end - start, 33 * 65_521, "native-body-sized records");
        }
        assert!(end <= RELEASE_RESERVE_BYTES);
        let quota = (STATE_BYTES - RELEASE_RESERVE_BYTES) / 2;
        assert_eq!(partition_bytes(&f.state), quota);
        fill_observed_cache(&mut f);
        #[cfg(feature = "snp")]
        {
            let (span, records) = cache_records(&f);
            assert!(span.len() <= quota && span.len() + records[0].len() > quota);
            eprintln!(
                "v7-measure cache: entry_bytes={} cache_bytes={}",
                records[0].len(),
                span.len()
            );
        }
        let capacity = fill_observed_challenges(&mut f);
        assert_eq!(capacity, (quota - 4) / CHALLENGE_BYTES);
        eprintln!(
            "v7-measure near-full: release_bytes={} challenges={capacity} state_bytes={}",
            end - start,
            f.state.len()
        );
        (f, capacity)
    }

    /// V5, V6, V7: at the near-full state a caller renews its challenge in its own slot and its
    /// passing `verify` sends the registration; the result is recorded in that challenge's slot
    /// and no other state byte changes.
    #[test]
    fn v7_verify_at_the_near_full_state() {
        let (mut f, _) = near_full_state();
        let caller = challenge_caller(0);
        let counter_at = ADMISSION_COUNT_OFFSET - 8;
        let counter = u64::from_le_bytes(f.state[counter_at..counter_at + 8].try_into().unwrap());
        let nonce = f.challenge(caller, counter);
        let (admit, verify) = verify_release(nonce);
        assert_eq!(
            admit,
            verify_release([0; 32]).0,
            "the admitted release verifies"
        );
        let before = f.state.clone();
        let output = f.call(caller, "tee.verify", &verify);
        measure("verify", &output, f.state.len());
        result(&output, caller, 0);
        let wallet = report_sender();
        let sent = routed(&output, "tee.verified", wallet);
        assert_eq!(sent["submitter"], address(caller));
        assert_eq!(f.state.len(), before.len());
        let changed: Vec<_> = (0..before.len())
            .filter(|&i| before[i] != f.state[i])
            .collect();
        assert!(
            changed.last().unwrap() - changed[0] < CHALLENGE_BYTES,
            "only the caller's challenge record changes"
        );
        refused(&f.call(caller, "tee.verify", &verify), 1101);
    }

    /// V7: the owner's `set_times` and the store's `retire` of a native-body-sized release succeed
    /// at the near-full state and leave every cache and challenge record in place.
    #[test]
    fn v7_set_times_and_retire_at_the_near_full_state() {
        let (mut f, _) = near_full_state();
        let ids = admitted_ids(&f);
        let (_, cache_start) = admission_records(&f.state);
        let public_partitions = f.state[cache_start..].to_vec();
        let output = f.call(
            OWNER,
            "tee.set_times",
            &json!({"challenge_s":900,"registration_s":43200}),
        );
        assert_eq!(output.status_code, 0);
        measure("set-times", &output, f.state.len());
        let (_, cache_start) = admission_records(&f.state);
        assert_eq!(&f.state[cache_start..], public_partitions.as_slice());
        let mut release = [0x0c; 32];
        release[0] = 1;
        let retire_at = u64::from(f.now) + 86_400;
        let output = f.call(
            store(),
            "tee.retire",
            &json!({"release_id":hex::encode(release),"retire_at":retire_at}),
        );
        assert_eq!(output.status_code, 0);
        measure("retire", &output, f.state.len());
        let (_, cache_start) = admission_records(&f.state);
        assert_eq!(&f.state[cache_start..], public_partitions.as_slice());
        assert_eq!(admitted_ids(&f), ids);
        assert!(f.state.len() <= STATE_BYTES);
    }
}

#[test]
fn the_thirty_third_admission_and_an_open_report_survive_full_public_partitions() {
    let mut f = Fixture::patched();
    let (release, _) = sample([0; 32]);
    for index in 1..32u8 {
        let mut id = [0x0c; 32];
        id[0] = index;
        assert_eq!(
            f.raw(store(), "tee.admit", &largest_admission(id, true))
                .status_code,
            0
        );
    }
    assert_eq!(f.call(store(), "tee.admit", &release).status_code, 0);
    assert_eq!(admitted_ids(&f).len(), 32);
    fill_observed_cache(&mut f);
    let capacity = fill_observed_challenges(&mut f);
    let before = f.state.clone();
    #[cfg(any(feature = "snp", feature = "tdx"))]
    refused(
        &f.call(OTHER, "tee.prepare_collateral", &different_preparation()),
        1004,
    );
    refused(
        &f.call(
            challenge_caller(capacity as u64),
            "tee.challenge",
            &json!({}),
        ),
        1004,
    );
    assert_eq!(before, f.state);
    let at = ADMISSION_COUNT_OFFSET - 8;
    let counter = u64::from_le_bytes(f.state[at..at + 8].try_into().unwrap());
    let sender = challenge_caller(0);
    let nonce = f.challenge(sender, counter);
    let (_, verify) = sample(nonce);
    let out = f.call(sender, "tee.verify", &verify);
    result(&out, sender, 0);
    let body = largest_admission([0x33; 32], true);
    assert_eq!(f.raw(store(), "tee.admit", &body).status_code, 0);
    let ids = admitted_ids(&f);
    assert_eq!(ids.len(), 33);
    assert!(ids.contains(&[0x33; 32]));
}

fn sample(nonce: [u8; 32]) -> (Value, Value) {
    #[cfg(feature = "snp")]
    return (
        json!({"release_id":hex::encode(RELEASE),"measurements":snp_measurements(),"csp_ids":[],"module":false}),
        snp_verify(nonce, synthetic::ReportCase::Good),
    );
    #[cfg(feature = "tdx")]
    let sample = tdx_fixture(nonce);
    #[cfg(feature = "nitro")]
    let sample = module_report(nonce);
    #[cfg(any(feature = "tdx", feature = "nitro"))]
    (sample["admit"].clone(), sample["verify"].clone())
}
