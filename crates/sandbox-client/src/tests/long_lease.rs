//! Security Protocol S5: a lease may outlast the revocation list in its original evidence. The
//! delivery and each replacement are judged at their own time, the live opening now.

use super::*;

/// A revocation list that ends at `LIST_END`, and its successor, which is valid at `synthetic::NOW`.
const ENDED: &[u8] =
    include_bytes!("../../../../tests/tee-verifier/fixtures/synthetic-kds-crl/crl-expired.der");
const CURRENT: &[u8] =
    include_bytes!("../../../../tests/tee-verifier/fixtures/synthetic-kds-crl/crl-current.der");
/// 2027-01-09T01:00:00Z, six days before `synthetic::NOW`.
const LIST_END: u64 = 1_799_456_400;

#[tokio::test]
async fn originals_are_judged_at_their_own_time_and_the_live_opening_now() {
    const NEW: [u8; 32] = [0x71; 32];
    let before = LIST_END - 1;
    // The times of the delivery and of a replacement, the live opening's list, the refusal.
    let cases = [
        (before, None, CURRENT, None),
        (before, Some(before), CURRENT, None),
        (LIST_END, None, CURRENT, Some("original attestation")),
        (before, Some(LIST_END), CURRENT, Some("rekey")),
        (before, None, ENDED, Some("live attestation")),
    ];
    for (i, (starts_at, replaced_at, live, refused)) in cases.into_iter().enumerate() {
        let d = fx::ModuleDelivery {
            hw_identity: synthetic::listed_hw_identity(),
            ..module_delivery()
        };
        let boot = module_boot(&d, SPKI);
        let r = release();
        let mut facts = ModuleFacts::of(&d, &boot);
        let lineage = facts.module(&r, &boot).unwrap();
        let mut w = world_of(boot.clone(), &d.ordering, Some(located(&lineage)));
        let original = lineage.lineage.answer_sha256;
        w.starts_at = starts_at;
        w.live_list = Some(live);
        let manifest = &w.delivery.manifest;
        w.evidence.boot = listed(&boot, sbc3::STAGE_BOOT, [0x52; 32], ENDED);
        w.evidence.session = listed(manifest, sbc3::STAGE_SESSION, [0x53; 32], ENDED);
        w.delivery.evidence_sha256 = w.evidence.sha256();
        w.sign();
        let mut events = [created(&w.order), vec![w.delivered()]].concat();
        if let Some(at) = replaced_at {
            let boot = module_boot(&d, NEW);
            let answer = d.tda2(1, original, boot.sha256());
            facts.nitro.push(d.rechecked(&answer, 14));
            let recheck = tee_seller::daughter_chain::checkpoint(&facts.nitro[1]).unwrap();
            let session = Session {
                boot_sha256: boot.sha256(),
                tls_spki_sha256: NEW,
                ..w.delivery.manifest.clone()
            };
            let rekey = rekey_of(
                &w,
                1,
                w.delivery.sha256(),
                listed(&boot, sbc3::STAGE_BOOT, [0x61; 32], ENDED),
                listed(&session, sbc3::STAGE_SESSION, [0x62; 32], ENDED),
                Some(recheck),
            );
            let mut accepted = w.rekeyed(&rekey);
            accepted.time = at;
            events.push(accepted);
            w.rekeys.push(rekey);
        }
        let (order, spki) = (w.order.clone(), w.session().tls_spki_sha256);
        let policy = synthetic::listed_trust();
        let (client, chain, _, opens) = module_client(w, &d, &facts, policy, (0, false));
        chain.state.lock().unwrap().visible = events;
        *opens.spki.lock().unwrap() = spki;
        assert_eq!(
            client.connect(&order, &key(ACCESS)).await.err(),
            refused.map(Error::Unverified),
            "{i}"
        );
    }
}
