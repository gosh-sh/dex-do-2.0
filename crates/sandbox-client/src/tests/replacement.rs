//! Extensions X12, Interfaces §4.3: after a replacement of the TLS key
//! the whole connect signs Access only on the connection of the attested successor key and
//! under its complete original lineage.
use super::*;

/// The daughter double whose `/attest` answers this record with the report of that one.
struct Attested {
    inner: Box<dyn Exchange>,
    seen: Arc<Mutex<Seen>>,
    live: (Session, Session),
}

#[async_trait]
impl Exchange for Attested {
    fn spki_sha256(&self) -> [u8; 32] {
        self.inner.spki_sha256()
    }
    async fn request(
        &mut self,
        method: http::Method,
        path: &str,
        headers: &[(&'static str, String)],
        body: Vec<u8>,
        sink: &mut (dyn for<'b> FnMut(&'b [u8]) + Send),
    ) -> crate::Result<u16> {
        if path != "/v1/sandbox/attest" {
            return self.inner.request(method, path, headers, body, sink).await;
        }
        let mut r = Reader::new(&body).unwrap();
        let challenge = r.obj().unwrap().key("challenge").unwrap().hex().unwrap();
        let (record, reported) = &self.live;
        let live = AttestationOpening {
            record: record.clone(),
            ..opening(reported, sbc3::STAGE_SESSION, challenge)
        };
        self.seen.lock().unwrap().live = Some(live.clone());
        sink(&json_object(|w| {
            canon::hex(w.key("challenge"), &live.challenge);
            canon::array(w.key("collateral"), &live.collateral, |o, c| {
                canon::hex(o, c)
            });
            canon::hex(w.key("evidence"), &live.evidence);
            live.record.encode(w.key("record"));
        }));
        Ok(200)
    }
}

struct Attesting {
    inner: Arc<Opens>,
    live: (Session, Session),
}

#[async_trait]
impl Connector for Attesting {
    async fn open(&self, origin: &Origin, key: &SigningKey) -> crate::Result<Box<dyn Exchange>> {
        Ok(Box::new(Attested {
            inner: self.inner.open(origin, key).await?,
            seen: self.inner.seen.clone(),
            live: self.live.clone(),
        }))
    }
}

#[tokio::test]
async fn access_after_a_replacement_needs_the_successor_key_its_report_and_the_lineage() {
    const NEW: [u8; 32] = [0x71; 32];
    let w = world();
    let good = rekey(&w, 1, w.delivery.sha256(), NEW);
    // A record that the daughter signed and the order accepted, without the parent's authority.
    let mut unauthorized = good.clone();
    let e = &mut unauthorized.evidence;
    e.parent_signature = key(0x09).sign(&e.authorization.sha256()).to_bytes();
    unauthorized.record.evidence_sha256 = e.sha256();
    unauthorized.signature = key(ACCOUNTING)
        .sign(&unauthorized.record.sha256())
        .to_bytes();
    let old = w.delivery.manifest.clone();
    let new = good.evidence.session.record.clone();
    let foreign = Some(Error::Unverified("live attestation"));
    // The replacement, the key of the connection, the live record and the record that its report
    // names, the refusal.
    let cases = [
        (&good, NEW, (&new, &new), None),
        // The connection of the replaced key, with the successor's report and with its own.
        (&good, SPKI, (&new, &new), foreign.clone()),
        (&good, SPKI, (&old, &old), foreign.clone()),
        // On the successor's connection the report of the replaced key, also under the new record.
        (&good, NEW, (&old, &old), foreign.clone()),
        (&good, NEW, (&new, &old), foreign),
        (
            &unauthorized,
            NEW,
            (&new, &new),
            Some(Error::Unverified("rekey")),
        ),
    ];
    for (i, (replacement, spki, (record, reported), refusal)) in cases.into_iter().enumerate() {
        let mut w = w.clone();
        w.rekeys = vec![replacement.clone()];
        let order = w.order.clone();
        let events = [created(&order), vec![w.delivered(), w.rekeyed(replacement)]].concat();
        let (mut client, chain, seen, opens) = client_of(w, Submission::Accepted, envd_answers());
        *opens.spki.lock().unwrap() = spki;
        chain.state.lock().unwrap().visible = events;
        client.connector = Arc::new(Attesting {
            inner: opens,
            live: (record.clone(), reported.clone()),
        });
        let sandbox = client.connect(&order, &key(ACCESS)).await;
        let sent = refusal.is_none();
        assert_eq!(sandbox.err(), refusal, "{i}");
        let signed = seen.lock().unwrap().requests.iter().any(|r| {
            r.1 == "/v1/sandbox/session" && String::from_utf8_lossy(&r.3).contains("\"signature\"")
        });
        assert_eq!(signed, sent, "{i}");
    }
}
