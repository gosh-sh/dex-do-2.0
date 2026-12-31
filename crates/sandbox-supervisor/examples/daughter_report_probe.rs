//! Test-only stand-in for the daughter supervisor, for `deploy/uki/test_qemu_daughter.py`.
//!
//! It asks the programs' own [`SnpAttestor`] for three reports (Technical Specification 7.1). The
//! device `/dev/sev-guest` is the stand-in of that test, which prints every request it gets and
//! answers as a host with certificates, as one that refuses each length and as one that is busy.

use tee_miner::{runtime::SnpAttestor, Attestor};

fn check(name: &str, ok: bool) {
    println!("daughter-probe {name}: {}", if ok { "ok" } else { "FAIL" });
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let attestor = SnpAttestor::default();
    let container = attestor.attest([0x51; 64]).await.unwrap_or_default();
    // Numbers below 128 stand in the container as they are: the end of the report, then the
    // whole VLEK certificate of the host's table.
    let holds = |byte, length| {
        container
            .windows(length)
            .any(|part| part == vec![byte; length])
    };
    check("report", holds(0x5e, 1184 - 0x49));
    check("certificate", holds(0x2a, 4000) && !holds(0x2a, 4001));
    check("refused-again", attestor.attest([0x52; 64]).await.is_err());
    check("busy", attestor.attest([0x53; 64]).await.is_err());
    println!("daughter-probe: done");
}
