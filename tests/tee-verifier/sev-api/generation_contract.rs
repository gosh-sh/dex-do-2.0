//! Frozen capability contract for the minimal prescribed-sev dependency patch.
//! Synthetic masked/layout inputs are codec cases and have INVALID signatures;
//! none qualifies a real masked VCEK/VLEK/Turin report or miner admission.
use sev::{
    certs::snp::{Certificate, Verifiable},
    firmware::guest::AttestationReport,
    parser::ByteParser,
    Generation,
};

const ORIGINAL: &[u8] = include_bytes!("../fixtures/sev8/report_milan.bin");
const VCEK: &[u8] = include_bytes!("../fixtures/sev8/vcek_milan.der");
const TCB_OFFSETS: [usize; 4] = [0x38, 0x180, 0x1e0, 0x1f0];

fn masked_v2(turin: bool) -> Vec<u8> {
    let mut raw = ORIGINAL.to_vec();
    raw[0x1a0..0x1e0].fill(0);
    // ABI-defined layout bytes, independent of the decoder/encoder under test.
    let tcb = if turin {
        [1, 2, 3, 4, 0, 0, 0, 5]
    } else {
        [2, 3, 0, 0, 0, 0, 4, 5]
    };
    for offset in TCB_OFFSETS {
        raw[offset..offset + 8].copy_from_slice(&tcb);
    }
    raw
}

fn parsed(raw: &[u8], generation: Generation) -> AttestationReport {
    AttestationReport::from_bytes_with_generation(raw, generation).unwrap()
}

#[test]
fn unchanged_genuine_unmasked_report_and_signature_keep_the_original_behavior() {
    let original = AttestationReport::from_bytes(ORIGINAL).unwrap();
    let explicit = parsed(ORIGINAL, Generation::Milan);
    assert_eq!(explicit, original);
    assert_eq!(explicit.to_bytes().unwrap().as_slice(), ORIGINAL);
    let vek = Certificate::from_der(VCEK).unwrap();
    (&vek, &explicit).verify().unwrap();
}

#[test]
fn explicit_generation_supports_both_masked_v2_tcb_layouts_without_inferring_authority() {
    for (turin, generation) in [(false, Generation::Milan), (true, Generation::Turin)] {
        let raw = masked_v2(turin);
        assert!(
            AttestationReport::from_bytes(&raw).is_err(),
            "unhinted ambiguous V2 behavior stays unchanged"
        );
        let report = parsed(&raw, generation);
        assert_eq!(report.version, 2);
        assert_eq!(report.chip_id, [0; 64]);
        for tcb in [
            report.current_tcb,
            report.reported_tcb,
            report.committed_tcb,
            report.launch_tcb,
        ] {
            assert_eq!(tcb.bootloader, 2);
            assert_eq!(tcb.tee, 3);
            assert_eq!(tcb.snp, 4);
            assert_eq!(tcb.microcode, 5);
            assert_eq!(tcb.fmc, if turin { Some(1) } else { None });
        }
        assert_eq!(report.to_bytes().unwrap().as_slice(), raw.as_slice());
        let vek = Certificate::from_der(VCEK).unwrap();
        assert!(
            (&vek, &report).verify().is_err(),
            "modified unsigned codec sample became a cryptographic positive"
        );
    }
    // V2 does not sign a CPUID generation; Milan/Genoa share one layout. The
    // calling wrapper must authenticate generation through its certificate path.
    let raw = masked_v2(false);
    assert_eq!(
        parsed(&raw, Generation::Genoa)
            .to_bytes()
            .unwrap()
            .as_slice(),
        raw.as_slice()
    );
}

#[test]
fn inconsistent_fmc_presence_cannot_select_an_ambiguous_encoder_layout() {
    let mut legacy = parsed(&masked_v2(false), Generation::Milan);
    legacy.current_tcb.fmc = Some(1);
    assert!(legacy.to_bytes().is_err());
    let mut turin = parsed(&masked_v2(true), Generation::Turin);
    turin.launch_tcb.fmc = None;
    assert!(turin.to_bytes().is_err());
}

#[test]
fn ordinary_reserved_bytes_reject_and_internal_tcb_normalization_never_preserves_raw() {
    let mut ordinary = masked_v2(false);
    ordinary[0x4c] = 1;
    assert!(AttestationReport::from_bytes_with_generation(&ordinary, Generation::Milan).is_err());
    for (turin, generation, reserved) in
        [(false, Generation::Milan, 2), (true, Generation::Turin, 4)]
    {
        for base in TCB_OFFSETS {
            let mut changed = masked_v2(turin);
            changed[base + reserved] = 1;
            if let Ok(report) = AttestationReport::from_bytes_with_generation(&changed, generation)
            {
                // The existing production raw==roundtrip guard MUST reject
                // this result before prescribed signature verification.
                assert_ne!(report.to_bytes().unwrap().as_slice(), changed.as_slice());
            }
        }
    }
    let raw = masked_v2(false);
    if let Ok(wrong_layout) = AttestationReport::from_bytes_with_generation(&raw, Generation::Turin)
    {
        assert_ne!(
            wrong_layout.to_bytes().unwrap().as_slice(),
            raw.as_slice(),
            "concrete SNP-byte-in-reserved-position case was silently accepted"
        );
    }
}

#[test]
fn v3_signed_cpuid_cross_checks_the_explicit_hint() {
    let mut raw = masked_v2(false);
    raw[..4].copy_from_slice(&3_u32.to_le_bytes());
    raw[0x188] = 0x19;
    raw[0x189] = 0x01;
    raw[0x18a] = 1; // Milan family/model/stepping.
    assert_eq!(
        parsed(&raw, Generation::Milan)
            .to_bytes()
            .unwrap()
            .as_slice(),
        raw.as_slice()
    );
    assert!(AttestationReport::from_bytes_with_generation(&raw, Generation::Turin).is_err());
    assert!(AttestationReport::from_bytes_with_generation(&raw, Generation::Genoa).is_err());
}

#[test]
fn exact_signed_byte_mutations_never_pass_the_unchanged_prescribed_signature_path() {
    let vek = Certificate::from_der(VCEK).unwrap();
    for offset in [0x50, 0x38, 0x90, 0x1a0] {
        let mut changed = ORIGINAL.to_vec();
        changed[offset] ^= 1;
        let report = parsed(&changed, Generation::Milan);
        assert_eq!(report.to_bytes().unwrap().as_slice(), changed.as_slice());
        assert!(
            (&vek, &report).verify().is_err(),
            "changed signed offset{offset:#x} verified"
        );
    }
}
