//! Local native code-approval snapshot for the provider idle proof prototype.
//! One complete Root-governed list; no new state or per-report message.
//! The caller authenticates the native Root source/topic/latest event.
use crate::{
    Decode, DecodeError, Encode, Reader, MAX_BOOSTS_CODES, MIXED_BOOSTS_CODE, REWARD_EPOCH_BLOCKS,
};
use alloc::vec::Vec;

pub const EVENT_NAME: &str = "tee.mining_root.boosts_code_approval";
pub const EVENT_CLASS: u64 = 0xe41e_1038_3ea8_98ad;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Approval {
    pub code: [u8; 32],
    pub from_epoch: u64,
    pub from_time: u32,
}
impl Encode for Approval {
    fn encode(&self, out: &mut Vec<u8>) {
        self.code.encode(out);
        self.from_epoch.encode(out);
        self.from_time.encode(out);
    }
}
impl Decode for Approval {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let entry = Self {
            code: r.get()?,
            from_epoch: r.get()?,
            from_time: r.get()?,
        };
        if entry.code == [0; 32]
            || entry.code == MIXED_BOOSTS_CODE
            || !entry.from_epoch.is_multiple_of(REWARD_EPOCH_BLOCKS)
        {
            return Err(DecodeError::Invalid);
        }
        Ok(entry)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub approvals: Vec<Approval>,
}
impl Snapshot {
    /// Match the exact current selected code. The old Root idle path uses
    /// from_time (not the next-epoch paid-work cutoff) when clipping seconds.
    pub fn approval(&self, code: &[u8; 32]) -> Option<Approval> {
        self.approvals.iter().find(|x| &x.code == code).copied()
    }

    /// The current Root-governed paid-work code/epoch rule, shared with
    /// clients reading the authenticated latest snapshot. Both the exact
    /// selected version and its first accepted reward epoch must match.
    pub fn accepts_paid(&self, code: &[u8; 32], epoch: u64) -> bool {
        *code != [0; 32]
            && *code != MIXED_BOOSTS_CODE
            && epoch.is_multiple_of(REWARD_EPOCH_BLOCKS)
            && self
                .approval(code)
                .is_some_and(|entry| epoch >= entry.from_epoch)
    }
}
impl Encode for Snapshot {
    fn encode(&self, out: &mut Vec<u8>) {
        (self.approvals.len() as u8).encode(out);
        for entry in &self.approvals {
            entry.encode(out);
        }
    }
}
impl Decode for Snapshot {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let n = usize::from(r.get::<u8>()?);
        if n == 0 || n > MAX_BOOSTS_CODES {
            return Err(DecodeError::Invalid);
        }
        let mut approvals: Vec<Approval> = Vec::with_capacity(n);
        for _ in 0..n {
            let entry: Approval = r.get()?;
            if approvals.iter().any(|old| old.code == entry.code) {
                return Err(DecodeError::Invalid);
            }
            approvals.push(entry);
        }
        Ok(Self { approvals })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn entry(code: u8, epoch: u64, time: u32) -> Approval {
        Approval {
            code: [code; 32],
            from_epoch: epoch,
            from_time: time,
        }
    }
    #[test]
    fn exact_complete_snapshot_and_cutoff_wire() {
        let a = entry(1, 1000, 22);
        let b = entry(2, 2000, 44);
        for approvals in [alloc::vec![a], alloc::vec![a, b]] {
            let snapshot = Snapshot { approvals };
            let raw = snapshot.to_bytes();
            assert_eq!(raw.len(), 1 + 44 * snapshot.approvals.len());
            assert_eq!(Snapshot::from_bytes(&raw), Ok(snapshot.clone()));
            assert_eq!(snapshot.approval(&a.code), Some(a));
            assert_eq!(snapshot.approval(&[3; 32]), None);
            for len in 0..raw.len() {
                assert!(Snapshot::from_bytes(&raw[..len]).is_err());
            }
            let mut trailing = raw;
            trailing.push(0);
            assert_eq!(Snapshot::from_bytes(&trailing), Err(DecodeError::Trailing));
        }
        assert_eq!(
            EVENT_CLASS,
            u64::from_le_bytes(
                crate::blake3::hash(EVENT_NAME.as_bytes())[..8]
                    .try_into()
                    .unwrap()
            )
        );
    }
    #[test]
    fn paid_approval_tracks_future_versions_cutoff_and_current_snapshot() {
        let first = entry(1, 0, 0);
        let later = entry(2, 2000, 44);
        let old = Snapshot {
            approvals: alloc::vec![first],
        };
        let approved = Snapshot {
            approvals: alloc::vec![first, later],
        };
        assert!(old.accepts_paid(&first.code, 1000));
        assert!(!old.accepts_paid(&later.code, 2000));
        assert!(!approved.accepts_paid(&later.code, 1000));
        assert!(approved.accepts_paid(&later.code, 2000));
        assert!(approved.accepts_paid(&first.code, 2000));
        assert!(!approved.accepts_paid(&later.code, 2001));
        assert!(!approved.accepts_paid(&[0; 32], 2000));
        assert!(!approved.accepts_paid(&MIXED_BOOSTS_CODE, 2000));
        let current = Snapshot {
            approvals: alloc::vec![later],
        };
        assert!(!current.accepts_paid(&first.code, 2000));
        assert!(current.accepts_paid(&later.code, 2000));
    }

    #[test]
    fn unknown_duplicate_mixed_or_unaligned_approval_is_invalid() {
        let a = entry(1, 1000, 22);
        for approvals in [
            alloc::vec![],
            alloc::vec![a, a],
            alloc::vec![entry(0, 1000, 1)],
            alloc::vec![entry(255, 1000, 1)],
            alloc::vec![entry(1, 1001, 22)],
            alloc::vec![a, entry(2, 2000, 33), entry(3, 3000, 44)],
        ] {
            assert!(Snapshot::from_bytes(&Snapshot { approvals }.to_bytes()).is_err());
        }
    }
}
