//! Local feature-only suffix. The shared legacy StreamState is unchanged.
//! A legacy account never invents historical minute amounts or silently opts
//! in on rollover; it keeps its original packet until an explicit, approved
//! migration/drain policy exists.
use super::*;

#[cfg(feature = "provider-eligibility-prototype")]
use tee_market_api::provider_minutes::{
    MinuteBuckets, MinuteTotals, PaidMinutes, PaidPacket, MINUTE_BUCKET_BYTES,
};
#[cfg(feature = "provider-eligibility-prototype")]
const MAGIC: &[u8; 4] = b"MINS";

#[derive(Default)]
pub(super) struct MinuteState {
    #[cfg(feature = "provider-eligibility-prototype")]
    buckets: Option<MinuteBuckets>,
}
impl MinuteState {
    /// Only a new internal Stream knows its complete empty accounting history.
    pub(super) fn fresh() -> Self {
        Self {
            #[cfg(feature = "provider-eligibility-prototype")]
            buckets: Some(MinuteBuckets::default()),
        }
    }
    pub(super) fn decode(raw: &[u8]) -> Result<(StreamState, Self)> {
        #[cfg(not(feature = "provider-eligibility-prototype"))]
        {
            let state = StreamState::from_bytes(raw).map_err(|_| status::MALFORMED)?;
            Ok((state, Self::default()))
        }
        #[cfg(feature = "provider-eligibility-prototype")]
        {
            // The legacy zero extension mask is omitted, so it cannot be
            // decoded against appended bytes. Split only an exact fixed
            // tagged suffix, then fully decode the original legacy prefix.
            // A valid legacy payload may coincidentally contain MINS at this
            // offset; if the prefix does not decode, keep the exact old path.
            // A valid prefix followed by MINS cannot be a valid whole legacy
            // state: M (0x4d) is not a legal extension mask, or is trailing.
            if let Some(at) = raw.len().checked_sub(MAGIC.len() + MINUTE_BUCKET_BYTES) {
                if raw.get(at..at + MAGIC.len()) == Some(MAGIC.as_slice()) {
                    if let Ok(state) = StreamState::from_bytes(&raw[..at]) {
                        let buckets = MinuteBuckets::from_bytes(&raw[at + MAGIC.len()..])
                            .map_err(|_| status::MALFORMED)?;
                        buckets
                            .validate(&state.epoch)
                            .map_err(|_| status::MALFORMED)?;
                        return Ok((
                            state,
                            Self {
                                buckets: Some(buckets),
                            },
                        ));
                    }
                }
            }
            let state = StreamState::from_bytes(raw).map_err(|_| status::MALFORMED)?;
            Ok((state, Self::default()))
        }
    }
    pub(super) fn encode(&self, state: &StreamState) -> Vec<u8> {
        let mut raw = vec![ROLE_STREAM];
        state.encode(&mut raw);
        #[cfg(feature = "provider-eligibility-prototype")]
        if let Some(buckets) = &self.buckets {
            raw.extend_from_slice(MAGIC);
            buckets.encode(&mut raw);
        }
        raw
    }
    pub(super) fn fund_suffix_len(tail: &[u8]) -> usize {
        #[cfg(feature = "provider-eligibility-prototype")]
        if let Some(at) = tail.len().checked_sub(MAGIC.len() + MINUTE_BUCKET_BYTES) {
            if tail.get(at..at + MAGIC.len()) == Some(MAGIC.as_slice()) {
                return MAGIC.len() + MINUTE_BUCKET_BYTES;
            }
        }
        #[cfg(not(feature = "provider-eligibility-prototype"))]
        let _ = tail;
        0
    }
    pub(super) fn from_fund_suffix(raw: &[u8], epoch: &EpochTotals) -> Result<Self> {
        if raw.is_empty() {
            return Ok(Self::default());
        }
        #[cfg(feature = "provider-eligibility-prototype")]
        {
            if Self::fund_suffix_len(raw) != raw.len() {
                return Err(status::MALFORMED);
            }
            let buckets =
                MinuteBuckets::from_bytes(&raw[MAGIC.len()..]).map_err(|_| status::MALFORMED)?;
            buckets.validate(epoch).map_err(|_| status::MALFORMED)?;
            Ok(Self {
                buckets: Some(buckets),
            })
        }
        #[cfg(not(feature = "provider-eligibility-prototype"))]
        {
            let _ = epoch;
            Err(status::MALFORMED)
        }
    }
    pub(super) fn fund_suffix(&self) -> Vec<u8> {
        #[cfg(feature = "provider-eligibility-prototype")]
        if let Some(buckets) = &self.buckets {
            let mut out = MAGIC.to_vec();
            buckets.encode(&mut out);
            return out;
        }
        Vec::new()
    }
    pub(super) fn record(
        &mut self,
        now: u64,
        before: &EpochTotals,
        after: &EpochTotals,
    ) -> Result<()> {
        #[cfg(feature = "provider-eligibility-prototype")]
        if let Some(buckets) = &mut self.buckets {
            if before.epoch != after.epoch {
                return Err(status::MALFORMED);
            }
            let delta = MinuteTotals::from_epoch(after)
                .checked_sub(MinuteTotals::from_epoch(before))
                .ok_or(status::MALFORMED)?;
            if !delta.is_empty() {
                buckets
                    .record(after.epoch, now, delta)
                    .map_err(|_| status::MALFORMED)?;
            }
            buckets.validate(after).map_err(|_| status::MALFORMED)?;
        }
        #[cfg(not(feature = "provider-eligibility-prototype"))]
        let _ = (now, before, after);
        Ok(())
    }
    pub(super) fn reset(&mut self) {
        #[cfg(feature = "provider-eligibility-prototype")]
        if let Some(buckets) = &mut self.buckets {
            *buckets = MinuteBuckets::default();
        }
    }
    pub(super) fn paid_body(&self, report: PaidArgs, now: u64) -> Result<Vec<u8>> {
        #[cfg(feature = "provider-eligibility-prototype")]
        if let Some(buckets) = &self.buckets {
            // Native timestamps have whole-second resolution. The accepted
            // invoice in a terminal flush occurred AT now, so the half-open
            // report must include that second. Its exclusive endpoint can
            // be one second beyond the receiver's equal native timestamp;
            // that endpoint represents the current second, not future work.
            let epoch_end = (u64::from(report.totals.epoch) + 1) * tee_market_api::MINING_EPOCH_S;
            let through = now.saturating_add(1).min(epoch_end);
            let Ok(covered_through) = u32::try_from(through) else {
                // A clock-width overflow cannot abort commercial settlement.
                return Ok(report.to_body());
            };
            let packet = PaidMinutes::new(report, covered_through, *buckets)
                .map_err(|_| status::MALFORMED)?;
            return Ok(PaidPacket::Minutes(packet).to_body());
        }
        #[cfg(not(feature = "provider-eligibility-prototype"))]
        let _ = now;
        Ok(report.to_body())
    }
    #[cfg(all(test, feature = "provider-eligibility-prototype"))]
    pub(super) fn buckets(&self) -> Option<&MinuteBuckets> {
        self.buckets.as_ref()
    }
}
