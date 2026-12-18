#![forbid(unsafe_code)]

//! Thin SDK adapter for embedding in an authorized native AVM contract.
//!
//! The calling contract authenticates its caller, selects policy from governed
//! state, checks the challenge's chain association and unused status, and
//! consumes the challenge atomically with a successful state update. Decoding
//! an SDK message or obtaining a verifier result does not perform those checks.

use avm_contract_sdk::MessageInput;
use tee_miner_verifier::{
    Collateral, EvidenceEnvelope, PreparedCollateral, VerificationContext, VerificationPolicy,
    VerifiedTee, VerifyError,
};

/// Projects runtime block seconds and a challenge selected by the contract.
pub fn verification_context(
    input: &MessageInput<'_>,
    expected_nonce: [u8; 32],
) -> VerificationContext {
    VerificationContext {
        now_seconds: u64::from(input.context.block_time),
        expected_nonce,
    }
}

/// Maps a shared failure to market status 1200 plus its fixed core code.
pub fn contract_status(error: VerifyError) -> u32 {
    1_200 + u32::from(error as u16)
}

/// Verifies submitted evidence with policy and a challenge from contract state.
///
/// A failed contract call must use `MessageOutput::failure(contract_status(err))`
/// with no effects. On success, the caller owns the required state update and
/// may set a callback result only when the incoming message requests it.
pub fn verify_attestation(
    input: &MessageInput<'_>,
    evidence: &EvidenceEnvelope,
    collateral: &Collateral,
    policy: &VerificationPolicy,
    expected_nonce: [u8; 32],
) -> Result<VerifiedTee, VerifyError> {
    tee_miner_verifier::verify_attestation(
        evidence,
        collateral,
        policy,
        &verification_context(input, expected_nonce),
    )
}

/// Authenticate manufacturer collateral using runtime time. This does not
/// authenticate the carrier report or authorize registration.
pub fn prepare_collateral(
    input: &MessageInput<'_>,
    evidence: &EvidenceEnvelope,
    collateral: &Collateral,
    policy: &VerificationPolicy,
) -> Result<PreparedCollateral, VerifyError> {
    tee_miner_verifier::prepare_collateral(
        evidence,
        collateral,
        policy,
        u64::from(input.context.block_time),
    )
}

/// Renew using an active cache/hash selected by the calling contract's state.
/// The caller still owns current policy, chain/challenge checks and consumption.
pub fn verify_attestation_cached(
    input: &MessageInput<'_>,
    evidence: &EvidenceEnvelope,
    cache: &[u8],
    expected_cache_hash: [u8; 32],
    policy: &VerificationPolicy,
    expected_nonce: [u8; 32],
) -> Result<VerifiedTee, VerifyError> {
    tee_miner_verifier::verify_attestation_cached(
        evidence,
        cache,
        &expected_cache_hash,
        policy,
        &verification_context(input, expected_nonce),
    )
}
