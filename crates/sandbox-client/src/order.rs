//! GOSH Sandbox §2: the validated order before any principal moves.

use crate::{Error, Result};
use sandbox_records::crypto::{blake3, ed_key_valid};
use sandbox_records::sbc3::{order_address, order_salt};
use sandbox_records::{
    NetworkRelease, OrderInit, Profile, Record, ReferralPolicy, Terms, TermsInference, A64,
};
use tee_seller::{market_model, sandbox::term_storage};

/// The optional features of Interfaces §2 Terms. Customer BYOP (GOSH Sandbox §4 "Customer BYOP")
/// excludes native inference; a covered referral (ReferralPolicy.covered, Extensions X7) requires
/// it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Features {
    pub inference: bool,
    pub byop: bool,
    pub covered_referral: bool,
}

/// What the customer selects (§2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub funding_wallet: sandbox_records::LeaseFundingWallet,
    pub customer_pubkey: [u8; 32],
    pub access_key: [u8; 32],
    pub profile: Profile,
    pub seconds: u64,
    pub price_per_second: u128,
    /// The full K1 wallet address of the one seller the customer selects; only its delivery
    /// is accepted.
    pub seller_wallet: A64,
    /// The customer's recovery key and immutable inference policy, exactly when
    /// `features.inference` (Interfaces §2 Terms, GOSH Sandbox §5).
    pub inference: Option<TermsInference>,
    /// The native init, storage, payment and refund fees the customer funds besides R (§2, §5;
    /// native G6/G11 values, supplied by the caller).
    pub native_fees: u128,
    pub features: Features,
    /// The customer-selected unique nonce of the order salt.
    pub nonce: [u8; 32],
}

/// The exact validated order the customer retains before funding (§2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prepared {
    pub package: [u8; 32],
    pub init: sandbox_records::OrderInitV2,
    pub payer: A64,
    /// The canonical OrderInit bytes: the K1 init data.
    pub init_bytes: Vec<u8>,
    /// BLAKE3 of the init bytes (K1 init-data hash).
    pub init_hash: [u8; 32],
    pub nonce: [u8; 32],
    /// ASCII `sandbox.order` || nonce.
    pub salt: [u8; 45],
    /// The independently derived full order address (K1, DAppID = AccountID).
    pub address: A64,
    pub terms_sha256: [u8; 32],
    pub rent: u128,
    /// The rent, the native fees, the storage rent up to the paid end and the first balance of an
    /// active account.
    pub principal: u128,
}

impl Prepared {
    pub fn reserve(&self) -> u128 {
        self.principal - self.rent
    }
}
/// Builds and validates the order under the authorized release; any unsupported feature or
/// invalid value is refused here, before funding.
pub fn prepare(release: &NetworkRelease, request: &Request) -> Result<Prepared> {
    let f = request.features;
    if (f.byop && f.inference) || (f.covered_referral && !f.inference) {
        return Err(Error::Invalid);
    }
    if f.inference != request.inference.is_some() {
        return Err(Error::Invalid);
    }
    if !ed_key_valid(&request.customer_pubkey) || !ed_key_valid(&request.access_key) {
        return Err(Error::Invalid);
    }
    // M K1: the policy names the models as the market does.
    let mut inference = request.inference.clone();
    if let Some(inference) = &mut inference {
        for model in &mut inference.inference_policy.models {
            let length = market_model(model).len();
            model.truncate(length);
        }
    }
    let terms = Terms {
        customer_pubkey: request.customer_pubkey,
        profile: request.profile,
        seconds: request.seconds,
        price_per_second: request.price_per_second,
        access_key: request.access_key,
        byop: f.byop,
        seller_wallet: request.seller_wallet,
        inference,
        referral_policy: ReferralPolicy {
            covered: f.covered_referral,
        },
    };
    let init = OrderInit {
        network: release.network,
        market_package_vector: release.market_package_vector,
        terms,
    };
    let payer = request
        .funding_wallet
        .address(&init)
        .map_err(|_| Error::Invalid)?;
    if payer
        == sandbox_records::sbc3::wallet(
            &release.network,
            &release.market_package_vector,
            &request.customer_pubkey,
        )
        .map_err(|_| Error::Invalid)?
    {
        return Err(Error::Invalid);
    }
    let init = sandbox_records::OrderInitV2 {
        funding_wallet: request.funding_wallet.clone(),
        order: init,
    };
    let init_bytes = init.to_canonical();
    // The decoder holds every canonical and arithmetic rule of Terms (positive seconds and rent).
    if sandbox_records::OrderInitV2::from_canonical(&init_bytes).as_ref() != Ok(&init) {
        return Err(Error::Invalid);
    }
    let rent = init.order.terms.rent().map_err(|_| Error::Invalid)?;
    let principal = rent
        .checked_add(request.native_fees)
        .and_then(|total| total.checked_add(tee_seller::ACCOUNT_START))
        .and_then(|total| total.checked_add(term_storage(request.seconds)?))
        .ok_or(Error::Invalid)?;
    let salt = order_salt(&request.nonce);
    // An order that the network cannot take would lose its principal at an address without a
    // contract.
    if !tee_seller::sandbox::deploy_fits(&salt, &init_bytes) {
        return Err(Error::Invalid);
    }
    let init_hash = blake3(&init_bytes);
    Ok(Prepared {
        payer,
        package: release.order_package,
        address: order_address(
            &release.order_package,
            &request.customer_pubkey,
            &request.nonce,
            &init_hash,
        ),
        terms_sha256: init.order.terms.sha256(),
        init,
        init_bytes,
        init_hash,
        nonce: request.nonce,
        salt,
        rent,
        principal,
    })
}
