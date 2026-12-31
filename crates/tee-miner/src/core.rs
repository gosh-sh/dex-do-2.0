//! Shared process identity, owner binding, secret transactions and attestation.

use crate::{
    crypto::{decode_hex, owner_binding_digest, secret_digest, Keys, MAX_INTEGER},
    key_origin, now,
    owner_binding::OwnerBindingProof,
    tls::TlsIdentity,
    Attestor, Identity,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    future::Future,
    sync::{Arc, RwLock},
};
use tee_miner_provider_api::{PluginError, Session};
use tokio::sync::{watch, Mutex, OwnedMutexGuard};
use zeroize::Zeroizing;

pub use crate::owner_binding::{OwnerBindingRequest, OwnerContract};
pub use crate::{ApiError, SecretInput};

/// One process identity, independent of inference profiles and tool sockets.
pub struct Core {
    keys: Keys,
    started_at: u64,
    identity: RwLock<Identity>,
    secret_transaction: Arc<Mutex<()>>,
    activations: Activations,
    attestation_lock: Mutex<()>,
    attestor: Arc<dyn Attestor>,
    tls: Arc<TlsIdentity>,
}

pub struct CredentialTarget<'a> {
    pub id: &'a str,
    pub session: &'a RwLock<Option<Arc<Session>>>,
}

impl Core {
    /// Whether this build has the feature of `set_test_signing_key`. No release has it.
    pub const TAKES_A_TEST_SIGNING_KEY: bool = cfg!(feature = "test-signing-key");

    /// A core whose manifest v2 attests a TLS key generated here, before any
    /// API opens; `serve_tls` serves with that key (technical section 22.5).
    pub fn with_tls(attestor: Arc<dyn Attestor>) -> Result<Self, String> {
        let tls = TlsIdentity::new()?;
        let keys = Keys::new();
        let mut bootstrap_nonce = [0; 32];
        OsRng.fill_bytes(&mut bootstrap_nonce);
        Ok(Self {
            keys,
            started_at: now(),
            identity: RwLock::new(Identity {
                operator: None,
                bootstrap_nonce,
                owner_binding: None,
                last_seq: 0,
                credentials: BTreeMap::new(),
                tool_keys: BTreeMap::new(),
                tool_data: BTreeMap::new(),
                tool_state: BTreeMap::new(),
            }),
            secret_transaction: Arc::default(),
            activations: Activations::default(),
            attestation_lock: Mutex::new(()),
            attestor,
            tls,
        })
    }

    /// The signing key of `seed`, for the local stand, which signs a module wallet's calls with it.
    #[cfg(feature = "test-signing-key")]
    pub fn set_test_signing_key(&mut self, seed: &[u8; 32]) {
        let kem = self.keys.secrets().1.try_into().expect("a KEM secret");
        self.keys = Keys::from_bytes(seed, kem).expect("a KEM key");
    }

    fn tls_hash(&self) -> [u8; 32] {
        self.tls.spki_sha256()
    }

    pub fn signing_pubkey(&self) -> [u8; 32] {
        self.keys.sign_public
    }

    /// GOSH Sandbox Interfaces §4: the `sign` key, with which the module opens its connections to a
    /// daughter.
    pub fn sign_key(&self) -> SigningKey {
        self.keys.sign_key()
    }

    pub fn identity_status(&self) -> Value {
        let identity = self.identity.read().unwrap_or_else(|e| e.into_inner());
        identity_status(&self.keys, self.started_at, &identity, self.tls_hash())
    }

    pub fn bind_owner(&self, input: OwnerBindingRequest) -> Result<Value, ApiError> {
        let (binding, key) = owner_binding(&self.keys, &self.identity, input, |digest| {
            Ok(self.keys.sign_digest(digest))
        })?;
        install_owner(
            &mut self.identity.write().unwrap_or_else(|e| e.into_inner()),
            binding,
            key,
        )?;
        Ok(bound_owner(&self.keys, &self.identity, self.tls_hash()))
    }

    pub fn require_operator(&self) -> Result<VerifyingKey, ApiError> {
        operator(&self.identity)
    }

    /// The account id of the bound owner contract; none before the binding.
    pub fn owner_account(&self) -> Option<[u8; 32]> {
        let identity = self.identity.read().unwrap_or_else(|e| e.into_inner());
        let binding = identity.owner_binding.as_ref()?;
        Some(binding.context().identity.owner_contract.account_id)
    }

    pub async fn attest(&self, nonce: [u8; 32]) -> Result<Value, ApiError> {
        attest(
            &self.keys,
            &self.identity,
            &self.attestation_lock,
            self.attestor.as_ref(),
            nonce,
            self.tls_hash(),
        )
        .await
    }

    /// Serves `router` over TLS 1.3 with a self-signed certificate for the
    /// attested TLS key until the future is dropped; a failed `accept` is
    /// retried rather than stopping the server. The listener is TCP, or vsock
    /// inside an AWS Nitro Enclave (technical section 22).
    pub async fn serve_tls<L: axum::serve::Listener>(
        &self,
        listener: L,
        router: axum::Router,
    ) -> Result<(), String> {
        let identity = &self.tls;
        let certificate = rustls::sign::SingleCertAndKey::from(identity.self_signed()?);
        let (_serving, stop) = tokio::sync::watch::channel(false);
        crate::tls::serve(listener, router, Arc::new(certificate), stop).await
    }

    /// `installed` gets the installed session with what `activate` returned beside it.
    pub async fn accept_provider_credential<F, Fut, T>(
        &self,
        input: SecretInput,
        target: Option<CredentialTarget<'_>>,
        activate: F,
        installed: impl FnOnce(&Arc<Session>, T) + Send,
    ) -> Result<Value, ApiError>
    where
        F: FnOnce(Zeroizing<Vec<u8>>) -> Fut + Send,
        Fut: Future<Output = Result<(Session, T), PluginError>> + Send,
        T: Send,
    {
        let operator = operator(&self.identity)?;
        check_secret_fields(&input)?;
        let transaction = self.secret_transaction.clone().lock_owned().await;
        if input.kind == "handoff" {
            return Err(refuse_handoff(
                &self.keys,
                &self.identity,
                &operator,
                &input,
            ));
        }
        if input.kind != "provider_credential" {
            return Err(ApiError::malformed());
        }
        let target = target
            .filter(|target| target.id == input.target)
            .ok_or_else(ApiError::not_found)?;
        let plaintext = open_secret(&self.keys, &self.identity, &operator, &input)?;
        let ((session, beside), _transaction) = self
            .activations
            .activate(
                &self.secret_transaction,
                transaction,
                target.id,
                input.seq,
                activate(plaintext),
            )
            .await?;
        let (response, session) = install_session(target.session, input.seq, session, || async {
            let mut identity = self.identity.write().unwrap_or_else(|e| e.into_inner());
            identity.last_seq = identity.last_seq.max(input.seq);
            Ok(())
        })
        .await?;
        self.activations.supersede(target.id, input.seq);
        installed(&session, beside);
        Ok(response)
    }

    /// Trusted in-process issuance; this capability is never an HTTP operation.
    pub fn sign_digest(&self, digest: &[u8; 32]) -> String {
        self.keys.sign_digest(digest)
    }
}

pub(super) fn manifest(keys: &Keys, identity: &Identity, tls: [u8; 32]) -> Value {
    json!({"kem":hex::encode(keys.kem_public),"operator":identity.operator.as_ref().map(|key| hex::encode(key.to_bytes())),
            "sign":hex::encode(keys.sign_public),"tls_spki_sha256":hex::encode(tls),"tools":identity.tool_keys,"v":2})
}

pub(super) fn manifest_snapshot(
    keys: &Keys,
    identity: &RwLock<Identity>,
    tls: [u8; 32],
) -> (Value, Vec<u8>, [u8; 32]) {
    let identity = identity.read().unwrap_or_else(|e| e.into_inner());
    let manifest = manifest(keys, &identity, tls);
    let bytes = serde_json::to_vec(&manifest).expect("manifest consists of JSON values");
    let hash = Sha256::digest(&bytes).into();
    (manifest, bytes, hash)
}

pub(super) fn identity_status(
    keys: &Keys,
    started_at: u64,
    identity: &Identity,
    tls: [u8; 32],
) -> Value {
    let manifest = manifest(keys, identity, tls);
    let hash = Sha256::digest(serde_json::to_vec(&manifest).expect("manifest JSON"));
    json!({"v":1,"version":env!("CARGO_PKG_VERSION"),"started_at":started_at,"key_manifest":manifest,
        "key_manifest_hash":hex::encode(hash),"last_seq":identity.last_seq,
        "bootstrap_nonce":hex::encode(identity.bootstrap_nonce),"owner_binding":identity.owner_binding})
}

/// Checks an owner binding request; the binding is made by `install_owner`.
pub(super) fn owner_binding(
    keys: &Keys,
    identity: &RwLock<Identity>,
    input: OwnerBindingRequest,
    sign: impl FnOnce(&[u8]) -> Result<String, ApiError>,
) -> Result<(OwnerBindingProof, VerifyingKey), ApiError> {
    if input.v != 1
        || input.network == [0; 32]
        || input.owner_contract.dapp_id == [0; 32]
        || input.owner_contract.account_id == [0; 32]
        || input.miner_pubkey != keys.sign_public
    {
        return Err(ApiError::malformed());
    }
    let key = VerifyingKey::from_bytes(&input.owner_pubkey).map_err(|_| ApiError::malformed())?;
    let signature = decode_hex::<64>(&input.owner_sig).map_err(|_| ApiError::malformed())?;
    let digest = owner_binding_digest(
        &input.network,
        &input.owner_contract.dapp_id,
        &input.owner_contract.account_id,
        &input.owner_pubkey,
        &input.miner_pubkey,
        &input.nonce,
    );
    if input.nonce
        != identity
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .bootstrap_nonce
    {
        return Err(ApiError::malformed());
    }
    key.verify_strict(&digest, &Signature::from_bytes(&signature))
        .map_err(|_| ApiError::new(http::StatusCode::UNAUTHORIZED, "bad_signature"))?;
    let signed = sign(&digest)?;
    Ok((OwnerBindingProof::new(input, digest, signed), key))
}

/// Binds the owner of `binding`; the same binding again changes nothing.
pub(super) fn install_owner(
    identity: &mut Identity,
    binding: OwnerBindingProof,
    key: VerifyingKey,
) -> Result<(), ApiError> {
    if let Some(bound) = &identity.owner_binding {
        if bound.context().binding_hash != binding.context().binding_hash {
            return Err(ApiError::new(http::StatusCode::CONFLICT, "operator_set"));
        }
        return Ok(());
    }
    identity.owner_binding = Some(binding);
    identity.operator = Some(key);
    Ok(())
}

/// The answer of a binding that is made.
pub(super) fn bound_owner(keys: &Keys, identity: &RwLock<Identity>, tls: [u8; 32]) -> Value {
    let (_, _, hash) = manifest_snapshot(keys, identity, tls);
    let binding = identity
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .owner_binding
        .clone();
    json!({"key_manifest_hash":hex::encode(hash),"owner_binding":binding})
}

fn operator(identity: &RwLock<Identity>) -> Result<VerifyingKey, ApiError> {
    let identity = identity.read().unwrap_or_else(|e| e.into_inner());
    if identity.owner_binding.is_none() {
        return Err(ApiError::new(http::StatusCode::CONFLICT, "no_operator"));
    }
    identity
        .operator
        .ok_or_else(|| ApiError::new(http::StatusCode::CONFLICT, "no_operator"))
}

pub(super) fn check_secret_fields(input: &SecretInput) -> Result<(), ApiError> {
    if input.seq > MAX_INTEGER || input.target.len() > 255 {
        return Err(ApiError::malformed());
    }
    Ok(())
}

/// T §9.4, `handoff`, step 2: a handoff target is `<host>:<port>`.
pub(super) fn handoff_target(input: &SecretInput) -> Result<(), ApiError> {
    match tee_miner_provider_api::endpoint::host_port(&input.target) {
        Some((host, _)) if !host.is_empty() => Ok(()),
        _ => Err(ApiError::malformed()),
    }
}

/// T §9.4, `handoff`: steps 2-5 check the target, `seq`, the signature and the HPKE secret, and
/// step 6 answers `409 unsupported`, as the deployment module does. The state does not change
/// (step 7).
pub(super) fn refuse_handoff(
    keys: &Keys,
    identity: &RwLock<Identity>,
    operator: &VerifyingKey,
    input: &SecretInput,
) -> ApiError {
    if let Err(error) = handoff_target(input) {
        return error;
    }
    match open_secret(keys, identity, operator, input) {
        Ok(_) => ApiError::unsupported(),
        Err(error) => error,
    }
}

pub(super) fn open_secret(
    keys: &Keys,
    identity: &RwLock<Identity>,
    operator: &VerifyingKey,
    input: &SecretInput,
) -> Result<Zeroizing<Vec<u8>>, ApiError> {
    let enc = decode_hex::<32>(&input.enc).map_err(|_| ApiError::malformed())?;
    let sig = decode_hex::<64>(&input.sig).map_err(|_| ApiError::malformed())?;
    let ct = STANDARD
        .decode(&input.ct)
        .map_err(|_| ApiError::malformed())?;
    if STANDARD.encode(&ct) != input.ct {
        return Err(ApiError::malformed());
    }
    if input.seq <= identity.read().unwrap_or_else(|e| e.into_inner()).last_seq {
        return Err(stale());
    }
    operator
        .verify_strict(
            &secret_digest(
                &keys.sign_public,
                &input.kind,
                &input.target,
                input.seq,
                &enc,
                &ct,
            ),
            &Signature::from_bytes(&sig),
        )
        .map_err(|_| ApiError::new(http::StatusCode::UNAUTHORIZED, "bad_signature"))?;
    keys.open_secret(&enc, &ct)
        .map_err(|_| ApiError::bad_secret())
}

/// T section 9.4: the accepted credentials whose provider is being asked, each with its target and `seq`.
/// The provider may stay silent, so the secret transaction is not held meanwhile.
#[derive(Default)]
pub(super) struct Activations(watch::Sender<Vec<Arc<(String, u64)>>>);

struct Activation<'a>(&'a Activations, Arc<(String, u64)>);

impl Drop for Activation<'_> {
    fn drop(&mut self) {
        self.0
             .0
            .send_modify(|all| all.retain(|one| !Arc::ptr_eq(one, &self.1)));
    }
}

impl Activations {
    /// Gives `transaction` back while the provider is asked and returns the session with a new
    /// one; `409 stale_seq` once `supersede` ended this activation.
    pub(super) async fn activate<T>(
        &self,
        lock: &Arc<Mutex<()>>,
        transaction: OwnedMutexGuard<()>,
        target: &str,
        seq: u64,
        activate: impl Future<Output = Result<T, PluginError>>,
    ) -> Result<(T, OwnedMutexGuard<()>), ApiError> {
        let own = Arc::new((target.to_owned(), seq));
        self.0.send_modify(|all| all.push(own.clone()));
        let _activation = Activation(self, own.clone());
        drop(transaction);
        let superseded =
            |all: &Vec<Arc<(String, u64)>>| !all.iter().any(|one| Arc::ptr_eq(one, &own));
        let mut changed = self.0.subscribe();
        let session = tokio::select! {
            _ = changed.wait_for(superseded) => return Err(stale()),
            session = activate => session.map_err(ApiError::plugin)?,
        };
        let transaction = lock.clone().lock_owned().await;
        if superseded(&self.0.borrow()) {
            return Err(stale());
        }
        Ok((session, transaction))
    }

    /// The secret `seq` of `target` was accepted: the earlier activations of the target end, and
    /// so does every other one with the same `seq`, which is now taken.
    pub(super) fn supersede(&self, target: &str, seq: u64) {
        self.0
            .send_modify(|all| all.retain(|one| one.1 != seq && (one.0 != target || one.1 > seq)));
    }
}

fn stale() -> ApiError {
    ApiError::new(http::StatusCode::CONFLICT, "stale_seq")
}

// Both callers hold their secret transaction mutex through this commit.
pub(super) async fn install_session<C, Commit>(
    slot: &RwLock<Option<Arc<Session>>>,
    seq: u64,
    session: Session,
    commit: C,
) -> Result<(Value, Arc<Session>), ApiError>
where
    C: FnOnce() -> Commit + Send,
    Commit: Future<Output = Result<(), ApiError>> + Send,
{
    let session = Arc::new(session);
    let response =
        json!({"seq":seq,"key_origin":key_origin(&session.key_origin),"key_id":session.key_id});
    commit().await?;
    *slot.write().unwrap_or_else(|e| e.into_inner()) = Some(session.clone());
    Ok((response, session))
}

pub(super) async fn attest(
    keys: &Keys,
    identity: &RwLock<Identity>,
    lock: &Mutex<()>,
    attestor: &dyn Attestor,
    nonce: [u8; 32],
    tls: [u8; 32],
) -> Result<Value, ApiError> {
    let (_, bytes, hash) = manifest_snapshot(keys, identity, tls);
    attest_bytes(keys, lock, attestor, nonce, (&bytes, hash)).await
}

pub(super) async fn attest_bytes(
    keys: &Keys,
    lock: &Mutex<()>,
    attestor: &dyn Attestor,
    nonce: [u8; 32],
    (bytes, hash): (&[u8], [u8; 32]),
) -> Result<Value, ApiError> {
    // Section 9.3: a request waits for its turn at the source.
    let guard = lock.lock().await;
    let attestation = attestor
        .attest_manifest(nonce, hash, keys.kem_public)
        .await
        .map_err(|_| ApiError::attestation())?;
    drop(guard);
    Ok(
        json!({"v":1,"nonce":hex::encode(nonce),"key_manifest":STANDARD.encode(bytes),"attestation":hex::encode(attestation)}),
    )
}
