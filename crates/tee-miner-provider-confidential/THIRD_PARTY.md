# Third-party sources for confidential inference transport

Source: Enclava Confidential Inference SDK, copyright 2026 Enclava, MIT.
The reviewed tree is [05d1fbf8d9f8a74701b79fb3e766ef72e581e3ca](https://github.com/aljazceru/confidential-inference-sdk/tree/05d1fbf8d9f8a74701b79fb3e766ef72e581e3ca).
The full notice is in [THIRD_PARTY_LICENSE](THIRD_PARTY_LICENSE).
All upstream paths below are relative to `crates/confidential-inference-providers/src/`.

| Local component | Upstream source | Adaptation |
|---|---|---|
| `capture.rs`, `tinfoil.rs` | `http.rs:442-516` (Tinfoil live evidence capture), `http.rs:849-908` (response byte/length checks) | Core-owned live TLS connection, same-connection public attestation GET, exact leaf and exact response bytes. No upstream transport client, pooling or retry state. |
| `chutes.rs` | `chutes_live.rs:126-252,285-380,781-836` (`resolve_chute_id`, `discover_instance`, `fetch_instance_evidence`, capture and nonstreaming invocation); `nvidia.rs:143-225,249-305` (detached NRAS request and response) | Three measured Origins, exact discovered model and fixed paths. Qualification retains the control connection used for challenge evidence and the candidate data for one invocation. The nonce stays in private state and the sensitive invocation header. |
| `chutes_codec.rs` | `chutes_live.rs:639-748` (`encrypt_request`, `decrypt_response`, `derive_key`, `gzip`, `gunzip_bounded`) | ML-KEM 0.3.4 from the upstream lockfile, existing ChaCha20-Poly1305/HKDF/SHA-256 and exact v1 labels. Core-compatible bounded nonstreaming decoder. The pinned provider's stream has no signed ordering or completeness, so there is no protected streaming path. |
| `ppq.rs` | `ppq.rs:64-142,159-197,221-249,280-344,353-395` (bundle capture, enclave probe, EHBP invocation and response nonce) | Exact predeclared gateway, bundle and enclave Origins. Check the enclave leaf key and retain the candidate HPKE key per qualification. The protected path refuses until the actual response nonce reaches the decoder. |
| `ehbp.rs` | `ehbp.rs:42-246,321-373` (HPKE wire framing, response key derivation, length-prefixed chunks, Go vectors) | Reuse existing HPKE 0.12.0 for X25519/HKDF-SHA-256/AES-256-GCM and the exact request/export labels. Verify the complete ordered response buffer without emitting unauthenticated chunks. The protocol's frame order alone does not prove a streaming terminal event. |

The Chutes wire dependency is isolated to the provider crate. Neither it nor
EHBP changes the workspace's TLS stack or blockchain cryptography.
