#[cfg(target_arch = "wasm32")]
pub fn hash(input: &[u8]) -> [u8; 32] {
    avm_contract_sdk::crypto::blake3(input)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn hash(input: &[u8]) -> [u8; 32] {
    *::blake3::hash(input).as_bytes()
}
