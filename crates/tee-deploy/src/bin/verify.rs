use serde_json::json;
use std::{collections::BTreeMap, ffi::OsString, fs};
use tee_deploy::certificate::{verify, DeployCert, DeployCertPolicy};

fn run() -> Result<(), &'static str> {
    let mut args = std::env::args_os().skip(1);
    let mut inputs = BTreeMap::<String, OsString>::new();
    while let Some(flag) = args.next() {
        let flag = flag.into_string().map_err(|_| "invalid argument")?;
        if !["--certificate", "--policy", "--hardware"].contains(&flag.as_str()) {
            return Err("unknown argument");
        }
        let value = args.next().ok_or("missing argument value")?;
        if inputs.insert(flag, value).is_some() {
            return Err("duplicate argument");
        }
    }
    let certificate_path = inputs.get("--certificate").ok_or("missing certificate")?;
    let policy_path = inputs.get("--policy").ok_or("missing policy")?;
    let hardware = inputs
        .get("--hardware")
        .and_then(|s| s.to_str())
        .ok_or("missing hardware identity")?;
    if hardware.len() != 64
        || !hardware
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid hardware identity");
    }
    let mut expected = [0; 32];
    hex::decode_to_slice(hardware, &mut expected).map_err(|_| "invalid hardware identity")?;
    let certificate: DeployCert =
        serde_json::from_slice(&fs::read(certificate_path).map_err(|_| "cannot read certificate")?)
            .map_err(|_| "invalid certificate JSON")?;
    let policy: DeployCertPolicy =
        serde_json::from_slice(&fs::read(policy_path).map_err(|_| "cannot read policy")?)
            .map_err(|_| "invalid policy JSON")?;
    let verified =
        verify(&certificate, &policy, &expected).map_err(|_| "certificate verification failed")?;
    println!(
        "{}",
        json!({"module_pubkey":hex::encode(verified.module_pubkey),
        "module_release_id":hex::encode(verified.module_release_id),"provider":verified.provider,
        "machine_id_hash":hex::encode(verified.machine_id_hash),"hw_identity":hex::encode(verified.hw_identity),
        "deployed_at":verified.deployed_at})
    );
    Ok(())
}

fn main() {
    if let Err(message) = run() {
        eprintln!("{message}");
        std::process::exit(1);
    }
}
