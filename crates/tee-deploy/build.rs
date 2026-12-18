use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rustc-check-cfg=cfg(tee_deploy_bundle)");
    println!("cargo:rerun-if-env-changed=TEE_DEPLOY_BUNDLE");
    if let Some(source) = env::var_os("TEE_DEPLOY_BUNDLE") {
        let source = PathBuf::from(source);
        println!("cargo:rerun-if-changed={}", source.display());
        let destination = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"))
            .join("bundle.json");
        fs::copy(source, destination).expect("cannot embed packaged deployment bundle");
        println!("cargo:rustc-cfg=tee_deploy_bundle");
    }
}
