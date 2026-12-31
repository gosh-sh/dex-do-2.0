//! Technical section 8.1, "Test builds": the signing key of a given seed exists only under the test
//! feature, and no release has this feature. Cargo unites the features of all packages of one build,
//! so a test of the whole workspace gives the miner core the feature and says nothing about a
//! release. The first test therefore judges the core by the feature of its own build, and the second
//! one the features that cargo resolves for a release of this package alone.
//! `deploy/test_entropy_release.py` checks the features of the release commands.
// Under the feature a call reaches the method of the core, not the one of the trait below.
#![allow(dead_code, clippy::unit_arg)]

use async_trait::async_trait;
use std::{collections::BTreeSet, process::Command, sync::Arc};
use tee_miner::{core::Core, Attestor};

struct NoAttestor;

#[async_trait]
impl Attestor for NoAttestor {
    async fn attest(&self, _: [u8; 64]) -> Result<Vec<u8>, String> {
        Err("no attestation in this test".to_owned())
    }
}

/// A method of `Core` itself goes before the one of this trait, so a call reaches the trait only
/// while `Core` has no method of this name.
struct Missing;
trait NoGivenKey {
    fn set_test_signing_key(&mut self, _: &[u8; 32]) -> Missing {
        Missing
    }
}
impl NoGivenKey for Core {}

trait Reached {
    const CORE: bool;
}
impl Reached for Missing {
    const CORE: bool = false;
}
impl Reached for () {
    const CORE: bool = true;
}
fn reached_core<T: Reached>(_: T) -> bool {
    T::CORE
}

/// The test features that cargo resolves for a build of this package alone, without its tests.
fn test_features(options: &[&str]) -> BTreeSet<String> {
    let tree = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
        .args("tree --locked --offline --edges normal,build --prefix none".split(' '))
        .args(["--format", "{p}|{f}", "--package", env!("CARGO_PKG_NAME")])
        .args(options)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&tree.stderr);
    assert!(tree.status.success(), "{error}");
    let mut found = BTreeSet::new();
    for line in String::from_utf8(tree.stdout).unwrap().lines() {
        let (package, features) = line.split_once('|').unwrap_or((line, ""));
        let package = package.split(' ').next().unwrap();
        // A repeated package ends with a mark after its features.
        for feature in features.trim_end_matches(" (*)").split(',') {
            if feature.starts_with("test-") || feature.starts_with("qualification-") {
                found.insert(format!("{package}/{feature}"));
            }
        }
    }
    found
}

#[test]
fn a_release_draws_every_signing_key_and_takes_none() {
    let core = || Core::with_tls(Arc::new(NoAttestor)).unwrap();
    let mut first = core();
    let drawn = first.signing_pubkey();
    assert_ne!(core().signing_pubkey(), drawn);
    let taken = reached_core(first.set_test_signing_key(&[7; 32]));
    assert_eq!(taken, Core::TAKES_A_TEST_SIGNING_KEY);
    assert_eq!(first.signing_pubkey() != drawn, taken);
}

#[test]
fn a_release_of_this_package_has_no_test_feature() {
    assert_eq!(test_features(&[]), BTreeSet::new());
    // The same reading finds the feature of a test build.
    let test_build = test_features(&["--features", "test-certificates"]);
    let expected = "tee-miner/test-signing-key";
    assert!(test_build.contains(expected), "{test_build:?}");
}
