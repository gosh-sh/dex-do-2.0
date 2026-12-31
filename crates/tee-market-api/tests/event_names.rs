//! Section 3.1: a program names no event that no contract publishes and no method that none accepts. The ABI of a
//! contract is no proof: it can declare an event that its code never publishes.

use std::collections::BTreeSet;
use std::fs::read_to_string;
use std::path::{Path, PathBuf};

/// Names of the same form that are no events: K1 contracts, salts and sections, a test double's rows.
const OTHER: [&str; 8] = [
    "deploy.orders",
    "deploy.results",
    "tee.policy.v1",
    "tee.sandbox",
    "tee.sandbox.v2",
    "tee.verifier.nitro",
    "tee.verifier.snp",
    "tee.verifier.tdx",
];

fn files(dir: &Path, name: &dyn Fn(&str) -> bool, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let file = path.file_name().unwrap().to_str().unwrap();
        if path.is_dir() && file != "target" && file != "tests" {
            files(&path, name, found);
        } else if path.is_file() && name(file) {
            found.push(path);
        }
    }
}

/// The Rust sources under `dir`, without the tests.
fn sources(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    files(
        dir,
        &|file| file.ends_with(".rs") && !file.contains("test"),
        &mut found,
    );
    found
        .iter()
        .map(|path| read_to_string(path).unwrap())
        .collect()
}

/// The string literals of `text` that have the form of an event name. A literal that a number follows is a row of a
/// table of event classes.
fn named(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let parts: Vec<_> = text.split('"').collect();
    for pair in parts.windows(2) {
        let (literal, next) = (pair[0], pair[1]);
        let event = ["tee.", "deploy.", "miner.order."]
            .iter()
            .any(|prefix| literal.len() > prefix.len() && literal.starts_with(prefix));
        let form = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || "._".contains(c);
        let row = next.starts_with(", 0x");
        if event && !row && !literal.ends_with('.') && literal.chars().all(form) {
            names.insert(literal.to_owned());
        }
    }
    names
}

/// The names in the code of the contracts: their literals, and the constants of the shared library that they use.
fn published(root: &Path) -> BTreeSet<String> {
    let mut code = Vec::new();
    for entry in std::fs::read_dir(root.join("contracts")).unwrap() {
        let path = entry.unwrap().path().join("src");
        if path.is_dir() {
            code.extend(sources(&path));
        }
    }
    let mut names: BTreeSet<_> = code.iter().flat_map(|text| named(text)).collect();
    let word = |c: char| !c.is_ascii_alphanumeric() && c != '_';
    let words: BTreeSet<_> = code.iter().flat_map(|text| text.split(word)).collect();
    for text in sources(&root.join("crates/tee-market-api/src")) {
        for constant in text.split("pub const ").skip(1) {
            let constant = constant.split(';').next().unwrap();
            if words.contains(constant.split(':').next().unwrap()) {
                names.extend(named(constant));
            }
        }
    }
    names
}

/// The names in the tables `[[abi.<kind>]]` of the contracts.
fn declared(contracts: &Path, kind: &str) -> BTreeSet<String> {
    let mut manifests = Vec::new();
    files(
        contracts,
        &|file| file == "avm-contract.toml",
        &mut manifests,
    );
    let mut names = BTreeSet::new();
    for manifest in manifests {
        let text = read_to_string(manifest).unwrap();
        for table in text.split(&format!("[[abi.{kind}]]")).skip(1) {
            let name = table.split("name = \"").nth(1).unwrap();
            names.insert(name.split('"').next().unwrap().to_owned());
        }
    }
    names
}

#[test]
fn every_name_in_the_programs_is_a_name_of_the_contracts() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let published = published(&root);
    let mut known = declared(&root.join("contracts"), "methods");
    known.extend(published.iter().cloned());
    known.extend(OTHER.map(String::from));
    let mut unknown = BTreeSet::new();
    for entry in std::fs::read_dir(root.join("crates")).unwrap() {
        let path = entry.unwrap().path().join("src");
        if !path.is_dir() || path.ends_with("tee-market-api/src") {
            continue;
        }
        for text in sources(&path) {
            let names = named(&text);
            unknown.extend(names.difference(&known).cloned());
            // A reader of the first form of an event reads its second form too.
            unknown.extend(names.iter().filter_map(|name| {
                let second = format!("{name}_v2");
                (published.contains(&second) && !names.contains(&second)).then_some(name.clone())
            }));
        }
    }
    assert!(
        unknown.is_empty(),
        "no contract publishes or accepts {unknown:?}, or it has a second form"
    );
}
