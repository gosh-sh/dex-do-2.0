//! Test helper shared by the miner, the seller program and the deployment
//! module: the HTTP error rows of `specs/TEE_Market.md` section 3.2, and the
//! (status, name) pairs a crate's sources construct, so a code outside 3.2
//! fails its crate's test.
use std::{collections::BTreeSet, fs, path::Path};

/// The (status, name) rows of 3.2 whose "Returned by" names `component`.
pub fn canon(component: &str) -> BTreeSet<(u16, String)> {
    let text = include_str!("../specs/TEE_Market.md");
    let table = text
        .split("**HTTP codes of the miner, the seller program and the deployment module.**")
        .nth(1)
        .expect("the 3.2 HTTP table");
    let rows: BTreeSet<_> = table
        .lines()
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .skip(2)
        .filter_map(|line| {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            cells[3]
                .split(", ")
                .any(|name| name == component)
                .then(|| (cells[1].parse().unwrap(), cells[2].trim_matches('`').into()))
        })
        .collect();
    assert!(!rows.is_empty(), "no 3.2 rows for {component}");
    rows
}

/// The pairs `new(<status>, "<name>")` and `StatusCode::<NAME>, "<name>"` in
/// the `.rs` files under `paths`, outside `tests` directories.
pub fn constructed(paths: &[&Path]) -> BTreeSet<(u16, String)> {
    let mut pairs = BTreeSet::new();
    for path in paths {
        scan(path, &mut pairs);
    }
    assert!(!pairs.is_empty(), "no constructed codes");
    pairs
}

fn scan(path: &Path, pairs: &mut BTreeSet<(u16, String)>) {
    if path.is_dir() {
        if path.file_name().is_some_and(|name| name == "tests") {
            return;
        }
        for entry in fs::read_dir(path).unwrap() {
            scan(&entry.unwrap().path(), pairs);
        }
        return;
    }
    if path.extension().is_none_or(|extension| extension != "rs") {
        return;
    }
    let text = fs::read_to_string(path).unwrap();
    for (marker, numeric) in [("StatusCode::", false), ("new(", true)] {
        for (at, _) in text.match_indices(marker) {
            let rest = text[at + marker.len()..].trim_start();
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            let (status, rest) = rest.split_at(end);
            let Some(name) = rest
                .trim_start()
                .strip_prefix(',')
                .and_then(|rest| rest.trim_start().strip_prefix('"'))
                .and_then(|rest| rest.split_once('"'))
                .map(|(name, _)| name)
            else {
                continue;
            };
            let status = if numeric {
                match status.parse() {
                    Ok(status) => status,
                    Err(_) => continue,
                }
            } else {
                status_code(status)
            };
            pairs.insert((status, name.to_owned()));
        }
    }
}

fn status_code(name: &str) -> u16 {
    match name {
        "BAD_REQUEST" => 400,
        "UNAUTHORIZED" => 401,
        "PAYMENT_REQUIRED" => 402,
        "FORBIDDEN" => 403,
        "NOT_FOUND" => 404,
        "CONFLICT" => 409,
        "GONE" => 410,
        "PAYLOAD_TOO_LARGE" => 413,
        "UNPROCESSABLE_ENTITY" => 422,
        "TOO_MANY_REQUESTS" => 429,
        "INTERNAL_SERVER_ERROR" => 500,
        "BAD_GATEWAY" => 502,
        "SERVICE_UNAVAILABLE" => 503,
        "GATEWAY_TIMEOUT" => 504,
        other => panic!("unknown status StatusCode::{other}"),
    }
}
