// SPDX-License-Identifier: MIT
// Portions adapted from Enclava confidential-inference-sdk, copyright 2026.
// Pinned source and license are recorded in THIRD_PARTY.md.

//! Guard over the deployment configuration carried in a signed Tinfoil
//! release predicate.
//!
//! A router release pins a measurement, but the router reads its model map
//! from configuration: `INIT_CONFIG_URL` replaces that map at runtime and
//! `DEBUG` enables non-production overrides. A signed release that sets
//! either is a release whose admitted model enclaves the measurement does not
//! fix, so it must not be pinned.
//!
//! The guard reads the configuration the release signs. What ties a running
//! enclave to that configuration depends on the CVM image. Older images read
//! the configuration hash from the kernel command line, which the launch
//! measurement covers. Newer images read it from the SNP report's
//! `HOST_DATA` or the TDX quote's `MRCONFIGID`, which the host sets and the
//! launch measurement does not cover. the provider appraisal is
//! the per-attestation check for that field. The SDK trusts the signed
//! release for the measurement and does not recompute it from the command
//! line.
//!
//! The byte limit bounds the input, not the parsed document: YAML aliases
//! are expanded while parsing. Call this on configurations whose signature
//! has been verified, as the release verifier does.

use crate::{sha256, Reject, Result};
use serde_yaml::Value;

/// Environment variables that let a deployed router replace or bypass the
/// model map built into the measured image.
const ROUTER_OVERRIDE_VARIABLES: [&str; 2] = ["DEBUG", "INIT_CONFIG_URL"];
const CONFIG_HASH_ARGUMENT: &str = "tinfoil-config-hash=";
/// Keys of Tinfoil's container schema that set what a container runs or
/// grant it control of the CVM. `command` and `entrypoint` can set a router
/// override without an `env` entry (`entrypoint: ["env", "DEBUG=true", ...]`),
/// and `cvm_admin` hands the container administration of the whole CVM.
const CONTAINER_CONTROL_KEYS: [&str; 3] = ["command", "cvm_admin", "entrypoint"];
/// The size limit Tinfoil's own tooling places on a deployment config.
const MAX_CONFIG_BYTES: usize = 1024 * 1024;

/// Check the signed predicate's deployment configuration.
///
/// The configuration must be the one the predicate's kernel command line
/// names by SHA-256, must be a YAML mapping with a `containers` section, must
/// set neither router override in any `env` or `secrets` block, must not set
/// `command`, `entrypoint` or `cvm_admin`, and may carry only a plain
/// local HTTP probe as a `healthcheck`. Anything the guard cannot parse is
/// refused: "nothing found" is not "proven absent".
///
/// [`verify_tinfoil_upstream_image`] additionally ties the container that
/// receives the enclave's traffic to the released repository.
pub(crate) fn verify_tinfoil_deployment_config(config: &[u8], cmdline: &str) -> Result<()> {
    if config.len() > MAX_CONFIG_BYTES {
        return Err(blocked(format!(
            "deployment config exceeds {MAX_CONFIG_BYTES} bytes"
        )));
    }
    let digest = config_digest(config);
    let mut hashes = cmdline
        .split_ascii_whitespace()
        .filter_map(|argument| argument.strip_prefix(CONFIG_HASH_ARGUMENT));
    match (hashes.next(), hashes.next()) {
        (Some(expected), None) if expected.eq_ignore_ascii_case(&digest) => {}
        (Some(_), None) => {
            return Err(blocked(
                "deployment config does not match the command line's tinfoil-config-hash",
            ))
        }
        (None, _) => {
            return Err(blocked(
                "signed command line carries no tinfoil-config-hash",
            ))
        }
        (Some(_), Some(_)) => {
            return Err(blocked(
                "signed command line carries more than one tinfoil-config-hash",
            ))
        }
    }
    let text =
        std::str::from_utf8(config).map_err(|_| blocked("deployment config is not valid UTF-8"))?;
    let document: Value = serde_yaml::from_str(text)
        .map_err(|error| blocked(format!("deployment config is not parseable YAML: {error}")))?;
    refuse_merge_keys(&document)?;
    let mut controls = Vec::new();
    collect_container_controls(&document, &mut controls);
    controls.sort_unstable();
    controls.dedup();
    if !controls.is_empty() {
        return Err(blocked(format!(
            "deployment config sets {}",
            controls.join(", ")
        )));
    }
    verify_healthchecks(&document)?;
    let mut blocks = Vec::new();
    collect_variable_blocks(&document, &mut blocks);
    let mut names = Vec::new();
    for block in blocks {
        variable_names(block, &mut names)?;
    }
    let mut overrides: Vec<&str> = ROUTER_OVERRIDE_VARIABLES
        .into_iter()
        .filter(|variable| names.iter().any(|name| name == variable))
        .collect();
    overrides.sort_unstable();
    if !overrides.is_empty() {
        return Err(blocked(format!(
            "deployment config sets {}",
            overrides.join(", ")
        )));
    }
    match field(&document, "containers")? {
        Some(_) => Ok(()),
        None => Err(blocked("deployment config has no containers section")),
    }
}

/// Collect every [`CONTAINER_CONTROL_KEYS`] key the document sets, wherever
/// it appears outside an `env` or `secrets` block (whose keys are variable
/// names). A null value, and `cvm_admin: false`, set nothing.
fn collect_container_controls(value: &Value, found: &mut Vec<&'static str>) {
    match value {
        Value::Mapping(mapping) => {
            for (key, item) in mapping {
                if matches!(key.as_str(), Some("env" | "secrets")) {
                    continue;
                }
                let control = CONTAINER_CONTROL_KEYS
                    .into_iter()
                    .find(|control| key.as_str() == Some(control));
                if let Some(control) = control {
                    let unset = match untagged(item) {
                        Value::Null => true,
                        Value::Bool(false) => control == "cvm_admin",
                        _ => false,
                    };
                    if !unset {
                        found.push(control);
                    }
                }
                collect_container_controls(item, found);
            }
        }
        Value::Sequence(items) => {
            for item in items {
                collect_container_controls(item, found);
            }
        }
        Value::Tagged(tagged) => collect_container_controls(&tagged.value, found),
        _ => {}
    }
}

/// Refuse a document that uses a YAML merge key anywhere.
///
/// Tinfoil's decoder applies inline merges, so a `<<` key can supply any
/// field (a healthcheck's `test`, the shim's `upstream-container`, a
/// container's `entrypoint`) without that field appearing where a lookup
/// expects it. The signed router config uses none.
fn refuse_merge_keys(value: &Value) -> Result<()> {
    match value {
        Value::Mapping(mapping) => mapping.iter().try_for_each(|(key, item)| {
            if key.as_str() == Some("<<") {
                return Err(blocked("deployment config uses a YAML merge key (<<)"));
            }
            refuse_merge_keys(item)
        }),
        Value::Sequence(items) => items.iter().try_for_each(refuse_merge_keys),
        Value::Tagged(tagged) => refuse_merge_keys(&tagged.value),
        _ => Ok(()),
    }
}

/// Look a field up the way Tinfoil's decoder does: by the key's scalar text,
/// whatever tag the key carries. `Mapping::get` matches plain string keys
/// only, so `!x test:` would be invisible to it while still being `test` to
/// the decoder. Two keys with the same text are refused as ambiguous.
fn field<'a>(value: &'a Value, name: &str) -> Result<Option<&'a Value>> {
    let Value::Mapping(mapping) = untagged(value) else {
        return Ok(None);
    };
    let mut matching = mapping
        .iter()
        .filter(|(key, _)| key.as_str() == Some(name))
        .map(|(_, item)| item);
    match (matching.next(), matching.next()) {
        (found, None) => Ok(found),
        _ => Err(blocked(format!(
            "deployment config declares {name} more than once"
        ))),
    }
}

/// Programs a healthcheck may run, and the only arguments they may take
/// besides a loopback HTTP URL.
const HEALTHCHECK_PROGRAMS: [&str; 2] = ["curl", "wget"];
const HEALTHCHECK_FLAGS: [&str; 8] = [
    "-q", "--quiet", "--spider", "-f", "--fail", "-s", "--silent", "-sf",
];
const HEALTHCHECK_URL_PREFIXES: [&str; 2] = ["http://localhost:", "http://127.0.0.1:"];

/// Refuse a `healthcheck` that could run anything but a local HTTP probe.
///
/// The container runtime executes `healthcheck.test` inside the container on
/// a timer. A shell form (`CMD-SHELL`, or a bare string) or an arbitrary
/// program there can rewrite the router or its environment as well as
/// `command` could, so only `["CMD", "wget"|"curl", flags..., loopback URL]`
/// and `["NONE"]` are accepted.
fn verify_healthchecks(value: &Value) -> Result<()> {
    match value {
        Value::Mapping(mapping) => {
            for (key, item) in mapping {
                if matches!(key.as_str(), Some("env" | "secrets")) {
                    continue;
                }
                if key.as_str() == Some("healthcheck") {
                    verify_healthcheck(item)?;
                }
                verify_healthchecks(item)?;
            }
            Ok(())
        }
        Value::Sequence(items) => items.iter().try_for_each(verify_healthchecks),
        Value::Tagged(tagged) => verify_healthchecks(&tagged.value),
        _ => Ok(()),
    }
}

fn verify_healthcheck(healthcheck: &Value) -> Result<()> {
    let refused =
        || blocked("deployment config healthcheck runs something other than a local HTTP probe");
    let test = match untagged(healthcheck) {
        Value::Null => return Ok(()),
        Value::Mapping(_) => match field(healthcheck, "test")?.map(untagged) {
            None | Some(Value::Null) => return Ok(()),
            Some(Value::Sequence(test)) => test,
            Some(_) => return Err(refused()),
        },
        _ => return Err(refused()),
    };
    let words = test
        .iter()
        .map(|word| match untagged(word) {
            Value::String(word) => Ok(word.as_str()),
            _ => Err(refused()),
        })
        .collect::<Result<Vec<_>>>()?;
    match words.as_slice() {
        ["NONE"] => Ok(()),
        ["CMD", program, arguments @ ..] if HEALTHCHECK_PROGRAMS.contains(program) => {
            let urls = arguments
                .iter()
                .filter(|argument| !HEALTHCHECK_FLAGS.contains(argument))
                .collect::<Vec<_>>();
            // `http://localhost:<port>` followed by a path or nothing. A bare
            // prefix match would accept `http://localhost:@other.example/`,
            // where `localhost:` is user info.
            let local = |url: &&&str| {
                HEALTHCHECK_URL_PREFIXES.iter().any(|prefix| {
                    url.strip_prefix(prefix).is_some_and(|rest| {
                        let (port, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
                        !port.is_empty()
                            && port.len() <= 5
                            && port.bytes().all(|byte| byte.is_ascii_digit())
                            && path
                                .bytes()
                                .all(|byte| byte.is_ascii_graphic() && byte != b'@')
                    })
                })
            };
            if urls.len() == 1 && urls.iter().all(local) {
                Ok(())
            } else {
                Err(refused())
            }
        }
        _ => Err(refused()),
    }
}

/// Require the container that receives the enclave's traffic to run an image
/// of `repository` (`owner/name` on ghcr.io), pinned by SHA-256 digest.
///
/// Tinfoil's shim forwards to `shim.upstream-container`, or to the first
/// container when that is unset. Without this check a signed configuration
/// could place another image there, and the pinned measurement would bind a
/// deployment in which the released router is not the one answering.
pub(crate) fn verify_tinfoil_upstream_image(config: &[u8], repository: &str) -> Result<()> {
    if config.len() > MAX_CONFIG_BYTES {
        return Err(blocked(format!(
            "deployment config exceeds {MAX_CONFIG_BYTES} bytes"
        )));
    }
    let text =
        std::str::from_utf8(config).map_err(|_| blocked("deployment config is not valid UTF-8"))?;
    let document: Value = serde_yaml::from_str(text)
        .map_err(|error| blocked(format!("deployment config is not parseable YAML: {error}")))?;
    refuse_merge_keys(&document)?;
    let containers = field(&document, "containers")?
        .map(untagged)
        .and_then(Value::as_sequence)
        .filter(|containers| !containers.is_empty())
        .ok_or_else(|| blocked("deployment config has no container list"))?;
    let name = |container: &Value| -> Result<Option<String>> {
        Ok(field(container, "name")?
            .and_then(Value::as_str)
            .map(str::to_owned))
    };
    let wanted = match field(&document, "shim")? {
        Some(shim) => field(shim, "upstream-container")?.map(untagged),
        None => None,
    };
    let upstream = match wanted {
        None | Some(Value::Null) => &containers[0],
        Some(wanted) => {
            let wanted = wanted
                .as_str()
                .filter(|wanted| !wanted.is_empty())
                .ok_or_else(|| {
                    blocked("deployment config shim upstream-container is not a name")
                })?;
            let mut matching = Vec::new();
            for container in containers {
                if name(container)?.as_deref() == Some(wanted) {
                    matching.push(container);
                }
            }
            match matching.as_slice() {
                [container] => *container,
                _ => {
                    return Err(blocked(
                        "deployment config shim upstream-container names no single container",
                    ))
                }
            }
        }
    };
    let image = field(upstream, "image")?
        .and_then(Value::as_str)
        .ok_or_else(|| blocked("deployment config upstream container has no image"))?;
    let (reference, digest) = image
        .rsplit_once("@sha256:")
        .ok_or_else(|| blocked("deployment config upstream image is not pinned by digest"))?;
    let digest_ok = digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    // An optional tag may sit between the repository and the digest.
    let path = reference.strip_prefix("ghcr.io/").unwrap_or_default();
    let repository_path = match path.rsplit_once(':') {
        Some((before, tag)) if !tag.contains('/') => before,
        _ => path,
    };
    if !digest_ok || repository.is_empty() || !repository_path.eq_ignore_ascii_case(repository) {
        return Err(blocked(format!(
            "deployment config upstream container does not run a digest-pinned image of ghcr.io/{repository}"
        )));
    }
    Ok(())
}

fn untagged(value: &Value) -> &Value {
    match value {
        Value::Tagged(tagged) => untagged(&tagged.value),
        other => other,
    }
}

/// Collect the value of every `env` and `secrets` key in the document. A
/// tagged node still carries its inner value, so a tag cannot hide a block.
fn collect_variable_blocks<'a>(value: &'a Value, found: &mut Vec<&'a Value>) {
    match value {
        Value::Mapping(mapping) => {
            for (key, item) in mapping {
                if matches!(key.as_str(), Some("env" | "secrets")) {
                    found.push(item);
                }
                collect_variable_blocks(item, found);
            }
        }
        Value::Sequence(items) => {
            for item in items {
                collect_variable_blocks(item, found);
            }
        }
        Value::Tagged(tagged) => collect_variable_blocks(&tagged.value, found),
        _ => {}
    }
}

/// Variable names declared by one `env` or `secrets` block.
///
/// Accepted shapes are a sequence of one-key maps (`- KEY: value`), of
/// `name`/`value` pairs, or of `KEY=value` / `KEY` strings, and a plain
/// mapping. Every other shape is refused. (Merge keys never reach this
/// point: a document that uses one is refused before its blocks are read.)
fn variable_names(block: &Value, names: &mut Vec<String>) -> Result<()> {
    match block {
        Value::Null => Ok(()),
        Value::Tagged(tagged) => variable_names(&tagged.value, names),
        Value::Mapping(entries) => {
            for key in entries.keys() {
                names.push(variable_key(key)?);
            }
            Ok(())
        }
        Value::Sequence(items) => {
            for item in items {
                match item {
                    Value::String(text) => {
                        let name = text.split('=').next().unwrap_or_default().trim();
                        if name.is_empty() {
                            return Err(blocked("deployment config env entry has no name"));
                        }
                        names.push(name.to_owned());
                    }
                    Value::Mapping(entry) => names.push(sequence_entry_name(entry)?),
                    _ => {
                        return Err(blocked(
                            "deployment config env entry is not a scalar or KEY: value map",
                        ))
                    }
                }
            }
            Ok(())
        }
        _ => Err(blocked("deployment config env is not a list or map")),
    }
}

fn sequence_entry_name(entry: &serde_yaml::Mapping) -> Result<String> {
    let name = entry.get("name");
    if entry.len() == 2 && entry.contains_key("value") {
        return match name.and_then(Value::as_str) {
            Some(name) if !name.is_empty() => Ok(name.to_owned()),
            _ => Err(blocked(
                "deployment config env name/value entry has no string name",
            )),
        };
    }
    if entry.len() != 1 || name.is_some() {
        return Err(blocked(
            "deployment config env entry is neither KEY: value nor a name/value pair",
        ));
    }
    variable_key(entry.keys().next().expect("entry has one key"))
}

fn variable_key(key: &Value) -> Result<String> {
    match key.as_str() {
        Some(name) if !name.is_empty() => Ok(name.to_owned()),
        _ => Err(blocked(
            "deployment config env key is not a non-empty string",
        )),
    }
}

pub(crate) fn config_digest(config: &[u8]) -> String {
    hex::encode(sha256(config))
}

fn blocked(reason: impl Into<String>) -> Reject {
    Reject::Release(format!("signed Tinfoil release refused: {}", reason.into()))
}
