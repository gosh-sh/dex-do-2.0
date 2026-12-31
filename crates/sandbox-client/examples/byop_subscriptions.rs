//! Q06 on an already delivered BYOP test lease, using the normal verified customer connection.

use ed25519_dalek::SigningKey;
use sandbox_client::{
    connection::Tls,
    envd::{Outcome, Output},
    order::{self, Features, Request},
    sandbox::{Client, Network, Sandbox},
    subscription::{Auth, Provider},
};
use sandbox_records::{NetworkRelease, OrderInitV2, Record};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
};
use tee_seller::{
    daughter::Trust,
    network::{NetworkChain, Start},
};
use zeroize::Zeroizing;

const USAGE: &str = "byop_subscriptions TEST_LEASE.json \
    {install|login-codex|login-claude|claude-code|verify|cleanup}";
const MARKER: &[u8] = b"BYOP_QUALIFIED";
const PROMPT: &str = "Reply with exactly BYOP_QUALIFIED.";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Package {
    path: PathBuf,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    network_dir: PathBuf,
    network_release: PathBuf,
    order_init: PathBuf,
    order_nonce: String,
    test_lease_access_key: PathBuf,
    daughter_policy_critical_at: u64,
    daughter_manifests: Vec<PathBuf>,
    codex: Package,
    claude: Package,
}

async fn connect(config: &Config) -> Result<Sandbox, &'static str> {
    let release = NetworkRelease::from_canonical(&read(&config.network_release)?)
        .map_err(|_| "invalid network release")?;
    let init_bytes = read(&config.order_init)?;
    let init = OrderInitV2::from_canonical(&init_bytes).map_err(|_| "invalid order opening")?;
    let payer = init
        .funding_wallet
        .address(&init.order)
        .map_err(|_| "invalid payer")?;
    let terms = init.order.terms;
    if !terms.byop || terms.inference.is_some() {
        return Err("a committed BYOP-only test order is required");
    }
    let order = order::prepare(
        &release,
        &Request {
            funding_wallet: init.funding_wallet,
            customer_pubkey: terms.customer_pubkey,
            access_key: terms.access_key,
            profile: terms.profile,
            seconds: terms.seconds,
            price_per_second: terms.price_per_second,
            seller_wallet: terms.seller_wallet,
            inference: None,
            native_fees: 0,
            features: Features {
                byop: true,
                ..Features::default()
            },
            nonce: decode(&config.order_nonce)?,
        },
    )
    .map_err(|_| "invalid test lease terms")?;
    if order.init_bytes != init_bytes {
        return Err("order opening differs from the selected release and terms");
    }
    // This is the disposable test lease's access-signing seed, unrelated to either subscription.
    let seed = Zeroizing::new(read(&config.test_lease_access_key)?);
    let access = SigningKey::from_bytes(
        seed.as_slice()
            .try_into()
            .map_err(|_| "invalid lease access key")?,
    );
    if access.verifying_key().to_bytes() != terms.access_key {
        return Err("access key differs from the committed test lease");
    }
    let network = &config.network_dir;
    let start = Start::read(&read(&network.join("network.json"))?, network, network)
        .map_err(|_| "invalid network inputs")?;
    let artifacts = start.settings.book.clone();
    let trust = BTreeMap::from([(
        start.platform,
        Trust {
            critical_at: config.daughter_policy_critical_at,
            // K4, T §15: the approved platform verifier executable of the network inputs; without
            // it no current selection opens and the appraisal refuses.
            verifier_wasm: start.verifier_wasm.unwrap_or_default(),
        },
    )]);
    let client = Client {
        nitro_verifier_wasms: start.nitro_verifier_wasms,
        chain: Network::new(
            NetworkChain::new(start.settings, &[], &[])
                .map_err(|_| "cannot initialize the authenticated network reader")?,
            // Connecting to an existing order needs no customer wallet or contract writes.
            Default::default(),
            payer,
            Zeroizing::new(Vec::new()),
            artifacts,
        ),
        release,
        connector: Arc::new(Tls::new().map_err(|_| "cannot configure daughter TLS")?),
        trust,
        manifests: read_all(&config.daughter_manifests)?,
        proved: Default::default(),
    };
    let sandbox = client
        .connect(&order, &access)
        .await
        .map_err(|_| "verified BYOP connection failed")?;
    println!("Verified BYOP test lease {}", hex::encode(order.address));
    Ok(sandbox)
}

fn read(path: &Path) -> Result<Vec<u8>, &'static str> {
    fs::read(path).map_err(|_| "cannot read test input")
}

fn read_all(paths: &[PathBuf]) -> Result<Vec<Vec<u8>>, &'static str> {
    paths.iter().map(|path| read(path)).collect()
}

fn decode(value: &str) -> Result<[u8; 32], &'static str> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| "expected a 32-byte hex input")?;
    Ok(bytes)
}

fn finished(outcome: Outcome) -> bool {
    matches!(
        outcome,
        Outcome::Finished {
            exited: true,
            exit_code: 0,
            ..
        }
    )
}

async fn login(sandbox: &mut Sandbox, provider: Provider) -> Result<(), &'static str> {
    // The local owner sees the official one-time browser directions on their terminal.
    let mut stdout = |bytes: &[u8]| {
        let mut out = io::stdout().lock();
        let _ = out.write_all(bytes).and_then(|_| out.flush());
    };
    let mut stderr = |bytes: &[u8]| {
        let mut out = io::stderr().lock();
        let _ = out.write_all(bytes).and_then(|_| out.flush());
    };
    let outcome = sandbox
        .subscription_login(
            None,
            provider,
            &mut Output {
                stdout: &mut stdout,
                stderr: &mut stderr,
            },
        )
        .await
        .map_err(|_| "official sign-in failed")?;
    if !finished(outcome) {
        return Err("official sign-in did not finish successfully");
    }
    Ok(())
}

fn browser_return_code() -> Result<Zeroizing<String>, &'static str> {
    let saved = Command::new("stty")
        .arg("-g")
        .stdin(Stdio::inherit())
        .output()
        .map_err(|_| "cannot read terminal mode")?;
    let mode = std::str::from_utf8(&saved.stdout)
        .map_err(|_| "invalid terminal mode")?
        .trim();
    if !saved.status.success()
        || !Command::new("stty")
            .arg("-echo")
            .status()
            .is_ok_and(|s| s.success())
    {
        return Err("cannot suppress terminal echo");
    }
    eprint!("Paste the Claude browser return code and press Enter. ");
    let mut code = Zeroizing::new(String::new());
    let read = io::stdin().read_line(&mut code);
    let restored = Command::new("stty").arg(mode).status();
    eprintln!();
    if read.is_err() || !restored.is_ok_and(|s| s.success()) {
        return Err("could not read the code and restore the terminal");
    }
    Ok(code)
}

async fn verify(sandbox: &mut Sandbox, provider: Provider) -> Result<(), &'static str> {
    let args: &[&str] = match provider {
        Provider::Codex => &[
            "exec",
            "--skip-git-repo-check",
            "--sandbox",
            "read-only",
            PROMPT,
        ],
        Provider::Claude => &["-p", "--tools", "", PROMPT],
    };
    let mut marker = false;
    let mut tail = Zeroizing::new(Vec::new());
    let mut stdout = |bytes: &[u8]| {
        tail.extend_from_slice(bytes);
        marker |= tail.windows(MARKER.len()).any(|window| window == MARKER);
        let consumed = tail.len().saturating_sub(MARKER.len() - 1);
        tail.drain(..consumed);
    };
    let outcome = sandbox
        .subscription_run(
            None,
            provider,
            args,
            &mut Output {
                stdout: &mut stdout,
                stderr: &mut |_| {},
            },
        )
        .await
        .map_err(|_| "subscription command did not run")?;
    if !finished(outcome)
        || !marker
        || !matches!(
            sandbox.subscription_status(None, provider).await,
            Ok(Auth::Subscription)
        )
    {
        return Err("official client did not return the test marker under its subscription");
    }
    println!("{provider:?}: official subscription status and one successful request");
    Ok(())
}

async fn run() -> Result<(), &'static str> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(());
    }
    let [path, action] = args.as_slice() else {
        return Err(USAGE);
    };
    if !matches!(
        action.as_str(),
        "install" | "login-codex" | "login-claude" | "claude-code" | "verify" | "cleanup"
    ) {
        return Err(USAGE);
    }
    if matches!(
        action.as_str(),
        "login-codex" | "login-claude" | "claude-code"
    ) && !(io::stdin().is_terminal() && io::stdout().is_terminal() && io::stderr().is_terminal())
    {
        return Err("browser authorization requires an unrecorded local terminal");
    }
    let config: Config = serde_json::from_slice(&read(Path::new(path))?)
        .map_err(|_| "invalid BYOP test lease configuration")?;
    let mut sandbox = connect(&config).await?;
    let providers = [Provider::Codex, Provider::Claude];
    match action.as_str() {
        "install" => {
            for (provider, package) in providers.into_iter().zip([config.codex, config.claude]) {
                sandbox
                    .subscription_install(
                        None,
                        provider,
                        read(&package.path)?,
                        &decode(&package.sha256)?,
                    )
                    .await
                    .map_err(|_| "official package installation failed")?;
            }
            println!("Installed both hash-verified official clients in the test lease");
        }
        "login-codex" => login(&mut sandbox, Provider::Codex).await?,
        "login-claude" => login(&mut sandbox, Provider::Claude).await?,
        "claude-code" => {
            let code = browser_return_code()?;
            sandbox
                .subscription_code(None, code.trim_end_matches(['\n', '\r']))
                .await
                .map_err(|_| "return code could not be delivered to the verified waiting lease")?;
        }
        "verify" => {
            for provider in providers {
                verify(&mut sandbox, provider).await?;
            }
        }
        "cleanup" => {
            let mut failed = false;
            for provider in providers {
                failed |= sandbox.subscription_logout(None, provider).await.is_err();
                failed |= sandbox.subscription_remove(None, provider).await.is_err();
            }
            if failed {
                return Err(
                    "client logout or removal failed; use the existing test lease teardown",
                );
            }
            println!("Logged out and removed both test clients");
        }
        _ => unreachable!("action checked before connecting"),
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(message) = run().await {
        eprintln!("{message}");
        std::process::exit(1);
    }
}
