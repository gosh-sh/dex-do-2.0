//! The untrusted parent-instance helper of the Nitro Enclave deployment module
//! (technical section 22).

fn arguments() -> Result<u32, &'static str> {
    let mut args = std::env::args_os().skip(1);
    let mut cid = None;
    while let Some(flag) = args.next() {
        let flag = flag.into_string().map_err(|_| "invalid argument")?;
        if flag != "--enclave-cid" {
            return Err("unknown argument");
        }
        let value = args
            .next()
            .ok_or("missing argument value")?
            .into_string()
            .map_err(|_| "invalid argument")?;
        if cid.replace(value).is_some() {
            return Err("duplicate argument");
        }
    }
    // CIDs 0 to 3 name the hypervisor, the host and the parent itself.
    cid.ok_or("missing --enclave-cid")?
        .parse::<u32>()
        .ok()
        .filter(|cid| *cid > 3)
        .ok_or("invalid --enclave-cid")
}

fn main() {
    tee_deploy::runtime::hide_panic_payloads();
    let result = arguments()
        .map_err(str::to_owned)
        .and_then(|cid| tee_miner::runtime::start(tee_deploy::nitro::parent(cid)));
    if let Err(message) = result {
        println!("{message}");
        std::process::exit(1);
    }
}
