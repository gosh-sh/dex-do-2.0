//! Runs one verification call outside a contract and prints the encoded result:
//! `verify_call <call.json> <now_seconds>`. As in a contract, the caller supplies
//! the policy, collateral, issued challenge and validation time.
use std::process::ExitCode;
use tee_miner_verifier::{decode_call, encode_result, verify_call};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [path, now] = args.as_slice() else {
        eprintln!("usage: verify_call <call.json> <now_seconds>");
        return ExitCode::from(2);
    };
    let (Ok(bytes), Ok(now)) = (std::fs::read(path), now.parse::<u64>()) else {
        eprintln!("cannot read the call or the time");
        return ExitCode::from(2);
    };
    let result = decode_call(&bytes).and_then(|call| verify_call(&call, now));
    println!("{}", String::from_utf8_lossy(&encode_result(result)));
    ExitCode::SUCCESS
}
