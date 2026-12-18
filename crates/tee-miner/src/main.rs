use tee_miner::runtime;

fn main() {
    runtime::hide_panic_payloads();
    #[cfg(feature = "test-market")]
    if let Some(result) = tee_miner::test_market::entry(std::env::args().skip(1)) {
        if result.is_err() {
            println!("tee-miner: local test startup failed");
            std::process::exit(1);
        }
        return;
    }
    let result = runtime::arguments(std::env::args().skip(1))
        .and_then(|(tools, tls_ip)| runtime::start(runtime::run(tools, tls_ip)));
    if let Err(message) = result {
        println!("tee-miner: {message}");
        std::process::exit(1);
    }
}
