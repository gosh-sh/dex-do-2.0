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
    // T §8.1, "Test builds": the image builders refuse a release binary that contains this text.
    #[cfg(feature = "test-certificates")]
    println!("tee-miner: TEST BUILD - NOT A RELEASE");
    let result = runtime::arguments(std::env::args().skip(1))
        .and_then(|(tools, port)| runtime::start(runtime::run(tools, port)));
    if let Err(message) = result {
        println!("tee-miner: {message}");
        std::process::exit(1);
    }
}
