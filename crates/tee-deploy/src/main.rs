fn main() {
    tee_deploy::runtime::hide_panic_payloads();
    if let Err(message) = tee_miner::runtime::start(tee_deploy::runtime::run()) {
        println!("{message}");
        std::process::exit(1);
    }
}
