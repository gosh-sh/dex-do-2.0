fn main() {
    tee_seller::hide_panic_payloads();
    #[cfg(feature = "test-market")]
    {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        if arguments.as_slice() == ["--test-market-info"] {
            println!("{{\"test_market\":true,\"local_not_tee\":true,\"role\":\"seller\"}}");
            return;
        }
        if arguments.first().is_some_and(|arg| arg == "--test-market") {
            std::panic::set_hook(Box::new(|_| println!("local seller test failed")));
            let result = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|_| "local seller runtime unavailable".to_owned())
                .and_then(|runtime| runtime.block_on(tee_seller::test_market::run(arguments)));
            if let Err(message) = result {
                println!("seller test startup refused: {message}");
                std::process::exit(1);
            }
            return;
        }
    }
    // T §15: the stand wiring of `test-certificates` images, with the argv
    // of the measured tool record.
    #[cfg(feature = "test-certificates")]
    {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        if arguments.first().is_some_and(|arg| arg == "--stand") {
            let result = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|_| {
                    format!(
                        "{}: seller runtime unavailable",
                        tee_seller::stand::STARTUP_REFUSED
                    )
                })
                .and_then(|runtime| runtime.block_on(tee_seller::stand::run(arguments)));
            if let Err(message) = result {
                println!("{message}");
            }
            std::process::exit(1);
        }
    }
    // T §3.5, §15: the seller program on the network, with the inputs of its image.
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|_| "seller runtime unavailable".to_owned())
        .and_then(|runtime| runtime.block_on(tee_seller::network::run()));
    if let Err(message) = result {
        println!("seller startup refused: {message}");
    }
    std::process::exit(1);
}
