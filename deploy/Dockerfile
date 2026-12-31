ARG RUST_IMAGE
FROM ${RUST_IMAGE} AS build
ARG SOURCE_DATE_EPOCH
ARG RUST_TOOLCHAIN
ARG CARGO_OFFLINE=0
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/ ./crates/
COPY clients/ ./clients/
COPY contracts/book/ ./contracts/book/
COPY contracts/boosts/ ./contracts/boosts/
COPY contracts/code-store/ ./contracts/code-store/
COPY contracts/common/ ./contracts/common/
COPY contracts/mamaboard-catalog/ ./contracts/mamaboard-catalog/
COPY contracts/mining-vote/ ./contracts/mining-vote/
COPY contracts/mining_root/ ./contracts/mining_root/
COPY contracts/provider-eligibility/ ./contracts/provider-eligibility/
COPY contracts/stream/ ./contracts/stream/
COPY contracts/tee-verifier/ ./contracts/tee-verifier/
COPY contracts/wallet/ ./contracts/wallet/
COPY vendor/reqwest/ ./vendor/reqwest/
COPY vendor/sev-8.0.0/ ./vendor/sev-8.0.0/
COPY vendor/dcap-qvl-0.7.0/ ./vendor/dcap-qvl-0.7.0/
COPY vendor/der-0.7.10/ ./vendor/der-0.7.10/
COPY tests/provider-fixture/ ./tests/provider-fixture/
RUN --mount=type=bind,from=cargo-inputs,target=/cargo-inputs \
    test -n "$SOURCE_DATE_EPOCH" && test "$RUST_VERSION" = "$RUST_TOOLCHAIN" && \
    export RUSTUP_TOOLCHAIN="$RUST_TOOLCHAIN" && rustc --version && \
    if [ "$CARGO_OFFLINE" = 1 ]; then \
        cargo --config /cargo-inputs/config.toml build --offline --release --locked --target x86_64-unknown-linux-musl --package tee-miner --bin tee-miner; \
    else \
        cargo build --release --locked --target x86_64-unknown-linux-musl --package tee-miner --bin tee-miner; \
    fi

FROM scratch
COPY --from=build /build/target/x86_64-unknown-linux-musl/release/tee-miner /tee-miner
ENTRYPOINT ["/tee-miner"]
