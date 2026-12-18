.PHONY: check build

check:
	cargo +1.99.1 fmt -- --check
	cargo +1.99.1 clippy --locked --all-targets -- -D warnings
	cargo +1.99.1 test --locked

build:
	RUSTUP_TOOLCHAIN=1.99.1 avm-contract-build build --manifest-path "$(CURDIR)/Cargo.toml"
