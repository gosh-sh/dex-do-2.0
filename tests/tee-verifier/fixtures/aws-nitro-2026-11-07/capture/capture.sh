#!/bin/bash
# Runs on the parent instance (Amazon Linux 2023, arm64) as ec2-user.
set -euxo pipefail
cd "$HOME/enclave"
exec > >(tee -a "$HOME/enclave/capture.log") 2>&1
date -u +%Y-%m-%dT%H:%M:%SZ
cat /etc/os-release; uname -a
sudo dnf install -y aws-nitro-enclaves-cli aws-nitro-enclaves-cli-devel docker rust cargo glibc-static
rpm -q aws-nitro-enclaves-cli aws-nitro-enclaves-cli-devel docker rust cargo glibc-static
nitro-cli --version; rustc --version; cargo --version; docker --version
sudo sed -i 's/^memory_mib:.*/memory_mib: 1024/; s/^cpu_count:.*/cpu_count: 1/' /etc/nitro_enclaves/allocator.yaml
cat /etc/nitro_enclaves/allocator.yaml
sudo systemctl enable --now nitro-enclaves-allocator.service docker
sha256sum /usr/share/nitro_enclaves/blobs/* || true
RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked --target aarch64-unknown-linux-gnu
cp target/aarch64-unknown-linux-gnu/release/nitro-fixture-capture .
file nitro-fixture-capture; sha256sum nitro-fixture-capture
sudo docker build -t nitro-fixture-capture:2026-11-07 .
sudo docker image inspect nitro-fixture-capture:2026-11-07 --format '{{.Id}}'
sudo nitro-cli build-enclave --docker-uri nitro-fixture-capture:2026-11-07 --output-file nitro-fixture-capture.eif | tee build-enclave.json
nitro-cli describe-eif --eif-path nitro-fixture-capture.eif | tee describe-eif.json
sha256sum nitro-fixture-capture.eif
for mode in debug production; do
  date -u +%Y-%m-%dT%H:%M:%SZ
  timeout 300 python3 receive.py "out-$mode" > "receive-$mode.log" 2>&1 &
  receiver=$!
  sleep 2
  if [ "$mode" = debug ]; then flag=--debug-mode; else flag=; fi
  sudo nitro-cli run-enclave --eif-path nitro-fixture-capture.eif --cpu-count 1 --memory 1024 $flag | tee "run-$mode.json"
  wait "$receiver"
  cat "receive-$mode.log"
  sudo nitro-cli describe-enclaves | tee "describe-enclaves-$mode.json"
  if [ "$mode" = debug ]; then
    id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["EnclaveID"])' "run-$mode.json")
    timeout 15 sudo nitro-cli console --enclave-id "$id" > console-debug.log 2>&1 || true
  fi
  sudo nitro-cli terminate-enclave --all | tee "terminate-$mode.json"
  date -u +%Y-%m-%dT%H:%M:%SZ
done
sha256sum out-*/*
echo CAPTURE-DONE
