# Test CA of test builds - NOT TRUSTED

This directory holds the certificate authority of the miner's test builds
(technical specification section 8.1, "Test builds"). It is a public test
fixture: the private key `test-ca-key.der` is committed on purpose, and its
P-256 scalar is the value 0x75 repeated 32 times. Anyone can sign certificates
under this CA, so nothing outside test builds may trust it.

- A test build of the miner (feature `test-certificates` of `tee-miner`) signs
  the certificate for its IP and its in-memory TLS key with this CA at startup
  and orders nothing from Let's Encrypt.
- Test builds of the deployment module (feature `test-certificates` of
  `tee-deploy`) and the operator client with `--trust-test-ca` trust only this
  CA.
- Release builds contain neither this certificate, its key nor the signing
  code. The UKI and EIF builders refuse a release binary that contains the
  subject `TEE Miner LOCAL TEST CA - NOT TRUSTED`.

`generate.py` (Python `cryptography`) rewrites both files; deterministic ECDSA
(RFC 6979) makes them byte-identical, and `SHA256SUMS` freezes them.
