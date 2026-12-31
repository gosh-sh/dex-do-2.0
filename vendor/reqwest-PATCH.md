# reqwest 0.12.28: omit the default Accept header

`reqwest/` contains the published `reqwest-0.12.28.crate` archive, SHA-256
`eddd3ca559203180a307f12d114c268abf583f59b03cb906fd0b3ff8646c1147`.
Upstream: <https://crates.io/crates/reqwest/0.12.28>.
The original `MIT OR Apache-2.0` licenses remain in the package.

Technical specification §11.4 requires the miner to add only `Host`,
`Content-Length` and `User-Agent`, preserving plugin headers. Upstream inserts
`Accept: */*` by default, and its public `default_headers` API only merges
values. The workspace applies this local dependency override rather than
changing the specification or introducing another HTTP transport.

`src/async_impl/client.rs` and `src/connect.rs` differ from the published archive:

- The default `headers.insert(ACCEPT, HeaderValue::from_static("*/*"))`, the
  unused `ACCEPT` import and the now-unneeded `mut` on the initial header map
  are gone.
- `transport_write_gate` lets the caller stop the writes of a connection and
  watch it; with it the four built-in TCP keep-alive defaults are off.
- A bracketed IPv6 literal is checked without its brackets as the TLS name.

There are no other package changes. Explicit plugin `Accept` remains supported.

The provider API HTTPS tests verify the three default wire headers, absence
of unsolicited `Accept`, and preservation of an explicit `Accept` along with
duplicate headers, encoded request target, body and TLS leaf certificate.
