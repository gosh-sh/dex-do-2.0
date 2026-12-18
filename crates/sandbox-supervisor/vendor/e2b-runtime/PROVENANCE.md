# E2B runtime sources of the sandbox gateway

The trusted gateway in `crates/sandbox-supervisor/src/gateway.rs` serves the E2B-compatible base subset of
GOSH Sandbox Interfaces §5. These files define the native envd interface it forwards and are copied byte for
byte from <https://github.com/e2b-dev/runtime> at commit `f32ee8a2a50052f32e3632ceb451111a98dd5104`
(release 2026.30, envd 0.8.0), under their upstream paths:

- `packages/envd/spec/envd.yaml`, the REST interface (`/files`);
- `packages/envd/spec/process/process.proto` and `packages/envd/spec/filesystem/filesystem.proto`, the Connect
  services `process.Process` and `filesystem.Filesystem`;
- `LICENSE`, the Apache-2.0 license of these files, which every copy must display.

They are reference material only: nothing is generated from them and no build reads them.

| SHA-256 | Bytes | Path |
|---|---:|---|
| `b4ef1bf811cb4095229fb86b574199e467c78f0ac4078cf8be62189e1fbd0818` | 11347 | `LICENSE` |
| `bc18f6c810f608e0e9b3c775a8cc41a33a56710ca9610cf25cd6285da46acaeb` | 24182 | `packages/envd/spec/envd.yaml` |
| `8edd9358c7dbfcad96796b3f0ed8d14c262b8b14d6bc7d5e84d468941511b8e0` | 3299 | `packages/envd/spec/process/process.proto` |
| `dccb895f282c7e415bd78027a28e69470fb0ddd5de0677222518ddb6a9b88430` | 3741 | `packages/envd/spec/filesystem/filesystem.proto` |
