# Stream price list fixtures

`two-rows.bin` (835 bytes) is the original pre-V4 native account-data fixture.
It remains a negative input for the fresh decoder. `two-lengths-v5.bin`
(922 bytes) independently translates just the old price field into the V4
numeric list (SHA-256 of empty display text, 10 lines across five kinds and
two lengths). This synthetic wire fixture is retained as a second negative
input for #342; it is not a new native stand capture.

`two-lengths-v6.bin` (914 bytes) is the independently translated fresh
fixture. The 416-byte fixed identity after the role, 34-byte rate-list prefix,
ten 15-byte rates, one-byte endpoint length and 22-byte endpoint put the
former Stream times at offset 624 (including the role). Remove only bytes
624..632 (1200 and 3600 u32 LE). Keep the subsequent commission 50, both
amounts and the full runtime state byte-for-byte unchanged. SHA-256:

- V5: `c4ca5b49a564218f1ee8352424a54b1e16e741705577dc0541fca788cb920358`
- V6: `c9c65d745798e0c4628d0b00c2e81da70046cda7d36c3947c5ec14ffab421827`

The API roundtrip test verifies that only the fresh fixture opens and that
its exact constructor is the slice `[1..660]`.
