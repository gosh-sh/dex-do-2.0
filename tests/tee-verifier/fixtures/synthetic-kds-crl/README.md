# Synthetic revocation lists of the KDS lookup

Test authority only: these are no AMD certificates and no hardware evidence. One Genoa issuer (ARK and ASK), the VCEKs of
the lookup tests' chips `a` and `b`, and lists that each differ from `crl-current.der` in one property:

| List | Property |
| --- | --- |
| `crl-current.der` | Signed by the ARK, valid from 2027-01-01 to 2030-01-01 |
| `crl-expired.der` | Ended on 2027-01-09 at 01:00 UTC |
| `crl-not-yet-valid.der` | Begins on 2028-01-01 |
| `crl-other-key.der` | Signed by another key under the same issuer name |
| `crl-other-product.der` | Signed by the same key under the issuer name of Milan |
| `crl-revoked.der` | Names the serial number of the ASK |

The tests check at 1800000000 (2027-01-15). `generate.py OUTPUT SCRATCH` makes a new family with new CA keys, which it
does not keep; `SHA256SUMS` holds the hashes of the files.
