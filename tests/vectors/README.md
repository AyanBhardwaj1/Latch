# Test vectors

## mlkem_acvp.json

From NIST's ACVP server repo, [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server) at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (fetched 2026-12-19):

| Source file | SHA-256 of the original |
| --- | --- |
| `gen-val/json-files/ML-KEM-keyGen-FIPS203/internalProjection.json` | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json` | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |

Trimmed to keep the repo small:
- the first 10 keyGen and encapsulation cases per parameter set;
- every decapsulation, encapsulation-key-check and decapsulation-key-check case;
- only the fields the tests read.

The values themselves are unchanged.
