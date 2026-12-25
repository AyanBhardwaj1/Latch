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

## mldsa_acvp.json

From the same repo, at the same commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (fetched 2026-12-20):

| Source file | SHA-256 of the original |
| --- | --- |
| `gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json` | `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c` |
| `gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json` | `ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6` |
| `gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json` | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` |

Trimmed:
- keyGen: 5 cases per parameter set.
- sigGen: every non-prehash group (internal with message or external μ, and pure external with a context, both deterministic and hedged), the 2 shortest-message cases each.
- sigVer: every non-prehash group, the shortest 2 passing and 3 failing cases each.

Only the fields the tests read are kept, unchanged. Pre-hash (HashML-DSA) groups are left out until that variant exists.
