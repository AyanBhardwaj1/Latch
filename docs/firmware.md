# Firmware signing

`latch` signs firmware images with ML-DSA-65 (FIPS 204, security category 3). A device only
installs an image if all of these hold:
- it comes with a manifest signed by the device's trusted key,
- the manifest is for this device's target,
- its version is newer than the installed one,
- it matches the image byte for byte.

## Quick start

```sh
latch keygen --out release                    # release.pub (ship on device), release.key (keep offline)
latch sign --key release.key --pub release.pub \
           --image fw.bin --version 7 --target board-rev-c     # writes fw.bin.latch
latch verify --pub release.pub --image fw.bin --manifest fw.bin.latch \
             --target board-rev-c --state /var/lib/fw-version --record
latch inspect fw.bin.latch                    # print fields (unverified)
```

`verify` exits with 0 if the image is accepted, 1 if it is rejected or an error occurs, and 2 on
a usage error. With `--state FILE --record`, a successful verify writes the new version to FILE,
using a temporary file and a rename. A rejected image never changes FILE, and a missing FILE means
version 0. To pass the installed version yourself, use `--installed N` instead.

The same checks are in the library as `latch::firmware::{sign, verify}`, with `sign_digest` and
`verify_digest` for images too large to hold in memory.

## Manifest format (`LATCHFW1`)

All integers are big-endian. The signature covers every byte before it.

| Field | Size | Notes |
| --- | --- | --- |
| magic | 8 | `LATCHFW1` |
| version | 8 | u64; rollback protection accepts only strictly increasing values |
| target length | 1 | 1–64 |
| target | 1–64 | printable ASCII, no spaces |
| image length | 8 | u64 |
| image digest | 32 | SHA3-256 of the image |
| key id | 32 | SHA3-256 of the verifying key's FIPS 204 encoding |
| signature | 3309 | ML-DSA-65 over all of the above, with context `latch-firmware-v1` |

The parser rejects bad magic, truncation and trailing bytes. Key files are `LATCHPK1` or
`LATCHSK1` followed by the FIPS 204 key encoding, so a public key can't be passed off as a
signing key, or the other way round.

### Verification order

1. Layout. Nothing parsed is trusted yet.
2. The key id must match the trusted key. This gives a clear error for "signed by someone else".
   It is not a security check on its own.
3. The ML-DSA signature over the manifest body.
4. Target, then version, then the image's length and digest.

The fields aren't trusted until step 3 passes. Steps 2 and 4 only choose which error to report.

## Threat model

**Assets:**
- the device's firmware integrity,
- its installed-version counter,
- the release signing key.

**The attacker can:**
- supply any image and manifest to the update path: over the network, on a USB stick, or as a
  man-in-the-middle;
- replay any manifest that was ever signed;
- read the public key;
- in future, run a cryptographically relevant quantum computer.

| Attack | Defense | Test |
| --- | --- | --- |
| Modified image | SHA3-256 digest and length in the signed manifest | `tampered_or_swapped_image_is_rejected`, `tampered_image_is_rejected` |
| Modified manifest (any field) | ML-DSA-65 signature over the whole body | `every_single_bit_flip_in_the_manifest_is_rejected` (every body bit, plus a sample of signature bits) |
| Version bumped to pass the rollback check | the version is signed | `changing_the_version_breaks_the_signature` |
| Rollback to an older, signed, vulnerable image | strictly increasing version against the installed counter | `rollback_and_replay_are_rejected`, `rollback_is_rejected_and_state_file_tracks_installs` |
| Replay of the current image | `version <= installed` is rejected | same tests |
| Image for another board | signed target, checked against the device | `wrong_target_is_rejected` |
| Attacker's own key | the device trusts only its pinned public key, and rewriting the key id doesn't help | `another_key_is_rejected` |
| Signature made for another purpose with the same key | ML-DSA context string `latch-firmware-v1` | `a_signature_for_another_purpose_does_not_verify` |
| Malformed input crashing the verifier | length-checked parser, no panics on any truncation | `malformed_manifests_are_rejected_without_panicking` |
| Quantum attacks on the signature | ML-DSA-65 instead of RSA or ECDSA | ACVP tests for ML-DSA |

### Not covered: the device and the deployment must handle these

- **The signing key's protection.** `release.key` is created with mode 0600 and is never
  overwritten without `--force`, but it is stored unencrypted. Keep it offline, or in an HSM.
  There's no key rotation or revocation yet. Replacing the pinned public key needs its own
  trusted path.
- **The version counter's integrity.** An attacker who can reset the state file can roll back.
  On real hardware it belongs in monotonic storage: OTP fuses, an RPMB partition or TPM NV.
- **Time-of-check to time-of-use.** `verify` hashes the image file once. The installer must flash
  the exact bytes that were verified, not re-read a file an attacker can swap. The library's
  `verify` on an in-memory buffer avoids this.
- **Side channels on the signing machine.** These are covered by the ML-DSA constant-time work
  in [constant-time.md](constant-time.md), within the limits stated there. Verification uses
  only public data.
- **A broken or malicious image that was legitimately signed.** That's a release-process problem.
- **Signature freshness or expiry.** There are no timestamps: only the version counter orders
  releases.
