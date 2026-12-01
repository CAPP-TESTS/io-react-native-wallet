# Expo Integrity

Expo module for Android Play Integrity and hardware key attestation, and iOS
App Attest. Import the functions from `@io-app-it-wallet/expo-integrity`. A
custom development build is required; Expo Go does not include this module.

The API retains `isPlayServicesAvailable`, `prepareIntegrityToken`,
`requestIntegrityToken`, `isAttestationServiceAvailable`,
`generateHardwareKey`, `getAttestation` and
`generateHardwareSignatureWithAssertion`. Native errors are rejected with
`{ message, userInfo }`, where `message` is an integrity error code.

On Android, enable Play Integrity for the application in Google Play, obtain
the Google Cloud project number and call `prepareIntegrityToken` before
requesting a token. `getAttestation` creates a hardware-backed key using the
provided alias, which must not already exist. The key is generated in
StrongBox when available and in the TEE otherwise. It is also generated in the
TEE if StrongBox generation fails or returns an invalid certificate chain,
which can happen on some StrongBox implementations. Its result is a
base64-encoded comma-separated list of base64 certificates.

With the `useAttestKey` option of `getAttestation`, on devices which support
app attest keys (API 31+) the hardware key is attested by a dedicated attest key
generated along with it: the chain starts with the hardware key certificate
followed by the attest key chain, so that the backend can pin the attest key
public key. Both keys have the same security level and follow the same StrongBox
and TEE fallback. The backend must support chains with an attest key, thus the
option is disabled by default. If the attest key generation fails, the hardware
key is generated without attest key.

`getHardwareAttestationCapabilities` (Android only) reports the SDK version of
the running OS and the one the device has been launched with
(`ro.product.first_api_level`), whether hardware attestation is supported
(devices launched with Android 8.0 or later), and whether StrongBox, app attest
keys and Google Play Services are available. It is not a security check: it is
meant to choose which integrity proofs to produce.

`getAttestationAssertion` (Android only) generates a fresh key attestation with
the given challenge, e.g. the SHA-256 hex digest of the client data which is
also used as Play Integrity request hash, to be sent along with each integrity
assertion. A temporary key is generated, its chain is returned with the same
format of `getAttestation` and the key is deleted. When the hardware key tag of
a key generated with `useAttestKey` is provided, the temporary key is attested
by the same attest key. Following the
[GrapheneOS attestation compatibility guide](https://grapheneos.org/articles/attestation-compatibility-guide),
this allows the backend to verify devices for which the Play Integrity verdict
is not available, e.g. devices running GrapheneOS with a locked bootloader:
send the Play Integrity token when Google Play Services is available and the
fresh key attestation when hardware attestation and app attest keys are
supported. The backend should accept the fresh key attestation in place of the
Play Integrity token only if it is signed by the attest key pinned at
registration. Its failures are rejected with `HARDWARE_ATTESTATION_NOT_SUPPORTED`
or `ATTESTATION_ASSERTION_FAILED`.

On iOS, enable the App Attest capability and use the appropriate
`com.apple.developer.devicecheck.appattest-environment` entitlement and
provisioning profile. Generate a key before attesting it; an App Attest key
can only be attested once. The result and the assertion are base64-encoded
Apple CBOR objects.

Use fresh server-provided challenges and verify attestations, assertions and
integrity tokens on a trusted backend. The example screen generates values
but does not perform backend verification.
