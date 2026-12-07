# cose-key

A `CoseKey` type ([RFC 8152](https://datatracker.ietf.org/doc/html/rfc8152#section-7)) with conversions to and from
RustCrypto key types, built on [`coset`](https://github.com/google/coset) and [`ciborium`](https://github.com/enarx/ciborium).

## Signature schemes

Each scheme sits behind its own cargo feature. Enable `signature` as well to sign and verify directly with a `CoseKey`
(`signature::Signer` / `signature::Verifier`).

| Algorithm             | COSE `alg`     | Feature     | Crate                                                          |
|-----------------------|----------------|-------------|----------------------------------------------------------------|
| EdDSA Ed25519         | `EdDSA`        | `ed25519`   | [`ed25519-dalek`](https://crates.io/crates/ed25519-dalek)       |
| EdDSA Ed448           | `EdDSA`        | `ed448`     | [`ed448-goldilocks`](https://crates.io/crates/ed448-goldilocks) |
| ECDSA P-256           | `ES256`        | `p256`      | [`p256`](https://crates.io/crates/p256)                         |
| ECDSA P-384           | `ES384`        | `p384`      | [`p384`](https://crates.io/crates/p384)                         |
| ECDSA P-521           | `ES512`        | `p521`      | [`p521`](https://crates.io/crates/p521)                         |
| ML-DSA-44 (experimental) | `ML-DSA-44` | `ml-dsa-44` | [`ml-dsa`](https://crates.io/crates/ml-dsa)                     |
| ML-DSA-65 (experimental) | `ML-DSA-65` | `ml-dsa-65` | [`ml-dsa`](https://crates.io/crates/ml-dsa)                     |
| ML-DSA-87 (experimental) | `ML-DSA-87` | `ml-dsa-87` | [`ml-dsa`](https://crates.io/crates/ml-dsa)                     |
| BLS (key conversion only) | –         | `bls`       | [`bls-signatures`](https://crates.io/crates/bls-signatures)     |

The `pem` feature adds PEM/DER (PKCS#8) import and export of keys, using [`pkcs8`](https://crates.io/crates/pkcs8).

## Other features

| Feature        | What it provides                                                                                                   |
|----------------|--------------------------------------------------------------------------------------------------------------------|
| `keyset`       | `CoseKeySet`, a COSE Key Set ([RFC 8152 §7](https://datatracker.ietf.org/doc/html/rfc8152#section-7))               |
| `confirmation` | `KeyConfirmation`, the `cnf` claim for proof of possession ([RFC 8747](https://www.rfc-editor.org/rfc/rfc8747))     |
| `thumbprint`   | `CoseKeyThumbprint`, a COSE Key Thumbprint ([RFC 9679](https://datatracker.ietf.org/doc/html/rfc9679))              |
| `zeroize`      | Zeroizes the key material when a `CoseKey` is dropped                                                              |

With the `signature` feature, `CoseKeySet` and `KeyConfirmation` also implement `signature::Verifier`. A `CoseKeySet` only tries the keys whose signature length matches the signature.

## License

Apache-2.0
