//! Ed448 OKP keys
//!
//! See [RFC 9053 Section 7.2](https://www.rfc-editor.org/rfc/rfc9053#section-7.2) for the `OKP` key type and
//! [RFC 9053 Section 2.2](https://www.rfc-editor.org/rfc/rfc9053#section-2.2) for EdDSA.
//!
//! Keys are emitted with the polymorphic `EdDSA` (-8) algorithm, like Ed25519 keys. When reading a key, both `EdDSA`
//! and the fully-specified `Ed448` (-53) algorithm from [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864) are
//! accepted.

use super::*;
use ciborium::Value;
use coset::iana::{self, EnumI64};
use ed448_goldilocks::{PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH, SigningKey, VerifyingKey};

impl CoseKeyExt for VerifyingKey {
    fn alg() -> iana::Algorithm {
        iana::Algorithm::EdDSA
    }
}

impl EcdsaCoseKeyExt for VerifyingKey {
    fn crv() -> iana::EllipticCurve {
        iana::EllipticCurve::Ed448
    }
}

fn okp_ed448_key(x: &[u8], d: Option<&[u8]>) -> CoseKey {
    let mut builder = coset::CoseKeyBuilder::new_okp_key()
        .algorithm(iana::Algorithm::EdDSA)
        .param(iana::OkpKeyParameter::X.to_i64(), Value::Bytes(x.into()));
    if let Some(d) = d {
        builder = builder.param(iana::OkpKeyParameter::D.to_i64(), Value::Bytes(d.into()));
    }
    CoseKey(
        builder
            .param(
                iana::OkpKeyParameter::Crv.to_i64(),
                Value::Integer(iana::EllipticCurve::Ed448.to_i64().into()),
            )
            .build(),
    )
}

#[allow(clippy::infallible_try_from)] // required for specifying generic bounds because NIST P-curves conversion is fallible
impl TryFrom<&VerifyingKey> for CoseKey {
    type Error = CoseKeyError;

    fn try_from(pk: &VerifyingKey) -> Result<Self, Self::Error> {
        Ok(okp_ed448_key(pk.as_bytes(), None))
    }
}

#[allow(clippy::infallible_try_from)] // required for specifying generic bounds because NIST P-curves conversion is fallible
impl TryFrom<VerifyingKey> for CoseKey {
    type Error = CoseKeyError;

    fn try_from(pk: VerifyingKey) -> Result<Self, Self::Error> {
        (&pk).try_into()
    }
}

#[allow(clippy::infallible_try_from)] // required for specifying generic bounds because NIST P-curves conversion is fallible
impl TryFrom<&SigningKey> for CoseKey {
    type Error = CoseKeyError;

    fn try_from(sk: &SigningKey) -> Result<Self, Self::Error> {
        Ok(okp_ed448_key(sk.verifying_key().as_bytes(), Some(sk.as_bytes())))
    }
}

#[allow(clippy::infallible_try_from)] // required for specifying generic bounds because NIST P-curves conversion is fallible
impl TryFrom<SigningKey> for CoseKey {
    type Error = CoseKeyError;

    fn try_from(sk: SigningKey) -> Result<Self, Self::Error> {
        (&sk).try_into()
    }
}

/// Verifies 'alg' (when present), 'kty' and 'crv' then returns the 'x' and 'd' (when present) parameters
#[allow(clippy::type_complexity)]
fn read_ed448_params(key: &CoseKey) -> Result<(Option<&[u8]>, Option<&[u8]>), CoseKeyError> {
    let coset::CoseKey { alg, params, kty, .. } = &key.0;

    // verify alg if present
    if let Some(Algorithm::Assigned(alg)) = alg
        && !matches!(alg, iana::Algorithm::EdDSA | iana::Algorithm::Ed448)
    {
        return Err(CoseKeyError::InvalidAlg(iana::Algorithm::EdDSA, *alg));
    }

    // verify kty
    if kty != &KeyType::Assigned(iana::KeyType::OKP) {
        return Err(CoseKeyError::InvalidKty);
    }

    // verify curve
    let Some((_, Value::Integer(crv))) = params
        .iter()
        .find(|(k, _)| k == &Label::Int(iana::OkpKeyParameter::Crv.to_i64()))
    else {
        return Err(CoseKeyError::MissingCrv);
    };
    let crv: i64 = (*crv).try_into().map_err(CoseKeyError::InvalidCborIntegerClaimKey)?;
    if crv != iana::EllipticCurve::Ed448.to_i64() {
        return Err(CoseKeyError::UnknownCurve(crv));
    }

    let bytes_param = |label: iana::OkpKeyParameter| {
        params.iter().find_map(|(k, v)| match v {
            Value::Bytes(b) if k == &Label::Int(label.to_i64()) => Some(&b[..]),
            _ => None,
        })
    };
    Ok((
        bytes_param(iana::OkpKeyParameter::X),
        bytes_param(iana::OkpKeyParameter::D),
    ))
}

fn verifying_key_from_x(x: &[u8]) -> Result<VerifyingKey, CoseKeyError> {
    let x = x
        .try_into()
        .map_err(|_| CoseKeyError::InvalidKeyLength(PUBLIC_KEY_LENGTH, x.len()))?;
    VerifyingKey::from_bytes(x).map_err(|e| CoseKeyError::SignatureError(format!("{e:?}")))
}

/// Only when [KeyConfirmation] is a [KeyConfirmation::CoseKey]
impl TryFrom<&CoseKey> for VerifyingKey {
    type Error = CoseKeyError;

    fn try_from(key: &CoseKey) -> Result<Self, Self::Error> {
        let (x, _) = read_ed448_params(key)?;
        let x = x.ok_or(CoseKeyError::MissingPoint("Missing 'x' claim"))?;
        verifying_key_from_x(x)
    }
}

impl TryFrom<CoseKey> for VerifyingKey {
    type Error = CoseKeyError;

    fn try_from(key: CoseKey) -> Result<Self, Self::Error> {
        (&key).try_into()
    }
}

impl TryFrom<&CoseKey> for SigningKey {
    type Error = CoseKeyError;

    fn try_from(key: &CoseKey) -> Result<Self, Self::Error> {
        let (x, d) = read_ed448_params(key)?;
        let x = x.ok_or(CoseKeyError::MissingPoint("Missing 'x' claim"))?;
        let d = d.ok_or(CoseKeyError::MissingKeyParam("d"))?;

        let sk = Self::try_from(d).map_err(|_| CoseKeyError::InvalidKeyLength(SECRET_KEY_LENGTH, d.len()))?;
        if sk.verifying_key() != verifying_key_from_x(x)? {
            return Err(CoseKeyError::MismatchPrivateKey);
        }
        Ok(sk)
    }
}

impl TryFrom<CoseKey> for SigningKey {
    type Error = CoseKeyError;

    fn try_from(key: CoseKey) -> Result<Self, Self::Error> {
        (&key).try_into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed448_goldilocks::elliptic_curve::Generate as _;

    fn generate() -> SigningKey {
        SigningKey::generate_from_rng(&mut rand::rng())
    }

    #[test]
    fn public_key_should_roundtrip() {
        let pk = generate().verifying_key();
        let cose_key = CoseKey::try_from(&pk).unwrap();
        assert!(!cose_key.is_private());
        assert_eq!(cose_key.crv(), Some(iana::EllipticCurve::Ed448));
        let pk_from_cose = VerifyingKey::try_from(&cose_key).unwrap();
        assert_eq!(pk, pk_from_cose);
    }

    #[test]
    fn private_key_should_roundtrip() {
        let sk = generate();
        let cose_key = CoseKey::try_from(&sk).unwrap();
        assert!(cose_key.is_private());
        let sk_from_cose = SigningKey::try_from(&cose_key).unwrap();
        assert_eq!(sk, sk_from_cose);
    }

    #[test]
    fn can_build_public_key_from_private_cose_key() {
        let sk = generate();
        let cose_key = CoseKey::try_from(&sk).unwrap();
        assert_eq!(VerifyingKey::try_from(&cose_key).unwrap(), sk.verifying_key());
    }

    #[test]
    fn should_accept_fully_specified_alg() {
        let sk = generate();
        let mut cose_key = CoseKey::try_from(&sk).unwrap();
        cose_key.alg = Some(Algorithm::Assigned(iana::Algorithm::Ed448));
        assert_eq!(SigningKey::try_from(&cose_key).unwrap(), sk);
        assert_eq!(VerifyingKey::try_from(&cose_key).unwrap(), sk.verifying_key());
    }

    #[test]
    fn should_reject_ed25519_key() {
        let sk = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let cose_key = CoseKey::try_from(&sk).unwrap();
        assert!(matches!(
            VerifyingKey::try_from(&cose_key),
            Err(CoseKeyError::UnknownCurve(6))
        ));
    }

    #[test]
    fn should_reject_other_alg() {
        let mut cose_key = CoseKey::try_from(&generate()).unwrap();
        cose_key.alg = Some(Algorithm::Assigned(iana::Algorithm::ES256));
        assert!(matches!(
            VerifyingKey::try_from(&cose_key),
            Err(CoseKeyError::InvalidAlg(..))
        ));
    }

    #[test]
    fn should_reject_mismatching_private_key() {
        let mut cose_key = CoseKey::try_from(&generate()).unwrap();
        let other = generate().verifying_key();
        for (label, value) in &mut cose_key.params {
            if label == &Label::Int(iana::OkpKeyParameter::X.to_i64()) {
                *value = Value::Bytes(other.as_bytes().to_vec());
            }
        }
        assert!(matches!(
            SigningKey::try_from(&cose_key),
            Err(CoseKeyError::MismatchPrivateKey)
        ));
    }

    #[test]
    fn should_reject_invalid_length() {
        let mut cose_key = CoseKey::try_from(&generate().verifying_key()).unwrap();
        for (label, value) in &mut cose_key.params {
            if label == &Label::Int(iana::OkpKeyParameter::X.to_i64()) {
                *value = Value::Bytes(vec![0; 32]);
            }
        }
        assert!(matches!(
            VerifyingKey::try_from(&cose_key),
            Err(CoseKeyError::InvalidKeyLength(57, 32))
        ));
    }
}
