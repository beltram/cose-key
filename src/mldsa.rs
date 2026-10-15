//! ML-DSA (FIPS 204) keys as COSE 'AKP' keys
//! see https://www.rfc-editor.org/rfc/rfc9964

use super::*;
use ciborium::Value;
use coset::iana::{self, EnumI64};
use ml_dsa::{EncodedVerifyingKey, Keypair as _, MlDsaParams, SigningKey, VerifyingKey};

/// Size of an ML-DSA private key, which is always the seed
/// see https://www.rfc-editor.org/rfc/rfc9964#section-4
pub const ML_DSA_SEED_LENGTH: usize = 32;

/// Binds an ML-DSA parameter set to its COSE identifiers
pub trait MlDsaCose: MlDsaParams {
    const VARIANT: coset::MlDsaVariant;
    /// Size of an encoded public key
    /// see https://www.rfc-editor.org/rfc/rfc9964#section-5 (Table 1)
    const PUBLIC_KEY_LENGTH: usize;

    fn alg() -> iana::Algorithm {
        Self::VARIANT.into()
    }
}

pub fn public_to_cose<P: MlDsaCose>(pk: &VerifyingKey<P>) -> CoseKey {
    CoseKey(coset::CoseKeyBuilder::new_mldsa_pub_key(P::VARIANT, pk.encode().to_vec()).build())
}

pub fn private_to_cose<P: MlDsaCose>(sk: &SigningKey<P>) -> CoseKey {
    CoseKey(
        coset::CoseKeyBuilder::new_mldsa_pub_key(P::VARIANT, sk.verifying_key().encode().to_vec())
            .param(
                iana::AkpKeyParameter::Priv.to_i64(),
                Value::Bytes(sk.as_seed().to_vec()),
            )
            .build(),
    )
}

/// Derives the encoded public key from a seed
pub fn derive_public<P: MlDsaCose>(seed: &[u8; ML_DSA_SEED_LENGTH]) -> Vec<u8> {
    SigningKey::<P>::from_seed(&(*seed).into())
        .verifying_key()
        .encode()
        .to_vec()
}

/// Verifies the 'kty' & 'alg' claims then reads the 'pub' claim
fn read_pub<P: MlDsaCose>(key: &CoseKey) -> Result<EncodedVerifyingKey<P>, CoseKeyError> {
    let coset::CoseKey { alg, params, kty, .. } = &key.0;

    // verify kty
    if kty != &KeyType::Assigned(iana::KeyType::AKP) {
        return Err(CoseKeyError::InvalidKty);
    }

    // verify alg, which is REQUIRED for AKP keys
    match alg {
        Some(Algorithm::Assigned(alg)) if *alg == P::alg() => {}
        Some(Algorithm::Assigned(alg)) => return Err(CoseKeyError::InvalidAlg(P::alg(), *alg)),
        Some(alg) => return Err(CoseKeyError::UnknownAlg(alg.clone())),
        None => return Err(CoseKeyError::MissingAlg),
    }

    // read pub
    let Some((_, Value::Bytes(public))) = params
        .iter()
        .find(|(k, _)| k == &Label::Int(iana::AkpKeyParameter::Pub.to_i64()))
    else {
        return Err(CoseKeyError::MissingKeyParam("Missing 'pub' claim"));
    };
    EncodedVerifyingKey::<P>::try_from(&public[..])
        .map_err(|_| CoseKeyError::InvalidKeyLength(P::PUBLIC_KEY_LENGTH, public.len()))
}

pub fn public_from_cose<P: MlDsaCose>(key: &CoseKey) -> Result<VerifyingKey<P>, CoseKeyError> {
    Ok(VerifyingKey::decode(&read_pub::<P>(key)?))
}

pub fn private_from_cose<P: MlDsaCose>(key: &CoseKey) -> Result<SigningKey<P>, CoseKeyError> {
    let public = read_pub::<P>(key)?;

    // read priv
    let Some((_, Value::Bytes(seed))) = key
        .params
        .iter()
        .find(|(k, _)| k == &Label::Int(iana::AkpKeyParameter::Priv.to_i64()))
    else {
        return Err(CoseKeyError::MissingKeyParam("Missing 'priv' claim"));
    };
    // see https://www.rfc-editor.org/rfc/rfc9964#section-7.3
    let seed: [u8; ML_DSA_SEED_LENGTH] = seed[..]
        .try_into()
        .map_err(|_| CoseKeyError::InvalidKeyLength(ML_DSA_SEED_LENGTH, seed.len()))?;

    let sk = SigningKey::<P>::from_seed(&seed.into());

    // see https://www.rfc-editor.org/rfc/rfc9964#section-7.4
    if sk.verifying_key().encode() != public {
        return Err(CoseKeyError::MismatchPrivateKey);
    }

    Ok(sk)
}

/// Deterministic variant with an empty context
/// see https://www.rfc-editor.org/rfc/rfc9964#section-5
#[cfg(feature = "signature")]
pub fn sign<P: MlDsaCose>(key: &CoseKey, msg: &[u8]) -> Result<Vec<u8>, ::signature::Error> {
    let sk = private_from_cose::<P>(key).map_err(|_| ::signature::Error::from_source("Invalid ML-DSA CoseKey"))?;
    let signature =
        ml_dsa::Signer::try_sign(&sk, msg).map_err(|_| ::signature::Error::from_source("ML-DSA signing failed"))?;
    Ok(signature.encode().to_vec())
}

#[cfg(feature = "signature")]
pub fn verify<P: MlDsaCose>(key: &CoseKey, msg: &[u8], signature: &[u8]) -> Result<(), ::signature::Error> {
    let vk = public_from_cose::<P>(key).map_err(|_| ::signature::Error::from_source("Invalid ML-DSA CoseKey"))?;
    let signature = ml_dsa::Signature::<P>::try_from(signature)
        .map_err(|_| ::signature::Error::from_source("Invalid ML-DSA signature"))?;
    ml_dsa::Verifier::verify(&vk, msg, &signature)
        .map_err(|_| ::signature::Error::from_source("ML-DSA signature verification failed"))
}

macro_rules! impl_ml_dsa {
    ($feature:literal, $params:ident, $pk_len:literal) => {
        #[cfg(feature = $feature)]
        const _: () = {
            use ml_dsa::$params;

            impl MlDsaCose for $params {
                const VARIANT: coset::MlDsaVariant = coset::MlDsaVariant::$params;
                const PUBLIC_KEY_LENGTH: usize = $pk_len;
            }

            impl CoseKeyExt for VerifyingKey<$params> {
                fn alg() -> iana::Algorithm {
                    <$params as MlDsaCose>::alg()
                }
            }

            /// See https://www.rfc-editor.org/rfc/rfc9964#section-3
            #[allow(clippy::infallible_try_from)] // required for specifying generic bounds because NIST P-curves conversion is fallible
            impl TryFrom<&VerifyingKey<$params>> for CoseKey {
                type Error = CoseKeyError;

                fn try_from(pk: &VerifyingKey<$params>) -> Result<Self, Self::Error> {
                    Ok(public_to_cose(pk))
                }
            }

            #[allow(clippy::infallible_try_from)] // required for specifying generic bounds because NIST P-curves conversion is fallible
            impl TryFrom<VerifyingKey<$params>> for CoseKey {
                type Error = CoseKeyError;

                fn try_from(pk: VerifyingKey<$params>) -> Result<Self, Self::Error> {
                    (&pk).try_into()
                }
            }

            #[allow(clippy::infallible_try_from)] // required for specifying generic bounds because NIST P-curves conversion is fallible
            impl TryFrom<&SigningKey<$params>> for CoseKey {
                type Error = CoseKeyError;

                fn try_from(sk: &SigningKey<$params>) -> Result<Self, Self::Error> {
                    Ok(private_to_cose(sk))
                }
            }

            #[allow(clippy::infallible_try_from)] // required for specifying generic bounds because NIST P-curves conversion is fallible
            impl TryFrom<SigningKey<$params>> for CoseKey {
                type Error = CoseKeyError;

                fn try_from(sk: SigningKey<$params>) -> Result<Self, Self::Error> {
                    (&sk).try_into()
                }
            }

            impl TryFrom<&CoseKey> for VerifyingKey<$params> {
                type Error = CoseKeyError;

                fn try_from(key: &CoseKey) -> Result<Self, Self::Error> {
                    public_from_cose(key)
                }
            }

            impl TryFrom<CoseKey> for VerifyingKey<$params> {
                type Error = CoseKeyError;

                fn try_from(key: CoseKey) -> Result<Self, Self::Error> {
                    (&key).try_into()
                }
            }

            impl TryFrom<&CoseKey> for SigningKey<$params> {
                type Error = CoseKeyError;

                fn try_from(key: &CoseKey) -> Result<Self, Self::Error> {
                    private_from_cose(key)
                }
            }

            impl TryFrom<CoseKey> for SigningKey<$params> {
                type Error = CoseKeyError;

                fn try_from(key: CoseKey) -> Result<Self, Self::Error> {
                    (&key).try_into()
                }
            }
        };
    };
}

impl_ml_dsa!("ml-dsa-44", MlDsa44, 1312);
impl_ml_dsa!("ml-dsa-65", MlDsa65, 1952);
impl_ml_dsa!("ml-dsa-87", MlDsa87, 2592);

#[cfg(test)]
mod tests {
    use super::*;

    fn random_sk<P: MlDsaCose>() -> SigningKey<P> {
        SigningKey::from_seed(&rand::random::<[u8; ML_DSA_SEED_LENGTH]>().into())
    }

    fn public_key_should_roundtrip<P: MlDsaCose>() {
        let pk = random_sk::<P>().verifying_key();
        let cose_key = public_to_cose(&pk);
        assert!(!cose_key.is_private());
        assert_eq!(cose_key.alg(), Some(P::alg()));
        let pk_from_cose = public_from_cose::<P>(&cose_key).unwrap();
        assert_eq!(pk, pk_from_cose);
    }

    fn private_key_should_roundtrip<P: MlDsaCose>() {
        let sk = random_sk::<P>();
        let cose_key = private_to_cose(&sk);
        assert!(cose_key.is_private());
        assert_eq!(cose_key.alg(), Some(P::alg()));
        let sk_from_cose = private_from_cose::<P>(&cose_key).unwrap();
        assert_eq!(sk.as_seed(), sk_from_cose.as_seed());
    }

    fn can_build_public_key_from_private_cose_key<P: MlDsaCose>() {
        let sk = random_sk::<P>();
        let cose_key = private_to_cose(&sk);
        let pk = public_from_cose::<P>(&cose_key).unwrap();
        assert_eq!(pk, sk.verifying_key());
    }

    fn as_public_cose_key_should_strip_priv<P: MlDsaCose>() {
        let sk = random_sk::<P>();
        let mut cose_key = private_to_cose(&sk);
        cose_key.as_public_cose_key();
        assert!(cose_key.is_public());
        assert_eq!(cose_key, public_to_cose(&sk.verifying_key()));
    }

    fn should_fail_when_priv_does_not_match_pub<P: MlDsaCose>() {
        let mut cose_key = private_to_cose(&random_sk::<P>());
        let other = private_to_cose(&random_sk::<P>());
        let priv_label = Label::Int(iana::AkpKeyParameter::Priv.to_i64());
        let other_priv = other.params.iter().find(|(k, _)| k == &priv_label).unwrap().1.clone();
        cose_key.params.retain(|(k, _)| k != &priv_label);
        cose_key.params.push((priv_label, other_priv));

        assert!(matches!(
            private_from_cose::<P>(&cose_key),
            Err(CoseKeyError::MismatchPrivateKey)
        ));
    }

    fn should_fail_when_priv_has_invalid_length<P: MlDsaCose>() {
        let mut cose_key = private_to_cose(&random_sk::<P>());
        let priv_label = Label::Int(iana::AkpKeyParameter::Priv.to_i64());
        cose_key.params.retain(|(k, _)| k != &priv_label);
        cose_key.params.push((priv_label, Value::Bytes(vec![0; 64])));

        assert!(matches!(
            private_from_cose::<P>(&cose_key),
            Err(CoseKeyError::InvalidKeyLength(ML_DSA_SEED_LENGTH, 64))
        ));
    }

    fn should_fail_when_pub_has_invalid_length<P: MlDsaCose>() {
        let mut cose_key = public_to_cose(&random_sk::<P>().verifying_key());
        let pub_label = Label::Int(iana::AkpKeyParameter::Pub.to_i64());
        cose_key.params.retain(|(k, _)| k != &pub_label);
        cose_key.params.push((pub_label, Value::Bytes(vec![0; 32])));

        assert!(matches!(
            public_from_cose::<P>(&cose_key),
            Err(CoseKeyError::InvalidKeyLength(expected, 32)) if expected == P::PUBLIC_KEY_LENGTH
        ));
    }

    fn should_fail_when_alg_missing<P: MlDsaCose>() {
        let mut cose_key = private_to_cose(&random_sk::<P>());
        cose_key.alg = None;

        assert!(matches!(
            public_from_cose::<P>(&cose_key),
            Err(CoseKeyError::MissingAlg)
        ));
        assert!(matches!(
            private_from_cose::<P>(&cose_key),
            Err(CoseKeyError::MissingAlg)
        ));
    }

    fn should_fail_when_alg_mismatch<P: MlDsaCose>() {
        let other_alg = if P::alg() == iana::Algorithm::ML_DSA_44 {
            iana::Algorithm::ML_DSA_65
        } else {
            iana::Algorithm::ML_DSA_44
        };
        let mut cose_key = private_to_cose(&random_sk::<P>());
        cose_key.alg = Some(Algorithm::Assigned(other_alg));

        assert!(matches!(
            public_from_cose::<P>(&cose_key),
            Err(CoseKeyError::InvalidAlg(expected, actual)) if expected == P::alg() && actual == other_alg
        ));
        assert!(matches!(
            private_from_cose::<P>(&cose_key),
            Err(CoseKeyError::InvalidAlg(expected, actual)) if expected == P::alg() && actual == other_alg
        ));
    }

    fn should_fail_when_kty_mismatch<P: MlDsaCose>() {
        let mut cose_key = private_to_cose(&random_sk::<P>());
        cose_key.kty = KeyType::Assigned(iana::KeyType::OKP);

        assert!(matches!(
            public_from_cose::<P>(&cose_key),
            Err(CoseKeyError::InvalidKty)
        ));
    }

    macro_rules! ml_dsa_tests {
        ($feature:literal, $module:ident, $params:ident, $alg:ident) => {
            #[cfg(feature = $feature)]
            mod $module {
                use ml_dsa::{Keypair as _, $params as P};

                #[test]
                fn params_should_match_rfc() {
                    assert_eq!(<P as super::MlDsaCose>::alg(), coset::iana::Algorithm::$alg);
                    let pk = super::random_sk::<P>().verifying_key();
                    assert_eq!(pk.encode().len(), <P as super::MlDsaCose>::PUBLIC_KEY_LENGTH);
                }

                #[test]
                fn public_key_should_roundtrip() {
                    super::public_key_should_roundtrip::<P>();
                }

                #[test]
                fn private_key_should_roundtrip() {
                    super::private_key_should_roundtrip::<P>();
                }

                #[test]
                fn can_build_public_key_from_private_cose_key() {
                    super::can_build_public_key_from_private_cose_key::<P>();
                }

                #[test]
                fn as_public_cose_key_should_strip_priv() {
                    super::as_public_cose_key_should_strip_priv::<P>();
                }

                #[test]
                fn should_fail_when_priv_does_not_match_pub() {
                    super::should_fail_when_priv_does_not_match_pub::<P>();
                }

                #[test]
                fn should_fail_when_priv_has_invalid_length() {
                    super::should_fail_when_priv_has_invalid_length::<P>();
                }

                #[test]
                fn should_fail_when_pub_has_invalid_length() {
                    super::should_fail_when_pub_has_invalid_length::<P>();
                }

                #[test]
                fn should_fail_when_alg_missing() {
                    super::should_fail_when_alg_missing::<P>();
                }

                #[test]
                fn should_fail_when_alg_mismatch() {
                    super::should_fail_when_alg_mismatch::<P>();
                }

                #[test]
                fn should_fail_when_kty_mismatch() {
                    super::should_fail_when_kty_mismatch::<P>();
                }
            }
        };
    }

    ml_dsa_tests!("ml-dsa-44", ml_dsa_44, MlDsa44, ML_DSA_44);
    ml_dsa_tests!("ml-dsa-65", ml_dsa_65, MlDsa65, ML_DSA_65);
    ml_dsa_tests!("ml-dsa-87", ml_dsa_87, MlDsa87, ML_DSA_87);
}
