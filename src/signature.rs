use crate::CoseKey;
use ciborium::Value;
use coset::{KeyType, Label, iana};
use iana::EnumI64 as _;
#[allow(unused_imports)]
use signature::SignatureEncoding as _;
use signature::{Signer, Verifier};

#[cfg(all(
    feature = "signature",
    not(any(
        feature = "ed25519",
        feature = "ed448",
        feature = "p256",
        feature = "p384",
        feature = "p521",
        feature = "ml-dsa-44",
        feature = "ml-dsa-65",
        feature = "ml-dsa-87"
    ))
))]
compile_error!(
    "At least one feature of ['ed25519', 'ed448', 'p256', 'p384', 'p521', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87'] has to be enabled alongside 'signature' feature"
);

impl Signer<Vec<u8>> for CoseKey {
    fn try_sign(&self, msg: &[u8]) -> Result<Vec<u8>, signature::Error> {
        match &self.kty {
            KeyType::Assigned(iana::KeyType::OKP) => {
                let Some((_, Value::Integer(crv))) = self
                    .params
                    .iter()
                    .find(|(label, _)| label == &Label::Int(iana::OkpKeyParameter::Crv.to_i64()))
                else {
                    return Err(signature::Error::from_source("Missing 'crv' claim"));
                };
                let crv: i64 = (*crv)
                    .try_into()
                    .map_err(|_| signature::Error::from_source("Invalid crv"))?;
                match iana::EllipticCurve::from_i64(crv) {
                    #[cfg(feature = "ed25519")]
                    Some(iana::EllipticCurve::Ed25519) => {
                        let sk = ed25519_dalek::SigningKey::try_from(self)
                            .map_err(|_| signature::Error::from_source("Invalid Ed25519 CoseKey"))?;
                        Ok(sk.try_sign(msg)?.to_vec())
                    }
                    #[cfg(not(feature = "ed25519"))]
                    Some(iana::EllipticCurve::Ed25519) => Err(signature::Error::from_source(
                        "You must turn on the 'ed25519' feature to use this",
                    )),
                    // pure Ed448 with an empty context
                    // see https://www.rfc-editor.org/rfc/rfc9053#section-2.2
                    #[cfg(feature = "ed448")]
                    Some(iana::EllipticCurve::Ed448) => {
                        let sk = ed448_goldilocks::SigningKey::try_from(self)
                            .map_err(|_| signature::Error::from_source("Invalid Ed448 CoseKey"))?;
                        Ok(sk.sign_raw(msg).to_vec())
                    }
                    #[cfg(not(feature = "ed448"))]
                    Some(iana::EllipticCurve::Ed448) => Err(signature::Error::from_source(
                        "You must turn on the 'ed448' feature to use this",
                    )),
                    _ => Err(signature::Error::from_source("Unsupported curve")),
                }
            }
            KeyType::Assigned(iana::KeyType::EC2) => {
                let Some((_, Value::Integer(crv))) = self
                    .params
                    .iter()
                    .find(|(label, _)| label == &Label::Int(iana::OkpKeyParameter::Crv.to_i64()))
                else {
                    return Err(signature::Error::from_source("Missing 'crv' claim"));
                };
                let crv: i64 = (*crv)
                    .try_into()
                    .map_err(|_| signature::Error::from_source("Invalid crv"))?;
                match iana::EllipticCurve::from_i64(crv) {
                    #[cfg(not(feature = "p256"))]
                    Some(iana::EllipticCurve::P_256) => Err(signature::Error::from_source(
                        "You must turn on the 'p256' feature to use this",
                    )),
                    #[cfg(feature = "p256")]
                    Some(iana::EllipticCurve::P_256) => {
                        let sk = p256::ecdsa::SigningKey::try_from(self)
                            .map_err(|_| signature::Error::from_source("Invalid P256 CoseKey"))?;
                        Ok(Signer::<p256::ecdsa::Signature>::try_sign(&sk, msg)?.to_vec())
                    }
                    #[cfg(not(feature = "p384"))]
                    Some(iana::EllipticCurve::P_384) => Err(signature::Error::from_source(
                        "You must turn on the 'p384' feature to use this",
                    )),
                    #[cfg(feature = "p384")]
                    Some(iana::EllipticCurve::P_384) => {
                        let sk = p384::ecdsa::SigningKey::try_from(self)
                            .map_err(|_| signature::Error::from_source("Invalid P384 CoseKey"))?;
                        Ok(Signer::<p384::ecdsa::Signature>::try_sign(&sk, msg)?.to_vec())
                    }
                    #[cfg(not(feature = "p521"))]
                    Some(iana::EllipticCurve::P_521) => Err(signature::Error::from_source(
                        "You must turn on the 'p521' feature to use this",
                    )),
                    #[cfg(feature = "p521")]
                    Some(iana::EllipticCurve::P_521) => {
                        let sk = p521::ecdsa::SigningKey::try_from(self)
                            .map_err(|_| signature::Error::from_source("Invalid P521 CoseKey"))?;
                        Ok(Signer::<p521::ecdsa::Signature>::try_sign(&sk, msg)?.to_vec())
                    }
                    _ => Err(signature::Error::from_source("Unsupported curve")),
                }
            }
            KeyType::Assigned(iana::KeyType::AKP) => match self.alg() {
                // deterministic variant with an empty context
                // see https://www.rfc-editor.org/rfc/rfc9964#section-5
                #[cfg(feature = "ml-dsa-44")]
                Some(iana::Algorithm::ML_DSA_44) => crate::mldsa::sign::<ml_dsa::MlDsa44>(self, msg),
                #[cfg(not(feature = "ml-dsa-44"))]
                Some(iana::Algorithm::ML_DSA_44) => Err(signature::Error::from_source(
                    "You must turn on the 'ml-dsa-44' feature to use this",
                )),
                #[cfg(feature = "ml-dsa-65")]
                Some(iana::Algorithm::ML_DSA_65) => crate::mldsa::sign::<ml_dsa::MlDsa65>(self, msg),
                #[cfg(not(feature = "ml-dsa-65"))]
                Some(iana::Algorithm::ML_DSA_65) => Err(signature::Error::from_source(
                    "You must turn on the 'ml-dsa-65' feature to use this",
                )),
                #[cfg(feature = "ml-dsa-87")]
                Some(iana::Algorithm::ML_DSA_87) => crate::mldsa::sign::<ml_dsa::MlDsa87>(self, msg),
                #[cfg(not(feature = "ml-dsa-87"))]
                Some(iana::Algorithm::ML_DSA_87) => Err(signature::Error::from_source(
                    "You must turn on the 'ml-dsa-87' feature to use this",
                )),
                _ => Err(signature::Error::from_source("Unsupported algorithm")),
            },
            _ => Err(signature::Error::from_source("Unsupported key type")),
        }
    }
}

impl Verifier<Vec<u8>> for CoseKey {
    fn verify(&self, msg: &[u8], signature: &Vec<u8>) -> Result<(), signature::Error> {
        match &self.kty {
            KeyType::Assigned(iana::KeyType::OKP) => {
                let Some((_, Value::Integer(crv))) = self
                    .params
                    .iter()
                    .find(|(label, _)| label == &Label::Int(iana::OkpKeyParameter::Crv.to_i64()))
                else {
                    return Err(signature::Error::from_source("Missing 'crv' claim"));
                };
                let crv: i64 = (*crv)
                    .try_into()
                    .map_err(|_| signature::Error::from_source("Invalid crv"))?;
                match iana::EllipticCurve::from_i64(crv) {
                    #[cfg(feature = "ed25519")]
                    Some(iana::EllipticCurve::Ed25519) => {
                        let vk = ed25519_dalek::VerifyingKey::try_from(self)
                            .map_err(|_| signature::Error::from_source("Invalid Ed25519 CoseKey"))?;
                        let signature = ed25519_dalek::Signature::from_slice(signature.as_slice())?;
                        vk.verify(msg, &signature)
                    }
                    #[cfg(not(feature = "ed25519"))]
                    Some(iana::EllipticCurve::Ed25519) => Err(signature::Error::from_source(
                        "You must turn on the 'ed25519' feature to use this",
                    )),
                    #[cfg(feature = "ed448")]
                    Some(iana::EllipticCurve::Ed448) => {
                        let vk = ed448_goldilocks::VerifyingKey::try_from(self)
                            .map_err(|_| signature::Error::from_source("Invalid Ed448 CoseKey"))?;
                        let signature = ed448_goldilocks::Signature::from_slice(signature.as_slice())?;
                        vk.verify_raw(&signature, msg)
                    }
                    #[cfg(not(feature = "ed448"))]
                    Some(iana::EllipticCurve::Ed448) => Err(signature::Error::from_source(
                        "You must turn on the 'ed448' feature to use this",
                    )),
                    _ => Err(signature::Error::from_source("Unsupported curve")),
                }
            }
            KeyType::Assigned(iana::KeyType::EC2) => {
                let Some((_, Value::Integer(crv))) = self
                    .params
                    .iter()
                    .find(|(label, _)| label == &Label::Int(iana::OkpKeyParameter::Crv.to_i64()))
                else {
                    return Err(signature::Error::from_source("Missing 'crv' claim"));
                };
                let crv: i64 = (*crv)
                    .try_into()
                    .map_err(|_| signature::Error::from_source("Invalid crv"))?;
                match iana::EllipticCurve::from_i64(crv) {
                    #[cfg(not(feature = "p256"))]
                    Some(iana::EllipticCurve::P_256) => Err(signature::Error::from_source(
                        "You must turn on the 'p256' feature to use this",
                    )),
                    #[cfg(feature = "p256")]
                    Some(iana::EllipticCurve::P_256) => {
                        let vk = p256::ecdsa::VerifyingKey::try_from(self)
                            .map_err(|_| signature::Error::from_source("Invalid P256 CoseKey"))?;
                        let signature = p256::ecdsa::Signature::from_slice(signature.as_slice())?;
                        vk.verify(msg, &signature)
                    }
                    #[cfg(not(feature = "p384"))]
                    Some(iana::EllipticCurve::P_384) => Err(signature::Error::from_source(
                        "You must turn on the 'p384' feature to use this",
                    )),
                    #[cfg(feature = "p384")]
                    Some(iana::EllipticCurve::P_384) => {
                        let vk = p384::ecdsa::VerifyingKey::try_from(self)
                            .map_err(|_| signature::Error::from_source("Invalid P384 CoseKey"))?;
                        let signature = p384::ecdsa::Signature::from_slice(signature.as_slice())?;
                        vk.verify(msg, &signature)
                    }
                    #[cfg(not(feature = "p521"))]
                    Some(iana::EllipticCurve::P_521) => Err(signature::Error::from_source(
                        "You must turn on the 'p521' feature to use this",
                    )),
                    #[cfg(feature = "p521")]
                    Some(iana::EllipticCurve::P_521) => {
                        let vk = p521::ecdsa::VerifyingKey::try_from(self)
                            .map_err(|_| signature::Error::from_source("Invalid P521 CoseKey"))?;
                        let signature = p521::ecdsa::Signature::from_slice(signature.as_slice())?;
                        vk.verify(msg, &signature)
                    }
                    _ => Err(signature::Error::from_source("Unsupported curve")),
                }
            }
            KeyType::Assigned(iana::KeyType::AKP) => match self.alg() {
                #[cfg(feature = "ml-dsa-44")]
                Some(iana::Algorithm::ML_DSA_44) => crate::mldsa::verify::<ml_dsa::MlDsa44>(self, msg, signature),
                #[cfg(not(feature = "ml-dsa-44"))]
                Some(iana::Algorithm::ML_DSA_44) => Err(signature::Error::from_source(
                    "You must turn on the 'ml-dsa-44' feature to use this",
                )),
                #[cfg(feature = "ml-dsa-65")]
                Some(iana::Algorithm::ML_DSA_65) => crate::mldsa::verify::<ml_dsa::MlDsa65>(self, msg, signature),
                #[cfg(not(feature = "ml-dsa-65"))]
                Some(iana::Algorithm::ML_DSA_65) => Err(signature::Error::from_source(
                    "You must turn on the 'ml-dsa-65' feature to use this",
                )),
                #[cfg(feature = "ml-dsa-87")]
                Some(iana::Algorithm::ML_DSA_87) => crate::mldsa::verify::<ml_dsa::MlDsa87>(self, msg, signature),
                #[cfg(not(feature = "ml-dsa-87"))]
                Some(iana::Algorithm::ML_DSA_87) => Err(signature::Error::from_source(
                    "You must turn on the 'ml-dsa-87' feature to use this",
                )),
                _ => Err(signature::Error::from_source("Unsupported algorithm")),
            },
            _ => Err(signature::Error::from_source("Unsupported key type")),
        }
    }
}

impl CoseKey {
    /// Length in bytes of a signature produced by this key, or `None` when unknown or unsupported.
    ///
    /// Does not depend on the enabled features: it only reads the key's 'kty', 'crv' and 'alg'.
    pub fn signature_len(&self) -> Option<usize> {
        match &self.kty {
            KeyType::Assigned(iana::KeyType::OKP | iana::KeyType::EC2) => match self.crv()? {
                // Ed25519: see https://www.rfc-editor.org/rfc/rfc8032#section-5.1.6
                // ECDSA is r || s, each the size of the curve: https://www.rfc-editor.org/rfc/rfc9053#section-2.1
                iana::EllipticCurve::Ed25519 | iana::EllipticCurve::P_256 => Some(2 * 32),
                // see https://www.rfc-editor.org/rfc/rfc8032#section-5.2.6
                iana::EllipticCurve::Ed448 => Some(114),
                iana::EllipticCurve::P_384 => Some(2 * 48),
                iana::EllipticCurve::P_521 => Some(2 * 66),
                _ => None,
            },
            // see FIPS 204, Table 2
            KeyType::Assigned(iana::KeyType::AKP) => match self.alg()? {
                iana::Algorithm::ML_DSA_44 => Some(2420),
                iana::Algorithm::ML_DSA_65 => Some(3309),
                iana::Algorithm::ML_DSA_87 => Some(4627),
                _ => None,
            },
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::elliptic_curve::Generate as _;

    #[test]
    fn should_sign_ed25519() {
        let msg = b"Hello world !";
        let sk = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let signature = sk.sign(msg).to_vec();
        let cose_key = CoseKey::try_from(&sk).unwrap();
        let cose_key_signature = cose_key.sign(msg);
        assert_eq!(signature, cose_key_signature);
    }

    #[test]
    fn should_verify_ed25519() {
        let msg = b"Hello world !";
        let sk = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let signature = sk.sign(msg).to_vec();
        let cose_key = CoseKey::try_from(&sk).unwrap();
        cose_key.verify(msg, &signature).unwrap();
    }

    #[test]
    fn should_sign_p256() {
        let msg = b"Hello world !";
        let sk = p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let signature = Signer::<p256::ecdsa::Signature>::sign(&sk, msg).to_vec();
        let cose_key = CoseKey::try_from(&sk).unwrap();
        let cose_key_signature = cose_key.sign(msg);
        assert_eq!(signature, cose_key_signature);
    }

    #[test]
    fn should_verify_p256() {
        let msg = b"Hello world !";
        let sk = p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let signature = Signer::<p256::ecdsa::Signature>::sign(&sk, msg).to_vec();
        let cose_key = CoseKey::try_from(&sk).unwrap();
        cose_key.verify(msg, &signature).unwrap();
    }

    #[test]
    fn should_sign_p384() {
        let msg = b"Hello world !";
        let sk = p384::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let signature = Signer::<p384::ecdsa::Signature>::sign(&sk, msg).to_vec();
        let cose_key = CoseKey::try_from(&sk).unwrap();
        let cose_key_signature = cose_key.sign(msg);
        assert_eq!(signature, cose_key_signature);
    }

    #[test]
    fn should_verify_p384() {
        let msg = b"Hello world !";
        let sk = p384::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let signature = Signer::<p384::ecdsa::Signature>::sign(&sk, msg).to_vec();
        let cose_key = CoseKey::try_from(&sk).unwrap();
        cose_key.verify(msg, &signature).unwrap();
    }

    #[test]
    fn should_sign_p521() {
        let msg = b"Hello world !";
        let sk = p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let signature = Signer::<p521::ecdsa::Signature>::sign(&sk, msg).to_vec();
        let cose_key = CoseKey::try_from(&sk).unwrap();
        let cose_key_signature = cose_key.sign(msg);
        assert_eq!(signature, cose_key_signature);
    }

    #[test]
    fn should_verify_p521() {
        let msg = b"Hello world !";
        let sk = p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let signature = Signer::<p521::ecdsa::Signature>::sign(&sk, msg).to_vec();
        let cose_key = CoseKey::try_from(&sk).unwrap();
        cose_key.verify(msg, &signature).unwrap();
    }

    macro_rules! ml_dsa_tests {
        ($sign:ident, $verify:ident, $params:ident) => {
            #[test]
            fn $sign() {
                let msg = b"Hello world !";
                let sk = ml_dsa::SigningKey::<ml_dsa::$params>::from_seed(&rand::random::<[u8; 32]>().into());
                let signature = ml_dsa::Signer::sign(&sk, msg).encode().to_vec();
                let cose_key = CoseKey::try_from(&sk).unwrap();
                let cose_key_signature = cose_key.sign(msg);
                assert_eq!(signature, cose_key_signature);
            }

            #[test]
            fn $verify() {
                let msg = b"Hello world !";
                let sk = ml_dsa::SigningKey::<ml_dsa::$params>::from_seed(&rand::random::<[u8; 32]>().into());
                let signature = ml_dsa::Signer::sign(&sk, msg).encode().to_vec();
                let cose_key = CoseKey::try_from(&sk).unwrap();
                cose_key.verify(msg, &signature).unwrap();

                // also from a public key
                let cose_key = CoseKey::try_from(ml_dsa::Keypair::verifying_key(&sk)).unwrap();
                cose_key.verify(msg, &signature).unwrap();
                assert!(cose_key.verify(b"another message", &signature).is_err());
            }
        };
    }

    ml_dsa_tests!(should_sign_ml_dsa_44, should_verify_ml_dsa_44, MlDsa44);
    ml_dsa_tests!(should_sign_ml_dsa_65, should_verify_ml_dsa_65, MlDsa65);
    ml_dsa_tests!(should_sign_ml_dsa_87, should_verify_ml_dsa_87, MlDsa87);

    #[test]
    fn ml_dsa_should_not_verify_across_parameter_sets() {
        let msg = b"Hello world !";
        let seed = rand::random::<[u8; 32]>();
        let sk_44 = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&seed.into());
        let sk_65 = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed.into());
        let sk_87 = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&seed.into());
        let cose_44 = CoseKey::try_from(&sk_44).unwrap();
        let cose_65 = CoseKey::try_from(&sk_65).unwrap();
        let cose_87 = CoseKey::try_from(&sk_87).unwrap();

        let (sig_44, sig_65, sig_87) = (cose_44.sign(msg), cose_65.sign(msg), cose_87.sign(msg));
        assert!(cose_65.verify(msg, &sig_44).is_err());
        assert!(cose_87.verify(msg, &sig_44).is_err());
        assert!(cose_44.verify(msg, &sig_65).is_err());
        assert!(cose_87.verify(msg, &sig_65).is_err());
        assert!(cose_44.verify(msg, &sig_87).is_err());
        assert!(cose_65.verify(msg, &sig_87).is_err());
    }

    #[test]
    fn signature_len_should_match_actual_signatures() {
        let msg = b"Hello world !";
        let assert_len = |cose_key: CoseKey| assert_eq!(cose_key.signature_len(), Some(cose_key.sign(msg).len()));

        assert_len(CoseKey::try_from(&ed25519_dalek::SigningKey::generate(&mut rand::rng())).unwrap());
        assert_len(CoseKey::try_from(&ed448_goldilocks::SigningKey::generate_from_rng(&mut rand::rng())).unwrap());
        assert_len(CoseKey::try_from(&p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng())).unwrap());
        assert_len(CoseKey::try_from(&p384::ecdsa::SigningKey::generate_from_rng(&mut rand::rng())).unwrap());
        assert_len(CoseKey::try_from(&p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng())).unwrap());
        let seed = rand::random::<[u8; 32]>();
        assert_len(CoseKey::try_from(&ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&seed.into())).unwrap());
        assert_len(CoseKey::try_from(&ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed.into())).unwrap());
        assert_len(CoseKey::try_from(&ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&seed.into())).unwrap());
    }
}
