use crate::EcdsaCoseKeyExt;
use coset::iana;
use signature::{Keypair, KeypairRef};

mod error;

pub use error::CoseKeySetError;

/// A COSE Key Set as defined in [RFC 8152](https://datatracker.ietf.org/doc/html/rfc8152#section-7) see also jwks we should have the same invariants https://datatracker.ietf.org/doc/html/rfc7517#section-5
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CoseKeySet(Vec<crate::CoseKey>);

impl CoseKeySet {
    pub fn builder() -> CoseKeySetBuilder {
        CoseKeySetBuilder::default()
    }

    pub fn all_ecc_keys<V: EcdsaCoseKeyExt>(&self) -> impl Iterator<Item = &crate::CoseKey> {
        self.0
            .iter()
            .filter(|&k| k.alg() == Some(V::alg()) && k.crv() == Some(V::crv()))
    }

    pub fn find_keys(&self, alg: &iana::Algorithm) -> impl Iterator<Item = &crate::CoseKey> {
        self.0.iter().filter(move |&k| k.alg() == Some(*alg))
    }

    /// Only keeps the keys of algorithm `alg`.
    ///
    /// Call it with the 'alg' of a token before verifying its signature: some algorithms share a signature length (e.g.
    /// Ed25519 & P-256) and the set would otherwise verify it with any key of that length, whatever the token claims.
    pub fn retain(&mut self, alg: &iana::Algorithm) {
        self.0.retain(|k| k.alg() == Some(*alg));
    }
}

#[cfg(feature = "signature")]
impl CoseKeySet {
    /// Keys whose signature length matches the one of `signature`: the only ones that could have produced it
    pub fn signature_candidates<'a>(&'a self, signature: &'a [u8]) -> impl Iterator<Item = &'a crate::CoseKey> {
        self.0
            .iter()
            .filter(move |k| k.signature_len() == Some(signature.len()))
    }
}

/// Verifies the signature against every key of the set which could have produced it (see [CoseKeySet::signature_candidates])
#[cfg(feature = "signature")]
impl signature::Verifier<Vec<u8>> for CoseKeySet {
    fn verify(&self, msg: &[u8], signature: &Vec<u8>) -> Result<(), signature::Error> {
        let mut candidates = self.signature_candidates(signature).peekable();
        if candidates.peek().is_none() {
            return Err(signature::Error::from_source(
                "No key in the CoseKeySet matches the signature length",
            ));
        }
        if candidates.any(|key| key.verify(msg, signature).is_ok()) {
            Ok(())
        } else {
            Err(signature::Error::new())
        }
    }
}

impl std::ops::Deref for CoseKeySet {
    type Target = [crate::CoseKey];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[derive(Default)]
pub struct CoseKeySetBuilder {
    keys: indexmap::IndexSet<crate::CoseKey>,
}

impl CoseKeySetBuilder {
    // fluent builder
    pub fn with<K, S>(mut self, key: &K) -> Result<Self, CoseKeySetError>
    where
        K: signature::Verifier<S>,
        for<'a> &'a K: TryInto<crate::CoseKey, Error: Into<CoseKeySetError>>,
    {
        self.and(key)?;
        Ok(self)
    }

    /// use this in iterators
    pub fn and<K, S>(&mut self, key: &K) -> Result<(), CoseKeySetError>
    where
        K: signature::Verifier<S>,
        for<'a> &'a K: TryInto<crate::CoseKey, Error: Into<CoseKeySetError>>,
    {
        let cose_key = key.try_into().map_err(Into::into)?;
        if cose_key.is_private() {
            return Err(CoseKeySetError::PrivateKey);
        }
        if !self.keys.insert(cose_key) {
            return Err(CoseKeySetError::DuplicateKey);
        }
        Ok(())
    }

    // fluent builder
    pub fn with_signing_key<K>(mut self, key: &K) -> Result<Self, CoseKeySetError>
    where
        K: KeypairRef,
        <K as KeypairRef>::VerifyingKey: TryInto<crate::CoseKey, Error: Into<CoseKeySetError>>,
    {
        self.and_signing_key(key)?;
        Ok(self)
    }

    /// use this in iterators
    pub fn and_signing_key<K>(&mut self, key: &K) -> Result<(), CoseKeySetError>
    where
        K: KeypairRef,
        <K as KeypairRef>::VerifyingKey: TryInto<crate::CoseKey, Error: Into<CoseKeySetError>>,
    {
        if !self.keys.insert(key.verifying_key().try_into().map_err(Into::into)?) {
            return Err(CoseKeySetError::DuplicateKey);
        }
        Ok(())
    }

    // fluent builder
    /// WARNING: do not put a private key in here !
    pub fn with_cose_key(mut self, key: crate::CoseKey) -> Result<Self, CoseKeySetError> {
        self.and_cose_key(key)?;
        Ok(self)
    }

    /// use this in iterators
    pub fn and_cose_key(&mut self, key: crate::CoseKey) -> Result<(), CoseKeySetError> {
        if cfg!(debug_assertions) && key.is_private() {
            panic!("Private keys should never be used in a CoseKeySet generally meant to be public");
        }
        if !self.keys.insert(key) {
            return Err(CoseKeySetError::DuplicateKey);
        }
        Ok(())
    }

    pub fn build(self) -> CoseKeySet {
        CoseKeySet(self.keys.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::{Value, cbor};
    use p256::elliptic_curve::Generate as _;

    wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_support_ed25519_keys() {
        let key_a = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let key_b = ed25519_dalek::SigningKey::generate(&mut rand::rng());

        let keyset = CoseKeySet::builder()
            .with_signing_key(&key_a)
            .unwrap()
            .with(&key_b.verifying_key())
            .unwrap()
            .build();

        Value::serialized(&keyset).unwrap();

        assert_eq!(keyset.all_ecc_keys::<ed25519_dalek::VerifyingKey>().count(), 2);
        assert_eq!(keyset.all_ecc_keys::<p256::ecdsa::VerifyingKey>().count(), 0);
        assert_eq!(keyset.all_ecc_keys::<p384::ecdsa::VerifyingKey>().count(), 0);
        assert_eq!(keyset.all_ecc_keys::<p521::ecdsa::VerifyingKey>().count(), 0);
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_support_p256_keys() {
        let key_a = p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let key_b = p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());

        let keyset = CoseKeySet::builder()
            .with_signing_key(&key_a)
            .unwrap()
            .with::<_, p256::ecdsa::Signature>(key_b.as_ref())
            .unwrap()
            .build();

        Value::serialized(&keyset).unwrap();

        assert_eq!(keyset.all_ecc_keys::<ed25519_dalek::VerifyingKey>().count(), 0);
        assert_eq!(keyset.all_ecc_keys::<p256::ecdsa::VerifyingKey>().count(), 2);
        assert_eq!(keyset.all_ecc_keys::<p384::ecdsa::VerifyingKey>().count(), 0);
        assert_eq!(keyset.all_ecc_keys::<p521::ecdsa::VerifyingKey>().count(), 0);
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_support_p384_keys() {
        let key_a = p384::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let key_b = p384::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());

        let keyset = CoseKeySet::builder()
            .with_signing_key(&key_a)
            .unwrap()
            .with::<_, p384::ecdsa::Signature>(key_b.as_ref())
            .unwrap()
            .build();

        Value::serialized(&keyset).unwrap();

        assert_eq!(keyset.all_ecc_keys::<ed25519_dalek::VerifyingKey>().count(), 0);
        assert_eq!(keyset.all_ecc_keys::<p256::ecdsa::VerifyingKey>().count(), 0);
        assert_eq!(keyset.all_ecc_keys::<p384::ecdsa::VerifyingKey>().count(), 2);
        assert_eq!(keyset.all_ecc_keys::<p521::ecdsa::VerifyingKey>().count(), 0);
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_support_p521_keys() {
        let key_a = p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let key_b = p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());

        let keyset = CoseKeySet::builder()
            .with_signing_key(&key_a)
            .unwrap()
            .with::<_, p521::ecdsa::Signature>(key_b.as_ref())
            .unwrap()
            .build();

        Value::serialized(&keyset).unwrap();

        assert_eq!(keyset.all_ecc_keys::<ed25519_dalek::VerifyingKey>().count(), 0);
        assert_eq!(keyset.all_ecc_keys::<p256::ecdsa::VerifyingKey>().count(), 0);
        assert_eq!(keyset.all_ecc_keys::<p384::ecdsa::VerifyingKey>().count(), 0);
        assert_eq!(keyset.all_ecc_keys::<p521::ecdsa::VerifyingKey>().count(), 2);
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_be_versatile() {
        let ed25519_key_a = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let ed25519_key_b = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let p256_key_a = p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let p256_key_b = p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let p384_key_a = p384::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let p384_key_b = p384::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let p521_key_a = p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let p521_key_b = p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());

        let keyset = CoseKeySet::builder()
            .with_signing_key(&ed25519_key_a)
            .unwrap()
            .with(&ed25519_key_b.verifying_key())
            .unwrap()
            .with_signing_key(&p256_key_a)
            .unwrap()
            .with::<_, p256::ecdsa::Signature>(p256_key_b.as_ref())
            .unwrap()
            .with_signing_key(&p384_key_a)
            .unwrap()
            .with::<_, p384::ecdsa::Signature>(p384_key_b.as_ref())
            .unwrap()
            .with_signing_key(&p521_key_a)
            .unwrap()
            .with::<_, p521::ecdsa::Signature>(p521_key_b.as_ref())
            .unwrap()
            .build();

        Value::serialized(&keyset).unwrap();

        assert_eq!(keyset.all_ecc_keys::<ed25519_dalek::VerifyingKey>().count(), 2);
        assert_eq!(keyset.all_ecc_keys::<p256::ecdsa::VerifyingKey>().count(), 2);
        assert_eq!(keyset.all_ecc_keys::<p384::ecdsa::VerifyingKey>().count(), 2);
        assert_eq!(keyset.all_ecc_keys::<p521::ecdsa::VerifyingKey>().count(), 2);
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_work_on_rfc_appendix_1() {
        use coset::iana;

        let (meriadoc, meriadoc_x, meriadoc_y, meriadoc_kid) = {
            let x = hex::decode("65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d").unwrap();
            let y = hex::decode("1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c").unwrap();
            let kid = b"meriadoc.brandybuck@buckland.example".to_vec();
            let key = coset::CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_256, x.clone(), y.clone())
                .key_id(kid.clone())
                .build();
            let key = crate::CoseKey::from(key);
            (key, Value::Bytes(x), Value::Bytes(y), Value::Bytes(kid))
        };

        let (peregrin, peregrin_x, peregrin_y, peregrin_kid) = {
            let x = hex::decode("98f50a4ff6c05861c8860d13a638ea56c3f5ad7590bbfbf054e1c7b4d91d6280").unwrap();
            let y = hex::decode("f01400b089867804b8e9fc96c3932161f1934f4223069170d924b7e03bf822bb").unwrap();
            let kid = b"peregrin.took@tuckborough.example".to_vec();
            let key = coset::CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_256, x.clone(), y.clone())
                .key_id(kid.clone())
                .build();
            let key = crate::CoseKey::from(key);
            (key, Value::Bytes(x), Value::Bytes(y), Value::Bytes(kid))
        };

        let (bilbo, bilbo_x, bilbo_y, bilbo_kid) = {
            let x = hex::decode("0072992cb3ac08ecf3e5c63dedec0d51a8c1f79ef2f82f94f3c737bf5de7986671eac625fe8257bbd0394644caaa3aaf8f27a4585fbbcad0f2457620085e5c8f42ad").unwrap();
            let y = hex::decode("01dca6947bce88bc5790485ac97427342bc35f887d86d65a089377e247e60baa55e4e8501e2ada5724ac51d6909008033ebc10ac999b9d7f5cc2519f3fe1ea1d9475").unwrap();
            let kid = b"bilbo.baggins@hobbiton.example".to_vec();
            let key = coset::CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_521, x.clone(), y.clone())
                .key_id(kid.clone())
                .build();
            let key = crate::CoseKey::from(key);
            (key, Value::Bytes(x), Value::Bytes(y), Value::Bytes(kid))
        };

        let (eleven, eleven_x, eleven_y, eleven_kid) = {
            let x = hex::decode("bac5b11cad8f99f9c72b05cf4b9e26d244dc189f745228255a219a86d6a09eff").unwrap();
            let y = hex::decode("20138bf82dc1b6d562be0fa54ab7804a3a64b6d72ccfed6b6fb6ed28bbfc117e").unwrap();
            let kid = b"11".to_vec();
            let key = coset::CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_256, x.clone(), y.clone())
                .key_id(kid.clone())
                .build();
            let key = crate::CoseKey::from(key);
            (key, Value::Bytes(x), Value::Bytes(y), Value::Bytes(kid))
        };

        assert!(matches!(
            CoseKeySet::builder()
                .with_cose_key(meriadoc.clone())
                .unwrap()
                .with_cose_key(meriadoc.clone()),
            Err(CoseKeySetError::DuplicateKey)
        ));

        let keyset = CoseKeySet::builder()
            .with_cose_key(meriadoc)
            .unwrap()
            .with_cose_key(peregrin)
            .unwrap()
            .with_cose_key(bilbo)
            .unwrap()
            .with_cose_key(eleven)
            .unwrap()
            .build();
        let keyset = Value::serialized(&keyset).unwrap();

        let expected = cbor!([
            { 1 => 2, 2 => meriadoc_kid, -1 => 1 ,-2 => meriadoc_x ,-3 => meriadoc_y },
            { 1 => 2, 2 => peregrin_kid, -1 => 1 ,-2 => peregrin_x ,-3 => peregrin_y },
            { 1 => 2, 2 => bilbo_kid, -1 => 3 ,-2 => bilbo_x ,-3 => bilbo_y },
            { 1 => 2, 2 => eleven_kid, -1 => 1 ,-2 => eleven_x ,-3 => eleven_y },
        ])
        .unwrap();
        assert_eq!(expected, keyset);
    }

    #[test]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn should_reject_duplicates() {
        let key_a = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        assert!(matches!(
            CoseKeySet::builder()
                .with_signing_key(&key_a)
                .unwrap()
                .with_signing_key(&key_a),
            Err(CoseKeySetError::DuplicateKey)
        ));
        assert!(matches!(
            CoseKeySet::builder()
                .with_signing_key(&key_a)
                .unwrap()
                .with(&key_a.verifying_key()),
            Err(CoseKeySetError::DuplicateKey)
        ));
    }

    mod verifier {
        use super::*;
        use signature::{Signer as _, Verifier as _};

        const MSG: &[u8] = b"Hello world !";

        /// (signing key, public key) pairs
        struct Keys {
            ed25519: (crate::CoseKey, crate::CoseKey),
            p256: (crate::CoseKey, crate::CoseKey),
            p384: (crate::CoseKey, crate::CoseKey),
            p521: (crate::CoseKey, crate::CoseKey),
            ml_dsa_44: (crate::CoseKey, crate::CoseKey),
        }

        impl Keys {
            fn generate() -> Self {
                let ed25519 = ed25519_dalek::SigningKey::generate(&mut rand::rng());
                let p256 = p256::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
                let p384 = p384::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
                let p521 = p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
                let ml_dsa_44 = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&rand::random::<[u8; 32]>().into());
                Self {
                    ed25519: (
                        (&ed25519).try_into().unwrap(),
                        ed25519.verifying_key().try_into().unwrap(),
                    ),
                    p256: ((&p256).try_into().unwrap(), p256.verifying_key().try_into().unwrap()),
                    p384: ((&p384).try_into().unwrap(), p384.verifying_key().try_into().unwrap()),
                    p521: ((&p521).try_into().unwrap(), p521.verifying_key().try_into().unwrap()),
                    ml_dsa_44: (
                        (&ml_dsa_44).try_into().unwrap(),
                        signature::Keypair::verifying_key(&ml_dsa_44).try_into().unwrap(),
                    ),
                }
            }

            fn all(&self) -> [&(crate::CoseKey, crate::CoseKey); 5] {
                [&self.ed25519, &self.p256, &self.p384, &self.p521, &self.ml_dsa_44]
            }

            fn keyset(&self) -> CoseKeySet {
                self.all()
                    .into_iter()
                    .try_fold(CoseKeySet::builder(), |b, (_, pk)| b.with_cose_key(pk.clone()))
                    .unwrap()
                    .build()
            }
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn should_verify_signature_from_any_key_in_the_set() {
            let keys = Keys::generate();
            let keyset = keys.keyset();
            for (sk, _) in keys.all() {
                let signature = sk.sign(MSG);
                keyset.verify(MSG, &signature).unwrap();
                assert!(keyset.verify(b"another message", &signature).is_err());
            }
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn should_not_verify_signature_from_a_key_outside_the_set() {
            let keyset = Keys::generate().keyset();
            for (sk, _) in Keys::generate().all() {
                assert!(keyset.verify(MSG, &sk.sign(MSG)).is_err());
            }
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn should_reject_signature_with_unknown_length() {
            let keyset = Keys::generate().keyset();
            assert!(keyset.signature_candidates(&[0u8; 65]).next().is_none());
            assert!(keyset.verify(MSG, &vec![0u8; 65]).is_err());
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn retain_should_only_keep_keys_of_the_algorithm() {
            let keys = Keys::generate();
            let mut keyset = keys.keyset();
            keyset.retain(&iana::Algorithm::ES256);
            assert_eq!(keyset.iter().collect::<Vec<_>>(), [&keys.p256.1]);

            keyset.retain(&iana::Algorithm::EdDSA);
            assert!(keyset.is_empty());
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn retain_should_not_verify_signature_of_another_algorithm() {
            let keys = Keys::generate();
            // Ed25519 and P-256 signatures are both 64 bytes: a set with both keys verifies either signature
            let ed25519_signature = keys.ed25519.0.sign(MSG);
            let p256_signature = keys.p256.0.sign(MSG);
            keys.keyset().verify(MSG, &ed25519_signature).unwrap();
            keys.keyset().verify(MSG, &p256_signature).unwrap();

            // a token claiming ES256 is only verified with the P-256 key
            let mut keyset = keys.keyset();
            keyset.retain(&iana::Algorithm::ES256);
            keyset.verify(MSG, &p256_signature).unwrap();
            assert!(keyset.verify(MSG, &ed25519_signature).is_err());
        }

        #[test]
        #[wasm_bindgen_test::wasm_bindgen_test]
        fn should_triage_candidates_by_signature_length() {
            let keys = Keys::generate();
            let keyset = keys.keyset();

            // Ed25519 and P-256 signatures are both 64 bytes
            let candidates = keyset.signature_candidates(&[0u8; 64]).collect::<Vec<_>>();
            assert_eq!(candidates, [&keys.ed25519.1, &keys.p256.1]);

            for (sk, pk) in [&keys.p384, &keys.p521, &keys.ml_dsa_44] {
                let signature = sk.sign(MSG);
                let candidates = keyset.signature_candidates(&signature).collect::<Vec<_>>();
                assert_eq!(candidates, [pk]);
            }
        }
    }
}
