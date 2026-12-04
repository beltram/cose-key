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
}
