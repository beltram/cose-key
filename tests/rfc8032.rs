#![allow(clippy::indexing_slicing)]
//! Ed448 test vectors from [RFC 8032 Section 7.4](https://www.rfc-editor.org/rfc/rfc8032#section-7.4)
//!
//! The vector with a non-empty context is omitted: COSE uses Ed448 with an empty context
//! (see [RFC 9053 Section 2.2](https://www.rfc-editor.org/rfc/rfc9053#section-2.2)).

use cose_key::{CoseKey, reexports::ciborium};
use coset::{CoseSign1, CoseSign1Builder, HeaderBuilder, TaggedCborSerializable as _, iana, iana::EnumI64 as _};
use ed448_goldilocks::{SigningKey, VerifyingKey};
use signature::{Signer as _, Verifier as _};

struct Vector {
    name: String,
    secret_key: Vec<u8>,
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

fn vectors() -> Vec<Vector> {
    let json: serde_json::Value = serde_json::from_str(include_str!("vectors/rfc8032-ed448.json")).unwrap();
    let vectors = json.get("vectors").unwrap().as_array().unwrap();
    assert_eq!(vectors.len(), 8);
    vectors
        .iter()
        .map(|v| {
            let field = |name: &str| hex::decode(v.get(name).unwrap().as_str().unwrap()).unwrap();
            Vector {
                name: v.get("name").unwrap().as_str().unwrap().to_string(),
                secret_key: field("secret_key"),
                public_key: field("public_key"),
                message: field("message"),
                signature: field("signature"),
            }
        })
        .collect()
}

fn param(key: &CoseKey, label: iana::OkpKeyParameter) -> Option<&[u8]> {
    key.params.iter().find_map(|(k, v)| {
        (k == &coset::Label::Int(label.to_i64()))
            .then(|| v.as_bytes().map(Vec::as_slice))
            .flatten()
    })
}

fn private_cose_key(v: &Vector) -> CoseKey {
    let sk = SigningKey::try_from(&v.secret_key[..]).unwrap();
    CoseKey::try_from(&sk).unwrap()
}

fn public_cose_key(v: &Vector) -> CoseKey {
    let vk = VerifyingKey::from_bytes(&v.public_key[..].try_into().unwrap()).unwrap();
    CoseKey::try_from(&vk).unwrap()
}

#[test]
fn should_encode_key() {
    for v in vectors() {
        let cose_key = private_cose_key(&v);
        assert_eq!(cose_key.kty, coset::KeyType::Assigned(iana::KeyType::OKP), "{}", v.name);
        assert_eq!(cose_key.alg(), Some(iana::Algorithm::EdDSA), "{}", v.name);
        assert_eq!(cose_key.crv(), Some(iana::EllipticCurve::Ed448), "{}", v.name);
        assert!(cose_key.is_private(), "{}", v.name);
        assert_eq!(
            param(&cose_key, iana::OkpKeyParameter::D),
            Some(&v.secret_key[..]),
            "{}",
            v.name
        );
        // the public key derived from the secret key matches the RFC's
        assert_eq!(
            param(&cose_key, iana::OkpKeyParameter::X),
            Some(&v.public_key[..]),
            "{}",
            v.name
        );

        let public = public_cose_key(&v);
        assert!(public.is_public(), "{}", v.name);
        assert_eq!(
            param(&public, iana::OkpKeyParameter::X),
            Some(&v.public_key[..]),
            "{}",
            v.name
        );
        assert_eq!(param(&public, iana::OkpKeyParameter::D), None, "{}", v.name);

        let mut stripped = cose_key;
        stripped.as_public_cose_key();
        assert_eq!(stripped, public, "{}", v.name);
    }
}

#[test]
fn should_decode_key() {
    for v in vectors() {
        let cose_key = private_cose_key(&v);

        let mut bytes = vec![];
        ciborium::into_writer(&cose_key, &mut bytes).unwrap();
        let decoded = ciborium::from_reader::<CoseKey, _>(&bytes[..]).unwrap();
        assert_eq!(decoded, cose_key, "{}", v.name);

        let sk = SigningKey::try_from(&decoded).unwrap();
        assert_eq!(&sk.as_bytes()[..], &v.secret_key[..], "{}", v.name);
        let vk = VerifyingKey::try_from(&decoded).unwrap();
        assert_eq!(&vk.as_bytes()[..], &v.public_key[..], "{}", v.name);

        // without 'x', the public key is deduced from 'd'
        let mut slim = vec![];
        ciborium::into_writer(&cose_key.as_slim(), &mut slim).unwrap();
        let decoded = ciborium::from_reader::<CoseKey, _>(&slim[..]).unwrap();
        assert_eq!(
            param(&decoded, iana::OkpKeyParameter::X),
            Some(&v.public_key[..]),
            "{}",
            v.name
        );
        assert_eq!(SigningKey::try_from(&decoded).unwrap(), sk, "{}", v.name);
    }
}

#[test]
fn should_sign() {
    for v in vectors() {
        // Ed448 is deterministic so signing reproduces the RFC signature
        let signature = private_cose_key(&v).sign(&v.message);
        assert_eq!(signature, v.signature, "{}", v.name);
    }
}

#[test]
fn should_verify() {
    for v in vectors() {
        public_cose_key(&v).verify(&v.message, &v.signature).unwrap();
        private_cose_key(&v).verify(&v.message, &v.signature).unwrap();

        // tampered message must fail
        let mut tampered = v.message.clone();
        tampered.push(0);
        assert!(
            public_cose_key(&v).verify(&tampered, &v.signature).is_err(),
            "{}",
            v.name
        );

        // tampered signature must fail
        let mut tampered = v.signature.clone();
        tampered[0] ^= 1;
        assert!(public_cose_key(&v).verify(&v.message, &tampered).is_err(), "{}", v.name);
    }
}

#[test]
fn should_not_verify_with_another_key() {
    let vectors = vectors();
    for (a, b) in vectors.iter().zip(vectors.iter().skip(1)) {
        assert!(
            public_cose_key(b).verify(&a.message, &a.signature).is_err(),
            "{}",
            a.name
        );
    }
}

#[test]
fn should_sign_and_verify_cose_sign1() {
    for v in vectors() {
        let private = private_cose_key(&v);
        let public = public_cose_key(&v);

        for alg in [iana::Algorithm::EdDSA, iana::Algorithm::Ed448] {
            let sign1 = CoseSign1Builder::new()
                .protected(HeaderBuilder::new().algorithm(alg).build())
                .payload(v.message.clone())
                .create_signature(b"", |tbs| private.sign(tbs))
                .build();

            let sign1 = CoseSign1::from_tagged_slice(&sign1.to_tagged_vec().unwrap()).unwrap();
            sign1
                .verify_signature(b"", |sig, tbs| public.verify(tbs, &sig.to_vec()))
                .unwrap();
        }
    }
}
