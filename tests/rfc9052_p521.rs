//! P-521 / ES512 examples from [RFC 9052 Appendix C](https://www.rfc-editor.org/rfc/rfc9052#appendix-C)
//! and the [COSE WG examples](https://github.com/cose-wg/Examples) they are extracted from.
//!
//! * the 'bilbo.baggins@hobbiton.example' key from Appendix C.7.1 (public) and C.7.2 (private)
//! * the ES512 signature of the COSE_Sign from Appendix C.1.2
//! * the ES512 COSE_Sign1 from `ecdsa-examples/ecdsa-sig-03.json`

use cose_key::{CoseKey, CoseKeyError, reexports::ciborium};
use coset::{CborSerializable as _, CoseSign, CoseSign1, Label, TaggedCborSerializable as _, iana, iana::EnumI64 as _};
use signature::{Signer as _, Verifier as _};

const KID: &[u8] = b"bilbo.baggins@hobbiton.example";
/// `ceil(521 / 8)`, see https://www.rfc-editor.org/rfc/rfc9053#section-7.1.1
const COORDINATE_LENGTH: usize = 66;
/// `2 * ceil(521 / 8)`, see https://www.rfc-editor.org/rfc/rfc9053#section-2.1
const SIGNATURE_LENGTH: usize = 2 * COORDINATE_LENGTH;
const PAYLOAD: &[u8] = b"This is the content.";

struct Vector {
    public_key: Vec<u8>,
    private_key: Vec<u8>,
    sign: Vec<u8>,
    sign_to_be_signed: Vec<u8>,
    sign1: Vec<u8>,
    sign1_to_be_signed: Vec<u8>,
}

fn vector() -> Vector {
    let json: serde_json::Value = serde_json::from_str(include_str!("vectors/rfc9052-p521.json")).unwrap();
    let field = |name: &str| hex::decode(json.get(name).unwrap().as_str().unwrap()).unwrap();
    Vector {
        public_key: field("public_key"),
        private_key: field("private_key"),
        sign: field("sign"),
        sign_to_be_signed: field("sign_to_be_signed"),
        sign1: field("sign1"),
        sign1_to_be_signed: field("sign1_to_be_signed"),
    }
}

fn decode(bytes: &[u8]) -> CoseKey {
    ciborium::from_reader::<CoseKey, _>(bytes).unwrap()
}

fn param(key: &CoseKey, label: iana::Ec2KeyParameter) -> Vec<u8> {
    key.params
        .iter()
        .find_map(|(l, v)| (l == &Label::Int(label.to_i64())).then(|| v.as_bytes().unwrap().clone()))
        .unwrap()
}

fn set_param(key: &mut CoseKey, label: iana::Ec2KeyParameter, value: impl Into<ciborium::Value>) {
    let (_, v) = key
        .params
        .iter_mut()
        .find(|(l, _)| l == &Label::Int(label.to_i64()))
        .unwrap();
    *v = value.into();
}

/// Removes the leading byte of a parameter
fn truncate_param(key: &mut CoseKey, label: iana::Ec2KeyParameter) {
    let truncated = param(key, label).get(1..).unwrap().to_vec();
    set_param(key, label, truncated);
}

fn without_param(key: &CoseKey, label: iana::Ec2KeyParameter) -> CoseKey {
    let mut key = key.clone();
    key.params.retain(|(l, _)| l != &Label::Int(label.to_i64()));
    key
}

fn rfc_public_key() -> CoseKey {
    decode(&vector().public_key)
}

fn rfc_private_key() -> CoseKey {
    decode(&vector().private_key)
}

/// Appendix C.7.1
#[test]
fn should_decode_public_key() {
    let key = rfc_public_key();

    assert_eq!(key.kty, coset::KeyType::Assigned(iana::KeyType::EC2));
    assert_eq!(key.crv(), Some(iana::EllipticCurve::P_521));
    assert_eq!(key.key_id, KID);
    // the RFC example does not carry an 'alg'
    assert_eq!(key.alg(), None);
    assert!(key.is_public());

    // leading zero octets are preserved: x starts with 0x00 & y with 0x01
    let (x, y) = (
        param(&key, iana::Ec2KeyParameter::X),
        param(&key, iana::Ec2KeyParameter::Y),
    );
    assert_eq!((x.len(), y.len()), (COORDINATE_LENGTH, COORDINATE_LENGTH));
    assert_eq!((x.first(), y.first()), (Some(&0x00), Some(&0x01)));

    let pk = p521::PublicKey::try_from(&key).unwrap();
    let vk = p521::ecdsa::VerifyingKey::try_from(&key).unwrap();
    assert_eq!(p521::PublicKey::from(&vk), pk);

    // SEC1 uncompressed point is '04 || x || y'
    use p521::elliptic_curve::sec1::ToSec1Point as _;
    assert_eq!(pk.to_sec1_point(false).as_bytes(), [&[0x04][..], &x, &y].concat());
}

/// Appendix C.7.2
#[test]
fn should_decode_private_key() {
    let key = rfc_private_key();

    assert_eq!(key.kty, coset::KeyType::Assigned(iana::KeyType::EC2));
    assert_eq!(key.crv(), Some(iana::EllipticCurve::P_521));
    assert_eq!(key.key_id, KID);
    assert!(key.is_private());

    let d = param(&key, iana::Ec2KeyParameter::D);
    assert_eq!(d.len(), COORDINATE_LENGTH);
    assert_eq!(d.get(..2), Some(&[0x00, 0x08][..]));

    let sk = p521::SecretKey::try_from(&key).unwrap();
    assert_eq!(sk.to_bytes().as_slice(), &d[..]);

    let signing_key = p521::ecdsa::SigningKey::try_from(&key).unwrap();
    assert_eq!(signing_key.to_bytes().as_slice(), &d[..]);

    // public key derived from 'd' must be the one of Appendix C.7.1
    let rfc_pk = p521::PublicKey::try_from(&rfc_public_key()).unwrap();
    assert_eq!(sk.public_key(), rfc_pk);
    assert_eq!(signing_key.verifying_key(), &p521::ecdsa::VerifyingKey::from(&rfc_pk));

    // a private CoseKey can be used as a public one
    assert_eq!(p521::PublicKey::try_from(&key).unwrap(), rfc_pk);

    // and stripping the private part yields the RFC public key
    let mut public = key;
    public.as_public_cose_key();
    assert_eq!(public, rfc_public_key());
}

/// 'x' & 'y' are only RECOMMENDED for private keys, they are deduced from 'd' when absent
/// see https://www.rfc-editor.org/rfc/rfc9053#section-7.1.1
#[test]
fn should_deduce_public_point_from_d() {
    let key = without_param(
        &without_param(&rfc_private_key(), iana::Ec2KeyParameter::X),
        iana::Ec2KeyParameter::Y,
    );
    let bytes = key.into_inner().to_vec().unwrap();
    let decoded = decode(&bytes);

    assert_eq!(decoded, rfc_private_key());
}

#[test]
fn should_encode_key() {
    let rfc_private = rfc_private_key();
    let rfc_public = rfc_public_key();

    let sk = p521::SecretKey::try_from(&rfc_private).unwrap();

    // from the elliptic-curve types (no 'alg')
    let mut private = CoseKey::try_from(&sk).unwrap();
    private.key_id = KID.to_vec();
    assert_eq!(private, rfc_private);

    let mut public = CoseKey::try_from(&sk.public_key()).unwrap();
    public.key_id = KID.to_vec();
    assert_eq!(public, rfc_public);

    // from the ECDSA types, 'alg' is set to ES512
    let signing_key = p521::ecdsa::SigningKey::from(&sk);
    let mut private = CoseKey::try_from(&signing_key).unwrap();
    assert_eq!(private.alg(), Some(iana::Algorithm::ES512));
    private.key_id = KID.to_vec();
    private.alg = None;
    assert_eq!(private, rfc_private);

    let mut public = CoseKey::try_from(signing_key.verifying_key()).unwrap();
    assert_eq!(public.alg(), Some(iana::Algorithm::ES512));
    public.key_id = KID.to_vec();
    public.alg = None;
    assert_eq!(public, rfc_public);

    // and encodes back to the RFC bytes modulo map ordering
    let mut bytes = vec![];
    ciborium::into_writer(&public, &mut bytes).unwrap();
    assert_eq!(decode(&bytes), rfc_public);
    assert_eq!(bytes.len(), vector().public_key.len());
}

/// Appendix C.1.2, second signer
#[test]
fn should_verify_cose_sign() {
    let v = vector();
    let sign = CoseSign::from_tagged_slice(&v.sign).unwrap();
    let signature = sign.signatures.get(1).unwrap();

    assert_eq!(
        signature.protected.header.alg,
        Some(coset::Algorithm::Assigned(iana::Algorithm::ES512))
    );
    assert_eq!(signature.unprotected.key_id, KID);
    assert_eq!(signature.signature.len(), SIGNATURE_LENGTH);

    let tbs = sign.tbs_data(b"", signature);
    assert_eq!(tbs, v.sign_to_be_signed);

    // through the CoseKey
    rfc_public_key().verify(&tbs, &signature.signature).unwrap();
    rfc_private_key().verify(&tbs, &signature.signature).unwrap();
    sign.verify_signature(1, b"", |sig, data| rfc_public_key().verify(data, &sig.to_vec()))
        .unwrap();

    // through the RustCrypto types
    let vk = p521::ecdsa::VerifyingKey::try_from(&rfc_public_key()).unwrap();
    let sig = p521::ecdsa::Signature::from_slice(&signature.signature).unwrap();
    vk.verify(&tbs, &sig).unwrap();

    // tampering
    let mut tampered = tbs;
    *tampered.last_mut().unwrap() ^= 1;
    assert!(rfc_public_key().verify(&tampered, &signature.signature).is_err());
}

/// cose-wg/Examples ecdsa-examples/ecdsa-sig-03.json
#[test]
fn should_verify_cose_sign1() {
    let v = vector();
    let sign1 = CoseSign1::from_tagged_slice(&v.sign1).unwrap();

    assert_eq!(
        sign1.protected.header.alg,
        Some(coset::Algorithm::Assigned(iana::Algorithm::ES512))
    );
    assert_eq!(sign1.unprotected.key_id, KID);
    assert_eq!(sign1.payload.as_deref(), Some(PAYLOAD));
    assert_eq!(sign1.signature.len(), SIGNATURE_LENGTH);

    let tbs = sign1.tbs_data(b"");
    assert_eq!(tbs, v.sign1_to_be_signed);

    sign1
        .verify_signature(b"", |sig, data| rfc_public_key().verify(data, &sig.to_vec()))
        .unwrap();
}

/// RFC 9053 Section 2.1: deterministic ECDSA [RFC6979] SHOULD be used & the signature is 'I2OSP(R, n) | I2OSP(S, n)'
#[test]
fn should_sign() {
    let v = vector();
    let private = rfc_private_key();

    let signature = private.sign(&v.sign1_to_be_signed);
    assert_eq!(signature.len(), SIGNATURE_LENGTH);
    // deterministic
    assert_eq!(signature, private.sign(&v.sign1_to_be_signed));
    rfc_public_key().verify(&v.sign1_to_be_signed, &signature).unwrap();

    // same as signing with the RustCrypto type
    let signing_key = p521::ecdsa::SigningKey::try_from(&private).unwrap();
    let expected: p521::ecdsa::Signature = signing_key.sign(&v.sign1_to_be_signed);
    assert_eq!(signature, expected.to_vec());

    // and producing a COSE_Sign1 verifiable by the RFC public key
    let sign1 = coset::CoseSign1Builder::new()
        .protected(coset::HeaderBuilder::new().algorithm(iana::Algorithm::ES512).build())
        .unprotected(coset::HeaderBuilder::new().key_id(KID.to_vec()).build())
        .payload(PAYLOAD.to_vec())
        .create_signature(b"", |data| private.sign(data))
        .build();
    assert_eq!(sign1.tbs_data(b""), v.sign1_to_be_signed);
    let sign1 = CoseSign1::from_tagged_slice(&sign1.to_tagged_vec().unwrap()).unwrap();
    sign1
        .verify_signature(b"", |sig, data| rfc_public_key().verify(data, &sig.to_vec()))
        .unwrap();
}

/// RFC 9053 Section 2.1: "If the 'alg' field is present, it MUST match the ECDSA signature algorithm being used"
#[test]
fn should_reject_mismatching_alg() {
    let mut key = rfc_public_key();
    key.alg = Some(coset::Algorithm::Assigned(iana::Algorithm::ES256));
    assert!(matches!(
        p521::ecdsa::VerifyingKey::try_from(&key),
        Err(CoseKeyError::InvalidAlg(iana::Algorithm::ES512, iana::Algorithm::ES256))
    ));

    key.alg = Some(coset::Algorithm::Assigned(iana::Algorithm::ES512));
    p521::ecdsa::VerifyingKey::try_from(&key).unwrap();
}

/// RFC 9053 Section 7.1: "Applications MUST check that the curve and the key type are consistent and reject a key if
/// they are not". Inspired from cose-wg/Examples ecdsa-examples/ecdsa-04.json (ES512 with a P-256 key)
#[test]
fn should_reject_other_curves() {
    let mut key = rfc_public_key();
    set_param(
        &mut key,
        iana::Ec2KeyParameter::Crv,
        iana::EllipticCurve::P_256.to_i64(),
    );
    assert!(matches!(
        p521::PublicKey::try_from(&key),
        Err(CoseKeyError::UnknownCurve(1))
    ));

    // and a P-521 key is not a P-384 or P-256 one
    let key = rfc_public_key();
    assert!(matches!(
        p384::PublicKey::try_from(&key),
        Err(CoseKeyError::UnknownCurve(3))
    ));
    assert!(matches!(
        p256::PublicKey::try_from(&key),
        Err(CoseKeyError::UnknownCurve(3))
    ));

    // wrong key type
    let mut key = rfc_public_key();
    key.kty = coset::KeyType::Assigned(iana::KeyType::OKP);
    assert!(matches!(p521::PublicKey::try_from(&key), Err(CoseKeyError::InvalidKty)));
}

/// Leading zero octets MUST be preserved (RFC 9053 Section 7.1.1): stripping them is invalid
#[test]
fn should_reject_truncated_coordinates() {
    let key = rfc_private_key();
    for label in [
        iana::Ec2KeyParameter::X,
        iana::Ec2KeyParameter::Y,
        iana::Ec2KeyParameter::D,
    ] {
        let mut truncated = key.clone();
        truncate_param(&mut truncated, label);
        assert!(matches!(
            p521::ecdsa::SigningKey::try_from(&truncated),
            Err(CoseKeyError::InvalidKeyLength(COORDINATE_LENGTH, 65))
        ));
        assert!(matches!(
            p521::SecretKey::try_from(&truncated),
            Err(CoseKeyError::InvalidKeyLength(COORDINATE_LENGTH, 65))
        ));
    }

    let mut truncated = rfc_public_key();
    truncate_param(&mut truncated, iana::Ec2KeyParameter::X);
    assert!(matches!(
        p521::PublicKey::try_from(&truncated),
        Err(CoseKeyError::InvalidKeyLength(COORDINATE_LENGTH, 65))
    ));
}

/// A private key whose public point does not match 'd' is rejected
#[test]
fn should_reject_mismatching_private_key() {
    let mut key = rfc_private_key();
    let other = p521::SecretKey::from_slice(&[1; COORDINATE_LENGTH]).unwrap();
    set_param(&mut key, iana::Ec2KeyParameter::D, other.to_bytes().to_vec());
    assert!(matches!(
        p521::SecretKey::try_from(&key),
        Err(CoseKeyError::MismatchPrivateKey)
    ));
    assert!(matches!(
        p521::ecdsa::SigningKey::try_from(&key),
        Err(CoseKeyError::MismatchPrivateKey)
    ));
}
