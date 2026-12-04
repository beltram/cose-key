use super::*;
use coset::iana::{self};
use p521::elliptic_curve::sec1::ToSec1Point;
use std::ops::Deref;

/// Length in bytes of the 'x', 'y' & 'd' parameters.
///
/// Unlike P-256 & P-384, P-521 is not byte aligned: field elements (and scalars) are encoded on
/// `ceil(521 / 8) = 66` bytes with leading zero octets preserved
/// (see [RFC 9053 Section 7.1.1](https://www.rfc-editor.org/rfc/rfc9053#section-7.1.1) & SEC1 Section 2.3.5).
/// Hence, contrary to the other curves, we cannot compute it as `ORDER.bit_width() / 8` which would yield 65.
const COORDINATE_LENGTH: usize = {
    use p521::elliptic_curve::Curve as _;
    p521::NistP521::ORDER.as_ref().bit_width().div_ceil(8) as usize
};

impl CoseKeyExt for p521::ecdsa::VerifyingKey {
    fn alg() -> iana::Algorithm {
        iana::Algorithm::ES512
    }
}

impl EcdsaCoseKeyExt for p521::ecdsa::VerifyingKey {
    fn crv() -> iana::EllipticCurve {
        iana::EllipticCurve::P_521
    }
}

/// See https://datatracker.ietf.org/doc/html/rfc8152#section-8.1
impl TryFrom<&p521::PublicKey> for CoseKey {
    type Error = CoseKeyError;

    fn try_from(pk: &p521::PublicKey) -> Result<Self, Self::Error> {
        use p521::elliptic_curve::sec1::ToSec1Point as _;
        let point = pk.to_sec1_point(false);
        let (x, y) = (
            point.x().ok_or(Self::Error::InvalidP521Key)?,
            point.y().ok_or(Self::Error::InvalidP521Key)?,
        );
        Ok(Self(
            coset::CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_521, x.to_vec(), y.to_vec()).build(),
        ))
    }
}

impl TryFrom<p521::PublicKey> for CoseKey {
    type Error = CoseKeyError;

    fn try_from(pk: p521::PublicKey) -> Result<Self, Self::Error> {
        (&pk).try_into()
    }
}

impl TryFrom<&p521::SecretKey> for CoseKey {
    type Error = CoseKeyError;

    fn try_from(sk: &p521::SecretKey) -> Result<Self, Self::Error> {
        use p521::elliptic_curve::sec1::ToSec1Point as _;
        let point = sk.public_key().to_sec1_point(false);
        let (x, y) = (
            point.x().ok_or(Self::Error::InvalidP521Key)?,
            point.y().ok_or(Self::Error::InvalidP521Key)?,
        );
        let d = sk.to_bytes();
        Ok(Self(
            coset::CoseKeyBuilder::new_ec2_priv_key(iana::EllipticCurve::P_521, x.to_vec(), y.to_vec(), d.to_vec())
                .build(),
        ))
    }
}

impl TryFrom<p521::SecretKey> for CoseKey {
    type Error = CoseKeyError;

    fn try_from(sk: p521::SecretKey) -> Result<Self, Self::Error> {
        (&sk).try_into()
    }
}

impl TryFrom<&p521::ecdsa::VerifyingKey> for CoseKey {
    type Error = CoseKeyError;

    fn try_from(vk: &p521::ecdsa::VerifyingKey) -> Result<Self, Self::Error> {
        let point = vk.to_sec1_point(false);
        let (x, y) = (
            point.x().ok_or(Self::Error::InvalidP521Key)?,
            point.y().ok_or(Self::Error::InvalidP521Key)?,
        );
        Ok(Self(
            coset::CoseKeyBuilder::new_ec2_pub_key(iana::EllipticCurve::P_521, x.to_vec(), y.to_vec())
                .algorithm(iana::Algorithm::ES512)
                .build(),
        ))
    }
}

impl TryFrom<p521::ecdsa::VerifyingKey> for CoseKey {
    type Error = CoseKeyError;

    fn try_from(vk: p521::ecdsa::VerifyingKey) -> Result<Self, Self::Error> {
        (&vk).try_into()
    }
}

impl TryFrom<&p521::ecdsa::SigningKey> for CoseKey {
    type Error = CoseKeyError;

    fn try_from(sk: &p521::ecdsa::SigningKey) -> Result<Self, Self::Error> {
        let point = sk.verifying_key().to_sec1_point(false);
        let (x, y) = (
            point.x().ok_or(Self::Error::InvalidP521Key)?,
            point.y().ok_or(Self::Error::InvalidP521Key)?,
        );
        let d = sk.to_bytes();
        Ok(Self(
            coset::CoseKeyBuilder::new_ec2_priv_key(iana::EllipticCurve::P_521, x.to_vec(), y.to_vec(), d.to_vec())
                .algorithm(iana::Algorithm::ES512)
                .build(),
        ))
    }
}

impl TryFrom<p521::ecdsa::SigningKey> for CoseKey {
    type Error = CoseKeyError;

    fn try_from(sk: p521::ecdsa::SigningKey) -> Result<Self, Self::Error> {
        (&sk).try_into()
    }
}

/// Only when [KeyConfirmation] is a [KeyConfirmation::CoseKey]
impl TryFrom<&CoseKey> for p521::PublicKey {
    type Error = CoseKeyError;

    fn try_from(key: &CoseKey) -> Result<Self, Self::Error> {
        let coset::CoseKey { params, kty, .. } = &key.0;

        // verify kty
        if kty != &coset::KeyType::Assigned(iana::KeyType::EC2) {
            return Err(CoseKeyError::InvalidKty);
        }

        // verify curve
        let Some((_, Value::Integer(crv))) = params
            .iter()
            .find(|(k, _)| k == &Label::Int(iana::Ec2KeyParameter::Crv.to_i64()))
        else {
            return Err(CoseKeyError::MissingCrv);
        };
        let crv: i64 = (*crv).try_into().map_err(CoseKeyError::InvalidCborIntegerClaimKey)?;

        if crv != iana::EllipticCurve::P_521.to_i64() {
            return Err(CoseKeyError::UnknownCurve(crv));
        }

        // read x & y
        let Some((_, Value::Bytes(x))) = params
            .iter()
            .find(|(k, _)| k == &Label::Int(iana::Ec2KeyParameter::X.to_i64()))
        else {
            return Err(CoseKeyError::MissingPoint("Missing 'x' claim"));
        };

        let Some((_, Value::Bytes(y))) = params
            .iter()
            .find(|(k, _)| k == &Label::Int(iana::Ec2KeyParameter::Y.to_i64()))
        else {
            return Err(CoseKeyError::MissingPoint("Missing 'y' claim"));
        };

        const VERIFYING_KEY_LENGTH: usize = COORDINATE_LENGTH;

        #[allow(clippy::unnecessary_fallible_conversions)]
        let x = x[..]
            .try_into()
            .map_err(|_| CoseKeyError::InvalidKeyLength(VERIFYING_KEY_LENGTH, x.len()))?;
        #[allow(clippy::unnecessary_fallible_conversions)]
        let y = y[..]
            .try_into()
            .map_err(|_| CoseKeyError::InvalidKeyLength(VERIFYING_KEY_LENGTH, y.len()))?;

        use p521::elliptic_curve::sec1::FromSec1Point as _;

        let point = p521::Sec1Point::from_affine_coordinates(x, y, false);
        // we use this weird construct instead of `.into_option()` because a crate might enforce an
        // older version of subtle where the method is absent
        Option::from(Self::from_sec1_point(&point)).ok_or(CoseKeyError::InvalidP521Key)
    }
}

impl TryFrom<CoseKey> for p521::PublicKey {
    type Error = CoseKeyError;

    fn try_from(key: CoseKey) -> Result<Self, Self::Error> {
        (&key).try_into()
    }
}

impl TryFrom<&CoseKey> for p521::SecretKey {
    type Error = CoseKeyError;

    fn try_from(key: &CoseKey) -> Result<Self, Self::Error> {
        let coset::CoseKey { params, kty, .. } = &key.0;

        // verify kty
        if kty != &coset::KeyType::Assigned(iana::KeyType::EC2) {
            return Err(CoseKeyError::InvalidKty);
        }

        // verify curve
        let Some((_, Value::Integer(crv))) = params
            .iter()
            .find(|(k, _)| k == &Label::Int(iana::Ec2KeyParameter::Crv.to_i64()))
        else {
            return Err(CoseKeyError::MissingCrv);
        };
        let crv: i64 = (*crv).try_into().map_err(CoseKeyError::InvalidCborIntegerClaimKey)?;

        if crv != iana::EllipticCurve::P_521.to_i64() {
            return Err(CoseKeyError::UnknownCurve(crv));
        }

        // read x & y
        let Some((_, Value::Bytes(x))) = params
            .iter()
            .find(|(k, _)| k == &Label::Int(iana::Ec2KeyParameter::X.to_i64()))
        else {
            return Err(CoseKeyError::MissingPoint("Missing 'x' claim"));
        };

        let Some((_, Value::Bytes(y))) = params
            .iter()
            .find(|(k, _)| k == &Label::Int(iana::Ec2KeyParameter::Y.to_i64()))
        else {
            return Err(CoseKeyError::MissingPoint("Missing 'y' claim"));
        };

        // read d
        let Some((_, Value::Bytes(d))) = params
            .iter()
            .find(|(k, _)| k == &Label::Int(iana::Ec2KeyParameter::D.to_i64()))
        else {
            return Err(CoseKeyError::MissingPoint("Missing 'd' claim"));
        };

        const VERIFYING_KEY_LENGTH: usize = COORDINATE_LENGTH;
        const SIGNING_KEY_LENGTH: usize = COORDINATE_LENGTH;

        #[allow(clippy::unnecessary_fallible_conversions)]
        let x: [u8; VERIFYING_KEY_LENGTH] = x[..]
            .try_into()
            .map_err(|_| CoseKeyError::InvalidKeyLength(VERIFYING_KEY_LENGTH, x.len()))?;
        #[allow(clippy::unnecessary_fallible_conversions)]
        let y: [u8; VERIFYING_KEY_LENGTH] = y[..]
            .try_into()
            .map_err(|_| CoseKeyError::InvalidKeyLength(VERIFYING_KEY_LENGTH, y.len()))?;
        #[allow(clippy::unnecessary_fallible_conversions)]
        let d = d[..]
            .try_into()
            .map_err(|_| CoseKeyError::InvalidKeyLength(SIGNING_KEY_LENGTH, d.len()))?;

        let sk = Self::from_bytes(d).map_err(|_| CoseKeyError::InvalidP521Key)?;

        let point = sk.public_key().to_sec1_point(false);
        let (point_x, point_y) = (
            point.x().ok_or(Self::Error::InvalidP521Key)?,
            point.y().ok_or(Self::Error::InvalidP521Key)?,
        );
        if point_x.deref() != x || point_y.deref() != y {
            return Err(CoseKeyError::MismatchPrivateKey);
        }

        Ok(sk)
    }
}

impl TryFrom<CoseKey> for p521::SecretKey {
    type Error = CoseKeyError;

    fn try_from(key: CoseKey) -> Result<Self, Self::Error> {
        (&key).try_into()
    }
}

impl TryFrom<&CoseKey> for p521::ecdsa::VerifyingKey {
    type Error = CoseKeyError;

    fn try_from(key: &CoseKey) -> Result<Self, Self::Error> {
        // verify alg if present
        if let coset::CoseKey {
            alg: Some(Algorithm::Assigned(alg)),
            ..
        } = &key.0
            && *alg != iana::Algorithm::ES512
        {
            return Err(CoseKeyError::InvalidAlg(iana::Algorithm::ES512, *alg));
        };

        Ok(Self::from(p521::PublicKey::try_from(key)?))
    }
}

impl TryFrom<CoseKey> for p521::ecdsa::VerifyingKey {
    type Error = CoseKeyError;

    fn try_from(key: CoseKey) -> Result<Self, Self::Error> {
        (&key).try_into()
    }
}

impl TryFrom<&CoseKey> for p521::ecdsa::SigningKey {
    type Error = CoseKeyError;

    fn try_from(key: &CoseKey) -> Result<Self, Self::Error> {
        let coset::CoseKey { params, kty, .. } = &key.0;

        // verify kty
        if kty != &coset::KeyType::Assigned(iana::KeyType::EC2) {
            return Err(CoseKeyError::InvalidKty);
        }

        // verify curve
        let Some((_, Value::Integer(crv))) = params
            .iter()
            .find(|(k, _)| k == &Label::Int(iana::Ec2KeyParameter::Crv.to_i64()))
        else {
            return Err(CoseKeyError::MissingCrv);
        };
        let crv: i64 = (*crv).try_into().map_err(CoseKeyError::InvalidCborIntegerClaimKey)?;

        if crv != iana::EllipticCurve::P_521.to_i64() {
            return Err(CoseKeyError::UnknownCurve(crv));
        }

        // read x & y
        let Some((_, Value::Bytes(x))) = params
            .iter()
            .find(|(k, _)| k == &Label::Int(iana::Ec2KeyParameter::X.to_i64()))
        else {
            return Err(CoseKeyError::MissingPoint("Missing 'x' claim"));
        };

        let Some((_, Value::Bytes(y))) = params
            .iter()
            .find(|(k, _)| k == &Label::Int(iana::Ec2KeyParameter::Y.to_i64()))
        else {
            return Err(CoseKeyError::MissingPoint("Missing 'y' claim"));
        };

        // read d
        let Some((_, Value::Bytes(d))) = params
            .iter()
            .find(|(k, _)| k == &Label::Int(iana::Ec2KeyParameter::D.to_i64()))
        else {
            return Err(CoseKeyError::MissingPoint("Missing 'd' claim"));
        };

        const VERIFYING_KEY_LENGTH: usize = COORDINATE_LENGTH;
        const SIGNING_KEY_LENGTH: usize = COORDINATE_LENGTH;

        #[allow(clippy::unnecessary_fallible_conversions)]
        let x: [u8; VERIFYING_KEY_LENGTH] = x[..]
            .try_into()
            .map_err(|_| CoseKeyError::InvalidKeyLength(VERIFYING_KEY_LENGTH, x.len()))?;
        #[allow(clippy::unnecessary_fallible_conversions)]
        let y: [u8; VERIFYING_KEY_LENGTH] = y[..]
            .try_into()
            .map_err(|_| CoseKeyError::InvalidKeyLength(VERIFYING_KEY_LENGTH, y.len()))?;
        #[allow(clippy::unnecessary_fallible_conversions)]
        let d = d[..]
            .try_into()
            .map_err(|_| CoseKeyError::InvalidKeyLength(SIGNING_KEY_LENGTH, d.len()))?;

        let sk = Self::from_bytes(d).map_err(|_| CoseKeyError::InvalidP521Key)?;

        let point = sk.verifying_key().to_sec1_point(false);
        let (point_x, point_y) = (
            point.x().ok_or(Self::Error::InvalidP521Key)?,
            point.y().ok_or(Self::Error::InvalidP521Key)?,
        );
        if point_x.deref() != x || point_y.deref() != y {
            return Err(CoseKeyError::MismatchPrivateKey);
        }

        Ok(sk)
    }
}

impl TryFrom<CoseKey> for p521::ecdsa::SigningKey {
    type Error = CoseKeyError;

    fn try_from(key: CoseKey) -> Result<Self, Self::Error> {
        (&key).try_into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p521::elliptic_curve::Generate as _;

    #[test]
    fn public_key_should_roundtrip() {
        let pk = p521::SecretKey::generate_from_rng(&mut rand::rng()).public_key();
        let cose_key = CoseKey::try_from(pk).unwrap();
        let pk_from_cose = p521::PublicKey::try_from(&cose_key).unwrap();
        assert_eq!(pk, pk_from_cose);
    }

    #[test]
    fn secret_key_should_roundtrip() {
        let sk = p521::SecretKey::generate_from_rng(&mut rand::rng());
        let cose_key = CoseKey::try_from(&sk).unwrap();
        let sk_from_cose = p521::SecretKey::try_from(&cose_key).unwrap();
        assert_eq!(sk, sk_from_cose);
    }

    #[test]
    fn verifying_key_should_roundtrip() {
        let sk = p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let pk = sk.verifying_key();
        let cose_key = CoseKey::try_from(pk).unwrap();
        let pk_from_cose = p521::ecdsa::VerifyingKey::try_from(&cose_key).unwrap();
        assert_eq!(pk, &pk_from_cose);
    }

    #[test]
    fn signing_key_should_roundtrip() {
        let sk = p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let cose_key = CoseKey::try_from(&sk).unwrap();
        let sk_from_cose = p521::ecdsa::SigningKey::try_from(&cose_key).unwrap();
        assert_eq!(sk, sk_from_cose);
    }

    #[test]
    fn can_build_public_key_from_private_cose_key() {
        let sk = p521::ecdsa::SigningKey::generate_from_rng(&mut rand::rng());
        let cose_key = CoseKey::try_from(&sk).unwrap();
        p521::ecdsa::VerifyingKey::try_from(&cose_key).unwrap();

        let sk = p521::SecretKey::generate_from_rng(&mut rand::rng());
        let cose_key = CoseKey::try_from(&sk).unwrap();
        p521::PublicKey::try_from(&cose_key).unwrap();
    }
}
