#[cfg(feature = "bls")]
mod bls;
mod codec;
#[cfg(feature = "confirmation")]
pub mod confirmation;
#[cfg(feature = "p256")]
mod ecdsa_p256;
#[cfg(feature = "p384")]
mod ecdsa_p384;
#[cfg(feature = "p521")]
mod ecdsa_p521;
#[cfg(feature = "ed25519")]
mod eddsa_ed25519;
#[cfg(feature = "ed448")]
mod eddsa_ed448;
mod error;
#[cfg(feature = "keyset")]
pub mod keyset;
#[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
mod mldsa;
#[cfg(feature = "pem")]
mod pem;
#[cfg(feature = "signature")]
mod signature;
#[cfg(feature = "thumbprint")]
pub mod thumbprint;

// 'sha2' is enabled by 'thumbprint' but only used when 'confirmation' is enabled too
#[cfg(all(feature = "thumbprint", not(feature = "confirmation")))]
use sha2 as _;

mod debug;
mod eq;

pub mod reexports {
    pub use ciborium;
    pub use coset;
}

use ciborium::Value;
use coset::{Algorithm, KeyOperation, KeyType, Label, iana, iana::EnumI64};
pub use error::CoseKeyError;

#[derive(Clone)]
#[repr(transparent)]
pub struct CoseKey(coset::CoseKey);

#[cfg(feature = "zeroize")]
impl zeroize::ZeroizeOnDrop for CoseKey {}

#[cfg(feature = "zeroize")]
impl zeroize::Zeroize for CoseKey {
    fn zeroize(&mut self) {
        self.base_iv.zeroize();
        // zeroizing the param values is enough, this is where the ECC points live
        for (_, value) in &mut self.params {
            zeroize_value(value)
        }
    }
}

#[cfg(feature = "zeroize")]
fn zeroize_value(value: &mut Value) {
    use zeroize::Zeroize as _;
    match value {
        Value::Bytes(b) => b.zeroize(),
        Value::Text(s) => s.zeroize(),
        Value::Tag(_, v) => zeroize_value(v.as_mut()),
        Value::Array(array) => {
            for v in array {
                zeroize_value(v);
            }
        }
        Value::Map(map) => {
            for (k, v) in map {
                zeroize_value(k);
                zeroize_value(v);
            }
        }
        _ => {}
    }
}

impl std::hash::Hash for CoseKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        match &self.kty {
            KeyType::Assigned(i) => i.to_i64().hash(state),
            KeyType::Text(s) => s.hash(state),
        };
        self.key_id.hash(state);
        match &self.alg {
            Some(Algorithm::PrivateUse(i)) => i.hash(state),
            Some(Algorithm::Assigned(i)) => i.to_i64().hash(state),
            Some(Algorithm::Text(s)) => s.hash(state),
            None => {}
        }
        for ops in &self.key_ops {
            match ops {
                KeyOperation::Assigned(i) => i.to_i64().hash(state),
                KeyOperation::Text(s) => s.hash(state),
            }
        }
        self.base_iv.hash(state);
        for (label, value) in &self.params {
            match label {
                Label::Int(i) => i.hash(state),
                Label::Text(s) => s.hash(state),
            }
            hash_value(value, state);
        }
    }
}

// SAFETY: so far no float has been IANA registered (could be for private use though). So it's kinda fine to do this.
impl Eq for CoseKey {}

fn hash_value<H: std::hash::Hasher>(value: &Value, state: &mut H) {
    use std::hash::Hash as _;
    match value {
        Value::Integer(i) => {
            let _ = i64::try_from(*i).inspect(|i| i.hash(state));
        }
        Value::Bytes(b) => {
            b.hash(state);
        }
        Value::Float(f) => f.to_be_bytes().hash(state),
        Value::Text(s) => s.hash(state),
        Value::Bool(b) => b.hash(state),
        Value::Tag(tag, v) => {
            tag.hash(state);
            hash_value(v, state);
        }
        Value::Array(array) => {
            for e in array {
                hash_value(e, state);
            }
        }
        Value::Map(map) => {
            for (k, v) in map {
                hash_value(k, state);
                hash_value(v, state);
            }
        }
        _ => {}
    };
}

/// Accessors
impl CoseKey {
    pub fn into_inner(self) -> coset::CoseKey {
        self.0
    }

    pub fn alg(&self) -> Option<iana::Algorithm> {
        self.alg.as_ref().and_then(|a| match a {
            Algorithm::Assigned(i) => iana::Algorithm::from_i64(i.to_i64()),
            _ => None,
        })
    }

    pub fn crv(&self) -> Option<iana::EllipticCurve> {
        self.params
            .iter()
            .find_map(|(k, v)| matches!(k, Label::Int(i) if *i == iana::OkpKeyParameter::Crv.to_i64()).then_some(v))
            .and_then(Value::as_integer)
            .and_then(|i| i64::try_from(i).ok())
            .and_then(iana::EllipticCurve::from_i64)
    }

    /// Turns a secret/signing CoseKey into a public/verifying CoseKey
    pub fn as_public_cose_key(&mut self) {
        match self.kty {
            KeyType::Assigned(iana::KeyType::OKP) => self
                .params
                .retain(|(label, _)| label != &Label::Int(iana::OkpKeyParameter::D.to_i64())),
            KeyType::Assigned(iana::KeyType::EC2) => self
                .params
                .retain(|(label, _)| label != &Label::Int(iana::Ec2KeyParameter::D.to_i64())),
            KeyType::Assigned(iana::KeyType::AKP) => self
                .params
                .retain(|(label, _)| label != &Label::Int(iana::AkpKeyParameter::Priv.to_i64())),
            _ => {}
        }
    }

    /// Help identifying a public key
    #[inline(always)]
    pub fn is_public(&self) -> bool {
        !self.is_private()
    }

    /// Help identifying a private key, for example to prevent inserting one in a CoseKeySet
    pub fn is_private(&self) -> bool {
        match self.kty {
            KeyType::Assigned(iana::KeyType::OKP) => self
                .params
                .iter()
                .any(|(label, _)| label == &Label::Int(iana::OkpKeyParameter::D.to_i64())),
            KeyType::Assigned(iana::KeyType::EC2) => self
                .params
                .iter()
                .any(|(label, _)| label == &Label::Int(iana::Ec2KeyParameter::D.to_i64())),
            KeyType::Assigned(iana::KeyType::AKP) => self
                .params
                .iter()
                .any(|(label, _)| label == &Label::Int(iana::AkpKeyParameter::Priv.to_i64())),
            _ => false,
        }
    }
}

impl std::ops::Deref for CoseKey {
    type Target = coset::CoseKey;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for CoseKey {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl From<coset::CoseKey> for CoseKey {
    fn from(k: coset::CoseKey) -> Self {
        Self(k)
    }
}

impl From<&coset::CoseKey> for CoseKey {
    fn from(k: &coset::CoseKey) -> Self {
        Self(k.clone())
    }
}

impl From<&Self> for CoseKey {
    fn from(k: &Self) -> Self {
        k.clone()
    }
}

impl From<CoseKey> for coset::CoseKey {
    fn from(k: CoseKey) -> Self {
        k.0
    }
}

pub trait CoseKeyExt {
    fn alg() -> iana::Algorithm;
}

pub trait EcdsaCoseKeyExt: CoseKeyExt {
    fn crv() -> iana::EllipticCurve;
}
