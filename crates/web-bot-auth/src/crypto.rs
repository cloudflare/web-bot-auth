//! Pluggable cryptographic backend for signature verification and JWK thumbprints.

use std::borrow::Cow;

use crate::keyring::Algorithm;

/// Errors returned by a [`CryptoBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// Algorithm is not supported by this backend.
    UnsupportedAlgorithm(Algorithm),
    /// Public key bytes are malformed or have an invalid length.
    InvalidKey,
    /// Signature bytes have an invalid length.
    InvalidSignatureLength,
    /// Signature verification failed.
    VerificationFailed(Cow<'static, str>),
}

impl core::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CryptoError::UnsupportedAlgorithm(alg) => write!(f, "unsupported algorithm: {alg}"),
            CryptoError::InvalidKey => write!(f, "invalid key"),
            CryptoError::InvalidSignatureLength => write!(f, "invalid signature length"),
            CryptoError::VerificationFailed(msg) => write!(f, "{msg}"),
        }
    }
}

impl core::error::Error for CryptoError {}

/// Pluggable cryptographic backend for [`crate::keyring::KeyRing`].
pub trait CryptoBackend {
    /// Prepared verifying key cached per keyring entry.
    type VerifyingKey;

    /// Validate and prepare raw public key bytes for `algorithm`.
    fn prepare_verifying_key(
        &self,
        algorithm: Algorithm,
        public_key: &[u8],
    ) -> Result<Self::VerifyingKey, CryptoError>;

    /// Verify `signature` over `message` with a prepared key.
    fn verify(
        &self,
        algorithm: Algorithm,
        key: &Self::VerifyingKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError>;

    /// Compute a SHA-256 digest.
    fn sha256(&self, data: &[u8]) -> [u8; 32];
}

/// Prepared verifying key produced by `RustCrypto`.
#[cfg(feature = "rust_crypto")]
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum RustCryptoKey {
    /// Prepared Ed25519 verifying key.
    Ed25519(ed25519_dalek::VerifyingKey),
    /// Prepared ML-DSA-44 verifying key.
    MlDsa44(ml_dsa::VerifyingKey<ml_dsa::MlDsa44>),
}

/// Default pure-Rust [`CryptoBackend`] backed by `ed25519-dalek`, `ml-dsa`, and `sha2`.
#[cfg(feature = "rust_crypto")]
#[derive(Debug, Default, Clone, Copy)]
pub struct RustCrypto;

#[cfg(feature = "rust_crypto")]
impl CryptoBackend for RustCrypto {
    type VerifyingKey = RustCryptoKey;

    fn prepare_verifying_key(
        &self,
        algorithm: Algorithm,
        public_key: &[u8],
    ) -> Result<Self::VerifyingKey, CryptoError> {
        match algorithm {
            Algorithm::Ed25519 => ed25519_dalek::VerifyingKey::try_from(public_key)
                .map(RustCryptoKey::Ed25519)
                .map_err(|_| CryptoError::InvalidKey),
            Algorithm::MlDsa44 => {
                use ml_dsa::{KeyInit, MlDsa44, VerifyingKey};
                VerifyingKey::<MlDsa44>::new_from_slice(public_key)
                    .map(RustCryptoKey::MlDsa44)
                    .map_err(|_| CryptoError::InvalidKey)
            }
            other => Err(CryptoError::UnsupportedAlgorithm(other)),
        }
    }

    fn verify(
        &self,
        algorithm: Algorithm,
        key: &Self::VerifyingKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        match (algorithm, key) {
            (Algorithm::Ed25519, RustCryptoKey::Ed25519(verifying_key)) => {
                use ed25519_dalek::{Signature, Verifier};
                let sig = Signature::try_from(signature)
                    .map_err(|_| CryptoError::InvalidSignatureLength)?;
                verifying_key.verify(message, &sig).map_err(|_| {
                    CryptoError::VerificationFailed(Cow::Borrowed(
                        "ed25519 signature verification failed",
                    ))
                })
            }
            (Algorithm::MlDsa44, RustCryptoKey::MlDsa44(verifying_key)) => {
                use ml_dsa::{EncodedSignature, MlDsa44, Signature, Verifier};
                let encoded = <&EncodedSignature<MlDsa44>>::try_from(signature)
                    .map_err(|_| CryptoError::InvalidSignatureLength)?;
                let sig = Signature::<MlDsa44>::decode(encoded).ok_or(
                    CryptoError::VerificationFailed(Cow::Borrowed(
                        "ml-dsa-44 signature decode failed",
                    )),
                )?;
                verifying_key.verify(message, &sig).map_err(|_| {
                    CryptoError::VerificationFailed(Cow::Borrowed(
                        "ml-dsa-44 signature verification failed",
                    ))
                })
            }
            (other, _) => Err(CryptoError::UnsupportedAlgorithm(other)),
        }
    }

    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(data).into()
    }
}
