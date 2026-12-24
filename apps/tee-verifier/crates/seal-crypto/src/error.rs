/// Everything that can go wrong in this crate. None of the variants carries secret material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("wrong length for {what}: expected {expected} bytes, got {got}")]
    Length { what: &'static str, expected: usize, got: usize },
    #[error("unsupported package version {0}")]
    Version(u16),
    #[error("not a valid uncompressed P-521 point")]
    Point,
    #[error("not a valid P-521 scalar")]
    Scalar,
    #[error("not a valid ML-KEM-1024 encapsulation key")]
    EncapsulationKey,
    #[error("signature is not well formed")]
    SignatureEncoding,
    #[error("hybrid signature does not verify")]
    Signature,
    #[error("wrapped keys do not match the hash in the package")]
    WrappedKeysHash,
    #[error("wrapped keys cannot be opened with this storage key")]
    WrappedKeys,
    #[error("openings do not match the package commitments")]
    Openings,
    #[error("ciphertext cannot be opened")]
    Decrypt,
    #[error("invalid access structure: {0}")]
    AccessStructure(&'static str),
    #[error("released keys do not match the package of processor {0}")]
    KeyMismatch(u16),
    #[error("the released keys do not cover any qualifying subset")]
    NoSubset,
}

pub type Result<T> = core::result::Result<T, Error>;

pub(crate) fn exact<const N: usize>(what: &'static str, bytes: &[u8]) -> Result<[u8; N]> {
    <[u8; N]>::try_from(bytes).map_err(|_| Error::Length { what, expected: N, got: bytes.len() })
}
