use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A value that should have been an integer did not parse.
    Parse(String),
    /// A field or scalar element was not canonical (>= modulus).
    NonCanonical(String),
    /// A point was not on the curve, not in the prime-order subgroup, or was the identity when that is not allowed.
    InvalidPoint(String),
    /// A plaintext or chunk was out of the supported range.
    OutOfRange(String),
    /// Authenticated decryption failed (wrong key or tampered ciphertext).
    Decryption(String),
    /// Any other invalid input.
    Invalid(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Parse(s) => write!(f, "parse error: {s}"),
            Error::NonCanonical(s) => write!(f, "non-canonical value: {s}"),
            Error::InvalidPoint(s) => write!(f, "invalid point: {s}"),
            Error::OutOfRange(s) => write!(f, "out of range: {s}"),
            Error::Decryption(s) => write!(f, "decryption failed: {s}"),
            Error::Invalid(s) => write!(f, "invalid input: {s}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
