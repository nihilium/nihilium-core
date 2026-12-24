//! nihilium-crypto: Nihilium's off-chain cryptography on the BLS12-381 scalar field.
//!
//! - `Fq`: the BLS12-381 scalar field. It is the circuit field and Bandersnatch's base field.
//! - `Fs`: the scalar field of Bandersnatch's prime-order subgroup.
//!
//! Every point accepted from outside goes through `curve::point_from_xy`, which checks that it is on the curve
//! and in the prime-order subgroup. The circuits make the same check with the witness `P == 4·Q`.
//!
//! No protocol key lives on Bandersnatch any more (sealing uses one-time P-521 + ML-KEM keys, crate
//! nihilium-seal; processors sign with a hybrid P-521 + ML-DSA key). `curve` stays as the reference for
//! the circom library `bandersnatch.circom`, which the Groth16 pipeline's smoke circuit uses.
pub mod circuit_inputs;
pub mod curve;
pub mod error;
pub mod field;
pub mod params;
pub mod poseidon2;
pub mod vectors;
pub mod wasm;

pub use error::{Error, Result};
pub use field::{Fq, Fs};
