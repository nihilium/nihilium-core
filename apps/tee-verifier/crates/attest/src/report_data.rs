//! `report_data` layout (spec §6):
//!
//! - `[0..32]  = keccak256("CPV2-TEE/v1" || signer_address || policy_hash)`
//! - `[32..64] = 0` for the boot quote, or `keccak256(nonce || envelope_digest)` for a
//!   fresh quote requested with `?fresh_quote=<nonce>`.

use alloy_primitives::{Address, B256, keccak256};

pub const TAG: &[u8] = b"CPV2-TEE/v1";

pub fn binding(signer: Address, policy_hash: B256) -> B256 {
    let mut buf = Vec::with_capacity(TAG.len() + 20 + 32);
    buf.extend_from_slice(TAG);
    buf.extend_from_slice(signer.as_slice());
    buf.extend_from_slice(policy_hash.as_slice());
    keccak256(buf)
}

pub fn fresh_suffix(nonce: B256, envelope_digest: B256) -> B256 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(nonce.as_slice());
    buf[32..].copy_from_slice(envelope_digest.as_slice());
    keccak256(buf)
}

pub fn boot(signer: Address, policy_hash: B256) -> [u8; 64] {
    let mut rd = [0u8; 64];
    rd[..32].copy_from_slice(binding(signer, policy_hash).as_slice());
    rd
}

pub fn fresh(signer: Address, policy_hash: B256, nonce: B256, envelope_digest: B256) -> [u8; 64] {
    let mut rd = boot(signer, policy_hash);
    rd[32..].copy_from_slice(fresh_suffix(nonce, envelope_digest).as_slice());
    rd
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout() {
        let s = Address::repeat_byte(1);
        let p = B256::repeat_byte(2);
        let b = boot(s, p);
        assert_eq!(&b[32..], &[0u8; 32]);
        assert_eq!(&b[..32], binding(s, p).as_slice());
        let f = fresh(s, p, B256::repeat_byte(3), B256::repeat_byte(4));
        assert_eq!(&f[..32], &b[..32]);
        assert_ne!(&f[32..], &[0u8; 32]);
        assert_ne!(binding(s, p), binding(s, B256::repeat_byte(9)));
    }
}
