//! TD quote body parsing (Intel TDX DCAP quote v4 / v5). Only the TD report body is
//! read here; the signature chain is verified by the client with DCAP
//! (`client-verifier`), never by this code.

use crate::AttestError;

pub const TEE_TYPE_TDX: u32 = 0x81;
const HEADER_LEN: usize = 48;
const TD10_BODY_LEN: usize = 584;

/// Bit 0 of `td_attributes`: the TD runs in debug mode (memory readable by the host).
pub const TD_ATTRIBUTE_DEBUG: u8 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TdReport {
    pub mrtd: [u8; 48],
    pub rtmr: [[u8; 48]; 4],
    pub td_attributes: [u8; 8],
    pub report_data: [u8; 64],
}

impl TdReport {
    pub fn is_debug(&self) -> bool {
        self.td_attributes[0] & TD_ATTRIBUTE_DEBUG != 0
    }
}

fn arr<const N: usize>(b: &[u8], off: usize) -> [u8; N] {
    b[off..off + N].try_into().unwrap()
}

/// Parse the TD report out of a quote.
pub fn parse_td_quote(q: &[u8]) -> Result<TdReport, AttestError> {
    let err = |m: &str| AttestError::Quote(m.into());
    if q.len() < HEADER_LEN {
        return Err(err("shorter than a quote header"));
    }
    let version = u16::from_le_bytes([q[0], q[1]]);
    let tee_type = u32::from_le_bytes(arr(q, 4));
    if tee_type != TEE_TYPE_TDX {
        return Err(err("not a TDX quote"));
    }
    let body_off = match version {
        4 => HEADER_LEN,
        5 => {
            // v5: u16 body type (2 = TD 1.0, 3 = TD 1.5), u32 body size, then the body.
            if q.len() < HEADER_LEN + 6 {
                return Err(err("truncated v5 body descriptor"));
            }
            let body_type = u16::from_le_bytes([q[48], q[49]]);
            if body_type != 2 && body_type != 3 {
                return Err(err("unsupported v5 body type"));
            }
            HEADER_LEN + 6
        }
        _ => return Err(err("unsupported quote version")),
    };
    if q.len() < body_off + TD10_BODY_LEN {
        return Err(err("truncated TD report"));
    }
    let b = &q[body_off..];
    Ok(TdReport {
        td_attributes: arr(b, 120),
        mrtd: arr(b, 136),
        rtmr: [arr(b, 328), arr(b, 376), arr(b, 424), arr(b, 472)],
        report_data: arr(b, 520),
    })
}

/// Build a v4-layout quote body without a signature (mock attester and tests).
pub fn build_unsigned_td_quote(r: &TdReport) -> Vec<u8> {
    let mut q = vec![0u8; HEADER_LEN + TD10_BODY_LEN];
    q[0..2].copy_from_slice(&4u16.to_le_bytes());
    q[4..8].copy_from_slice(&TEE_TYPE_TDX.to_le_bytes());
    let b = &mut q[HEADER_LEN..];
    b[120..128].copy_from_slice(&r.td_attributes);
    b[136..184].copy_from_slice(&r.mrtd);
    for (i, off) in [328, 376, 424, 472].into_iter().enumerate() {
        b[off..off + 48].copy_from_slice(&r.rtmr[i]);
    }
    b[520..584].copy_from_slice(&r.report_data);
    q
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_rejects() {
        let r = TdReport {
            mrtd: [1; 48],
            rtmr: [[2; 48], [3; 48], [4; 48], [5; 48]],
            td_attributes: [0; 8],
            report_data: [6; 64],
        };
        let q = build_unsigned_td_quote(&r);
        assert_eq!(parse_td_quote(&q).unwrap(), r);
        assert!(parse_td_quote(&q[..100]).is_err());
        let mut bad = q.clone();
        bad[4] = 0;
        assert!(parse_td_quote(&bad).is_err());
        let mut dbg = r.clone();
        dbg.td_attributes[0] = 1;
        assert!(parse_td_quote(&build_unsigned_td_quote(&dbg)).unwrap().is_debug());
    }
}
