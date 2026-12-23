//! `imageId` (spec §8.1), one per deployed VM configuration:
//!
//! ```text
//! imageId = keccak256(abi.encode(uint8 platform, bytes mrtd, bytes rtmr0, bytes rtmr1,
//!                                bytes rtmr2, bytes32 composeHash, bytes32 policyHash))
//! ```

use alloy_primitives::{B256, Bytes, keccak256};
use alloy_sol_types::{SolValue, sol};

use crate::quote::{TdReport, parse_td_quote};
use crate::{AttestError, Platform, QuoteBundle, eventlog};

sol! {
    /// Field order = the `abi.encode` argument order of spec §8.1.
    struct ImageIdPreimage {
        uint8 platform;
        bytes mrtd;
        bytes rtmr0;
        bytes rtmr1;
        bytes rtmr2;
        bytes32 composeHash;
        bytes32 policyHash;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageMeasurements {
    pub platform: Platform,
    pub mrtd: [u8; 48],
    pub rtmr0: [u8; 48],
    pub rtmr1: [u8; 48],
    pub rtmr2: [u8; 48],
    pub compose_hash: B256,
}

impl ImageMeasurements {
    pub fn image_id(&self, policy_hash: B256) -> B256 {
        // `abi_encode_params` = `abi.encode(field1, field2, ...)` (no outer offset).
        keccak256(
            ImageIdPreimage {
                platform: self.platform as u8,
                mrtd: Bytes::copy_from_slice(&self.mrtd),
                rtmr0: Bytes::copy_from_slice(&self.rtmr0),
                rtmr1: Bytes::copy_from_slice(&self.rtmr1),
                rtmr2: Bytes::copy_from_slice(&self.rtmr2),
                composeHash: self.compose_hash,
                policyHash: policy_hash,
            }
            .abi_encode_params(),
        )
    }
}

/// Parse a quote bundle: TD report, RTMR3 replay (must equal the quote's RTMR3) and
/// compose hash. Does NOT verify the quote signature: that is DCAP's job.
pub fn measurements(bundle: &QuoteBundle) -> Result<(ImageMeasurements, TdReport), AttestError> {
    let report = parse_td_quote(&bundle.quote)?;
    let events = eventlog::parse(&bundle.event_log)?;
    let (rtmr3, compose_hash) = eventlog::replay_rtmr3(&events)?;
    if rtmr3 != report.rtmr[3] {
        return Err(AttestError::EventLog("replayed RTMR3 does not match the quote".into()));
    }
    Ok((
        ImageMeasurements {
            platform: bundle.platform,
            mrtd: report.mrtd,
            rtmr0: report.rtmr[0],
            rtmr1: report.rtmr[1],
            rtmr2: report.rtmr[2],
            compose_hash,
        },
        report,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::b256;

    /// Reference: `cast keccak $(cast abi-encode
    /// "f(uint8,bytes,bytes,bytes,bytes,bytes32,bytes32)" 255 0x11.. 0x22.. 0x33.. 0x44.. 0x55.. 0x01..)`
    #[test]
    fn matches_solidity_abi_encode() {
        let m = ImageMeasurements {
            platform: Platform::Mock,
            mrtd: [0x11; 48],
            rtmr0: [0x22; 48],
            rtmr1: [0x33; 48],
            rtmr2: [0x44; 48],
            compose_hash: B256::repeat_byte(0x55),
        };
        assert_eq!(
            m.image_id(B256::repeat_byte(0x01)),
            b256!("94d1d84d3e824cea202a32fb87859d30d9f764f63a3f4b35be0440f03308e29c")
        );
    }
}
