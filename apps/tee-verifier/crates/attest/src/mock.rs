//! Test attester: produces an unsigned TD-quote-shaped blob and a matching event log.
//! Clients accept `Platform::Mock` only when explicitly told to (tests).

use alloy_primitives::{B256, Bytes};

use crate::eventlog::build_runtime_log;
use crate::quote::{TdReport, build_unsigned_td_quote};
use crate::{AttestError, Attester, Platform, QuoteBundle};

#[derive(Debug, Clone)]
pub struct MockAttester {
    pub mrtd: [u8; 48],
    pub rtmr: [[u8; 48]; 3],
    pub compose_hash: B256,
    pub debug: bool,
}

impl Default for MockAttester {
    fn default() -> Self {
        Self {
            mrtd: [0x11; 48],
            rtmr: [[0x22; 48], [0x33; 48], [0x44; 48]],
            compose_hash: B256::repeat_byte(0x55),
            debug: false,
        }
    }
}

impl Attester for MockAttester {
    fn platform(&self) -> Platform {
        Platform::Mock
    }

    fn quote(&self, report_data: [u8; 64]) -> Result<QuoteBundle, AttestError> {
        let (event_log, rtmr3) = build_runtime_log(&[
            ("app-id", vec![0xa0; 20]),
            ("compose-hash", self.compose_hash.to_vec()),
            ("instance-id", vec![0xb0; 20]),
        ]);
        let report = TdReport {
            mrtd: self.mrtd,
            rtmr: [self.rtmr[0], self.rtmr[1], self.rtmr[2], rtmr3],
            td_attributes: [self.debug as u8, 0, 0, 0, 0, 0, 0, 0],
            report_data,
        };
        Ok(QuoteBundle {
            platform: Platform::Mock,
            quote: Bytes::from(build_unsigned_td_quote(&report)),
            event_log,
            vm_config: "{\"mock\":true}".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::measurements;

    #[test]
    fn mock_bundle_measures() {
        let a = MockAttester::default();
        let b = a.quote([9; 64]).unwrap();
        let (m, r) = measurements(&b).unwrap();
        assert_eq!(r.report_data, [9; 64]);
        assert_eq!(m.compose_hash, a.compose_hash);
        let p = B256::repeat_byte(1);
        assert_ne!(m.image_id(p), m.image_id(B256::repeat_byte(2)));
        let mut other = a.clone();
        other.rtmr[0] = [0; 48];
        let (m2, _) = measurements(&other.quote([9; 64]).unwrap()).unwrap();
        assert_ne!(m.image_id(p), m2.image_id(p));
    }
}
