//! DCAP quote verification (`dcap-qvl`, pure-Rust crypto, Intel production root).

use dcap_qvl::QuoteCollateralV3;
use tee_attest::QuoteBundle;

use crate::ClientError;

/// What DCAP vouches for: the TCB status and the TD report fields it verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuoteVerdict {
    pub tcb_status: String,
    pub advisory_ids: Vec<String>,
    pub mrtd: [u8; 48],
    pub rtmr: [[u8; 48]; 4],
    pub td_attributes: [u8; 8],
    pub report_data: [u8; 64],
}

pub trait QuoteCheck: Send + Sync {
    fn check(&self, bundle: &QuoteBundle, now_secs: u64) -> Result<QuoteVerdict, ClientError>;
}

/// Where collateral (TCB info, QE identity, CRLs) comes from.
pub trait CollateralSource: Send + Sync {
    fn collateral(&self, quote: &[u8]) -> Result<QuoteCollateralV3, String>;
}

/// Collateral obtained out of band (tests, air-gapped verification).
pub struct FixedCollateral(pub QuoteCollateralV3);

impl CollateralSource for FixedCollateral {
    fn collateral(&self, _quote: &[u8]) -> Result<QuoteCollateralV3, String> {
        Ok(self.0.clone())
    }
}

/// Collateral from a PCCS or Intel PCS (e.g. `dcap_qvl::collateral::INTEL_PCS_URL`).
#[cfg(feature = "pccs")]
pub struct Pccs {
    pub url: String,
}

#[cfg(feature = "pccs")]
impl CollateralSource for Pccs {
    fn collateral(&self, quote: &[u8]) -> Result<QuoteCollateralV3, String> {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
        rt.block_on(async {
            dcap_qvl::collateral::CollateralClient::with_default_http(self.url.clone())
                .map_err(|e| format!("{e:#}"))?
                .fetch(quote)
                .await
                .map_err(|e| format!("{e:#}"))
        })
    }
}

/// DCAP verification against Intel's production root CA. Debug TDs are rejected by
/// `dcap-qvl` itself (and again by the caller).
pub struct Dcap<C> {
    pub source: C,
}

impl<C: CollateralSource> QuoteCheck for Dcap<C> {
    fn check(&self, bundle: &QuoteBundle, now_secs: u64) -> Result<QuoteVerdict, ClientError> {
        let collateral = self.source.collateral(&bundle.quote).map_err(ClientError::Quote)?;
        let r = dcap_qvl::verify::verify(&bundle.quote, &collateral, now_secs)
            .map_err(|e| ClientError::Quote(format!("{e:#}")))?;
        let td = r.report.as_td10().ok_or_else(|| ClientError::Quote("not a TD quote".into()))?;
        Ok(QuoteVerdict {
            tcb_status: r.status,
            advisory_ids: r.advisory_ids,
            mrtd: td.mr_td,
            rtmr: [td.rt_mr0, td.rt_mr1, td.rt_mr2, td.rt_mr3],
            td_attributes: td.td_attributes,
            report_data: td.report_data,
        })
    }
}
