//! Trusted wall-clock time for the weak-subjectivity checks (spec §5.1).
//!
//! The enclave has no trusted wall clock, and the host controls the VM's clock.
//! At startup the time is read from the `Date` header of several HTTPS sites over TLS
//! sessions that terminate inside the TEE. A majority of the *configured* sources
//! must agree within ±60 s. After that, time advances with the monotonic clock.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Allowed spread between agreeing time sources.
pub const TIME_TOLERANCE_SECS: u64 = 60;

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum TimeError {
    #[error("only {agreeing} of {configured} time sources agree (need a majority)")]
    NoMajority { agreeing: usize, configured: usize },
}

#[derive(Debug, Clone)]
pub struct TrustedClock {
    base_unix: u64,
    at: Instant,
}

impl TrustedClock {
    /// Query every source; require a majority of `sources.len()` to agree.
    pub fn from_sources(sources: &[String], agent: &ureq::Agent) -> Result<Self, TimeError> {
        let samples: Vec<u64> = sources.iter().filter_map(|u| fetch_date(agent, u)).collect();
        let base_unix = majority_time(&samples, sources.len(), TIME_TOLERANCE_SECS)?;
        Ok(Self { base_unix, at: Instant::now() })
    }

    /// For tests and mocks only.
    pub fn fixed(base_unix: u64) -> Self {
        Self { base_unix, at: Instant::now() }
    }

    pub fn now_unix(&self) -> u64 {
        self.base_unix + self.at.elapsed().as_secs()
    }
}

fn fetch_date(agent: &ureq::Agent, url: &str) -> Option<u64> {
    let resp = agent.head(url).call().ok()?;
    let date = resp.headers().get("date")?.to_str().ok()?;
    let t: SystemTime = httpdate::parse_http_date(date).ok()?;
    Some(t.duration_since(UNIX_EPOCH).ok()?.as_secs())
}

/// The median of the largest cluster of samples that lie within `tolerance` of each
/// other, if that cluster holds a strict majority of `configured` sources.
pub fn majority_time(samples: &[u64], configured: usize, tolerance: u64) -> Result<u64, TimeError> {
    let mut s = samples.to_vec();
    s.sort_unstable();
    let need = configured / 2 + 1;
    let mut best: &[u64] = &[];
    for i in 0..s.len() {
        let j = s[i..].iter().take_while(|&&x| x - s[i] <= tolerance).count();
        if j > best.len() {
            best = &s[i..i + j];
        }
    }
    if best.len() < need {
        return Err(TimeError::NoMajority { agreeing: best.len(), configured });
    }
    Ok(best[best.len() / 2])
}

/// Duration helper for callers that schedule work.
pub fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn majority_of_configured_sources() {
        assert_eq!(majority_time(&[100, 110, 120], 3, 60), Ok(110));
        // Two of five agree: not a majority of the configured five.
        assert!(majority_time(&[100, 105], 5, 60).is_err());
        // Three of five agree; outliers ignored.
        assert_eq!(majority_time(&[0, 1_000, 1_010, 1_020, 99_999], 5, 60), Ok(1_010));
        // Spread larger than the tolerance.
        assert!(majority_time(&[100, 200, 300], 3, 60).is_err());
        assert!(majority_time(&[], 3, 60).is_err());
    }
}
