//! Image self-check (spec §6): the service reads its own `imageId` status at the
//! finalized head, through its own proofdb, and sets the [`ImageGate`].
//!
//! Fail-closed rules:
//! - not synced → `Unknown`;
//! - finality has not advanced for `max_stall` (a host withholding beacon updates could
//!   otherwise hide a revocation behind an old head) → `Unknown`;
//! - a failed read keeps the previous result only within `grace` of the last successful
//!   read, then → `Unknown`.
//!
//! [`ImageGate`]: tee_evaluator::ImageGate

use std::time::{Duration, Instant};

use tee_evaluator::ImageStatus;
use tee_header::BlockSel;

use crate::App;

#[derive(Debug, Clone)]
pub struct SelfCheckConfig {
    pub interval: Duration,
    pub max_stall: Duration,
    pub grace: Duration,
}

impl Default for SelfCheckConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(30),
            // Finality normally advances every epoch (6.4 min); allow a few missed epochs.
            max_stall: Duration::from_secs(30 * 60),
            grace: Duration::from_secs(120),
        }
    }
}

pub struct SelfCheck {
    cfg: SelfCheckConfig,
    head: u64,
    head_seen: Instant,
    last_ok: Option<Instant>,
}

impl SelfCheck {
    pub fn new(cfg: SelfCheckConfig) -> Self {
        Self { cfg, head: 0, head_seen: Instant::now(), last_ok: None }
    }

    /// One check; sets and returns the gate status. Blocking.
    pub fn run_once(&mut self, app: &App) -> ImageStatus {
        let status = self.evaluate(app);
        app.gate.set(status);
        status
    }

    fn evaluate(&mut self, app: &App) -> ImageStatus {
        let Some(snap) = app.chain.snapshot() else {
            return ImageStatus::Unknown;
        };
        let now = Instant::now();
        if snap.exec.number > self.head {
            self.head = snap.exec.number;
            self.head_seen = now;
        }
        if now.duration_since(self.head_seen) > self.cfg.max_stall {
            tracing::warn!(head = self.head, "finality stalled; image status unknown");
            return ImageStatus::Unknown;
        }
        match app.verifier.image_acceptable(app.image_id, BlockSel::Finalized) {
            Ok((ok, h)) => {
                self.last_ok = Some(now);
                let s = if ok { ImageStatus::Acceptable } else { ImageStatus::NotAcceptable };
                tracing::info!(block = h.number, status = ?s, "image self-check");
                s
            }
            Err(e) => {
                tracing::warn!(error = ?e, "image self-check failed");
                let previous = app.gate.get();
                match self.last_ok {
                    Some(t) if now.duration_since(t) <= self.cfg.grace => previous,
                    _ => ImageStatus::Unknown,
                }
            }
        }
    }
}
