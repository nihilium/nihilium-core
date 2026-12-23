//! dstack RTMR3 event-log replay.
//!
//! RTMR3 is extended at boot with dstack runtime events (`app-id`, `compose-hash`,
//! `instance-id`, `key-provider`, ...). Some vary per instance, so RTMR3 itself is
//! not part of `imageId`. Instead, a client:
//!
//! 1. recomputes every IMR-3 event's digest from its name and payload,
//! 2. replays them (`rtmr = sha384(rtmr || digest)`) and requires the quote's RTMR3,
//! 3. takes the payload of the single `compose-hash` event.
//!
//! Digest formats follow dstack's `cc-eventlog`: V1
//! `sha384(u32le(0x08000001) || ":" || name || ":" || payload)`, and V2
//! `sha384(JCS({"name","payload": hex,"type": 0x08000001}))`.

use alloy_primitives::B256;
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha384};

use crate::AttestError;

pub const DSTACK_RUNTIME_EVENT_TYPE: u32 = 0x0800_0001;
pub const COMPOSE_HASH_EVENT: &str = "compose-hash";

fn de_hex<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let s = String::deserialize(d)?;
    hex::decode(s.trim_start_matches("0x")).map_err(serde::de::Error::custom)
}

#[derive(Debug, Clone, Deserialize)]
pub struct TdxEvent {
    pub imr: u32,
    pub event_type: u32,
    #[serde(deserialize_with = "de_hex", default)]
    pub digest: Vec<u8>,
    #[serde(default)]
    pub event: String,
    #[serde(deserialize_with = "de_hex", default)]
    pub event_payload: Vec<u8>,
    #[serde(default)]
    pub version: Option<u32>,
}

impl TdxEvent {
    /// The digest a runtime event must have, recomputed from name and payload.
    pub fn runtime_digest(&self) -> Result<[u8; 48], AttestError> {
        let preimage = match self.version.unwrap_or(1) {
            1 => {
                if self.event.contains(':') {
                    return Err(AttestError::EventLog("V1 event name contains ':'".into()));
                }
                let mut b = Vec::new();
                b.extend_from_slice(&DSTACK_RUNTIME_EVENT_TYPE.to_le_bytes());
                b.push(b':');
                b.extend_from_slice(self.event.as_bytes());
                b.push(b':');
                b.extend_from_slice(&self.event_payload);
                b
            }
            2 => {
                // JCS (RFC 8785): keys in lexicographic order, no whitespace.
                let name = serde_json::to_string(&self.event).unwrap();
                format!(
                    "{{\"name\":{name},\"payload\":\"{}\",\"type\":{DSTACK_RUNTIME_EVENT_TYPE}}}",
                    hex::encode(&self.event_payload)
                )
                .into_bytes()
            }
            v => return Err(AttestError::EventLog(format!("unknown event version {v}"))),
        };
        Ok(Sha384::digest(preimage).into())
    }
}

pub fn parse(event_log: &str) -> Result<Vec<TdxEvent>, AttestError> {
    serde_json::from_str(event_log).map_err(|e| AttestError::EventLog(e.to_string()))
}

pub fn extend(mr: [u8; 48], digest: &[u8; 48]) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(mr);
    h.update(digest);
    h.finalize().into()
}

/// Replay the IMR-3 events. Returns the resulting RTMR3 and the `compose-hash`.
pub fn replay_rtmr3(events: &[TdxEvent]) -> Result<([u8; 48], B256), AttestError> {
    let mut mr = [0u8; 48];
    let mut compose: Option<B256> = None;
    for e in events.iter().filter(|e| e.imr == 3) {
        if e.event_type != DSTACK_RUNTIME_EVENT_TYPE {
            return Err(AttestError::EventLog(format!(
                "unexpected IMR3 event type 0x{:x}",
                e.event_type
            )));
        }
        let d = e.runtime_digest()?;
        if !e.digest.is_empty() && e.digest != d {
            return Err(AttestError::EventLog(format!("digest mismatch for event {}", e.event)));
        }
        mr = extend(mr, &d);
        if e.event == COMPOSE_HASH_EVENT {
            if compose.is_some() {
                return Err(AttestError::EventLog("compose-hash extended twice".into()));
            }
            let p: [u8; 32] = e
                .event_payload
                .as_slice()
                .try_into()
                .map_err(|_| AttestError::EventLog("compose-hash payload is not 32 bytes".into()))?;
            compose = Some(B256::from(p));
        }
    }
    let compose = compose.ok_or_else(|| AttestError::EventLog("no compose-hash event".into()))?;
    Ok((mr, compose))
}

/// Build an event-log JSON for runtime events (mock attester and tests).
pub fn build_runtime_log(events: &[(&str, Vec<u8>)]) -> (String, [u8; 48]) {
    let mut mr = [0u8; 48];
    let mut out = Vec::new();
    for (name, payload) in events {
        let e = TdxEvent {
            imr: 3,
            event_type: DSTACK_RUNTIME_EVENT_TYPE,
            digest: vec![],
            event: name.to_string(),
            event_payload: payload.clone(),
            version: None,
        };
        let d = e.runtime_digest().unwrap();
        mr = extend(mr, &d);
        out.push(serde_json::json!({
            "imr": 3,
            "event_type": DSTACK_RUNTIME_EVENT_TYPE,
            "digest": hex::encode(d),
            "event": name,
            "event_payload": hex::encode(payload),
        }));
    }
    (serde_json::to_string(&out).unwrap(), mr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_digest_matches_dstack_formula() {
        let e = TdxEvent {
            imr: 3,
            event_type: DSTACK_RUNTIME_EVENT_TYPE,
            digest: vec![],
            event: "app-id".into(),
            event_payload: vec![0xde, 0xad, 0xbe, 0xef],
            version: None,
        };
        let mut pre = DSTACK_RUNTIME_EVENT_TYPE.to_le_bytes().to_vec();
        pre.extend_from_slice(b":app-id:");
        pre.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(e.runtime_digest().unwrap(), <[u8; 48]>::from(Sha384::digest(&pre)));
    }

    #[test]
    fn v2_digest_is_jcs() {
        let e = TdxEvent {
            imr: 3,
            event_type: DSTACK_RUNTIME_EVENT_TYPE,
            digest: vec![],
            event: "compose-hash".into(),
            event_payload: vec![0xab, 0xcd],
            version: Some(2),
        };
        let pre = br#"{"name":"compose-hash","payload":"abcd","type":134217729}"#;
        assert_eq!(e.runtime_digest().unwrap(), <[u8; 48]>::from(Sha384::digest(pre)));
    }

    #[test]
    fn replay_and_tamper() {
        let compose = [7u8; 32];
        let (log, mr) = build_runtime_log(&[
            ("app-id", vec![1; 20]),
            ("compose-hash", compose.to_vec()),
            ("instance-id", vec![2; 20]),
        ]);
        let ev = parse(&log).unwrap();
        let (got, ch) = replay_rtmr3(&ev).unwrap();
        assert_eq!(got, mr);
        assert_eq!(ch, B256::from(compose));

        // Swapping the compose-hash payload but keeping the digest is caught.
        let tampered = log.replace(&hex::encode(compose), &hex::encode([8u8; 32]));
        assert!(replay_rtmr3(&parse(&tampered).unwrap()).is_err());

        // Missing compose-hash.
        let (log2, _) = build_runtime_log(&[("app-id", vec![1; 20])]);
        assert!(replay_rtmr3(&parse(&log2).unwrap()).is_err());
    }
}
