//! dstack guest agent (Intel TDX): `POST /GetQuote` over the guest agent's Unix
//! socket. A minimal HTTP/1.1 client, so the image does not need the dstack SDK and
//! its dependency tree.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use alloy_primitives::Bytes;
use serde::Deserialize;

use crate::{AttestError, Attester, Platform, QuoteBundle};

pub const SOCKET_PATHS: &[&str] = &[
    "/var/run/dstack.sock",
    "/run/dstack.sock",
    "/var/run/dstack/dstack.sock",
    "/run/dstack/dstack.sock",
];

#[derive(Debug, Clone)]
pub struct DstackTdx {
    socket: PathBuf,
}

#[derive(Deserialize)]
struct GetQuoteResponse {
    quote: String,
    event_log: String,
    #[serde(default)]
    vm_config: String,
}

impl DstackTdx {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self { socket: socket.into() }
    }

    /// The first existing guest-agent socket.
    pub fn discover() -> Option<Self> {
        SOCKET_PATHS.iter().map(Path::new).find(|p| p.exists()).map(Self::new)
    }

    fn post(&self, path: &str, body: &str) -> Result<Vec<u8>, AttestError> {
        let e = |m: String| AttestError::Agent(m);
        let mut s = UnixStream::connect(&self.socket).map_err(|x| e(x.to_string()))?;
        s.set_read_timeout(Some(Duration::from_secs(30))).ok();
        // One buffer, one write_all: `write!` on the bare stream would send the request in
        // fragments (a syscall per format piece).
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).map_err(|x| e(x.to_string()))?;
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).map_err(|x| e(x.to_string()))?;
        parse_http_response(&raw).map_err(e)
    }
}

/// Status line, headers, then a body with either Content-Length or chunked encoding.
fn parse_http_response(raw: &[u8]) -> Result<Vec<u8>, String> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("no header end")?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| "non-utf8 headers")?;
    let body = &raw[split + 4..];
    let mut lines = head.split("\r\n");
    let status = lines.next().ok_or("no status line")?;
    if status.split_whitespace().nth(1) != Some("200") {
        return Err(format!("guest agent returned: {status}"));
    }
    let chunked = lines.any(|l| {
        let l = l.to_ascii_lowercase();
        l.starts_with("transfer-encoding:") && l.contains("chunked")
    });
    if !chunked {
        return Ok(body.to_vec());
    }
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let nl = rest.windows(2).position(|w| w == b"\r\n").ok_or("bad chunk")?;
        let size_str = std::str::from_utf8(&rest[..nl]).map_err(|_| "bad chunk size")?;
        let size = usize::from_str_radix(size_str.split(';').next().unwrap().trim(), 16)
            .map_err(|_| "bad chunk size")?;
        rest = &rest[nl + 2..];
        if size == 0 {
            return Ok(out);
        }
        if rest.len() < size + 2 {
            return Err("truncated chunk".into());
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

impl Attester for DstackTdx {
    fn platform(&self) -> Platform {
        Platform::Tdx
    }

    fn quote(&self, report_data: [u8; 64]) -> Result<QuoteBundle, AttestError> {
        let body = format!("{{\"report_data\":\"{}\"}}", hex::encode(report_data));
        let raw = self.post("/GetQuote", &body)?;
        let r: GetQuoteResponse =
            serde_json::from_slice(&raw).map_err(|e| AttestError::Agent(e.to_string()))?;
        let quote = hex::decode(r.quote.trim_start_matches("0x"))
            .map_err(|e| AttestError::Quote(e.to_string()))?;
        Ok(QuoteBundle {
            platform: Platform::Tdx,
            quote: Bytes::from(quote),
            event_log: r.event_log,
            vm_config: r.vm_config,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_parsing() {
        let r = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(parse_http_response(r).unwrap(), b"{}");
        let c = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(parse_http_response(c).unwrap(), b"abcde");
        assert!(parse_http_response(b"HTTP/1.1 500 X\r\n\r\n").is_err());
    }

    #[test]
    fn against_fake_guest_agent() {
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("dstack-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("dstack.sock");
        let _ = std::fs::remove_file(&sock);
        let l = UnixListener::bind(&sock).unwrap();
        let mock = crate::mock::MockAttester::default();
        let bundle = mock.quote([5; 64]).unwrap();
        let resp = serde_json::json!({
            "quote": hex::encode(&bundle.quote),
            "event_log": bundle.event_log,
            "vm_config": "{}",
        })
        .to_string();
        let t = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            // Read the whole request (headers, then Content-Length bytes of body) before
            // answering, as a real server would.
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = c.read(&mut buf).unwrap();
                assert!(n > 0, "client closed before sending the whole request");
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw);
                if let Some(h) = text.find("\r\n\r\n") {
                    let len: usize = text[..h]
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .map_or(0, |v| v.trim().parse().unwrap());
                    if raw.len() >= h + 4 + len {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&raw).to_string();
            write!(c, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{resp}", resp.len()).unwrap();
            req
        });
        let got = DstackTdx::new(&sock).quote([5; 64]).unwrap();
        let req = t.join().unwrap();
        assert!(req.starts_with("POST /GetQuote HTTP/1.1"));
        assert!(req.contains(&hex::encode([5u8; 64])));
        assert_eq!(got.quote, bundle.quote);
        assert_eq!(got.platform, Platform::Tdx);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
