use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::Instant;

use chrono::{Duration as ChronoDuration, Utc};

use serde_json::{json, Map, Value};

const MAX_EVENTS: usize = 1000;
/// Usage logs older than this are dropped from the ring (and the dashboard).
const RETENTION: ChronoDuration = ChronoDuration::days(2);
const MAX_DETAIL: usize = 120;
const MAX_VALUE: usize = 40;

/// One recorded request: what was called, on which account, how long it took
/// and whether it failed. Kept in a bounded ring buffer for the dashboard
/// and printed to stdout for `docker logs`.
#[derive(Clone)]
pub struct LogEvent {
    pub ts: chrono::DateTime<chrono::Utc>,
    pub kind: &'static str, // "call" | "rpc" | "http"
    pub method: String,
    pub tool: String,
    pub account: String,
    pub ok: bool,
    pub status: u16,
    pub duration_ms: u64,
    pub error: String,
    pub detail: String,
    pub ip: String,
}

impl LogEvent {
    fn to_json(&self) -> Value {
        json!({
            "ts": self.ts.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            "kind": self.kind,
            "method": self.method,
            "tool": self.tool,
            "account": self.account,
            "ok": self.ok,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "error": self.error,
            "detail": self.detail,
            "ip": self.ip,
        })
    }

    /// Mirrors the "mcp-mail: <local ts> ..." style of the startup log line.
    fn print(&self) {
        let mut line = format!(
            "mcp-mail: {} {} {}",
            chrono::Local::now().format("%Y/%m/%d %H:%M:%S"),
            self.kind,
            self.method
        );
        if !self.tool.is_empty() {
            line.push(' ');
            line.push_str(&self.tool);
        }
        if !self.account.is_empty() {
            line.push_str(&format!(" account={}", self.account));
        }
        line.push_str(&format!(" {} {}ms", if self.ok { "ok" } else { "err" }, self.duration_ms));
        if !self.detail.is_empty() {
            line.push(' ');
            line.push_str(&self.detail);
        }
        if !self.error.is_empty() {
            line.push_str(&format!(" error=\"{}\"", self.error));
        }
        println!("{}", line);
    }
}

struct State {
    events: VecDeque<LogEvent>,
    total: u64,
    errors: u64,
    per_tool: HashMap<String, u64>,
    per_method: HashMap<String, u64>,
}

/// Bounded usage log shared by the JSON-RPC layer and the dashboard.
pub struct UsageLog {
    started: Instant,
    state: Mutex<State>,
}

impl UsageLog {
    pub fn new() -> UsageLog {
        UsageLog {
            started: Instant::now(),
            state: Mutex::new(State {
                events: VecDeque::with_capacity(MAX_EVENTS),
                total: 0,
                errors: 0,
                per_tool: HashMap::new(),
                per_method: HashMap::new(),
            }),
        }
    }

    pub fn record(&self, ev: LogEvent) {
        ev.print();
        let cutoff = Utc::now() - RETENTION;
        let mut st = self.state.lock().unwrap();
        st.total += 1;
        if !ev.ok {
            st.errors += 1;
        }
        if !ev.tool.is_empty() {
            *st.per_tool.entry(ev.tool.clone()).or_insert(0) += 1;
        }
        if !ev.method.is_empty() {
            *st.per_method.entry(ev.method.clone()).or_insert(0) += 1;
        }
        // Drop expired events from the front (oldest first), then cap the size.
        while st.events.front().is_some() && st.events.front().unwrap().ts < cutoff {
            st.events.pop_front();
        }
        if st.events.len() == MAX_EVENTS {
            st.events.pop_front();
        }
        st.events.push_back(ev);
    }

    /// One page of events (newest first) plus aggregate counters and
    /// pagination info, for the dashboard.
    pub fn snapshot(&self, page: usize, per: usize) -> Value {
        let st = self.state.lock().unwrap();
        let total = st.events.len();
        let pages = (total + per - 1) / per.max(1);
        let page = page.clamp(1, pages.max(1));
        let skip = (page - 1) * per;
        let events: Vec<Value> = st
            .events
            .iter()
            .rev()
            .skip(skip)
            .take(per)
            .map(|e| e.to_json())
            .collect();
        let pagination = json!({
            "page": page,
            "per": per,
            "total": total,
            "pages": pages,
        });
        let per_tool: Map<String, Value> = st
            .per_tool
            .iter()
            .map(|(k, v)| (k.clone(), json!(v)))
            .collect();
        let per_method: Map<String, Value> = st
            .per_method
            .iter()
            .map(|(k, v)| (k.clone(), json!(v)))
            .collect();
        json!({
            "server": {
                "name": "mail",
                "version": "dev",
                "uptime_seconds": self.started.elapsed().as_secs(),
                "now": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            },
            "stats": {
                "total": st.total,
                "errors": st.errors,
                "per_tool": per_tool,
                "per_method": per_method,
            },
            "pagination": pagination,
            "events": events,
        })
    }
}

/// Compact "k=v" summary of a tools/call argument map. Search filters and
/// limits only - there are no secrets in tool arguments.
pub fn args_summary(args: &Map<String, Value>) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (k, v) in args {
        if k == "account" {
            continue; // logged in its own field
        }
        let val = match v {
            Value::String(s) => clip_str(s, MAX_VALUE),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Null => continue,
            other => clip_str(&other.to_string(), MAX_VALUE),
        };
        if val.is_empty() {
            continue;
        }
        parts.push(format!("{}={}", k, val));
    }
    clip_str(&parts.join(" "), MAX_DETAIL)
}

fn clip_str(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let cut: String = s.chars().take(max).collect();
    format!("{}\u{2026}", cut)
}

// ---------------------------------------------------------------------------
// base64 (standard alphabet) decode for the dashboard's HTTP Basic auth.

pub fn b64_decode(input: &str) -> Option<Vec<u8>> {
    fn value(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let bytes: Vec<u8> = match bytes.iter().position(|&b| b == b'=') {
        Some(pad) => bytes[..pad].to_vec(),
        None => bytes,
    };
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4 + 3);
    for chunk in bytes.chunks(4) {
        let mut acc = 0u32;
        let mut n = 0;
        for &c in chunk {
            acc = (acc << 6) | value(c)?;
            n += 1;
        }
        acc <<= 6 * (4 - n);
        out.push((acc >> 16) as u8);
        if n >= 3 {
            out.push((acc >> 8) as u8);
        }
        if n == 4 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_roundtrip_basics() {
        assert_eq!(b64_decode("aGk=").unwrap(), b"hi");
        assert_eq!(b64_decode("aGk").unwrap(), b"hi");
        assert_eq!(b64_decode("ZnVsbA==").unwrap(), b"full");
        assert_eq!(b64_decode("////").unwrap(), vec![255, 255, 255]);
        assert_eq!(b64_decode("AAAA").unwrap(), vec![0, 0, 0]);
        assert!(b64_decode("!!").is_none());
    }
}
