use std::collections::HashMap;
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, FixedOffset, Utc};
use imap_proto::types::{BodyStructure, ContentEncoding, SectionPath};
use native_tls::{TlsConnector, TlsStream};
use serde_json::{json, Map, Value};

use crate::config::Account;
use crate::text;

pub const DEFAULT_LIST_LIMIT: usize = 10;
pub const MAX_LIST_LIMIT: usize = 50;
pub const DEFAULT_MAX_CHARS: usize = 4000;
pub const MAX_MAX_CHARS: usize = 100000;
pub const DEFAULT_WAIT_SECS: u64 = 60;
pub const MAX_WAIT_SECS: u64 = 180;
pub const MAX_SCAN_RECENT: usize = 50;

const POLL_INTERVAL: Duration = Duration::from_secs(2);
const SNIPPET_PARTIAL: u32 = 4096;
/// Envelope-date slack when judging whether a spam-side message arrived
/// during the wait: spam UIDs cannot be compared with INBOX baselines.
const SPAM_DATE_SKEW: chrono::Duration = chrono::Duration::seconds(60);

/// First probe result per account: the selected mailbox name (as sent back
/// to SELECT, e.g. MUTF-7 for Gmail) or None when there is none. Reported
/// once per process, not once per poll.
static SPAM_PROBED: LazyLock<Mutex<HashMap<String, Option<String>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Fetched MIME part sections by UID.
type SectionData = HashMap<u32, Vec<u8>>;
/// Body structure resolved into (text part choices, whether the root is multipart).
type StructureMap = HashMap<u32, Option<(TextChoice, bool)>>;
/// One grouped part request: (path, partial byte cap, messages).
type PartGroup = (Vec<u32>, Option<u32>, Vec<(u32, PartSpec)>);
/// A message that matched a wait: (UID, mail_read payload).
type WaitHit = (u32, Map<String, Value>);
/// Whole messages with their envelope.
type FullFetch = (Vec<Meta>, SectionData);

static TLS_CONNECTOR: LazyLock<Result<TlsConnector, native_tls::Error>> =
    LazyLock::new(|| TlsConnector::builder().build());

type ImapSession = imap::Session<TlsStream<TcpStream>>;

/// Filters shared by mail_list, mail_wait and mail_otp.
pub struct Filters {
    pub from: String,
    pub subject: String,
    pub to: String,
}

impl Filters {
    pub fn is_empty(&self) -> bool {
        self.from.is_empty() && self.subject.is_empty() && self.to.is_empty()
    }
}

/// One authenticated IMAP connection with the mailbox selected. Every tool
/// opens exactly one session; mail_wait / mail_otp keep it for the whole wait
/// instead of reconnecting on each poll.
pub struct Session {
    sess: Option<ImapSession>,
    acct: Arc<Account>,
    uid_next: u32,
}

impl Session {
    fn close(&mut self) {
        if let Some(mut s) = self.sess.take() {
            let _ = s.logout();
        }
    }

    /// Replaces a dropped connection; used by wait loops when the server
    /// closes the idle socket mid-wait.
    fn reopen(&mut self) -> Result<(), String> {
        self.close();
        let mut fresh = open_session(&self.acct)?;
        self.sess = fresh.sess.take();
        self.uid_next = fresh.uid_next;
        Ok(())
    }

    fn s(&mut self) -> &mut ImapSession {
        self.sess.as_mut().unwrap()
    }

    /// The highest UID that existed when the mailbox was selected, 0 when it
    /// is empty.
    pub fn latest_uid(&self) -> u32 {
        if self.uid_next == 0 {
            0
        } else {
            self.uid_next - 1
        }
    }

    fn account_name(&self) -> String {
        self.acct.name.clone()
    }

    /// Re-runs SELECT so a pooled connection behaves exactly like a fresh
    /// one (uid_next current); also detects a socket the server dropped.
    fn refresh(&mut self) -> Result<(), String> {
        let mailbox = self.acct.imap_mailbox.clone();
        let data = self
            .s()
            .select(mailbox)
            .map_err(|e| format!("imap: select {}: {}", self.acct.imap_mailbox, e))?;
        self.uid_next = data.uid_next.unwrap_or(0);
        Ok(())
    }

    /// Resolves the spam fallback mailbox: the configured name, or
    /// auto-detected via LIST (\Junk) when unset - folder names are
    /// localized (Gmail in Vietnamese has no "[Gmail]/Spam"), while the
    /// flag is stable. Returns the wire form for SELECT (MUTF-7 on Gmail).
    /// Logged once per process; the session ends on the primary mailbox.
    fn probe_spam(&mut self) -> Option<String> {
        if self.acct.spam_disabled {
            return None;
        }
        if let Some(cached) = SPAM_PROBED.lock().unwrap().get(&self.acct.name) {
            return cached.clone();
        }
        let wire = if self.acct.spam_mailbox.is_empty() {
            self.detect_junk_mailbox()
        } else {
            let name = self.acct.spam_mailbox.clone();
            if self.s().select(name.clone()).is_ok() {
                Some(name)
            } else {
                None
            }
        };
        let _ = self.refresh();
        eprintln!(
            "mcp-mail: {} spam fallback {}: {}",
            chrono::Local::now().format("%Y/%m/%d %H:%M:%S"),
            if wire.is_some() {
                "watching"
            } else {
                "disabled:"
            },
            wire.clone()
                .unwrap_or_else(|| "no junk mailbox found".into())
        );
        SPAM_PROBED
            .lock()
            .unwrap()
            .insert(self.acct.name.clone(), wire.clone());
        wire
    }

    /// Finds the server's junk mailbox by the \Junk LIST flag, keeping the
    /// exact quoted wire name so SELECT can replay it.
    fn detect_junk_mailbox(&mut self) -> Option<String> {
        let raw = self
            .s()
            .run_command_and_read_response("LIST \"\" \"*\"")
            .ok()?;
        let text = String::from_utf8_lossy(&raw);
        text.lines()
            .filter(|l| l.starts_with("* LIST"))
            .find(|l| l.contains("\\Junk"))
            .and_then(list_wire_name)
    }

    /// Searches the spam mailbox for matches and restores the primary
    /// mailbox selection. UIDs are spam-mailbox-local.
    fn search_spam(&mut self, wire: &str, filters: &Filters) -> Result<Vec<u32>, String> {
        self.s()
            .select(wire)
            .map_err(|e| format!("imap: select {}: {}", wire, e))?;
        let uids = search(self, filters, 0);
        let _ = self.refresh();
        uids
    }

    /// Reads one spam-side message and restores the primary selection.
    fn read_spam_hit(
        &mut self,
        wire: &str,
        uid: u32,
        max_chars: usize,
    ) -> Result<ReadResult, String> {
        self.s()
            .select(wire)
            .map_err(|e| format!("imap: select {}: {}", wire, e))?;
        let res = self.read(uid, max_chars);
        let _ = self.refresh();
        res
    }
}

/// Extracts the quoted mailbox name from a LIST reply line, resolving
/// backslash escapes so SELECT receives the exact wire form.
fn list_wire_name(line: &str) -> Option<String> {
    let rest = line.split_once(") ")?.1;
    // Skip the quoted hierarchy delimiter.
    let rest = rest.strip_prefix('"')?;
    let rest = rest.split_once("\" ")?.1;
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => out.push(chars.next()?),
            _ => out.push(c),
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Whether a message's envelope date is at or after `since` (with skew).
/// Missing or unparseable dates never qualify: a spam message from before
/// the wait must not satisfy it.
fn arrived_after(payload: &Map<String, Value>, since: DateTime<Utc>) -> bool {
    payload
        .get("date")
        .and_then(Value::as_str)
        .and_then(|d| DateTime::parse_from_rfc3339(d).ok())
        .map(|dt| dt.with_timezone(&Utc) >= since)
        .unwrap_or(false)
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

pub fn open_session(acct: &Arc<Account>) -> Result<Session, String> {
    let connector = TLS_CONNECTOR
        .as_ref()
        .map_err(|e| format!("imap: dial {}: {}", acct.imap_addr, e))?;
    let (host, port) = parse_addr(&acct.imap_addr)?;
    let client = imap::connect((host.as_str(), port), host.as_str(), connector)
        .map_err(|e| format!("imap: dial {}: {}", acct.imap_addr, e))?;
    let mut session = client
        .login(acct.imap_user.clone(), acct.imap_pass.clone())
        .map_err(|(e, _)| format!("imap login: {}", e))?;
    let mailbox = session
        .select(acct.imap_mailbox.clone())
        .map_err(|e| format!("imap: select {}: {}", acct.imap_mailbox, e))?;
    Ok(Session {
        sess: Some(session),
        acct: acct.clone(),
        uid_next: mailbox.uid_next.unwrap_or(0),
    })
}

fn parse_addr(addr: &str) -> Result<(String, u16), String> {
    let (host, port) = match addr.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h.to_string(), p),
        _ => return Err(format!("imap: dial {}: missing port", addr)),
    };
    let port: u16 = port
        .parse()
        .map_err(|_| format!("imap: dial {}: invalid port", addr))?;
    Ok((host, port))
}

// ---------------------------------------------------------------------------
// UID helpers. Search results stay as sets; only the UIDs a tool actually
// needs are ever expanded.

fn escape_query(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"")
}

// ---------------------------------------------------------------------------
// Connection pool. Every tool call used to pay a TLS handshake + LOGIN
// (~1s on Gmail) for a throw-away session; idle authenticated sessions are
// now checked out instead and re-SELECTed on checkout, so uid_next is as
// fresh as a brand new connection would report.

struct Idle {
    session: Session,
    since: Instant,
}

struct Pool {
    idle: Mutex<HashMap<String, Vec<Idle>>>,
}

static POOL: LazyLock<Pool> = LazyLock::new(|| Pool {
    idle: Mutex::new(HashMap::new()),
});

const POOL_PER_ACCOUNT: usize = 2;
const POOL_IDLE_MAX: Duration = Duration::from_secs(600);

/// Checked-out session; released back to the pool when dropped.
pub struct SessionGuard {
    inner: Option<Session>,
}

impl SessionGuard {
    fn live(&mut self) -> &mut Session {
        self.inner.as_mut().unwrap()
    }
}

impl std::ops::Deref for SessionGuard {
    type Target = Session;
    fn deref(&self) -> &Session {
        self.inner.as_ref().unwrap()
    }
}

impl std::ops::DerefMut for SessionGuard {
    fn deref_mut(&mut self) -> &mut Session {
        self.inner.as_mut().unwrap()
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if let Some(s) = self.inner.take() {
            let mut idle = POOL.idle.lock().unwrap();
            let bucket = idle.entry(s.account_name()).or_default();
            if bucket.len() < POOL_PER_ACCOUNT {
                bucket.push(Idle {
                    session: s,
                    since: Instant::now(),
                });
            }
            // Over the cap: dropping the session logs it out.
        }
    }
}

/// Takes a session for one tool call: pops an idle pooled one (re-selected,
/// dropped if the server closed it) or opens a fresh connection.
pub fn acquire(acct: &Arc<Account>) -> Result<SessionGuard, String> {
    loop {
        let popped = {
            let mut idle = POOL.idle.lock().unwrap();
            idle.get_mut(&acct.name).and_then(|b| b.pop())
        };
        match popped {
            Some(Idle { mut session, since }) => {
                if since.elapsed() > POOL_IDLE_MAX {
                    continue;
                }
                if session.refresh().is_ok() {
                    return Ok(SessionGuard {
                        inner: Some(session),
                    });
                }
                continue;
            }
            None => break,
        }
    }
    Ok(SessionGuard {
        inner: Some(open_session(acct)?),
    })
}

/// UIDs matching filters with uid >= min_uid, ascending. min_uid 0 searches
/// the whole mailbox.
fn search(sess: &mut Session, filters: &Filters, min_uid: u32) -> Result<Vec<u32>, String> {
    // Non-ASCII values go over as UTF-8 with a declared charset, using a
    // non-synchronizing literal ({N+}, RFC 7888) inline in the command -
    // the wire form the Go server's client library produced. ASCII values
    // stay quoted, byte-identical to the previous server's commands.
    let mut non_ascii = false;
    for v in [&filters.from, &filters.subject, &filters.to] {
        if !v.is_empty() && !v.is_ascii() {
            non_ascii = true;
        }
    }
    let mut q = String::new();
    if non_ascii {
        q.push_str("CHARSET UTF-8 ");
    }
    let crit = |field: &str, v: &str, q: &mut String| {
        if v.is_empty() {
            return;
        }
        q.push_str(&format!("HEADER \"{}\" ", field));
        if v.is_ascii() {
            q.push_str(&format!("\"{}\"", escape_query(v)));
        } else {
            q.push_str(&format!("{{{}+}}\r\n", v.len()));
            q.push_str(v);
        }
        q.push(' ');
    };
    crit("From", &filters.from, &mut q);
    crit("Subject", &filters.subject, &mut q);
    // The to-filter matches the ORIGINAL recipient (To:) as well as the final
    // one (Delivered-To:) so mails forwarded from platform aliases - where
    // Gmail replaces Delivered-To with the target address - still match.
    if !filters.to.is_empty() {
        q.push_str("OR ");
        crit("To", &filters.to, &mut q);
        crit("Delivered-To", &filters.to, &mut q);
    }
    if min_uid > 0 {
        // "n:*" also matches the highest existing UID when it is below n, so
        // the result is clamped client-side below.
        q.push_str(&format!("UID {}:* ", min_uid));
    }
    let q = q.trim_end().to_string();
    // An empty criteria list is not valid IMAP; the Go server sent ALL.
    let q = if q.is_empty() { "ALL".to_string() } else { q };

    let set = sess
        .s()
        .uid_search(&q)
        .map_err(|e| format!("imap: search: {}", e))?;
    let mut uids: Vec<u32> = set
        .into_iter()
        .filter(|u| min_uid == 0 || *u >= min_uid)
        .collect();
    uids.sort_unstable();
    uids.dedup();
    Ok(uids)
}

/// Coalesces consecutive UIDs into ranges.
fn uid_set_str(uids: &[u32]) -> String {
    if uids.is_empty() {
        return String::new();
    }
    let mut parts: Vec<String> = Vec::new();
    let mut start = uids[0];
    let mut prev = uids[0];
    for &u in &uids[1..] {
        if u == prev + 1 {
            prev = u;
            continue;
        }
        parts.push(range_str(start, prev));
        start = u;
        prev = u;
    }
    parts.push(range_str(start, prev));
    parts.join(",")
}

fn range_str(start: u32, stop: u32) -> String {
    if start == stop {
        start.to_string()
    } else {
        format!("{}:{}", start, stop)
    }
}

fn tail_uids(all: &[u32], n: usize) -> Vec<u32> {
    if all.len() <= n {
        all.to_vec()
    } else {
        all[all.len() - n..].to_vec()
    }
}

// ---------------------------------------------------------------------------
// Envelope / metadata extraction (owned copies taken while the fetch buffer
// is alive).

struct Meta {
    uid: u32,
    has_env: bool,
    env_date: Option<String>,
    subject: String,
    from: String,
    to: String,
    header: Option<Vec<u8>>,
}

fn bytes_lossy(o: Option<&[u8]>) -> String {
    o.map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default()
}

fn format_address(name: Option<&[u8]>, mailbox: Option<&[u8]>, host: Option<&[u8]>) -> String {
    let host = bytes_lossy(host);
    let mut addr = bytes_lossy(mailbox);
    if !host.is_empty() {
        addr = format!("{}@{}", addr, host);
    }
    let name = text::decode_header_value(name.unwrap_or_default())
        .trim()
        .to_string();
    if name.is_empty() {
        return addr;
    }
    let escaped = name
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    format!("\"{}\" <{}>", escaped, addr)
}

fn format_addresses(addrs: Option<&Vec<imap_proto::types::Address>>) -> String {
    let v = match addrs {
        Some(v) => v,
        None => return String::new(),
    };
    let out: Vec<String> = v
        .iter()
        .map(|a| format_address(a.name, a.mailbox, a.host))
        .collect();
    out.join(", ")
}

fn take_meta(f: &imap::types::Fetch, want_header: bool) -> Meta {
    let env = f.envelope();
    Meta {
        uid: f.uid.unwrap_or(0),
        has_env: env.is_some(),
        env_date: env
            .and_then(|e| e.date)
            .map(|b| String::from_utf8_lossy(b).into_owned()),
        subject: env
            .and_then(|e| e.subject)
            .map(text::decode_header_value)
            .unwrap_or_default(),
        from: format_addresses(env.and_then(|e| e.from.as_ref())),
        to: format_addresses(env.and_then(|e| e.to.as_ref())),
        header: if want_header {
            f.header().map(|h| h.to_vec())
        } else {
            None
        },
    }
}

fn parse_env_date(raw: &str) -> Option<DateTime<FixedOffset>> {
    DateTime::parse_from_rfc2822(raw).ok().or_else(|| {
        // Tolerate a wrong or missing weekday name.
        let rest = raw.split_once(", ").map(|x| x.1).unwrap_or(raw);
        DateTime::parse_from_rfc2822(rest).ok()
    })
}

/// All tool dates come from the ENVELOPE date, like the Go server (the
/// INTERNALDATE is never fetched). Unparseable or missing -> Go's zero time.
fn date_string(meta: &Meta) -> String {
    match meta.env_date.as_deref().and_then(parse_env_date) {
        Some(dt) => dt
            .with_timezone(&Utc)
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string(),
        None => "0001-01-01T00:00:00Z".to_string(),
    }
}

fn header_delivered_to(raw: &[u8]) -> String {
    match mailparse::parse_headers(raw) {
        Ok((headers, _)) => {
            for h in headers {
                if h.get_key().eq_ignore_ascii_case("Delivered-To") {
                    return h.get_value();
                }
            }
            String::new()
        }
        Err(_) => String::new(),
    }
}

// ---------------------------------------------------------------------------
// Body structure traversal: pick the first text/plain and first text/html
// leaf, in body structure order.

#[derive(Clone)]
struct PartSpec {
    path: Vec<u32>,
    charset: Option<String>,
    encoding: String,
    html: bool,
}

#[derive(Default, Clone)]
struct TextChoice {
    plain: Option<PartSpec>,
    html: Option<PartSpec>,
}

fn cte_string(enc: &ContentEncoding) -> String {
    match enc {
        ContentEncoding::SevenBit => "7bit".into(),
        ContentEncoding::EightBit => "8bit".into(),
        ContentEncoding::Binary => "binary".into(),
        ContentEncoding::Base64 => "base64".into(),
        ContentEncoding::QuotedPrintable => "quoted-printable".into(),
        ContentEncoding::Other(s) => s.to_string(),
    }
}

fn consider_text_part(
    common: &imap_proto::types::BodyContentCommon,
    enc: &ContentEncoding,
    path: &[u32],
    choice: &mut TextChoice,
) {
    if !common.ty.ty.eq_ignore_ascii_case("text") {
        return;
    }
    let charset = common.ty.params.as_ref().and_then(|params| {
        params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("charset"))
            .map(|(_, v)| v.to_string())
    });
    let spec = PartSpec {
        path: if path.is_empty() {
            vec![1]
        } else {
            path.to_vec()
        },
        charset,
        encoding: cte_string(enc),
        html: common.ty.subtype.eq_ignore_ascii_case("html"),
    };
    if common.ty.subtype.eq_ignore_ascii_case("plain") && choice.plain.is_none() {
        choice.plain = Some(spec.clone());
    }
    if spec.html && choice.html.is_none() {
        choice.html = Some(spec);
    }
}

fn walk_bs(bs: &BodyStructure, path: &[u32], choice: &mut TextChoice) {
    match bs {
        BodyStructure::Multipart { bodies, .. } => {
            for (i, child) in bodies.iter().enumerate() {
                let mut p = path.to_vec();
                p.push(i as u32 + 1);
                walk_bs(child, &p, choice);
            }
        }
        BodyStructure::Basic { common, other, .. } => {
            consider_text_part(common, &other.transfer_encoding, path, choice)
        }
        BodyStructure::Text { common, other, .. } => {
            consider_text_part(common, &other.transfer_encoding, path, choice)
        }
        BodyStructure::Message { common, other, .. } => {
            // go-imap treated message/rfc822 as an opaque leaf and never
            // descended into the embedded message; mirror that so part
            // paths (and therefore snippets/reads) stay identical.
            consider_text_part(common, &other.transfer_encoding, path, choice);
        }
    }
}

fn choose_text_parts(bs: &BodyStructure) -> TextChoice {
    let mut choice = TextChoice::default();
    walk_bs(bs, &[], &mut choice);
    choice
}

// ---------------------------------------------------------------------------
// Fetch commands.

impl Session {
    /// Envelope, optional raw headers and body structures in one command,
    /// mirroring the Go server's single round trip.
    fn fetch_meta_and_structures(
        &mut self,
        uids: &[u32],
        want_header: bool,
    ) -> Result<(Vec<Meta>, StructureMap), String> {
        if uids.is_empty() {
            return Ok((Vec::new(), StructureMap::new()));
        }
        let mut q = "(UID ENVELOPE BODYSTRUCTURE".to_string();
        if want_header {
            q.push_str(" BODY.PEEK[HEADER]");
        }
        q.push(')');
        let fetched = self.s().uid_fetch(uid_set_str(uids), q);
        let fetches = match fetched {
            Ok(f) => f,
            Err(_) => {
                // A body structure the client cannot parse must not fail the
                // whole call: retry without it, callers fall back to full
                // message fetches for structure-less messages.
                let mut q2 = "(UID ENVELOPE".to_string();
                if want_header {
                    q2.push_str(" BODY.PEEK[HEADER]");
                }
                q2.push(')');
                let fetches = self
                    .s()
                    .uid_fetch(uid_set_str(uids), q2)
                    .map_err(|e| format!("imap: fetch: {}", e))?;
                let metas = fetches.iter().map(|f| take_meta(f, want_header)).collect();
                return Ok((metas, StructureMap::new()));
            }
        };
        let mut metas = Vec::new();
        let mut structures = StructureMap::new();
        for f in fetches.iter() {
            let meta = take_meta(f, want_header);
            if let Some(uid) = f.uid {
                let entry = f.bodystructure().map(|bs| {
                    let multi = matches!(bs, BodyStructure::Multipart { .. });
                    (choose_text_parts(bs), multi)
                });
                structures.insert(uid, entry);
            }
            metas.push(meta);
        }
        Ok((metas, structures))
    }

    /// One MIME section for several messages, grouped by part path.
    fn fetch_sections(
        &mut self,
        uids: &[u32],
        path: &[u32],
        partial: Option<u32>,
    ) -> Result<SectionData, String> {
        let mut q = format!(
            "(UID BODY.PEEK[{}]",
            path.iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(".")
        );
        if let Some(size) = partial {
            q.push_str(&format!("<0.{}>", size));
        }
        q.push(')');
        let sp = SectionPath::Part(path.to_vec(), None);
        let fetches = self
            .s()
            .uid_fetch(uid_set_str(uids), q)
            .map_err(|e| format!("imap: fetch: {}", e))?;
        let mut out = HashMap::new();
        for f in fetches.iter() {
            if let (Some(uid), Some(data)) = (f.uid, f.section(&sp)) {
                out.insert(uid, data.to_vec());
            }
        }
        Ok(out)
    }

    /// Whole messages together with their envelope.
    fn fetch_full(&mut self, uids: &[u32]) -> Result<FullFetch, String> {
        let fetches = self
            .s()
            .uid_fetch(uid_set_str(uids), "(UID ENVELOPE BODY.PEEK[])")
            .map_err(|e| format!("imap: fetch: {}", e))?;
        let mut metas = Vec::new();
        let mut bodies = HashMap::new();
        for f in fetches.iter() {
            let meta = take_meta(f, false);
            if let Some(b) = f.body() {
                bodies.insert(meta.uid, b.to_vec());
            }
            metas.push(meta);
        }
        Ok((metas, bodies))
    }
}

/// Decodes one MIME part (transfer encoding + charset). HTML parts are
/// flattened. Falls back to the raw bytes when decoding fails, like the Go
/// server did.
fn decode_part_text(spec: &PartSpec, data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    let raw_fallback = String::from_utf8_lossy(data).into_owned();
    let media = if spec.html { "text/html" } else { "text/plain" };
    let ct = match &spec.charset {
        Some(cs) if !cs.is_empty() => format!("{}; charset={}", media, cs),
        _ => media.to_string(),
    };
    let cte = if spec.encoding.is_empty() {
        "7bit".to_string()
    } else {
        spec.encoding.clone()
    };
    let mut msg = format!(
        "Content-Type: {}\r\nContent-Transfer-Encoding: {}\r\n\r\n",
        ct, cte
    )
    .into_bytes();
    msg.extend_from_slice(data);

    let text = match mailparse::parse_mail(&msg) {
        Ok(m) => match m.get_body() {
            Ok(t) if !t.is_empty() || data.is_empty() => t,
            _ => raw_fallback,
        },
        Err(_) => raw_fallback,
    };
    let text = if spec.html {
        text::flatten(&text)
    } else {
        text
    };
    text.replace("\r\n", "\n")
}

// ---------------------------------------------------------------------------
// Tools.

pub struct Summary {
    pub uid: u32,
    pub from: String,
    pub to: String,
    pub subject: String,
    pub date: String,
    pub snippet: String,
}

/// The mailbox's current highest UID, 0 when empty.
pub fn highest_uid(acct: &Arc<Account>) -> Result<u32, String> {
    Ok(acquire(acct)?.latest_uid())
}

/// The newest matching messages, newest first. Only the MIME parts holding
/// the snippet text are fetched.
pub fn list_messages(
    acct: &Arc<Account>,
    filters: &Filters,
    limit: usize,
) -> Result<Vec<Summary>, String> {
    let mut guard = acquire(acct)?;
    let s = guard.live();
    let all = search(s, filters, 0)?;
    let uids = tail_uids(&all, limit);
    if uids.is_empty() {
        return Ok(Vec::new());
    }

    let (metas, structures) = s.fetch_meta_and_structures(&uids, false)?;

    // Group part requests by (path, partial) so messages sharing a layout are
    // fetched together; messages without a usable structure fall back to a
    // full fetch.
    let mut groups: Vec<PartGroup> = Vec::new();
    let mut plain_retry: Vec<(u32, PartSpec)> = Vec::new();
    let mut fallback: Vec<u32> = Vec::new();
    let mut choice_by_uid: HashMap<u32, TextChoice> = HashMap::new();

    for &uid in &uids {
        match structures.get(&uid) {
            Some(Some((choice, _))) => {
                choice_by_uid.insert(uid, choice.clone());
                match (&choice.plain, &choice.html) {
                    (Some(p), _) => {
                        push_group(&mut groups, uid, p, Some(SNIPPET_PARTIAL));
                    }
                    (None, Some(h)) => {
                        push_group(&mut groups, uid, h, None);
                    }
                    (None, None) => {}
                }
            }
            _ => fallback.push(uid),
        }
    }

    let mut snippets: HashMap<u32, String> = HashMap::new();
    for (path, partial, items) in &groups {
        let g_uids: Vec<u32> = items.iter().map(|(u, _)| *u).collect();
        let bodies = s.fetch_sections(&g_uids, path, *partial)?;
        for (uid, spec) in items {
            let text = decode_part_text(
                spec,
                bodies.get(uid).map(|v| v.as_slice()).unwrap_or_default(),
            );
            if text.trim().is_empty()
                && partial.is_some()
                && choice_by_uid
                    .get(uid)
                    .and_then(|c| c.html.as_ref())
                    .is_some()
            {
                let html_spec = choice_by_uid.get(uid).and_then(|c| c.html.clone()).unwrap();
                plain_retry.push((*uid, html_spec));
                continue;
            }
            snippets.insert(*uid, text::snippet(&text));
        }
    }
    for (uid, spec) in &plain_retry {
        let bodies = s.fetch_sections(&[*uid], &spec.path, None)?;
        let text = decode_part_text(
            spec,
            bodies.get(uid).map(|v| v.as_slice()).unwrap_or_default(),
        );
        snippets.insert(*uid, text::snippet(&text));
    }
    if !fallback.is_empty() {
        let (metas, bodies) = s.fetch_full(&fallback)?;
        for meta in &metas {
            let raw = bodies.get(&meta.uid).cloned().unwrap_or_default();
            snippets.insert(
                meta.uid,
                text::snippet(&text::parse_message(&raw, 200).text),
            );
        }
    }

    let mut out: Vec<Summary> = Vec::with_capacity(metas.len());
    for meta in &metas {
        out.push(Summary {
            uid: meta.uid,
            from: meta.from.clone(),
            to: meta.to.clone(),
            subject: meta.subject.clone(),
            date: date_string(meta),
            snippet: snippets.get(&meta.uid).cloned().unwrap_or_default(),
        });
    }
    out.sort_by_key(|s| std::cmp::Reverse(s.uid));
    Ok(out)
}

fn push_group(groups: &mut Vec<PartGroup>, uid: u32, spec: &PartSpec, partial: Option<u32>) {
    for g in groups.iter_mut() {
        if g.0 == spec.path && g.1 == partial {
            g.2.push((uid, spec.clone()));
            return;
        }
    }
    groups.push((spec.path.clone(), partial, vec![(uid, spec.clone())]));
}

// ---------------------------------------------------------------------------
// mail_read

pub struct ReadResult {
    pub payload: Map<String, Value>,
    pub full_text: String,
}

/// Fetches and decodes one message by UID.
pub fn read_message(
    acct: &Arc<Account>,
    uid: u32,
    max_chars: usize,
) -> Result<Map<String, Value>, String> {
    Ok(acquire(acct)?.read(uid, max_chars)?.payload)
}

impl Session {
    pub fn read(&mut self, uid: u32, max_chars: usize) -> Result<ReadResult, String> {
        let (metas, structures) = self
            .fetch_meta_and_structures(&[uid], true)
            .map_err(|e| format!("imap: fetch uid {}: {}", uid, e))?;
        if metas.is_empty() {
            return Err(format!("message uid {} not found", uid));
        }
        let meta = metas.into_iter().next().unwrap();
        match structures.get(&uid).cloned().flatten() {
            None => self.read_full_inner(uid, max_chars),
            Some((choice, multi)) => {
                if choice.plain.is_none() && choice.html.is_none() {
                    if !multi {
                        return self.read_full_inner(uid, max_chars);
                    }
                    return Ok(self.build_result(&meta, "", max_chars));
                }
                let mut full = String::new();
                if let Some(p) = &choice.plain {
                    let bodies = self
                        .fetch_sections(&[uid], &p.path, None)
                        .map_err(|e| format!("imap: fetch uid {}: {}", uid, e))?;
                    full = decode_part_text(
                        p,
                        bodies.get(&uid).map(|v| v.as_slice()).unwrap_or_default(),
                    );
                }
                if full.trim().is_empty() {
                    if let Some(h) = &choice.html {
                        let bodies = self
                            .fetch_sections(&[uid], &h.path, None)
                            .map_err(|e| format!("imap: fetch uid {}: {}", uid, e))?;
                        full = decode_part_text(
                            h,
                            bodies.get(&uid).map(|v| v.as_slice()).unwrap_or_default(),
                        );
                    }
                }
                Ok(self.build_result(&meta, &full, max_chars))
            }
        }
    }

    /// Fallback for messages whose body structure the server did not
    /// describe: fetch the whole message and parse it.
    fn read_full_inner(&mut self, uid: u32, max_chars: usize) -> Result<ReadResult, String> {
        let (metas, bodies) = self
            .fetch_full(&[uid])
            .map_err(|e| format!("imap: fetch uid {}: {}", uid, e))?;
        if metas.is_empty() {
            return Err(format!("message uid {} not found", uid));
        }
        let meta = &metas[0];
        let raw = bodies.get(&uid).cloned().unwrap_or_default();
        let parsed = text::parse_message(&raw, max_chars);

        let mut payload = Map::new();
        payload.insert("date".into(), json!(date_string(meta)));
        payload.insert("text".into(), json!(parsed.text));
        payload.insert("code".into(), json!(parsed.code));
        payload.insert(
            "links".into(),
            if parsed.links.is_empty() {
                Value::Null
            } else {
                json!(parsed.links)
            },
        );
        if parsed.truncated {
            payload.insert("text_truncated".into(), json!(true));
        }
        if meta.has_env {
            payload.insert("from".into(), json!(meta.from.clone()));
            payload.insert("subject".into(), json!(meta.subject.clone()));
        }
        if !parsed.delivered_to.is_empty() {
            payload.insert("delivered_to".into(), json!(parsed.delivered_to));
        }
        Ok(ReadResult {
            payload,
            full_text: parsed.full,
        })
    }

    /// Renders the mail_read / mail_wait payload from the decoded text.
    fn build_result(&self, meta: &Meta, full: &str, max_chars: usize) -> ReadResult {
        let full = full.replace("\r\n", "\n");
        let (text, truncated) = text::clip(full.trim(), max_chars);
        let links = text::absolute_links(&full);

        let mut payload = Map::new();
        payload.insert("date".into(), json!(date_string(meta)));
        payload.insert("text".into(), json!(text));
        payload.insert("code".into(), json!(text::one_time_code(&full)));
        payload.insert(
            "links".into(),
            if links.is_empty() {
                Value::Null
            } else {
                json!(links)
            },
        );
        if truncated {
            payload.insert("text_truncated".into(), json!(true));
        }
        if meta.has_env {
            payload.insert("from".into(), json!(meta.from.clone()));
            payload.insert("subject".into(), json!(meta.subject.clone()));
        }
        if let Some(hdr) = &meta.header {
            let dt = header_delivered_to(hdr);
            if !dt.is_empty() {
                payload.insert("delivered_to".into(), json!(dt));
            }
        }
        ReadResult {
            payload,
            full_text: full,
        }
    }
}

// ---------------------------------------------------------------------------
// mail_wait / mail_otp

/// Polls with a single IMAP session until a new matching message arrives or
/// the timeout expires. after_uid is the baseline; 0 means "now". On success
/// the message is decoded over the same connection.
pub fn wait_for_message(
    acct: &Arc<Account>,
    filters: &Filters,
    after_uid: u32,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<Option<WaitHit>, String> {
    let mut guard = acquire(acct)?;
    let s = guard.live();
    let baseline = if after_uid > 0 {
        after_uid
    } else {
        s.latest_uid()
    };
    let deadline = Instant::now() + timeout;
    let mut reopened = false;
    // Spam fallback: matched spam counts only when its envelope date says
    // it arrived during this wait (spam UIDs are not comparable to INBOX).
    let spam_since = Utc::now() - SPAM_DATE_SKEW;
    let spam = s.probe_spam();
    let mut spam_seen: u32 = 0;

    loop {
        let uids = match search(s, filters, baseline + 1) {
            Ok(u) => {
                reopened = false;
                u
            }
            Err(e) => {
                // The server may drop an idle connection; reconnect once.
                if reopened {
                    return Err(e);
                }
                s.reopen()?;
                reopened = true;
                continue;
            }
        };
        if let Some(&uid) = uids.last() {
            if uid > baseline {
                let res = s.read(uid, DEFAULT_MAX_CHARS)?;
                return Ok(Some((uid, res.payload)));
            }
        }
        if let Some(sname) = &spam {
            match s.search_spam(sname, filters) {
                Ok(spam_uids) => {
                    for &uid in spam_uids.iter().rev() {
                        if uid <= spam_seen {
                            break;
                        }
                        let res = s.read_spam_hit(sname, uid, DEFAULT_MAX_CHARS)?;
                        if arrived_after(&res.payload, spam_since) {
                            let mut payload = res.payload;
                            payload.insert("mailbox".into(), json!(sname.clone()));
                            return Ok(Some((uid, payload)));
                        }
                        spam_seen = spam_seen.max(uid);
                    }
                }
                Err(e) => {
                    if reopened {
                        return Err(e);
                    }
                    s.reopen()?;
                    reopened = true;
                    continue;
                }
            }
        }
        if Instant::now() > deadline {
            return Ok(None);
        }
        if cancel.load(Ordering::Relaxed) {
            return Ok(None);
        }
        poll_sleep(cancel, deadline);
    }
}

fn poll_sleep(cancel: &AtomicBool, deadline: Instant) {
    let end = Instant::now() + POLL_INTERVAL;
    while Instant::now() < end.min(deadline) {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub struct OtpMatch {
    pub uid: u32,
    pub payload: Map<String, Value>,
    pub recent: bool,
}

/// mail_otp: optionally scan the newest already-delivered messages, then wait
/// for new mail until one matching message yields a code. Messages that match
/// but contain no code keep the wait running.
#[allow(clippy::too_many_arguments)]
pub fn wait_for_otp(
    acct: &Arc<Account>,
    filters: &Filters,
    after_uid: u32,
    timeout: Duration,
    scan_recent: usize,
    code_length: Option<usize>,
    code_re: Option<&regex::Regex>,
    cancel: &AtomicBool,
) -> Result<Option<OtpMatch>, String> {
    let mut guard = acquire(acct)?;
    let s = guard.live();
    let mut baseline = if after_uid > 0 {
        after_uid
    } else {
        s.latest_uid()
    };
    // Spam fallback: see wait_for_message. scan_recent scans both boxes;
    // the wait phase gates spam hits on the envelope date.
    let spam_since = Utc::now() - SPAM_DATE_SKEW;
    let spam = s.probe_spam();
    let mut spam_seen: u32 = 0;

    let extract = |full: &str| -> Option<String> { extract_code(full, code_re, code_length) };

    if scan_recent > 0 {
        let all = search(s, filters, 0)?;
        let mut recent: Vec<u32> = tail_uids(&all, scan_recent);
        recent.reverse();
        for uid in recent {
            if cancel.load(Ordering::Relaxed) {
                return Ok(None);
            }
            let res = s.read(uid, MAX_MAX_CHARS)?;
            if let Some(code) = extract(&res.full_text) {
                return Ok(Some(OtpMatch {
                    uid,
                    payload: finish_otp_payload(res.payload, &code),
                    recent: true,
                }));
            }
        }
        if let Some(sname) = &spam {
            if let Ok(spam_uids) = s.search_spam(sname, filters) {
                let mut srecent: Vec<u32> = tail_uids(&spam_uids, scan_recent);
                srecent.reverse();
                for uid in srecent {
                    if cancel.load(Ordering::Relaxed) {
                        return Ok(None);
                    }
                    match s.read_spam_hit(sname, uid, MAX_MAX_CHARS) {
                        Ok(res) => {
                            if let Some(code) = extract(&res.full_text) {
                                let mut payload = finish_otp_payload(res.payload, &code);
                                payload.insert("mailbox".into(), json!(sname.clone()));
                                return Ok(Some(OtpMatch {
                                    uid,
                                    payload,
                                    recent: true,
                                }));
                            }
                        }
                        Err(_) => break, // mailbox vanished mid-scan; keep the INBOX result path
                    }
                }
            }
        }
    }

    let deadline = Instant::now() + timeout;
    let mut reopened = false;
    loop {
        let uids = match search(s, filters, baseline + 1) {
            Ok(u) => {
                reopened = false;
                u
            }
            Err(e) => {
                if reopened {
                    return Err(e);
                }
                s.reopen()?;
                reopened = true;
                continue;
            }
        };
        for &uid in uids.iter().rev() {
            if uid <= baseline {
                continue;
            }
            let res = s.read(uid, MAX_MAX_CHARS)?;
            if let Some(code) = extract(&res.full_text) {
                return Ok(Some(OtpMatch {
                    uid,
                    payload: finish_otp_payload(res.payload, &code),
                    recent: false,
                }));
            }
            // Checked and codeless: never look at it again.
            baseline = baseline.max(uid);
        }
        if let Some(sname) = &spam {
            match s.search_spam(sname, filters) {
                Ok(spam_uids) => {
                    for &uid in spam_uids.iter().rev() {
                        if uid <= spam_seen {
                            break;
                        }
                        let res = s.read_spam_hit(sname, uid, MAX_MAX_CHARS)?;
                        if !arrived_after(&res.payload, spam_since) {
                            spam_seen = spam_seen.max(uid);
                            continue;
                        }
                        if let Some(code) = extract(&res.full_text) {
                            let mut payload = finish_otp_payload(res.payload, &code);
                            payload.insert("mailbox".into(), json!(sname.clone()));
                            return Ok(Some(OtpMatch {
                                uid,
                                payload,
                                recent: false,
                            }));
                        }
                        spam_seen = spam_seen.max(uid);
                    }
                }
                Err(e) => {
                    if reopened {
                        return Err(e);
                    }
                    s.reopen()?;
                    reopened = true;
                    continue;
                }
            }
        }
        if Instant::now() > deadline {
            return Ok(None);
        }
        if cancel.load(Ordering::Relaxed) {
            return Ok(None);
        }
        poll_sleep(cancel, deadline);
    }
}

/// Applies the custom matcher (or the default 4-8 digit rule) plus the
/// code_length filter to a message body.
pub fn extract_code(
    full: &str,
    code_re: Option<&regex::Regex>,
    code_length: Option<usize>,
) -> Option<String> {
    let found: Option<String> = match code_re {
        Some(re) => re.captures_iter(full).find_map(|c| {
            let m = c.get(1).or_else(|| c.get(0))?;
            let s = m.as_str().to_string();
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        }),
        None => {
            let c = text::one_time_code(full);
            if c.is_empty() {
                None
            } else {
                Some(c)
            }
        }
    };
    let code = found?;
    if let Some(len) = code_length {
        if code.chars().count() != len {
            return None;
        }
    }
    if code.is_empty() {
        return None;
    }
    Some(code)
}

/// Clips the returned body text back to the default size and overrides the
/// code with the matched one.
fn finish_otp_payload(mut payload: Map<String, Value>, code: &str) -> Map<String, Value> {
    let text = payload
        .get("text")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let (clipped, truncated) = text::clip(&text, DEFAULT_MAX_CHARS);
    payload.insert("text".into(), json!(clipped));
    if truncated {
        payload.insert("text_truncated".into(), json!(true));
    }
    payload.insert("code".into(), json!(code));
    payload
}
