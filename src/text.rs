use std::sync::LazyLock;

use html_escape::decode_html_entities;
use mailparse::ParsedMail;
use regex::Regex;

static TAG_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[^>]+>").unwrap());
static SPACE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[ \t]{2,}").unwrap());
static CODE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\d{4,8}\b").unwrap());
static LINK_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"https?://[^\s"'<>]+"#).unwrap());

/// Turns an HTML body into readable text: tags dropped, entities decoded,
/// runs of spaces and blank lines collapsed.
pub fn flatten(s: &str) -> String {
    let s = TAG_RE.replace_all(s, " ");
    let s = decode_html_entities(&s);
    let s = s.replace("\r\n", "\n");
    let s = SPACE_RE.replace_all(&s, " ");

    let mut out: Vec<&str> = Vec::new();
    let mut blank = false;
    for line in s.split('\n') {
        let line = line.trim();
        if line.is_empty() {
            if blank {
                continue;
            }
            blank = true;
        } else {
            blank = false;
        }
        out.push(line);
    }
    out.join("\n").trim().to_string()
}

/// The first 4-to-8 digit run in the text, "" when absent.
pub fn one_time_code(s: &str) -> String {
    CODE_RE
        .find(s)
        .map(|m| m.as_str().to_string())
        .unwrap_or_default()
}

/// Unique http(s) URLs found in the text, trailing punctuation trimmed.
pub fn absolute_links(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for m in LINK_RE.find_iter(s) {
        let link = m.as_str().trim_end_matches(['.', ',', ';', ':']);
        if link.is_empty() || !seen.insert(link.to_string()) {
            continue;
        }
        out.push(link.to_string());
    }
    out
}

/// Cuts s to at most limit chars, appending an ellipsis when it cut.
/// Scans char boundaries without collecting the whole string.
pub fn clip(s: &str, limit: usize) -> (String, bool) {
    let limit = limit.max(1);
    match s.char_indices().nth(limit) {
        Some((i, _)) => (format!("{}\u{2026}", &s[..i]), true),
        None => (s.to_string(), false),
    }
}

/// The short preview shown by mail_list.
pub fn snippet(s: &str) -> String {
    clip(s.trim(), 200).0
}

/// Decodes a single header value, decoding RFC 2047 encoded words.
pub fn decode_header_value(raw: &[u8]) -> String {
    let mut buf = b"X: ".to_vec();
    buf.extend_from_slice(raw);
    match mailparse::parse_header(&buf) {
        Ok((h, _)) => h.get_value(),
        Err(_) => String::from_utf8_lossy(raw).into_owned(),
    }
}

/// Looks a header up case-insensitively and returns its decoded value.
fn header_value(m: &ParsedMail, key: &str) -> String {
    for h in m.get_headers() {
        if h.get_key().eq_ignore_ascii_case(key) {
            return h.get_value();
        }
    }
    String::new()
}

/// A message body split into what the tools report.
pub struct ParsedMessage {
    pub text: String,
    pub full: String,
    pub code: String,
    pub links: Vec<String>,
    pub truncated: bool,
    pub delivered_to: String,
}

/// Decodes a raw message, preferring text/plain and falling back to flattened
/// HTML. max_chars bounds the returned body; code and links are always taken
/// from the complete text.
pub fn parse_message(raw: &[u8], max_chars: usize) -> ParsedMessage {
    let mut out = ParsedMessage {
        text: String::new(),
        full: String::new(),
        code: String::new(),
        links: Vec::new(),
        truncated: false,
        delivered_to: String::new(),
    };
    let mail = match mailparse::parse_mail(raw) {
        Ok(m) => m,
        Err(_) => {
            let raw_text = String::from_utf8_lossy(raw);
            let (text, truncated) = clip(raw_text.trim(), max_chars);
            out.code = one_time_code(&text);
            out.links = absolute_links(&text);
            out.full = raw_text.into_owned();
            out.text = text;
            out.truncated = truncated;
            return out;
        }
    };

    out.delivered_to = header_value(&mail, "Delivered-To");

    let (plain, html) = collect_parts(&mail);
    let mut full = plain;
    if full.trim().is_empty() {
        full = flatten(&html);
    }
    let full = full.replace("\r\n", "\n");

    out.code = one_time_code(&full);
    out.links = absolute_links(&full);
    let (text, truncated) = clip(full.trim(), max_chars);
    out.full = full;
    out.text = text;
    out.truncated = truncated;
    out
}

/// Walks a possibly multipart entity and returns the decoded text/plain and
/// text/html bodies it contains.
fn collect_parts(mail: &ParsedMail) -> (String, String) {
    let ctype = &mail.ctype;
    if ctype.mimetype.starts_with("multipart/") {
        let mut plain = String::new();
        let mut html = String::new();
        for part in &mail.subparts {
            let (p, h) = collect_parts(part);
            if plain.is_empty() {
                plain = p;
            }
            if html.is_empty() {
                html = h;
            }
            // Both kinds found: remaining parts can be skipped.
            if !plain.is_empty() && !html.is_empty() {
                break;
            }
        }
        return (plain, html);
    }

    if ctype.mimetype != "text/plain" && ctype.mimetype != "text/html" && !ctype.mimetype.is_empty()
    {
        return (String::new(), String::new());
    }
    let body = mail.get_body().unwrap_or_default();
    if ctype.mimetype == "text/html" {
        (String::new(), body)
    } else {
        (body, String::new())
    }
}
