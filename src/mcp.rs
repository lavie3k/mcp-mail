use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use serde::Serialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio_stream::StreamExt;

use crate::aliases::AliasStore;
use crate::config::Config;
use crate::tools::{self, ToolOut};
use crate::usage::{args_summary, b64_decode, EventFilter, LogEvent, UsageLog};

const SESSION_TTL: Duration = Duration::from_secs(24 * 3600);
const SUPPORTED_PROTOCOLS: [&str; 4] = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];

pub struct AppState {
    pub cfg: Arc<Config>,
    pub store: Arc<AliasStore>,
    pub usage: Arc<UsageLog>,
    sessions: Mutex<HashMap<String, Instant>>,
}

impl AppState {
    pub fn new(cfg: Config, store: AliasStore) -> AppState {
        // Usage history is persisted under <data_dir>/logs so it survives
        // container recreation (docker logs do not).
        let usage = Arc::new(UsageLog::new(format!("{}/logs", cfg.data_dir)));
        AppState {
            cfg: Arc::new(cfg),
            store: Arc::new(store),
            usage,
            sessions: Mutex::new(HashMap::new()),
        }
    }
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route(
            "/mcp",
            post(handle_post).get(handle_get).delete(handle_delete),
        )
        .route("/", get(dashboard))
        .route("/ui/events", get(ui_events))
        .route("/ui/login", get(ui_login_get).post(ui_login_post))
        .route("/healthz", get(healthz))
        .route("/favicon.ico", get(favicon))
        .route("/favicon.svg", get(favicon))
        .layer(middleware::from_fn_with_state(state.clone(), auth_mw))
        .with_state(state)
}

/// Drops stale sessions and expired usage log files periodically.
pub async fn janitor(state: Arc<AppState>) {
    state.usage.prune_files();
    loop {
        tokio::time::sleep(Duration::from_secs(3600)).await;
        state.usage.prune_files();
        let mut sessions = state.sessions.lock().unwrap();
        sessions.retain(|_, t| t.elapsed() < SESSION_TTL);
    }
}

/// Unauthenticated liveness probe: Docker HEALTHCHECK and load balancers
/// must not need the token. Reveals only that the server is up.
async fn healthz() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .body(Body::empty())
        .unwrap()
}

/// Envelope on the dashboard palette, served at both paths so the <link> tag
/// and legacy /favicon.ico probes hit it. Unauthenticated (browsers fetch it
/// before login) and cacheable, so it stays out of the usage log.
// r##: the SVG itself contains the "# of an r#"-string (stroke="#...").
const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#0d1117"/><rect x="4" y="9" width="24" height="15" rx="2" fill="#238636"/><path d="M5 10.5l11 7.5 11-7.5" fill="none" stroke="#e6edf3" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;

async fn favicon() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "image/svg+xml")
        .header(header::CACHE_CONTROL, "max-age=86400")
        .body(Body::from(FAVICON_SVG))
        .unwrap()
}

// ---------------------------------------------------------------------------
// Wire types. Field order matches what the previous Go server emitted.

#[derive(Serialize)]
struct RpcOk<R> {
    jsonrpc: &'static str,
    id: Value,
    result: R,
}

#[derive(Serialize)]
struct RpcErrorObj {
    code: i32,
    message: String,
}

#[derive(Serialize)]
struct RpcErr {
    jsonrpc: &'static str,
    id: Value,
    error: RpcErrorObj,
}

#[derive(Serialize)]
struct CallContent {
    r#type: &'static str,
    text: String,
}

#[derive(Serialize)]
struct CallResult {
    content: Vec<CallContent>,
    #[serde(rename = "isError", skip_serializing_if = "is_false")]
    is_error: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ServerInfo {
    name: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ToolsCap {
    list_changed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Capabilities {
    tools: ToolsCap,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InitResult {
    protocol_version: String,
    capabilities: Capabilities,
    server_info: ServerInfo,
}

fn json_bytes_response(status: StatusCode, bytes: Vec<u8>) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(bytes))
        .unwrap()
}

/// Mirrors Go's http.Error: text/plain + nosniff + trailing newline.
fn plain_response(status: StatusCode, msg: &str) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header("X-Content-Type-Options", "nosniff")
        .body(Body::from(format!("{}\n", msg)))
        .unwrap()
}

fn error_bytes(id: Value, code: i32, message: String) -> Vec<u8> {
    serde_json::to_vec(&RpcErr {
        jsonrpc: "2.0",
        id,
        error: RpcErrorObj { code, message },
    })
    .unwrap_or_default()
}

fn ok_bytes<R: Serialize>(id: Value, result: R) -> Vec<u8> {
    serde_json::to_vec(&RpcOk {
        jsonrpc: "2.0",
        id,
        result,
    })
    .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Auth. /mcp keeps the Bearer token; the dashboard and its JSON feed use HTTP
// Basic (any username, the same token as password) so a browser can open it.

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn basic_auth_ok(header: &str, token: &str) -> bool {
    let rest = match header.strip_prefix("Basic ") {
        Some(r) => r.trim(),
        None => return false,
    };
    let decoded = match b64_decode(rest).and_then(|v| String::from_utf8(v).ok()) {
        Some(d) => d,
        None => return false,
    };
    match decoded.rsplit_once(':') {
        Some((_, pass)) => ct_eq(pass.as_bytes(), token.as_bytes()),
        None => false,
    }
}

fn is_ui_path(path: &str) -> bool {
    path == "/" || path.starts_with("/ui/")
}

async fn auth_mw(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let auth = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string();
    let ip = addr.ip().to_string();

    if path == "/ui/login" || path == "/healthz" || path == "/favicon.ico" || path == "/favicon.svg"
    {
        return next.run(req).await;
    }
    let ok = if is_ui_path(&path) {
        basic_auth_ok(&auth, &st.cfg.token) || ui_cookie_ok(req.headers(), &st.cfg.token)
    } else {
        ct_eq(
            auth.as_bytes(),
            format!("Bearer {}", st.cfg.token).as_bytes(),
        )
    };
    if !ok {
        st.usage.record(LogEvent {
            ts: chrono::Utc::now(),
            kind: "http",
            method: format!("{} {}", req.method(), path),
            tool: String::new(),
            account: String::new(),
            ok: false,
            status: 401,
            duration_ms: 0,
            error: "unauthorized".into(),
            detail: String::new(),
            ip,
        });
        if is_ui_path(&path) {
            let mut resp = Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, "/ui/login")
                .body(Body::empty())
                .unwrap();
            resp.headers_mut().insert(
                "WWW-Authenticate",
                HeaderValue::from_static("Basic realm=\"mcp-mail\", charset=\"UTF-8\""),
            );
            return resp;
        }
        let mut resp = plain_response(StatusCode::UNAUTHORIZED, "Unauthorized");
        resp.headers_mut().insert(
            "WWW-Authenticate",
            HeaderValue::from_static("Bearer realm=\"mail\""),
        );
        return resp;
    }
    next.run(req).await
}
// ---------------------------------------------------------------------------
// Handlers

enum SingleOut {
    /// Serialized JSON-RPC response body.
    Json(Vec<u8>),
    /// Notification (no id): accepted with no body.
    Notification,
    /// Short-circuit with a plain HTTP error or the initialize response.
    Early(Response),
}

/// Flags the blocking work as cancelled when the request future is dropped.
struct CancelGuard(Arc<AtomicBool>);

impl Drop for CancelGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

async fn handle_post(
    State(st): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Response {
    let ip = addr.ip().to_string();
    let value: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            st.usage.record(LogEvent {
                ts: chrono::Utc::now(),
                kind: "http",
                method: "POST /mcp".into(),
                tool: String::new(),
                account: String::new(),
                ok: false,
                status: 400,
                duration_ms: 0,
                error: "request body is not valid json".into(),
                detail: String::new(),
                ip,
            });
            return json_bytes_response(
                StatusCode::BAD_REQUEST,
                error_bytes(Value::Null, -32700, "request body is not valid json".into()),
            );
        }
    };

    match value {
        Value::Array(items) => {
            let mut out: Vec<Box<serde_json::value::RawValue>> = Vec::new();
            for it in items {
                match handle_single(&st, &headers, it, &ip).await {
                    SingleOut::Json(v) => out.push(
                        serde_json::value::RawValue::from_string(
                            String::from_utf8(v).unwrap_or_default(),
                        )
                        .unwrap_or_else(|_| {
                            serde_json::value::RawValue::from_string("null".into()).unwrap()
                        }),
                    ),
                    SingleOut::Notification => {}
                    SingleOut::Early(resp) => return resp,
                }
            }
            if out.is_empty() {
                return Response::builder()
                    .status(StatusCode::ACCEPTED)
                    .body(Body::empty())
                    .unwrap();
            }
            let bytes = serde_json::to_vec(&out).unwrap_or_default();
            json_bytes_response(StatusCode::OK, bytes)
        }
        v => match handle_single(&st, &headers, v, &ip).await {
            SingleOut::Json(bytes) => json_bytes_response(StatusCode::OK, bytes),
            SingleOut::Notification => Response::builder()
                .status(StatusCode::ACCEPTED)
                .body(Body::empty())
                .unwrap(),
            SingleOut::Early(resp) => resp,
        },
    }
}

// One flat record; grouping the fields would churn every call site.
#[allow(clippy::too_many_arguments)]
fn log_rpc(
    st: &AppState,
    ip: &str,
    method: &str,
    tool: &str,
    account: &str,
    started: Instant,
    ok: bool,
    status: u16,
    error: String,
    detail: String,
) {
    st.usage.record(LogEvent {
        ts: chrono::Utc::now(),
        kind: if tool.is_empty() { "rpc" } else { "call" },
        method: method.to_string(),
        tool: tool.to_string(),
        account: account.to_string(),
        ok,
        status,
        duration_ms: started.elapsed().as_millis() as u64,
        error,
        detail,
        ip: ip.to_string(),
    });
}

async fn handle_single(
    st: &Arc<AppState>,
    headers: &axum::http::HeaderMap,
    req: Value,
    ip: &str,
) -> SingleOut {
    let started = Instant::now();
    let id = req.get("id").cloned();
    let has_id = matches!(&id, Some(v) if !v.is_null());
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    if method == "initialize" {
        let sid = format!("mcp-session-{}", uuid::Uuid::new_v4());
        st.sessions
            .lock()
            .unwrap()
            .insert(sid.clone(), Instant::now());
        let requested = req
            .pointer("/params/protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or("");
        let version = if SUPPORTED_PROTOCOLS.contains(&requested) {
            requested.to_string()
        } else {
            // mcp-go answered unsupported versions with its latest.
            "2025-11-25".to_string()
        };
        let result = InitResult {
            protocol_version: version.clone(),
            capabilities: Capabilities {
                tools: ToolsCap { list_changed: true },
            },
            server_info: ServerInfo {
                name: "mail",
                version: "dev",
            },
        };
        let body = ok_bytes(id.unwrap_or(Value::Null), result);
        log_rpc(
            st,
            ip,
            "initialize",
            "",
            "",
            started,
            true,
            200,
            String::new(),
            format!("protocol={}", version),
        );
        let mut resp = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        if let Ok(hv) = HeaderValue::from_str(&sid) {
            resp.headers_mut().insert("Mcp-Session-Id", hv);
        }
        return SingleOut::Early(resp);
    }

    let sid = match headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
    {
        Some(s) => s.to_string(),
        None => {
            log_rpc(
                st,
                ip,
                &method,
                "",
                "",
                started,
                false,
                400,
                "Missing session ID".into(),
                String::new(),
            );
            return SingleOut::Early(plain_response(
                StatusCode::BAD_REQUEST,
                "Missing session ID",
            ));
        }
    };
    {
        let mut sessions = st.sessions.lock().unwrap();
        match sessions.get_mut(&sid) {
            Some(t) => *t = Instant::now(),
            None => {
                log_rpc(
                    st,
                    ip,
                    &method,
                    "",
                    "",
                    started,
                    false,
                    400,
                    "Invalid session ID".into(),
                    String::new(),
                );
                return SingleOut::Early(plain_response(
                    StatusCode::BAD_REQUEST,
                    "Invalid session ID",
                ));
            }
        }
    }

    if !has_id {
        log_rpc(
            st,
            ip,
            &method,
            "",
            "",
            started,
            true,
            202,
            String::new(),
            "notification".into(),
        );
        return SingleOut::Notification;
    }
    let idv = id.unwrap_or(Value::Null);

    match method.as_str() {
        "ping" => {
            log_rpc(
                st,
                ip,
                "ping",
                "",
                "",
                started,
                true,
                200,
                String::new(),
                String::new(),
            );
            SingleOut::Json(ok_bytes(idv, json!({})))
        }
        "tools/list" => {
            log_rpc(
                st,
                ip,
                "tools/list",
                "",
                "",
                started,
                true,
                200,
                String::new(),
                String::new(),
            );
            SingleOut::Json(ok_bytes(idv, tools::tools_result()))
        }
        "tools/call" => {
            let name = req
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let args: Map<String, Value> = req
                .pointer("/params/arguments")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let summary = args_summary(&args);
            if !tools::is_known_tool(&name) {
                let msg = format!("tool '{}' not found: tool not found", name);
                log_rpc(
                    st,
                    ip,
                    "tools/call",
                    &name,
                    "",
                    started,
                    false,
                    200,
                    msg.clone(),
                    summary,
                );
                return SingleOut::Json(error_bytes(idv, -32602, msg));
            }
            let cancel = Arc::new(AtomicBool::new(false));
            let _guard = CancelGuard(cancel.clone());
            let st2 = st.clone();
            let name2 = name.clone();
            let joined =
                tokio::task::spawn_blocking(move || tools::call_tool(&st2, &name2, &args, &cancel))
                    .await;
            let (out, account) = match joined {
                Ok(o) => o,
                Err(e) => (ToolOut::Err(format!("internal: {}", e)), None),
            };
            let account = account.unwrap_or_default();
            match out {
                ToolOut::Ok(payload) => {
                    log_rpc(
                        st,
                        ip,
                        "tools/call",
                        &name,
                        &account,
                        started,
                        true,
                        200,
                        String::new(),
                        summary,
                    );
                    let text = serde_json::to_string_pretty(&payload).unwrap_or_default();
                    let cr = CallResult {
                        content: vec![CallContent {
                            r#type: "text",
                            text,
                        }],
                        is_error: false,
                    };
                    SingleOut::Json(ok_bytes(idv, cr))
                }
                ToolOut::Err(msg) => {
                    log_rpc(
                        st,
                        ip,
                        "tools/call",
                        &name,
                        &account,
                        started,
                        false,
                        200,
                        msg.clone(),
                        summary,
                    );
                    let cr = CallResult {
                        content: vec![CallContent {
                            r#type: "text",
                            text: msg,
                        }],
                        is_error: true,
                    };
                    SingleOut::Json(ok_bytes(idv, cr))
                }
            }
        }
        _ => {
            let msg = format!("Method {} not found", method);
            log_rpc(
                st,
                ip,
                &method,
                "",
                "",
                started,
                false,
                200,
                msg.clone(),
                String::new(),
            );
            SingleOut::Json(error_bytes(idv, -32601, msg))
        }
    }
}

async fn handle_get(State(_st): State<Arc<AppState>>) -> Response {
    // Hold an idle SSE stream open, like the Go server did; server-initiated
    // events are never sent.
    let stream =
        tokio_stream::wrappers::IntervalStream::new(tokio::time::interval(Duration::from_secs(30)))
            .map(|_| Ok::<Bytes, std::convert::Infallible>(Bytes::new()));
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from_stream(stream))
        .unwrap()
}

async fn handle_delete(
    State(_st): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
) -> Response {
    let sid = match headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
    {
        Some(s) => s.to_string(),
        None => return plain_response(StatusCode::BAD_REQUEST, "Missing session ID"),
    };
    // mcp-go answered 200 but kept the session usable afterwards; mirror that
    // so DELETE-happy clients do not lock themselves out.
    let _ = sid;
    Response::builder()
        .status(StatusCode::OK)
        .body(Body::empty())
        .unwrap()
}

// ---------------------------------------------------------------------------
// Dashboard

fn ui_cookie_value(token: &str) -> String {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    hex_lower(&h.finalize())
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// The dashboard session cookie stores only SHA-256(token): stealing the
/// cookie grants the dashboard, not the MCP token itself.
fn ui_cookie_ok(headers: &axum::http::HeaderMap, token: &str) -> bool {
    let cookies = match headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        Some(c) => c,
        None => return false,
    };
    let want = format!("mcp_ui={}", ui_cookie_value(token));
    for pair in cookies.split(';') {
        if ct_eq(pair.trim().as_bytes(), want.as_bytes()) {
            return true;
        }
    }
    false
}

/// Percent-decodes a query value. A literal '+' stays '+' so a raw token
/// pasted into the address bar matches even when it contains '+'.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |c: u8| -> Option<u8> {
                match c {
                    b'0'..=b'9' => Some(c - b'0'),
                    b'a'..=b'f' => Some(c - b'a' + 10),
                    b'A'..=b'F' => Some(c - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn login_page(error: bool) -> Response {
    let err = if error {
        "<p class=\"err\">Sai token — thử lại.</p>"
    } else {
        ""
    };
    let html = format!(
        r#"<!doctype html><html lang="vi"><head><meta charset="utf-8"><link rel="icon" type="image/svg+xml" href="/favicon.svg"><title>mcp-mail — login</title>
<style>:root{{color-scheme:dark}}body{{margin:0;display:grid;place-items:center;height:100vh;font:14px/1.5 system-ui,sans-serif;background:#0d1117;color:#e6edf3}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:24px 28px;width:320px}}
h1{{font-size:16px;margin:0 0 4px}}p{{color:#8b949e;font-size:12px;margin:0 0 14px}}
input{{width:100%;box-sizing:border-box;background:#0d1117;border:1px solid #30363d;color:#e6edf3;border-radius:6px;padding:8px 10px;font:inherit}}
button{{margin-top:12px;width:100%;background:#1f6feb;border:none;color:#fff;border-radius:6px;padding:8px;font:inherit;cursor:pointer}}
.err{{color:#f85149;margin-bottom:10px}}</style></head>
<body><div class="card"><h1>mcp-mail monitor</h1><p>Nhập MAIL_MCP_TOKEN để xem dashboard.</p>{err}
<form method="POST" action="/ui/login"><input type="password" name="token" placeholder="token" autofocus><button>Đăng nhập</button></form></div></body></html>"#,
        err = err
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Body::from(html))
        .unwrap()
}

async fn ui_login_get() -> Response {
    login_page(false)
}

/// POST /ui/login (form: token=...) sets the dashboard cookie and redirects.
async fn ui_login_post(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let form = String::from_utf8_lossy(&body);
    let mut token = String::new();
    for pair in form.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == "token" {
                token = percent_decode(v);
            }
        }
    }
    if token.is_empty() || !ct_eq(token.as_bytes(), st.cfg.token.as_bytes()) {
        return login_page(true);
    }
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, "/")
        .header(
            header::SET_COOKIE,
            format!(
                "mcp_ui={}; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400",
                ui_cookie_value(&st.cfg.token)
            ),
        )
        .body(Body::empty())
        .unwrap()
}

async fn dashboard() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Body::from(DASHBOARD_HTML))
        .unwrap()
}

async fn ui_events(
    State(st): State<Arc<AppState>>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    let page = params
        .get("page")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(1);
    let per = params
        .get("per")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 200);
    let filter = EventFilter {
        account: params.get("account").cloned().unwrap_or_default(),
        tool: params.get("tool").cloned().unwrap_or_default(),
    };
    let mut snap = st.usage.snapshot(page, per, &filter);
    let accounts: Vec<Value> = st
        .cfg
        .accounts
        .iter()
        .map(|a| {
            let alias_count = st.store.load(a).map(|l| l.len()).unwrap_or(0);
            json!({
                "name": a.name,
                "platform": a.platform_label(),
                "usage": a.usage_line(),
                "mint_pattern": a.mint_pattern(),
                "minting_enabled": a.minting_enabled(),
                "inbox_user": a.imap_user,
                "alias_count": alias_count,
                "inbox_addresses": a.inbox_addresses(),
            })
        })
        .collect();
    snap["accounts"] = Value::Array(accounts);
    json_bytes_response(StatusCode::OK, snap.to_string().into_bytes())
}

const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>mcp-mail — monitor</title>
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;font:14px/1.45 system-ui,Segoe UI,sans-serif;background:#0d1117;color:#e6edf3;padding:20px}
h1{font-size:18px;margin:0 0 4px}
h1 span{color:#58a6ff;font-weight:400}
.sub{color:#8b949e;font-size:12px;margin-bottom:16px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:18px}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:10px 12px}
.card .v{font-size:22px;font-weight:600}
.card .l{color:#8b949e;font-size:11px;text-transform:uppercase;letter-spacing:.05em}
.card .v.err{color:#f85149}
.card .v.ok{color:#3fb950}
.accts{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px;margin-bottom:18px}
.acct{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:10px 12px}
.acct b{color:#58a6ff}
.acct .row{color:#8b949e;font-size:12px}
.bar{display:flex;align-items:center;gap:12px;margin:10px 0 6px;flex-wrap:wrap}
.bar button{background:#21262d;border:1px solid #30363d;color:#e6edf3;border-radius:6px;padding:4px 12px;cursor:pointer}
.bar button:disabled{opacity:.4;cursor:default}
.bar select{background:#21262d;border:1px solid #30363d;color:#e6edf3;border-radius:6px;padding:4px 6px;font:inherit;font-size:12px}
.bar .hint{color:#8b949e;font-size:12px}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{padding:6px 8px;border-bottom:1px solid #21262d;text-align:left;vertical-align:top}
th{color:#8b949e;font-weight:500;position:sticky;top:0;background:#0d1117}
td.ok{color:#3fb950}td.err{color:#f85149}
td .d{color:#8b949e}
td code{background:#161b22;padding:1px 5px;border-radius:4px;font-size:11px}
.wrap{max-height:64vh;overflow:auto;border:1px solid #30363d;border-radius:8px}
.errtxt{color:#f85149;max-width:340px;overflow-wrap:anywhere}
</style>
</head>
<body>
<h1>mcp-mail <span id="ver"></span></h1>
<div class="sub" id="sub">—</div>
<div class="cards">
  <div class="card"><div class="v" id="total">0</div><div class="l">calls</div></div>
  <div class="card"><div class="v ok" id="okcount">0</div><div class="l">ok</div></div>
  <div class="card"><div class="v err" id="errcount">0</div><div class="l">errors</div></div>
  <div class="card"><div class="v" id="uptime">0s</div><div class="l">uptime</div></div>
</div>
<div class="accts" id="accts"></div>
<div class="bar">
  <button id="btn" onclick="toggle()">pause</button>
  <button onclick="refresh()">refresh</button>
  <select id="facct" onchange="fchange()" title="Lọc theo account"></select>
  <select id="ftool" onchange="fchange()" title="Lọc theo tool"></select>
  <button id="prev" onclick="page(-1)">&#8592; prev</button>
  <span class="hint" id="pager">page 1</span>
  <button id="next" onclick="page(1)">next &#8594;</button>
  <span class="hint">auto refresh 3s · newest first · logs kept 2 days</span>
</div>
<div class="wrap"><table>
<thead><tr><th style="width:150px">time</th><th style="width:120px">tool</th><th style="width:90px">account</th><th style="width:80px">ms</th><th>detail</th><th style="width:90px">result</th><th>ip</th></tr></thead>
<tbody id="rows"></tbody>
</table></div>
<script>
let auto = true;
let curPage = 1;
const PER = 50;
let fAcct = '', fTool = '';
const toolOpts = new Set();
function page(d){curPage=Math.max(1,curPage+d);refresh()}
function fchange(){fAcct=document.getElementById('facct').value;fTool=document.getElementById('ftool').value;curPage=1;refresh()}
function esc(s){const d=document.createElement('div');d.textContent=s??'';return d.innerHTML}
function fmt(v){return v==null?'':String(v)}
async function refresh(){
  try{
    let qs = '?page='+curPage+'&per='+PER;
    if(fAcct) qs += '&account='+encodeURIComponent(fAcct);
    if(fTool) qs += '&tool='+encodeURIComponent(fTool);
    const d = await (await fetch('/ui/events'+qs)).json();
    document.getElementById('ver').textContent = 'v'+d.server.version;
    document.getElementById('sub').textContent = 'uptime '+d.server.uptime_seconds+'s · updated '+d.server.now
      + ((fAcct||fTool)?' · lọc: '+(fAcct||'—')+'/'+(fTool||'—'):'');
    document.getElementById('total').textContent = d.stats.total;
    document.getElementById('okcount').textContent = d.stats.total - d.stats.errors;
    document.getElementById('errcount').textContent = d.stats.errors;
    document.getElementById('uptime').textContent = Math.floor(d.server.uptime_seconds/60)+'m';
    const per = Object.entries(d.stats.per_tool||{}).map(([k,v])=>{
      const lat = (d.stats.latency||{})[k];
      return k+' '+v+(lat?(' · p50 '+lat.p50_ms+'ms · p95 '+lat.p95_ms+'ms'):'');
    }).join(' · ');
    const sa = document.getElementById('facct');
    const names = (d.accounts||[]).map(a=>a.name);
    if (sa.options.length !== names.length+1) {
      sa.innerHTML = '<option value="">mọi account</option>'+names.map(n=>'<option value="'+esc(n)+'">'+esc(n)+'</option>').join('');
      sa.value = fAcct;
    }
    Object.keys(d.stats.per_tool||{}).forEach(k=>toolOpts.add(k));
    const st = document.getElementById('ftool');
    if (st.options.length !== toolOpts.size+1) {
      st.innerHTML = '<option value="">mọi tool</option>'+[...toolOpts].sort().map(n=>'<option value="'+esc(n)+'">'+esc(n)+'</option>').join('');
    }
    st.value = fTool;
    document.getElementById('accts').innerHTML = (d.accounts||[]).map(a=>`
      <div class="acct"><b>${esc(a.platform)} <span style="color:#8b949e">(${esc(a.name)})</span></b>
      <div class="row">${esc(a.usage)}</div>
      <div class="row">inbox: ${esc(a.inbox_user)} · aliases: ${a.alias_count} · ${a.minting_enabled?('mint: '+esc(a.mint_pattern)):'mint: portal only'}</div>
      <div class="row">${(a.inbox_addresses||[]).map(esc).join(', ')}</div></div>`).join('')
      + `<div class="acct"><b>per tool</b><div class="row">${per||'—'}</div></div>`;
    const p = d.pagination||{page:1,pages:1,total:0,per:50};
    curPage = p.page;
    document.getElementById('pager').textContent = 'page '+p.page+'/'+(p.pages||1)+' · '+p.total+' events';
    document.getElementById('prev').disabled = p.page<=1;
    document.getElementById('next').disabled = p.page>=(p.pages||1);
    document.getElementById('rows').innerHTML = (d.events||[]).map(e=>`
      <tr><td>${esc(e.ts)}</td>
      <td><code>${esc(e.tool||e.method)}</code></td>
      <td>${esc(e.account)}</td>
      <td>${e.duration_ms}</td>
      <td><span class="d">${esc(e.detail)}</span>${e.error?`<br><span class="errtxt">${esc(e.error)}</span>`:''}</td>
      <td class="${e.ok?'ok':'err'}">${e.ok?'ok':(e.status||'err')}</td>
      <td class="d">${esc(e.ip)}</td></tr>`).join('');
  }catch(err){document.getElementById('sub').textContent='refresh failed: '+err}
}
function toggle(){auto=!auto;document.getElementById('btn').textContent=auto?'pause':'resume'}
refresh();
setInterval(()=>{if(auto)refresh()},3000);
</script>
</body>
</html>
"#;
