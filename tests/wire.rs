//! Wire-contract integration tests: they drive the real axum router with a
//! real config/store on a temp data dir. IMAP is never dialed - the checked
//! paths are auth, JSON-RPC shapes, session handling, the dashboard, the
//! alias store and usage persistence. The env is process-global, so all
//! assertions live in ONE test to avoid races.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use axum::Router;
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

use mcp_mail::{aliases, config, mcp};

const TOKEN: &str = "test-token-0123456789";

fn req(
    method: &str,
    uri: &str,
    auth: Option<&str>,
    cookie: Option<&str>,
    body: Option<&str>,
) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = auth {
        b = b.header(header::AUTHORIZATION, format!("Bearer {}", t));
    }
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    let mut r = b
        .body(match body {
            Some(s) => Body::from(s.to_string()),
            None => Body::empty(),
        })
        .unwrap();
    // The middleware and handlers extract ConnectInfo; oneshot has no
    // into_make_service_with_connect_info, so attach it like the server does.
    r.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            0,
        ))));
    r
}

async fn body_string(resp: Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn sha256_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

/// One JSON-RPC call against the router; returns (status, body). A non-empty
/// sid rides along as the Mcp-Session-Id header.
async fn rpc(app: &Router, sid: &str, body: &str) -> (StatusCode, String) {
    let resp = app
        .clone()
        .oneshot({
            let mut r = req("POST", "/mcp", Some(TOKEN), None, Some(body));
            if !sid.is_empty() {
                r.headers_mut()
                    .insert("mcp-session-id", sid.parse().unwrap());
            }
            r
        })
        .await
        .unwrap();
    let status = resp.status();
    (status, body_string(resp).await)
}

#[tokio::test]
async fn wire_contract_dashboard_and_persistence() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::env::set_var("MAIL_MCP_TOKEN", TOKEN);
    std::env::set_var("MAIL_DATA_DIR", data.to_str().unwrap());
    std::env::set_var("MAIL_ACCOUNTS", "demo");
    std::env::set_var("MAIL_ACCOUNT_DEMO_IMAP_ADDR", "imap.example.test:993");
    std::env::set_var("MAIL_ACCOUNT_DEMO_IMAP_USER", "user");
    std::env::set_var("MAIL_ACCOUNT_DEMO_IMAP_PASS", "pass");
    std::env::set_var("MAIL_ACCOUNT_DEMO_ALIAS_LOCAL", "handle");
    std::env::set_var("MAIL_ACCOUNT_DEMO_ALIAS_DOMAIN", "example.test");
    std::env::set_var("MAIL_ACCOUNT_DEMO_PLATFORM", "Demo");
    std::env::set_var("MAIL_ACCOUNT_DEMO_SPAM_MAILBOX", "[Gmail]/Spam");

    let cfg = config::load().unwrap();
    assert_eq!(cfg.accounts[0].spam_mailbox, "[Gmail]/Spam");
    let store = aliases::AliasStore::new(cfg.data_dir.as_str()).unwrap();
    let state = Arc::new(mcp::AppState::new(cfg, store));
    let app = mcp::router(state.clone());

    // --- liveness: no auth, empty body
    let resp = app
        .clone()
        .oneshot(req("GET", "/healthz", None, None, None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // --- /mcp without token: 401 + Bearer challenge
    let resp = app
        .clone()
        .oneshot(req("POST", "/mcp", None, None, Some("{}")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers().get("WWW-Authenticate").unwrap(),
        "Bearer realm=\"mail\""
    );

    // --- bad JSON: 400 with -32700
    let (status, body) = rpc(&app, "", "{oops").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("-32700"), "{}", body);

    // --- initialize: session header + negotiated protocol
    let resp = app
        .clone()
        .oneshot(req(
            "POST",
            "/mcp",
            Some(TOKEN),
            None,
            Some(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let sid = resp
        .headers()
        .get("mcp-session-id")
        .expect("session header")
        .to_str()
        .unwrap()
        .to_string();
    assert!(sid.starts_with("mcp-session-"));
    let body = body_string(resp).await;
    assert!(
        body.contains("\"protocolVersion\":\"2025-06-18\""),
        "{}",
        body
    );

    // --- tools/list: the 8 tools, sorted names, camelCase annotations
    let (status, body) = rpc(
        &app,
        &sid,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tools: Vec<Value> = serde_json::from_str::<Value>(&body).unwrap()["result"]["tools"]
        .as_array()
        .unwrap()
        .clone();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    // Same order the previous Go server emitted (guide last).
    assert_eq!(
        names,
        [
            "mail_add",
            "mail_aliases",
            "mail_list",
            "mail_read",
            "mail_status",
            "mail_wait",
            "mail_otp",
            "mail_guide"
        ]
    );
    assert!(tools[0]["annotations"]["readOnlyHint"].is_boolean());
    let otp = tools.iter().find(|t| t["name"] == "mail_otp").unwrap();
    assert!(otp["inputSchema"]["properties"]["code_regex"].is_object());

    // --- unknown tool: -32602 with the exact wire message
    let (status, body) = rpc(
        &app,
        &sid,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nope","arguments":{}}}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("-32602") && body.contains("tool 'nope' not found: tool not found"),
        "{}",
        body
    );

    // --- mail_guide: global, no account needed
    let (_, body) = rpc(&app, &sid, r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mail_guide","arguments":{}}}"#).await;
    let guide: Value = serde_json::from_str(&body).unwrap();
    let text = &guide["result"]["content"][0]["text"];
    let payload: Value = serde_json::from_str(text.as_str().unwrap()).unwrap();
    assert_eq!(payload["accounts"][0]["platform"], "Demo");
    assert!(payload["workflow"].as_array().unwrap().len() >= 5);

    // --- mail_add mints sequential tag 1 and persists through the store
    let (_, body) = rpc(&app, &sid, r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"mail_add","arguments":{"account":"demo","label":"ci"}}}"#).await;
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v["result"]["isError"].is_null(), "{}", body);
    let payload: Value =
        serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["tag"], "1");
    assert_eq!(payload["address"], "handle+1@example.test");
    // Second mint continues the series.
    let (_, body) = rpc(&app, &sid, r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"mail_add","arguments":{"account":"demo"}}}"#).await;
    let v: Value = serde_json::from_str(&body).unwrap();
    let payload: Value =
        serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["tag"], "2");
    // Recording a foreign-domain address is rejected; one on an account
    // domain is accepted.
    let (_, body) = rpc(&app, &sid, r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"mail_add","arguments":{"account":"demo","address":"x@wrong.tld"}}}"#).await;
    assert!(
        body.contains("does not match this account's domains"),
        "{}",
        body
    );
    let (_, body) = rpc(&app, &sid, r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"mail_add","arguments":{"account":"demo","address":"news@example.test"}}}"#).await;
    assert!(body.contains("news@example.test"), "{}", body);
    assert!(!body.contains("does not match"), "{}", body);

    // --- validation paths that never touch IMAP
    let (_, body) = rpc(&app, &sid, r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"mail_wait","arguments":{"account":"demo"}}}"#).await;
    assert!(body.contains("add a filter"), "{}", body);
    let (_, body) = rpc(&app, &sid, r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"mail_otp","arguments":{"account":"demo","to":"x","code_regex":"("}}}"#).await;
    assert!(body.contains("invalid code_regex"), "{}", body);
    let (_, body) = rpc(&app, &sid, r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"mail_status","arguments":{"account":"ghost"}}}"#).await;
    assert!(body.contains("unknown account \\\"ghost\\\""), "{}", body);

    // --- notification: 202, empty body
    let resp = app
        .clone()
        .oneshot({
            let mut r = req(
                "POST",
                "/mcp",
                Some(TOKEN),
                None,
                Some(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
            );
            r.headers_mut()
                .insert("mcp-session-id", sid.parse().unwrap());
            r
        })
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::ACCEPTED);

    // --- missing session: 400 plain
    let resp = app
        .clone()
        .oneshot(req(
            "POST",
            "/mcp",
            Some(TOKEN),
            None,
            Some(r#"{"jsonrpc":"2.0","id":10,"method":"tools/list"}"#),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // --- dashboard redirect + login + cookie + events feed
    let resp = app
        .clone()
        .oneshot(req("GET", "/", None, None, None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.headers().get(header::LOCATION).unwrap(), "/ui/login");

    let resp = app
        .clone()
        .oneshot(req("GET", "/ui/login", None, None, None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_string(resp).await.contains("mcp-mail monitor"));

    let resp = app
        .clone()
        .oneshot(req("POST", "/ui/login", None, None, Some("token=wrong")))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_string(resp).await.contains("Sai token"));

    let resp = app
        .clone()
        .oneshot(req(
            "POST",
            "/ui/login",
            None,
            None,
            Some(&format!("token={}", TOKEN)),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    let cookie = format!("mcp_ui={}", sha256_hex(TOKEN));

    let resp = app
        .clone()
        .oneshot(req("GET", "/", None, Some(&cookie), None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_string(resp).await.contains("mcp-mail — monitor"));

    let resp = app
        .clone()
        .oneshot(req(
            "GET",
            "/ui/events?page=1&per=10",
            None,
            Some(&cookie),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let feed: Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert!(feed["stats"]["total"].as_u64().unwrap() >= 5);
    assert!(feed["events"].as_array().unwrap().len() >= 5);
    assert_eq!(feed["accounts"][0]["platform"], "Demo");
    assert!(feed["pagination"]["total"].as_u64().unwrap() >= 5);
    assert!(feed["stats"]["latency"]["mail_add"]["p50_ms"].is_u64());

    // --- account/tool filters: only matching events, aggregates follow
    let resp = app
        .clone()
        .oneshot(req(
            "GET",
            "/ui/events?account=demo&per=50",
            None,
            Some(&cookie),
            None,
        ))
        .await
        .unwrap();
    let feed: Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert!(!feed["events"].as_array().unwrap().is_empty());
    assert!(feed["events"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["account"] == "demo"));
    let resp = app
        .clone()
        .oneshot(req(
            "GET",
            "/ui/events?tool=mail_guide&per=50",
            None,
            Some(&cookie),
            None,
        ))
        .await
        .unwrap();
    let feed: Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert!(feed["events"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["tool"] == "mail_guide"));

    // --- favicon: public, cacheable SVG at both probe paths
    for path in ["/favicon.ico", "/favicon.svg"] {
        let resp = app
            .clone()
            .oneshot(req("GET", path, None, None, None))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .as_bytes()
            .starts_with(b"image/svg+xml"));
        let body = body_string(resp).await;
        assert!(body.contains("<svg") && body.contains("viewBox=\"0 0 32 32\""));
    }

    // --- both pages link the icon in <head>
    let resp = app
        .clone()
        .oneshot(req("GET", "/ui/login", None, None, None))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_string(resp).await;
    assert!(body.contains(r#"<link rel="icon" type="image/svg+xml" href="/favicon.svg">"#));

    // --- usage persistence: per-day JSONL under <data>/logs
    let logs = data.join("logs");
    let day = chrono::Utc::now().format("%Y%m%d").to_string();
    let file = logs.join(format!("usage-{}.jsonl", day));
    let raw = std::fs::read_to_string(&file).expect("usage jsonl written");
    let lines: Vec<&str> = raw.lines().collect();
    assert!(lines.len() >= 5, "expected >=5 lines, got {}", lines.len());
    for l in &lines {
        let v: Value = serde_json::from_str(l).unwrap();
        assert!(v["ts"].is_string());
        assert!(v["ok"].is_boolean());
    }
}
