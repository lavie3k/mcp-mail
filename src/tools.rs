use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::aliases::{self, AliasEntry};
use crate::config::Account;
use crate::imapc::{self, Filters};
use crate::mcp::AppState;

// ---------------------------------------------------------------------------
// Tool definitions. The JSON shapes below replicate what mcp-go emitted for
// the previous Go server, key order included, so existing clients see no
// schema drift.

#[derive(Serialize)]
struct Prop {
    description: &'static str,
    r#type: &'static str,
}

#[derive(Serialize)]
struct InputSchema {
    properties: BTreeMap<&'static str, Prop>,
    required: Vec<&'static str>,
    r#type: &'static str,
}

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "camelCase")]
struct Annotations {
    read_only_hint: bool,
    destructive_hint: bool,
    idempotent_hint: bool,
    open_world_hint: bool,
}

#[derive(Serialize)]
pub struct ToolDef {
    #[serde(rename = "annotations")]
    annotations: Annotations,
    description: &'static str,
    #[serde(rename = "inputSchema")]
    input_schema: InputSchema,
    name: &'static str,
}

#[derive(Serialize)]
pub struct ToolsResult {
    tools: Vec<ToolDef>,
}

const ACCOUNT_PROP: Prop = Prop {
    description: "Account name from mail_aliases. Required when several accounts are configured.",
    r#type: "string",
};

fn str_prop(desc: &'static str) -> Prop {
    Prop {
        description: desc,
        r#type: "string",
    }
}

fn num_prop(desc: &'static str) -> Prop {
    Prop {
        description: desc,
        r#type: "number",
    }
}

fn schema(props: Vec<(&'static str, Prop)>) -> InputSchema {
    InputSchema {
        properties: props.into_iter().collect(),
        required: Vec::new(),
        r#type: "object",
    }
}

const ANNOTATIONS: Annotations = Annotations {
    read_only_hint: false,
    destructive_hint: true,
    idempotent_hint: false,
    open_world_hint: true,
};

pub fn tools_result() -> ToolsResult {
    let tools = vec![
        ToolDef {
            annotations: ANNOTATIONS,
            description: "Read-only. Record the address a program mails to, so mail_otp/mail_wait can filter on it. Omit address to mint the next fresh alias for this inbox (sequential tag 1, 2, 3, ...; one per registration); pass address only for an alias that already forwards into this inbox. Registering sends nothing and creates no mailbox. Which address pattern to use per platform: call mail_guide first. Addresses that reach each inbox: see mail_aliases.",
            input_schema: schema(vec![
                ("account", ACCOUNT_PROP),
                ("address", str_prop("An address that already reaches this inbox (see the tool description). Omit to mint a plus-address.")),
                ("label", str_prop("What this address is for (e.g. \"hackerone\"). Bookkeeping only.")),
                ("task_id", str_prop("Optional ARTEX task id to record with the alias.")),
            ]),
            name: "mail_add",
        },
        ToolDef {
            annotations: ANNOTATIONS,
            description: "Read-only. List the addresses recorded by mail_add (oldest first), the configured addresses that reach this inbox, and whether plus-addresses can be minted. With several accounts configured, omit account to list them all.",
            input_schema: schema(vec![("account", ACCOUNT_PROP)]),
            name: "mail_aliases",
        },
        ToolDef {
            annotations: ANNOTATIONS,
            description: "Read-only. List the newest messages (envelope + short snippet, no full body), newest first. Filter by a case-insensitive substring of the sender and/or the subject.",
            input_schema: schema(vec![
                ("account", ACCOUNT_PROP),
                ("from", str_prop("Only messages whose From contains this text (case-insensitive).")),
                ("limit", num_prop("Maximum messages to return (default 10, max 50).")),
                ("subject", str_prop("Only messages whose Subject contains this text (case-insensitive).")),
                ("to", str_prop("Only messages addressed to an address containing this text (a minted alias, e.g. its tag).")),
            ]),
            name: "mail_list",
        },
        ToolDef {
            annotations: ANNOTATIONS,
            description: "Read-only. Return one message by UID: decoded headers, plain-text body (HTML flattened), the extracted one-time code and any absolute links.",
            input_schema: schema(vec![
                ("account", ACCOUNT_PROP),
                ("max_chars", num_prop("Body characters to return (default 4000, max 100000). code and links are always complete.")),
                ("uid", num_prop("Message UID from mail_list or mail_wait.")),
            ]),
            name: "mail_read",
        },
        ToolDef {
            annotations: ANNOTATIONS,
            description: "Read-only. Return the mailbox's current highest UID. Call this BEFORE submitting a registration form, then pass the value as after_uid to mail_wait so only the new OTP mail is considered.",
            input_schema: schema(vec![("account", ACCOUNT_PROP)]),
            name: "mail_status",
        },
        ToolDef {
            annotations: ANNOTATIONS,
            description: "Read-only. Wait for a NEW message (UID greater than after_uid) that matches the filters, then return it decoded with the one-time code and links. Use it right after submitting a registration: pass the after_uid from mail_status (taken just before the submit). With after_uid omitted, only mail arriving after this call is considered. The spam mailbox is watched too; a match found there carries a mailbox field. found=false means nothing arrived within the timeout.",
            input_schema: schema(vec![
                ("account", ACCOUNT_PROP),
                ("after_uid", num_prop("Baseline UID from mail_status (taken before submitting). 0 = now.")),
                ("from", str_prop("Only match a message whose From contains this text.")),
                ("subject", str_prop("Only match a message whose Subject contains this text.")),
                ("timeout_seconds", num_prop("How long to wait (default 60, max 180).")),
                ("to", str_prop("Only match a message addressed to an address containing this text (use the alias tag from mail_add).")),
            ]),
            name: "mail_wait",
        },
        ToolDef {
            annotations: ANNOTATIONS,
            description: "Read-only. Find a one-time code (OTP): wait for a NEW message (UID greater than after_uid) matching from/subject/to and return it with the extracted code; set scan_recent to also search the newest already-delivered messages first. Both the primary and the spam mailbox are scanned; a match found in spam carries a mailbox field. By default any run of 4-8 digits counts as the code; code_length accepts only codes with exactly that many digits, and code_regex overrides the pattern entirely (whole match, or capture group 1 when present). A matching message without a code keeps the wait running. found=false with scanned_recent on timeout.",
            input_schema: schema(vec![
                ("account", ACCOUNT_PROP),
                ("after_uid", num_prop("Baseline UID from mail_status (taken before submitting). 0 = now.")),
                ("code_length", num_prop("Only accept codes with exactly this many digits (default: any 4-8 digit run).")),
                ("code_regex", str_prop("Custom regex the code must match (whole match, or capture group 1). Overrides the default 4-8 digit rule; still filtered by code_length when set.")),
                ("from", str_prop("Only match a message whose From contains this text.")),
                ("scan_recent", num_prop("Also search the newest N already-delivered messages first (max 50).")),
                ("subject", str_prop("Only match a message whose Subject contains this text.")),
                ("timeout_seconds", num_prop("How long to wait for new mail (default 60, max 180).")),
                ("to", str_prop("Only match a message addressed to an address containing this text (use the alias tag from mail_add).")),
            ]),
            name: "mail_otp",
        },
        ToolDef {
            annotations: ANNOTATIONS,
            description: "Read-only. Usage guide per platform: which alias address to register with (minted via mail_add, or created in the platform portal and then recorded), and how to read OTPs for it. Call this before mail_add so the right account and address pattern are used.",
            input_schema: schema(vec![("account", str_prop("Optional: restrict the guide to one account name. Omit for all platforms."))]),
            name: "mail_guide",
        },
    ];
    ToolsResult { tools }
}

// ---------------------------------------------------------------------------
// Dispatch

pub enum ToolOut {
    Ok(Value),
    Err(String),
}

/// Runs one tools/call, returning the outcome plus the resolved account name
/// (None when account resolution failed). Blocking: callers run this inside
/// spawn_blocking.
pub fn call_tool(
    state: &AppState,
    name: &str,
    args: &Map<String, Value>,
    cancel: &Arc<AtomicBool>,
) -> (ToolOut, Option<String>) {
    // mail_guide is global: it never needs an account.
    if name == "mail_guide" {
        return (mail_guide(state), None);
    }
    let account = match resolve_account(state, args) {
        Ok(a) => a,
        Err(e) => return (ToolOut::Err(e), None),
    };
    let out = match name {
        "mail_add" => mail_add(state, &account, args),
        "mail_aliases" => mail_aliases(state, &account),
        "mail_list" => mail_list(&account, args),
        "mail_read" => mail_read(&account, args),
        "mail_status" => mail_status(&account),
        "mail_wait" => mail_wait(&account, args, cancel),
        "mail_otp" => mail_otp(&account, args, cancel),
        "mail_guide" => unreachable!("handled above"),
        _ => ToolOut::Err(format!("tool '{}' not found: tool not found", name)),
    };
    (out, Some(account.name.clone()))
}

fn resolve_account(state: &AppState, args: &Map<String, Value>) -> Result<Arc<Account>, String> {
    state.cfg.resolve(&arg_str(args, "account")).cloned()
}

pub fn is_known_tool(name: &str) -> bool {
    matches!(
        name,
        "mail_add"
            | "mail_aliases"
            | "mail_guide"
            | "mail_list"
            | "mail_read"
            | "mail_status"
            | "mail_wait"
            | "mail_otp"
    )
}

// --- argument helpers (mcp-go coerced strings to numbers and back) ---

fn arg_str(args: &Map<String, Value>, key: &str) -> String {
    match args.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn arg_f64(args: &Map<String, Value>, key: &str) -> Option<f64> {
    match args.get(key) {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

fn clamp(v: f64, def: usize, max: usize) -> usize {
    if v <= 0.0 {
        def
    } else if v > max as f64 {
        max
    } else {
        v as usize
    }
}

fn filters_from(args: &Map<String, Value>) -> Filters {
    Filters {
        from: arg_str(args, "from").trim().to_string(),
        subject: arg_str(args, "subject").trim().to_string(),
        to: arg_str(args, "to").trim().to_string(),
    }
}

// --- handlers ---

fn mail_add(state: &AppState, account: &Arc<Account>, args: &Map<String, Value>) -> ToolOut {
    let address_arg = arg_str(args, "address").trim().to_string();
    let label = arg_str(args, "label").trim().to_string();
    let task_id = arg_str(args, "task_id").trim().to_string();

    let (address, tag) = if address_arg.is_empty() {
        if !account.minting_enabled() {
            return ToolOut::Err(format!(
                "account {} cannot mint plus-addresses: ALIAS_LOCAL and ALIAS_DOMAIN are not configured",
                account.name
            ));
        }
        match state
            .store
            .append_minted(account, label.clone(), task_id.clone())
        {
            Ok(e) => (e.address.clone(), e.tag.clone()),
            Err(e) => return ToolOut::Err(format!("record alias: {}", e)),
        }
    } else {
        // Guard against typos recording an address whose mail never reaches
        // this inbox (the wrong-account aliases from the old data): the
        // domain must be one this account is configured for.
        let allowed: Vec<String> = {
            let mut set: Vec<String> = account
                .inbox_addresses()
                .iter()
                .filter_map(|a| a.rsplit_once('@').map(|(_, d)| d.to_lowercase()))
                .collect();
            set.sort_unstable();
            set.dedup();
            set
        };
        let domain_ok = address_arg
            .rsplit_once('@')
            .map(|(_, d)| allowed.iter().any(|a| a.eq_ignore_ascii_case(d)))
            .unwrap_or(false);
        if !allowed.is_empty() && !domain_ok {
            return ToolOut::Err(format!(
                "address {} does not match this account's domains ({}); record it under the account whose inbox it forwards to",
                address_arg,
                allowed.join(", ")
            ));
        }
        let entry = AliasEntry {
            address: address_arg.clone(),
            tag: String::new(),
            label: label.clone(),
            task_id: task_id.clone(),
            created_at: aliases::rfc3339_nano_now(),
        };
        if let Err(e) = state.store.append(account, entry) {
            return ToolOut::Err(format!("record alias: {}", e));
        }
        (address_arg, String::new())
    };

    let mut out = json!({
        "account": account.name,
        "address": address,
        "created_at": aliases::rfc3339_nano_now(),
        "note": "Use this address when registering. After submitting, call mail_otp with to=<tag> (or the full address) so only this registration's mail matches.",
    });
    if !tag.is_empty() {
        out["tag"] = json!(tag);
    }
    if !label.is_empty() {
        out["label"] = json!(label);
    }
    if !task_id.is_empty() {
        out["task_id"] = json!(task_id);
    }
    ToolOut::Ok(out)
}

fn mail_aliases(state: &AppState, account: &Arc<Account>) -> ToolOut {
    let list = match state.store.load(account) {
        Ok(l) => l,
        Err(e) => return ToolOut::Err(e),
    };
    ToolOut::Ok(json!({
        "account": account.name,
        "aliases": list,
        "inbox_addresses": account.inbox_addresses(),
        "minting_enabled": account.minting_enabled(),
    }))
}

/// mail_guide: which address to use on each platform, generated from config.
fn mail_guide(state: &AppState) -> ToolOut {
    let accounts: Vec<Value> = state
        .cfg
        .accounts
        .iter()
        .map(|a| {
            json!({
                "account": a.name,
                "platform": a.platform_label(),
                "usage": a.usage_line(),
                "minting_enabled": a.minting_enabled(),
                "mint_pattern": a.mint_pattern(),
                "inbox_user": a.imap_user,
                "inbox_addresses": a.inbox_addresses(),
            })
        })
        .collect();
    ToolOut::Ok(json!({
        "accounts": accounts,
        "workflow": [
            "1. Call mail_add on the account matching the platform: it mints the next fresh alias (tag 1, 2, 3, ...) or records a portal-created one (address=...).",
            "2. Register on the platform with the returned address.",
            "3. Before submitting the registration form, call mail_status and keep latest_uid as after_uid.",
            "4. Right after submitting, call mail_otp with account, to=<tag> (or part of the alias) and after_uid; it returns the one-time code.",
            "5. Use mail_list and mail_read to inspect mail; mail_wait is the generic version of mail_otp without code extraction.",
        ],
    }))
}

fn mail_list(account: &Arc<Account>, args: &Map<String, Value>) -> ToolOut {
    let filters = filters_from(args);
    let limit = clamp(
        arg_f64(args, "limit").unwrap_or(0.0),
        imapc::DEFAULT_LIST_LIMIT,
        imapc::MAX_LIST_LIMIT,
    );

    let rows = match imapc::list_messages(account, &filters, limit) {
        Ok(r) => r,
        Err(e) => return ToolOut::Err(e),
    };

    let messages: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "uid": row.uid,
                "from": row.from,
                "to": row.to,
                "subject": row.subject,
                "date": row.date,
                "snippet": row.snippet,
            })
        })
        .collect();
    ToolOut::Ok(json!({
        "account": account.name,
        "count": messages.len(),
        "messages": messages,
    }))
}

fn mail_read(account: &Arc<Account>, args: &Map<String, Value>) -> ToolOut {
    let uid = match arg_f64(args, "uid") {
        Some(v) if v > 0.0 && v.fract() == 0.0 => v as u32,
        _ => return ToolOut::Err("uid is required (get one from mail_list or mail_wait)".into()),
    };
    let max_chars = clamp(
        arg_f64(args, "max_chars").unwrap_or(0.0),
        imapc::DEFAULT_MAX_CHARS,
        imapc::MAX_MAX_CHARS,
    );

    let mut payload = match imapc::read_message(account, uid, max_chars) {
        Ok(p) => p,
        Err(e) => return ToolOut::Err(e),
    };
    payload.insert("account".into(), json!(account.name));
    payload.insert("uid".into(), json!(uid));
    ToolOut::Ok(Value::Object(payload))
}

fn mail_status(account: &Arc<Account>) -> ToolOut {
    match imapc::highest_uid(account) {
        Ok(uid) => ToolOut::Ok(json!({
            "account": account.name,
            "latest_uid": uid,
            "note": "Pass this as after_uid to mail_wait after you submit the registration.",
        })),
        Err(e) => ToolOut::Err(e),
    }
}

fn mail_wait(
    account: &Arc<Account>,
    args: &Map<String, Value>,
    cancel: &Arc<AtomicBool>,
) -> ToolOut {
    let filters = filters_from(args);
    if filters.is_empty() {
        return ToolOut::Err(
            "add a filter: to (the alias address or its local part), from, or subject".into(),
        );
    }
    let after = arg_f64(args, "after_uid").unwrap_or(0.0).max(0.0) as u32;
    let secs = clamp(
        arg_f64(args, "timeout_seconds").unwrap_or(0.0),
        imapc::DEFAULT_WAIT_SECS as usize,
        imapc::MAX_WAIT_SECS as usize,
    ) as u64;

    let found =
        imapc::wait_for_message(account, &filters, after, Duration::from_secs(secs), cancel);
    match found {
        Ok(Some((uid, mut payload))) => {
            payload.insert("account".into(), json!(account.name));
            payload.insert("uid".into(), json!(uid));
            payload.insert("found".into(), json!(true));
            ToolOut::Ok(Value::Object(payload))
        }
        Ok(None) => ToolOut::Ok(json!({
            "account": account.name,
            "found": false,
            "timeout_seconds": secs,
        })),
        Err(e) => ToolOut::Err(e),
    }
}

fn mail_otp(
    account: &Arc<Account>,
    args: &Map<String, Value>,
    cancel: &Arc<AtomicBool>,
) -> ToolOut {
    let filters = filters_from(args);
    let after = arg_f64(args, "after_uid").unwrap_or(0.0).max(0.0) as u32;
    let secs = clamp(
        arg_f64(args, "timeout_seconds").unwrap_or(0.0),
        imapc::DEFAULT_WAIT_SECS as usize,
        imapc::MAX_WAIT_SECS as usize,
    ) as u64;
    let scan_recent = clamp(
        arg_f64(args, "scan_recent")
            .unwrap_or(0.0)
            .min(imapc::MAX_SCAN_RECENT as f64),
        0,
        imapc::MAX_SCAN_RECENT,
    );
    let code_length = match arg_f64(args, "code_length") {
        Some(v) if v > 0.0 && v <= 32.0 => Some(v as usize),
        _ => None,
    };
    let raw_re = arg_str(args, "code_regex").trim().to_string();
    let code_re = if !raw_re.is_empty() {
        match regex::Regex::new(&raw_re) {
            Ok(re) => Some(re),
            Err(e) => return ToolOut::Err(format!("invalid code_regex: {}", e)),
        }
    } else {
        None
    };

    let found = imapc::wait_for_otp(
        account,
        &filters,
        after,
        Duration::from_secs(secs),
        scan_recent,
        code_length,
        code_re.as_ref(),
        cancel,
    );
    match found {
        Ok(Some(m)) => {
            let mut payload = m.payload;
            payload.insert("account".into(), json!(account.name));
            payload.insert("uid".into(), json!(m.uid));
            payload.insert("found".into(), json!(true));
            if m.recent {
                payload.insert("matched_recent".into(), json!(true));
            }
            ToolOut::Ok(Value::Object(payload))
        }
        Ok(None) => ToolOut::Ok(json!({
            "account": account.name,
            "found": false,
            "timeout_seconds": secs,
            "scanned_recent": scan_recent,
        })),
        Err(e) => ToolOut::Err(e),
    }
}
