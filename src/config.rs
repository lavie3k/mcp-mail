use std::collections::HashMap;
use std::env;
use std::sync::Arc;

const DEFAULT_ADDR: &str = ":8090";

/// One IMAP inbox the server exposes. Account names come from MAIL_ACCOUNTS;
/// the variable prefix is MAIL_ACCOUNT_<NAME>_.
pub struct Account {
    pub name: String,
    pub imap_addr: String,
    pub imap_user: String,
    pub imap_pass: String,
    pub imap_mailbox: String,
    pub alias_domain: String,
    pub alias_local: String,
    pub known_addresses: Vec<String>,
    /// Platform label for the guide (e.g. "Bugcrowd"), from
    /// MAIL_ACCOUNT_<NAME>_PLATFORM; defaults to the account name.
    pub platform: String,
    /// Optional usage instructions overriding the generated guide text.
    pub usage: String,
    /// Fallback mailbox searched by mail_wait/mail_otp when the primary one
    /// has no match. Empty = auto-detect the junk mailbox via LIST (\Junk),
    /// which survives localized folder names (e.g. Gmail in Vietnamese);
    /// an explicit name is used verbatim; "-" disables the fallback.
    pub spam_mailbox: String,
    /// Set when SPAM_MAILBOX is "-": the fallback is off for this account.
    pub spam_disabled: bool,
}

impl Account {
    pub fn aliases_path(&self, dir: &str) -> String {
        format!("{}/aliases-{}.json", dir, self.name)
    }

    /// Whether a fresh plus-address can be minted on this inbox.
    pub fn minting_enabled(&self) -> bool {
        !self.alias_domain.is_empty() && !self.alias_local.is_empty()
    }

    /// Platform label shown in the guide; falls back to the account name.
    pub fn platform_label(&self) -> String {
        if self.platform.is_empty() {
            self.name.clone()
        } else {
            self.platform.clone()
        }
    }

    /// Mint pattern shown to agents, "" when minting is not possible.
    pub fn mint_pattern(&self) -> String {
        if self.minting_enabled() {
            format!("{}+<n>@{}", self.alias_local, self.alias_domain)
        } else {
            String::new()
        }
    }

    /// Generated (or overridden) usage instructions for the guide.
    pub fn usage_line(&self) -> String {
        if !self.usage.is_empty() {
            return self.usage.clone();
        }
        if self.minting_enabled() {
            format!(
                "{}: for each new registration mint a fresh address {} with mail_add (the tag <n> auto-increments 1, 2, 3, ...), register on the platform with it, then read the OTP with mail_otp to=<n>.",
                self.platform_label(),
                self.mint_pattern()
            )
        } else {
            format!(
                "{}: aliases are created in the platform portal and forward into this inbox; record each one with mail_add address=<alias>, then read the OTP with mail_otp to=<part of the alias>.",
                self.platform_label()
            )
        }
    }

    /// Every address that reaches this inbox: the configured known addresses
    /// plus the bare alias address.
    pub fn inbox_addresses(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.known_addresses.len() + 1);
        let mut seen = std::collections::HashSet::new();
        for addr in &self.known_addresses {
            if addr.is_empty() || !seen.insert(addr.clone()) {
                continue;
            }
            out.push(addr.clone());
        }
        if self.minting_enabled() {
            let bare = format!("{}@{}", self.alias_local, self.alias_domain);
            if seen.insert(bare.clone()) {
                out.push(bare);
            }
        }
        out
    }
}

/// The whole runtime configuration.
pub struct Config {
    pub addr: String,
    pub token: String,
    pub data_dir: String,
    pub accounts: Vec<Arc<Account>>,
    by_name: HashMap<String, usize>,
}

fn env_default(key: &str, def: &str) -> String {
    match env::var(key) {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => def.to_string(),
    }
}

fn split_list(v: &str) -> Vec<String> {
    v.split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

fn env_trim(key: &str) -> String {
    env::var(key).unwrap_or_default().trim().to_string()
}

pub fn load() -> Result<Config, String> {
    let token = env_trim("MAIL_MCP_TOKEN");
    if token.is_empty() {
        return Err("MAIL_MCP_TOKEN is required".into());
    }
    let mut cfg = Config {
        addr: env_default("MAIL_MCP_ADDR", DEFAULT_ADDR),
        token,
        data_dir: env_default("MAIL_DATA_DIR", "/data"),
        accounts: Vec::new(),
        by_name: HashMap::new(),
    };

    let mut names = split_list(&env::var("MAIL_ACCOUNTS").unwrap_or_default());
    let single = names.is_empty();
    if single {
        names.push("default".to_string());
    }

    for name in &names {
        let account = load_account(name, single)?;
        cfg.by_name.insert(account.name.clone(), cfg.accounts.len());
        cfg.accounts.push(Arc::new(account));
    }
    Ok(cfg)
}

fn load_account(name: &str, use_globals: bool) -> Result<Account, String> {
    let prefix = format!("MAIL_ACCOUNT_{}_", name.to_uppercase());
    let lookup = |suffix: &str| -> String {
        let v = env_trim(&format!("{}{}", prefix, suffix));
        if !v.is_empty() {
            return v;
        }
        if use_globals {
            return env_trim(suffix);
        }
        String::new()
    };

    let mut a = Account {
        name: name.to_string(),
        imap_addr: lookup("IMAP_ADDR"),
        imap_user: lookup("IMAP_USER"),
        imap_pass: lookup("IMAP_PASS"),
        imap_mailbox: lookup("IMAP_MAILBOX"),
        alias_domain: lookup("ALIAS_DOMAIN"),
        alias_local: lookup("ALIAS_LOCAL"),
        known_addresses: split_list(&lookup("KNOWN_ADDRESSES")),
        platform: lookup("PLATFORM"),
        usage: lookup("USAGE"),
        spam_mailbox: lookup("SPAM_MAILBOX"),
        spam_disabled: false,
    };
    if a.imap_mailbox.is_empty() {
        a.imap_mailbox = "INBOX".to_string();
    }
    if a.spam_mailbox == "-" {
        a.spam_mailbox = String::new();
        a.spam_disabled = true;
    }
    if a.imap_addr.is_empty() {
        return Err(format!("account {}: IMAP_ADDR is required", name));
    }
    if a.imap_user.is_empty() {
        return Err(format!("account {}: IMAP_USER is required", name));
    }
    if a.imap_pass.is_empty() {
        return Err(format!("account {}: IMAP_PASS is required", name));
    }
    Ok(a)
}

impl Config {
    /// Picks the account for a tool call. The account argument is optional
    /// only while a single account is configured.
    pub fn resolve(&self, name: &str) -> Result<&Arc<Account>, String> {
        let name = name.trim();
        if name.is_empty() {
            if self.accounts.len() == 1 {
                return Ok(&self.accounts[0]);
            }
            return Err(format!(
                "account is required when several accounts are configured; choose one of: {}",
                self.account_names()
            ));
        }
        match self.by_name.get(name) {
            Some(i) => Ok(&self.accounts[*i]),
            None => Err(format!(
                "unknown account \"{}\"; choose one of: {}",
                name,
                self.account_names()
            )),
        }
    }

    fn account_names(&self) -> String {
        self.accounts
            .iter()
            .map(|a| a.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}
