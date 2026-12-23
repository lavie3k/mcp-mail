use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use serde::{Deserialize, Serialize};

use crate::config::Account;

/// One recorded plus-address, serialised exactly like the Go server wrote it
/// (field order and omitempty semantics preserved for file compatibility).
#[derive(Serialize, Deserialize, Clone)]
pub struct AliasEntry {
    pub address: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub task_id: String,
    #[serde(default)]
    pub created_at: String,
}

#[derive(Serialize)]
struct AliasFileOut<'a> {
    aliases: &'a [AliasEntry],
}

#[derive(Deserialize)]
struct AliasFileIn {
    aliases: Vec<AliasEntry>,
}

/// Keeps one JSON file per account under the data directory. Writes are
/// serialized and atomic (temp file + rename) so a crash mid-write cannot
/// truncate the file.
pub struct AliasStore {
    dir: String,
    mu: Mutex<()>,
}

impl AliasStore {
    pub fn new(dir: &str) -> std::io::Result<AliasStore> {
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        Ok(AliasStore {
            dir: dir.to_string(),
            mu: Mutex::new(()),
        })
    }

    pub fn load(&self, account: &Account) -> Result<Vec<AliasEntry>, String> {
        let path = account.aliases_path(&self.dir);
        let raw = match fs::read(&path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.to_string()),
        };
        serde_json::from_slice::<AliasFileIn>(&raw)
            .map(|f| f.aliases)
            .map_err(|e| format!("aliases {}: {}", account.name, e))
    }

    /// Records entry by appending it to the account's file.
    pub fn append(&self, account: &Account, entry: AliasEntry) -> Result<(), String> {
        let _guard = self.mu.lock().unwrap();
        let mut list = self.load(account)?;
        list.push(entry);
        self.save(account, &list)
    }

    /// Mints the next alias for the account: a sequential numeric tag
    /// (1, 2, 3, ...) derived from the recorded aliases, so the same series
    /// continues across restarts. Computed and written under the store lock.
    pub fn append_minted(
        &self,
        account: &Account,
        label: String,
        task_id: String,
    ) -> Result<AliasEntry, String> {
        let _guard = self.mu.lock().unwrap();
        let mut list = self.load(account)?;
        let tag = list
            .iter()
            .filter_map(|e| e.tag.parse::<u64>().ok())
            .max()
            .unwrap_or(0)
            + 1;
        let entry = AliasEntry {
            address: format!("{}+{}@{}", account.alias_local, tag, account.alias_domain),
            tag: tag.to_string(),
            label,
            task_id,
            created_at: rfc3339_nano_now(),
        };
        list.push(entry.clone());
        self.save(account, &list)?;
        Ok(entry)
    }

    fn save(&self, account: &Account, list: &[AliasEntry]) -> Result<(), String> {
        let mut raw = serde_json::to_vec_pretty(&AliasFileOut { aliases: list })
            .map_err(|e| e.to_string())?;
        raw.push(b'\n');

        let path = account.aliases_path(&self.dir);
        let base = Path::new(&path)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "aliases.json.tmp".to_string());
        let tmp_path = format!(
            "{}/{}.tmp{}",
            self.dir,
            base,
            std::process::id()
        );
        let mut tmp = fs::File::create(&tmp_path).map_err(|e| e.to_string())?;
        if tmp.write_all(&raw).is_err() || tmp.flush().is_err() {
            let _ = fs::remove_file(&tmp_path);
            return Err("write alias file failed".into());
        }
        drop(tmp);
        #[cfg(unix)]
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        fs::rename(&tmp_path, &path).map_err(|e| e.to_string())
    }
}

/// Timestamp formatted like Go's RFC3339Nano: UTC with 'Z', trailing zero
/// nanoseconds trimmed.
pub fn rfc3339_nano_now() -> String {
    let now = chrono::Utc::now();
    let base = now.format("%Y-%m-%dT%H:%M:%S").to_string();
    let nanos = now.timestamp_subsec_nanos();
    if nanos == 0 {
        return format!("{}Z", base);
    }
    let frac = format!("{:09}", nanos);
    let frac = frac.trim_end_matches('0');
    format!("{}.{}Z", base, frac)
}
