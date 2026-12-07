use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use syki_filter_core::layer1_rules::DictEntry;
use syki_filter_core::FilterPreset;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HiddenRowsPolicy {
    #[default]
    Skip,
    Include,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThinkingPolicy {
    #[default]
    Keep,
    Mask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OffloadTarget {
    #[default]
    SameWire,
    LocalOpenAi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Layer0Policy {
    #[default]
    Redact,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MediaPolicy {
    #[default]
    Block,
    Pass,
    PassWithWarning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TruncationPolicy {
    #[default]
    Warn,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_enable_layer2")]
    pub block_on_layer0_secret: bool,
    #[serde(default)]
    pub on_layer0_secret: Layer0Policy,
    #[serde(default)]
    pub offload_target: OffloadTarget,
    #[serde(default)]
    pub lightweight_model: Option<String>,
    #[serde(default)]
    pub offload_no_tools_max_tokens: Option<u32>,
    #[serde(default)]
    pub local_openai_url: Option<String>,
    #[serde(default)]
    pub local_model: Option<String>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            block_on_layer0_secret: true,
            on_layer0_secret: Layer0Policy::Redact,
            offload_target: OffloadTarget::SameWire,
            lightweight_model: None,
            offload_no_tools_max_tokens: None,
            local_openai_url: std::env::var("SYKI_LOCAL_OPENAI_URL")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            local_model: None,
        }
    }
}

pub fn is_loopback_http_url(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url.trim()) else {
        return false;
    };
    if parsed.scheme() != "http" {
        return false;
    }
    match parsed.host_str() {
        Some("127.0.0.1") | Some("localhost") | Some("::1") | Some("[::1]") => true,
        _ => false,
    }
}

impl RoutingConfig {
    pub fn effective_local_openai_url(&self) -> Result<Option<String>, String> {
        let raw = if let Ok(env_url) = std::env::var("SYKI_LOCAL_OPENAI_URL") {
            if !env_url.trim().is_empty() {
                Some(env_url)
            } else {
                self.local_openai_url.clone()
            }
        } else {
            self.local_openai_url.clone()
        };
        if let Some(ref u) = raw {
            if !is_loopback_http_url(u) {
                return Err(format!(
                    "Refusing non-loopback local_openai_url (Fail-Closed): {u}"
                ));
            }
        }
        Ok(raw)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomPatternConfig {
    pub pattern: String,
    #[serde(default = "default_custom_pattern_category")]
    pub category: String,
    #[serde(default)]
    pub columns: Vec<String>,
}

fn default_custom_pattern_category() -> String {
    "custom".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SykiGateConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_anthropic_upstream")]
    pub anthropic_upstream_url: String,
    #[serde(default = "default_model_dir")]
    pub model_dir: PathBuf,
    #[serde(default)]
    pub ort_dll_path: Option<PathBuf>,
    #[serde(default = "default_ort_expected_sha256")]
    pub ort_expected_sha256: Option<String>,
    #[serde(default)]
    pub allowed_roots: Vec<PathBuf>,
    #[serde(default = "default_preset")]
    pub preset: FilterPreset,
    #[serde(default = "default_enable_layer2")]
    pub enable_layer2: bool,
    #[serde(default)]
    pub custom_dictionary: Vec<DictEntry>,
    #[serde(default)]
    pub exclude_terms: Vec<String>,
    #[serde(default)]
    pub exclude_patterns: Vec<String>,
    #[serde(default)]
    pub custom_patterns: Vec<CustomPatternConfig>,
    #[serde(default = "default_vault_max_sessions")]
    pub vault_max_sessions: usize,
    #[serde(default = "default_vault_idle_ttl_secs")]
    pub vault_idle_ttl_secs: u64,
    #[serde(default = "default_cache_capacity")]
    pub cache_capacity: usize,
    #[serde(default = "default_worker_queue_capacity")]
    pub worker_queue_capacity: usize,
    #[serde(default = "default_max_text_bytes")]
    pub max_text_bytes: u64,
    #[serde(default = "default_max_xlsx_bytes")]
    pub max_xlsx_bytes: u64,
    #[serde(default = "default_max_request_bytes")]
    pub max_request_bytes: u64,
    #[serde(default = "default_forward_authorization")]
    pub forward_authorization: bool,
    #[serde(default)]
    pub media_policy: MediaPolicy,
    #[serde(default)]
    pub on_truncated: TruncationPolicy,
    #[serde(default = "default_max_ner_chars")]
    pub max_ner_chars: usize,
    #[serde(default)]
    pub allow_bypass_pii: bool,
    #[serde(default = "default_allowed_upstream_hosts")]
    pub allowed_upstream_hosts: Vec<String>,
    #[serde(default)]
    pub allow_insecure_upstream: bool,
    #[serde(default)]
    pub require_proxy_auth: bool,
    #[serde(default)]
    pub xlsx_hidden_rows: HiddenRowsPolicy,
    #[serde(default)]
    pub thinking_policy: ThinkingPolicy,
    #[serde(default)]
    pub reject_hardlinks: Option<bool>,
    #[serde(default)]
    pub enable_preview_api: bool,
    #[serde(default)]
    pub enable_rehydrate_events: bool,
    #[serde(default = "default_worker_count")]
    pub worker_count: usize,
    #[serde(default)]
    pub routing: RoutingConfig,
}

fn default_listen() -> String {
    "127.0.0.1:8787".to_string()
}

fn default_anthropic_upstream() -> String {
    std::env::var("SYKI_ANTHROPIC_UPSTREAM_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "https://api.anthropic.com".to_string())
}

fn default_model_dir() -> PathBuf {
    PathBuf::from(r"C:\Users\yoush\Documents\syki-lite\tools\pii\hf_release")
}

fn default_ort_expected_sha256() -> Option<String> {
    Some("dec964ab1ee36cc9b0ae247d13b376627992fc57dec0454354017ab8fd84f1ea".to_string())
}

fn default_preset() -> FilterPreset {
    FilterPreset::Strict
}

fn default_enable_layer2() -> bool {
    true
}

fn default_vault_max_sessions() -> usize {
    256
}

fn default_vault_idle_ttl_secs() -> u64 {
    1800
}

fn default_cache_capacity() -> usize {
    1024
}

fn default_worker_queue_capacity() -> usize {
    64
}

fn default_max_text_bytes() -> u64 {
    10 * 1024 * 1024
}

fn default_max_xlsx_bytes() -> u64 {
    20 * 1024 * 1024
}

fn default_max_request_bytes() -> u64 {
    32 * 1024 * 1024
}

fn default_forward_authorization() -> bool {
    true
}

fn default_max_ner_chars() -> usize {
    200_000
}

fn default_allowed_upstream_hosts() -> Vec<String> {
    vec!["api.anthropic.com".to_string()]
}

fn default_worker_count() -> usize {
    4
}

impl Default for SykiGateConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            anthropic_upstream_url: default_anthropic_upstream(),
            model_dir: default_model_dir(),
            ort_dll_path: None,
            ort_expected_sha256: default_ort_expected_sha256(),
            allowed_roots: Vec::new(),
            preset: default_preset(),
            enable_layer2: default_enable_layer2(),
            custom_dictionary: Vec::new(),
            exclude_terms: Vec::new(),
            exclude_patterns: Vec::new(),
            custom_patterns: Vec::new(),
            vault_max_sessions: default_vault_max_sessions(),
            vault_idle_ttl_secs: default_vault_idle_ttl_secs(),
            cache_capacity: default_cache_capacity(),
            worker_queue_capacity: default_worker_queue_capacity(),
            max_text_bytes: default_max_text_bytes(),
            max_xlsx_bytes: default_max_xlsx_bytes(),
            max_request_bytes: default_max_request_bytes(),
            forward_authorization: default_forward_authorization(),
            media_policy: MediaPolicy::Block,
            on_truncated: TruncationPolicy::Warn,
            max_ner_chars: default_max_ner_chars(),
            allow_bypass_pii: false,
            allowed_upstream_hosts: default_allowed_upstream_hosts(),
            allow_insecure_upstream: false,
            require_proxy_auth: false,
            xlsx_hidden_rows: HiddenRowsPolicy::Skip,
            thinking_policy: ThinkingPolicy::Keep,
            reject_hardlinks: Some(true),
            enable_preview_api: false,
            enable_rehydrate_events: false,
            worker_count: default_worker_count(),
            routing: RoutingConfig::default(),
        }
    }
}

impl SykiGateConfig {
    /// I2: Enforce HTTPS and allowed upstream host unless `allow_insecure_upstream` is explicitly true.
    pub fn validate_startup(&self) -> Result<(), String> {
        if self.allow_insecure_upstream {
            return Ok(());
        }
        let parsed = reqwest::Url::parse(self.anthropic_upstream_url.trim())
            .map_err(|e| format!("Invalid anthropic_upstream_url: {e}"))?;
        if parsed.scheme() != "https" {
            return Err(format!(
                "Refusing non-HTTPS anthropic_upstream_url (I2 Fail-Closed): {}. Set allow_insecure_upstream = true for local testing.",
                self.anthropic_upstream_url
            ));
        }
        let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        let allowed = self
            .allowed_upstream_hosts
            .iter()
            .any(|h| h.trim().eq_ignore_ascii_case(&host));
        if !allowed {
            return Err(format!(
                "Refusing unlisted upstream host '{}' (I2 Fail-Closed). Allowed: {:?}",
                host, self.allowed_upstream_hosts
            ));
        }
        Ok(())
    }
    /// Load configuration from explicit `--config` path, or auto-discover from
    /// executable directory / user config directory (never unconditionally from CWD).
    pub fn load_or_default(path: Option<&Path>) -> Result<Self, String> {
        let resolved = match path {
            Some(p) => p.to_path_buf(),
            None => {
                let mut candidates = Vec::new();
                if let Ok(exe) = std::env::current_exe() {
                    if let Some(dir) = exe.parent() {
                        candidates.push(dir.join("syki-gate.toml"));
                    }
                }
                if let Ok(local) = std::env::var("LOCALAPPDATA") {
                    if !local.trim().is_empty() {
                        candidates.push(PathBuf::from(local).join("syki-gate").join("syki-gate.toml"));
                    }
                }
                if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
                    if !xdg.trim().is_empty() {
                        candidates.push(PathBuf::from(xdg).join("syki-gate").join("syki-gate.toml"));
                    }
                }
                if let Some(found) = candidates.into_iter().find(|c| c.is_file()) {
                    eprintln!("[syki-gate] Auto-loaded config: {}", found.display());
                    found
                } else {
                    return Ok(Self::default());
                }
            }
        };
        let raw = fs::read_to_string(&resolved)
            .map_err(|e| format!("Failed to read config {}: {e}", resolved.display()))?;
        toml::from_str(&raw)
            .map_err(|e| format!("Failed to parse config {}: {e}", resolved.display()))
    }
}
