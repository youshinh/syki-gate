use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};
use syki_filter_core::placeholder::{
    MaskResult, PlaceholderFormat, TokenMapping, UnmaskResult, IRREVERSIBLE_MASK, unmask_text,
};
use syki_filter_core::{Category, DetectedSpan};
use zeroize::Zeroizing;

/// Per-session protection mode override.
/// Note: Even in `BypassPii`, Layer 0 (secret detection/blocking) and the one-way
/// `local_only_locked` ratchet remain enforced (Fail-Closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionMode {
    Minimal,
    Standard,
    Strict,
    BypassPii,
}

impl SessionMode {
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "minimal" => Some(Self::Minimal),
            "standard" => Some(Self::Standard),
            "strict" => Some(Self::Strict),
            "bypass_pii" | "bypass" | "off" => Some(Self::BypassPii),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Standard => "standard",
            Self::Strict => "strict",
            Self::BypassPii => "bypass_pii",
        }
    }
}

/// Append-only 1-to-1 bijective vault for a single session.
/// Secrets are stored wrapped in `Zeroizing<String>` so they are wiped on drop/eviction.
pub struct SessionVault {
    format: PlaceholderFormat,
    category_counters: HashMap<Category, usize>,
    /// (Category, blake3(original)) -> token
    orig_to_token: HashMap<(Category, [u8; 32]), String>,
    /// token -> (Category, original)
    token_to_orig: HashMap<String, (Category, Zeroizing<String>)>,
    used_tokens: HashSet<String>,
    last_access: Instant,
    /// One-way ratchet: once a session sends unmasked plaintext to a local LLM,
    /// it can never be forwarded to cloud upstreams for the rest of the session.
    local_only_locked: bool,
    /// Optional per-session protection mode override.
    mode_override: Option<SessionMode>,
}

impl SessionVault {
    pub fn new(format: PlaceholderFormat) -> Self {
        Self {
            format,
            category_counters: HashMap::new(),
            orig_to_token: HashMap::new(),
            token_to_orig: HashMap::new(),
            used_tokens: HashSet::new(),
            last_access: Instant::now(),
            local_only_locked: false,
            mode_override: None,
        }
    }

    pub fn mode(&self) -> Option<SessionMode> {
        self.mode_override
    }

    pub fn set_mode(&mut self, mode: Option<SessionMode>) {
        self.touch();
        self.mode_override = mode;
    }

    pub fn is_local_only_locked(&self) -> bool {
        self.local_only_locked
    }

    pub fn lock_local_only(&mut self) {
        self.touch();
        self.local_only_locked = true;
    }

    pub fn touch(&mut self) {
        self.last_access = Instant::now();
    }

    pub fn is_expired(&self, now: Instant, ttl: Duration) -> bool {
        now.duration_since(self.last_access) > ttl
    }

    pub fn len(&self) -> usize {
        self.token_to_orig.len()
    }

    pub fn is_empty(&self) -> bool {
        self.token_to_orig.is_empty()
    }

    /// Assign placeholders to `merged_spans` using this session's append-only bijective map.
    /// Existing `(category, original)` entries reuse their previously assigned token.
    pub fn apply_spans(&mut self, text: &str, merged_spans: &[DetectedSpan]) -> MaskResult {
        self.touch();
        if text.is_empty() || merged_spans.is_empty() {
            return MaskResult {
                masked_text: text.to_string(),
                mappings: Vec::new(),
                hit_count: 0,
            };
        }

        let mut replacements: Vec<String> = Vec::with_capacity(merged_spans.len());
        let mut counts: HashMap<String, (Category, Zeroizing<String>, usize)> = HashMap::new();
        let mut ordered_tokens: Vec<String> = Vec::new();

        for span in merged_spans {
            if span.irreversible {
                replacements.push(IRREVERSIBLE_MASK.to_string());
                continue;
            }
            let orig_slice = &text[span.start..span.end];
            let orig_hash = *blake3::hash(orig_slice.as_bytes()).as_bytes();
            let key = (span.category, orig_hash);
            let orig_zero = Zeroizing::new(orig_slice.to_string());
            let token = if let Some(existing) = self.orig_to_token.get(&key) {
                existing.clone()
            } else {
                let mut counter = *self.category_counters.get(&span.category).unwrap_or(&0);
                let cand = loop {
                    let c = self.format.format_token(span.category, counter);
                    counter += 1;
                    if !self.used_tokens.contains(&c) && !text.contains(&c) {
                        break c;
                    }
                };
                self.category_counters.insert(span.category, counter);
                self.used_tokens.insert(cand.clone());
                self.orig_to_token.insert(key, cand.clone());
                self.token_to_orig
                    .insert(cand.clone(), (span.category, orig_zero.clone()));
                cand
            };

            if let Some(entry) = counts.get_mut(&token) {
                entry.2 += 1;
            } else {
                ordered_tokens.push(token.clone());
                counts.insert(token.clone(), (span.category, orig_zero, 1));
            }
            replacements.push(token);
        }

        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for (span, repl) in merged_spans.iter().zip(replacements.iter()) {
            out.push_str(&text[cursor..span.start]);
            out.push_str(repl);
            cursor = span.end;
        }
        out.push_str(&text[cursor..]);

        let mappings = ordered_tokens
            .into_iter()
            .filter_map(|tok| {
                counts.remove(&tok).map(|(category, orig, count)| TokenMapping {
                    token: tok,
                    original: (*orig).clone(),
                    category,
                    count,
                })
            })
            .collect();

        MaskResult {
            masked_text: out,
            mappings,
            hit_count: merged_spans.len(),
        }
    }

    pub fn unmask(&mut self, text: &str, strict: bool) -> UnmaskResult {
        self.touch();
        let trigger_ch = self.format.template.chars().next().unwrap_or('[');
        if text.is_empty()
            || self.token_to_orig.is_empty()
            || (!text.contains('[') && !text.contains(trigger_ch))
        {
            return UnmaskResult {
                restored_text: text.to_string(),
                restored_count: 0,
                missing_tokens: Vec::new(),
            };
        }
        let mappings: Vec<TokenMapping> = self
            .token_to_orig
            .iter()
            .map(|(tok, (cat, orig))| TokenMapping {
                token: tok.clone(),
                original: (**orig).clone(),
                category: *cat,
                count: 1,
            })
            .collect();
        unmask_text(text, &mappings, strict)
    }

    /// Strict unmask for JSON string fragments (`input_json_delta`):
    /// replaces exact tokens with `serde_json::to_string(&original)` stripped of outer quotes.
    pub fn unmask_strict_json_fragment(&mut self, fragment: &str) -> String {
        self.touch();
        let trigger_ch = self.format.template.chars().next().unwrap_or('[');
        if fragment.is_empty()
            || self.token_to_orig.is_empty()
            || (!fragment.contains('[') && !fragment.contains(trigger_ch))
        {
            return fragment.to_string();
        }
        let mappings: Vec<TokenMapping> = self
            .token_to_orig
            .iter()
            .map(|(tok, (cat, orig))| {
                let escaped = serde_json::to_string(&**orig).unwrap_or_else(|_| "\"\"".to_string());
                let inner = if escaped.len() >= 2 {
                    escaped[1..escaped.len() - 1].to_string()
                } else {
                    String::new()
                };
                TokenMapping {
                    token: tok.clone(),
                    original: inner,
                    category: *cat,
                    count: 1,
                }
            })
            .collect();
        unmask_text(fragment, &mappings, true).restored_text
    }

    /// Check whether a token exists in this session vault (used for non-polluting `count_tokens`).
    pub fn lookup_token(&mut self, category: Category, original: &str) -> Option<String> {
        self.touch();
        let hash = *blake3::hash(original.as_bytes()).as_bytes();
        self.orig_to_token.get(&(category, hash)).cloned()
    }

    /// Check whether a candidate placeholder token is already used in this session vault.
    pub fn is_token_used(&self, token: &str) -> bool {
        self.used_tokens.contains(token)
    }
}

/// LRU + Idle TTL store of per-session vaults with an eviction-immune one-way lock ledger.
pub struct VaultStore {
    vaults: HashMap<String, SessionVault>,
    lru: VecDeque<String>,
    max_sessions: usize,
    idle_ttl: Duration,
    default_format: PlaceholderFormat,
    /// Independent ledger immune to LRU/TTL eviction so local-only locks cannot be bypassed.
    locked_sessions: HashSet<String>,
    max_locked_sessions: usize,
}

impl VaultStore {
    pub fn new(max_sessions: usize, idle_ttl: Duration, default_format: PlaceholderFormat) -> Self {
        let cap = max_sessions.max(1);
        Self {
            vaults: HashMap::new(),
            lru: VecDeque::new(),
            max_sessions: cap,
            idle_ttl,
            default_format,
            locked_sessions: HashSet::new(),
            max_locked_sessions: cap.saturating_mul(16).max(4096),
        }
    }

    pub fn is_session_local_only_locked(&self, session_id: &str) -> bool {
        self.locked_sessions.contains(session_id)
            || self
                .vaults
                .get(session_id)
                .map(|v| v.is_local_only_locked())
                .unwrap_or(false)
    }

    pub fn lock_session_local_only(&mut self, session_id: &str) -> Result<(), String> {
        if !self.locked_sessions.contains(session_id) {
            if self.locked_sessions.len() >= self.max_locked_sessions {
                return Err("Locked session ledger capacity exceeded (Fail-Closed)".to_string());
            }
            self.locked_sessions.insert(session_id.to_string());
        }
        if let Some(v) = self.vaults.get_mut(session_id) {
            v.lock_local_only();
        }
        Ok(())
    }

    pub fn evict_expired(&mut self) {
        let now = Instant::now();
        let expired: Vec<String> = self
            .vaults
            .iter()
            .filter(|(_, v)| v.is_expired(now, self.idle_ttl))
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            self.vaults.remove(&k);
            self.lru.retain(|x| x != &k);
        }
    }

    pub fn get_or_create_mut(&mut self, session_id: &str) -> &mut SessionVault {
        self.evict_expired();
        let locked = self.locked_sessions.contains(session_id);
        if !self.vaults.contains_key(session_id) {
            while self.vaults.len() >= self.max_sessions {
                if let Some(oldest) = self.lru.pop_front() {
                    self.vaults.remove(&oldest);
                } else {
                    break;
                }
            }
            let mut v = SessionVault::new(self.default_format.clone());
            if locked {
                v.lock_local_only();
            }
            self.vaults.insert(session_id.to_string(), v);
            self.lru.push_back(session_id.to_string());
        } else {
            self.lru.retain(|x| x != session_id);
            self.lru.push_back(session_id.to_string());
            if locked {
                if let Some(v) = self.vaults.get_mut(session_id) {
                    v.lock_local_only();
                }
            }
        }
        self.vaults.get_mut(session_id).unwrap()
    }

    pub fn active_sessions(&self) -> usize {
        self.vaults.len()
    }

    pub fn session_mode(&self, session_id: &str) -> Option<SessionMode> {
        self.vaults.get(session_id).and_then(|v| v.mode())
    }
}
