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
    category_counters: HashMap<String, usize>,
    /// (category_key, blake3(original)) -> token
    orig_to_token: HashMap<(String, [u8; 32]), String>,
    /// B16 (R7): (category_key, blake3(normalized_variant)) -> token
    norm_to_token: HashMap<(String, [u8; 32]), String>,
    /// token -> (Category, custom_category, original)
    token_to_orig: HashMap<String, (Category, Option<String>, Zeroizing<String>)>,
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
            norm_to_token: HashMap::new(),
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
    /// D1: Any previously detected vault entries are also matched across the rest of `text`.
    pub fn apply_spans(&mut self, text: &str, merged_spans: &[DetectedSpan]) -> MaskResult {
        self.touch();
        let allow_vault_recall = self.mode_override != Some(SessionMode::BypassPii);
        if text.is_empty()
            || (merged_spans.is_empty() && (!allow_vault_recall || self.token_to_orig.is_empty()))
        {
            return MaskResult {
                masked_text: text.to_string(),
                mappings: Vec::new(),
                hit_count: 0,
            };
        }

        let mut resolved_spans: Vec<(usize, usize, String)> =
            Vec::with_capacity(merged_spans.len());
        let mut counts: HashMap<String, (Category, Option<String>, Zeroizing<String>, usize)> =
            HashMap::new();
        let mut ordered_tokens: Vec<String> = Vec::new();
        let mut covered: Vec<(usize, usize)> = Vec::with_capacity(merged_spans.len() + 8);

        for span in merged_spans {
            covered.push((span.start, span.end));
            if span.irreversible {
                resolved_spans.push((span.start, span.end, IRREVERSIBLE_MASK.to_string()));
                continue;
            }
            let orig_slice = &text[span.start..span.end];
            let orig_hash = *blake3::hash(orig_slice.as_bytes()).as_bytes();
            let prefix = span.token_prefix();
            let cat_key = span.event_category_name();
            let key = (cat_key.clone(), orig_hash);
            let norm_str = normalize_variant_key(span.category, orig_slice);
            let norm_key = (!norm_str.is_empty())
                .then(|| (cat_key, *blake3::hash(norm_str.as_bytes()).as_bytes()));
            let orig_zero = Zeroizing::new(orig_slice.to_string());
            let token = if let Some(existing) = self.orig_to_token.get(&key) {
                existing.clone()
            } else if let Some(existing) = norm_key.as_ref().and_then(|nk| self.norm_to_token.get(nk)) {
                self.orig_to_token.insert(key, existing.clone());
                existing.clone()
            } else {
                let mut counter = *self.category_counters.get(&prefix).unwrap_or(&0);
                let cand = loop {
                    let c = self.format.format_token_prefix(&prefix, counter);
                    counter += 1;
                    if !self.used_tokens.contains(&c) && !text.contains(&c) {
                        break c;
                    }
                };
                self.category_counters.insert(prefix, counter);
                self.used_tokens.insert(cand.clone());
                self.orig_to_token.insert(key, cand.clone());
                if let Some(nk) = norm_key {
                    self.norm_to_token.entry(nk).or_insert_with(|| cand.clone());
                }
                self.token_to_orig.insert(
                    cand.clone(),
                    (span.category, span.custom_category.clone(), orig_zero.clone()),
                );
                cand
            };

            if let Some(entry) = counts.get_mut(&token) {
                entry.3 += 1;
            } else {
                ordered_tokens.push(token.clone());
                counts.insert(
                    token.clone(),
                    (span.category, span.custom_category.clone(), orig_zero, 1),
                );
            }
            resolved_spans.push((span.start, span.end, token));
        }

        // Pass 2 (D1): Recall any known vault entries across uncovered regions of `text`.
        if allow_vault_recall && !self.token_to_orig.is_empty() {
            // Protect existing `[[...]]` placeholders already present in `text`
            let mut search_from = 0;
            while let Some(rel) = text[search_from..].find("[[") {
                let s = search_from + rel;
                if let Some(end_rel) = text[s + 2..].find("]]") {
                    let e = s + 2 + end_rel + 2;
                    covered.push((s, e));
                    search_from = e;
                } else {
                    break;
                }
            }

            let mut entries: Vec<(String, Category, Option<String>, String)> = self
                .token_to_orig
                .iter()
                .filter(|(_, (_, _, orig))| orig.chars().count() >= 2)
                .map(|(tok, (cat, custom, orig))| {
                    ((**orig).clone(), *cat, custom.clone(), tok.clone())
                })
                .collect();
            // Longer originals first so e.g. "株式会社アルファ" matches before "アルファ"
            entries.sort_by(|a, b| {
                b.0.len()
                    .cmp(&a.0.len())
                    .then_with(|| a.2.cmp(&b.2))
            });

            for (orig, cat, custom, tok) in entries {
                let is_ascii_word = orig.is_ascii()
                    && orig.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
                let mut pos = 0;
                while pos < text.len() {
                    let Some(rel) = text[pos..].find(&orig) else {
                        break;
                    };
                    let s = pos + rel;
                    let e = s + orig.len();
                    pos = e;

                    if is_ascii_word && !has_ascii_word_boundaries(text, s, e) {
                        continue;
                    }
                    if overlaps_any(&covered, s, e) {
                        continue;
                    }
                    covered.push((s, e));
                    if let Some(entry) = counts.get_mut(&tok) {
                        entry.3 += 1;
                    } else {
                        ordered_tokens.push(tok.clone());
                        counts.insert(
                            tok.clone(),
                            (cat, custom.clone(), Zeroizing::new(orig.clone()), 1),
                        );
                    }
                    resolved_spans.push((s, e, tok.clone()));
                }
            }
        }

        resolved_spans.sort_by_key(|(s, _, _)| *s);

        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for (start, end, repl) in &resolved_spans {
            if *start < cursor {
                continue;
            }
            out.push_str(&text[cursor..*start]);
            out.push_str(repl);
            cursor = *end;
        }
        out.push_str(&text[cursor..]);

        let mappings = ordered_tokens
            .into_iter()
            .filter_map(|tok| {
                counts
                    .remove(&tok)
                    .map(|(category, custom_category, orig, count)| TokenMapping {
                        token: tok,
                        original: (*orig).clone(),
                        category,
                        custom_category,
                        count,
                    })
            })
            .collect();

        MaskResult {
            masked_text: out,
            mappings,
            hit_count: resolved_spans.len(),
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
                missing_tokens: unmask_text(text, &[], strict).missing_tokens,
                unused_tokens: Vec::new(),
            };
        }
        let mappings: Vec<TokenMapping> = self
            .token_to_orig
            .iter()
            .map(|(tok, (cat, custom, orig))| TokenMapping {
                token: tok.clone(),
                original: (**orig).clone(),
                category: *cat,
                custom_category: custom.clone(),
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
            .map(|(tok, (cat, custom, orig))| {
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
                    custom_category: custom.clone(),
                    count: 1,
                }
            })
            .collect();
        unmask_text(fragment, &mappings, true).restored_text
    }

    /// Check whether a token exists in this session vault (used for non-polluting `count_tokens`).
    pub fn lookup_token(&mut self, category: Category, original: &str) -> Option<String> {
        self.lookup_token_with_custom(category, None, original)
    }

    pub fn lookup_token_with_custom(
        &mut self,
        category: Category,
        custom_category: Option<&str>,
        original: &str,
    ) -> Option<String> {
        self.touch();
        let hash = *blake3::hash(original.as_bytes()).as_bytes();
        let key = if category == Category::Custom {
            custom_category
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| category.token_prefix())
                .to_string()
        } else {
            category.token_prefix().to_string()
        };
        self.orig_to_token.get(&(key, hash)).cloned()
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
    /// B18: Track expired or LRU-evicted session IDs so unmask can report explicit expiry errors.
    expired_sessions: HashSet<String>,
    expired_order: VecDeque<String>,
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
            expired_sessions: HashSet::new(),
            expired_order: VecDeque::new(),
        }
    }

    fn record_expired(&mut self, session_id: &str) {
        if self.expired_sessions.insert(session_id.to_string()) {
            self.expired_order.push_back(session_id.to_string());
            while self.expired_order.len() > 4096 {
                if let Some(old) = self.expired_order.pop_front() {
                    self.expired_sessions.remove(&old);
                }
            }
        }
    }

    pub fn is_session_expired_or_evicted(&self, session_id: &str) -> bool {
        !self.vaults.contains_key(session_id) && self.expired_sessions.contains(session_id)
    }

    pub fn has_active_session(&self, session_id: &str) -> bool {
        self.vaults.contains_key(session_id)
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
            self.record_expired(&k);
        }
    }

    pub fn get_or_create_mut(&mut self, session_id: &str) -> &mut SessionVault {
        self.evict_expired();
        self.expired_sessions.remove(session_id);
        let locked = self.locked_sessions.contains(session_id);
        if !self.vaults.contains_key(session_id) {
            while self.vaults.len() >= self.max_sessions {
                if let Some(oldest) = self.lru.pop_front() {
                    self.vaults.remove(&oldest);
                    self.record_expired(&oldest);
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

fn overlaps_any(covered: &[(usize, usize)], start: usize, end: usize) -> bool {
    covered.iter().any(|&(cs, ce)| start < ce && cs < end)
}

fn has_ascii_word_boundaries(text: &str, start: usize, end: usize) -> bool {
    let before_ok = text[..start]
        .chars()
        .next_back()
        .map(|c| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(true);
    let after_ok = text[end..]
        .chars()
        .next()
        .map(|c| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(true);
    before_ok && after_ok
}

fn normalize_variant_key(cat: Category, s: &str) -> String {
    if !matches!(cat, Category::Person | Category::Org | Category::Entity) {
        return String::new();
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_whitespace() || ch == '\u{3000}' {
            continue;
        }
        let mapped = match ch {
            'Ａ'..='Ｚ' => ((ch as u32 - 'Ａ' as u32) as u8 + b'a') as char,
            'ａ'..='ｚ' => ((ch as u32 - 'ａ' as u32) as u8 + b'a') as char,
            '０'..='９' => ((ch as u32 - '０' as u32) as u8 + b'0') as char,
            'A'..='Z' => ch.to_ascii_lowercase(),
            _ => ch,
        };
        out.push(mapped);
    }
    if cat == Category::Person {
        for h in ["様", "さん", "氏", "殿", "先生", "部長", "課長", "社長", "くん", "ちゃん"] {
            if out.ends_with(h) && out.len() > h.len() {
                out.truncate(out.len() - h.len());
                break;
            }
        }
    }
    out
}
