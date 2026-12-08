use crate::{Category, DetectedSpan};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const IRREVERSIBLE_MASK: &str = "[秘密除去]";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NumberingStyle {
    /// A..Z, AA, AB...
    Alpha,
    /// 01, 02...
    ZeroPad2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaceholderFormat {
    /// Template containing `{cat}` and `{idx}`, e.g. `"[[{cat}_{idx}]]"` or `"__SYKI_{cat}_{idx}__"`.
    pub template: String,
    pub numbering: NumberingStyle,
    /// Allow whitespace/casing/single-bracket drift during unmasking (true for LLM chat, false for strict proxy).
    pub drift_tolerant: bool,
}

impl Default for PlaceholderFormat {
    fn default() -> Self {
        Self {
            template: "[[{cat}_{idx}]]".to_string(),
            numbering: NumberingStyle::Alpha,
            drift_tolerant: true,
        }
    }
}

impl PlaceholderFormat {
    pub fn proxy_underscore() -> Self {
        Self {
            template: "__SYKI_{cat}_{idx}__".to_string(),
            numbering: NumberingStyle::ZeroPad2,
            drift_tolerant: false,
        }
    }

    pub fn format_token(&self, cat: Category, zero_based_index: usize) -> String {
        self.format_token_prefix(cat.token_prefix(), zero_based_index)
    }

    pub fn format_token_prefix(&self, prefix: &str, zero_based_index: usize) -> String {
        let idx_str = match self.numbering {
            NumberingStyle::Alpha => index_to_alpha(zero_based_index),
            NumberingStyle::ZeroPad2 => format!("{:02}", zero_based_index + 1),
        };
        self.template
            .replace("{cat}", prefix)
            .replace("{idx}", &idx_str)
    }
}

pub fn index_to_alpha(mut index: usize) -> String {
    let mut chars = Vec::new();
    loop {
        let rem = (index % 26) as u8;
        chars.push((b'A' + rem) as char);
        if index < 26 {
            break;
        }
        index = index / 26 - 1;
    }
    chars.into_iter().rev().collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenMapping {
    pub token: String,
    pub original: String,
    pub category: Category,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_category: Option<String>,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaskResult {
    pub masked_text: String,
    pub mappings: Vec<TokenMapping>,
    pub hit_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnmaskResult {
    pub restored_text: String,
    pub restored_count: usize,
    /// B9: Placeholders present in the input text that were NOT found in the session mappings.
    pub missing_tokens: Vec<String>,
    /// Tokens registered in the session that did not appear in the input text.
    pub unused_tokens: Vec<String>,
}

pub fn collides_with_input(text: &str, candidate: &str, drift_tolerant: bool) -> bool {
    if text.contains(candidate) {
        return true;
    }
    if drift_tolerant && candidate.starts_with('[') && candidate.ends_with(']') {
        let inner = candidate
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim();
        if !inner.is_empty() {
            let pat = format!(r"(?i)\[\[?\s*{}\s*\]\]?", regex::escape(inner));
            if let Ok(re) = Regex::new(&pat) {
                return re.is_match(text);
            }
        }
    }
    false
}

pub fn mask_with_spans(
    text: &str,
    merged_spans: &[DetectedSpan],
    format: &PlaceholderFormat,
) -> MaskResult {
    if text.is_empty() || merged_spans.is_empty() {
        return MaskResult {
            masked_text: text.to_string(),
            mappings: Vec::new(),
            hit_count: 0,
        };
    }

    let safe_spans: Vec<&DetectedSpan> = merged_spans
        .iter()
        .filter(|s| {
            s.start < s.end
                && s.end <= text.len()
                && text.is_char_boundary(s.start)
                && text.is_char_boundary(s.end)
        })
        .collect();
    if safe_spans.is_empty() {
        return MaskResult {
            masked_text: text.to_string(),
            mappings: Vec::new(),
            hit_count: 0,
        };
    }

    let mut category_counters: HashMap<String, usize> = HashMap::new();
    let mut token_by_key: HashMap<(String, String), String> = HashMap::new();
    let mut used_tokens: HashSet<String> = HashSet::new();
    let mut mappings: Vec<TokenMapping> = Vec::new();
    let mut token_to_mapping_idx: HashMap<String, usize> = HashMap::new();
    let mut replacements: Vec<String> = Vec::with_capacity(safe_spans.len());

    for span in &safe_spans {
        if span.irreversible {
            replacements.push(IRREVERSIBLE_MASK.to_string());
            continue;
        }
        let orig = &text[span.start..span.end];
        let prefix = span.token_prefix();
        let cat_key = span.event_category_name();
        let key = (cat_key.clone(), orig.to_string());
        let token = if let Some(existing) = token_by_key.get(&key) {
            existing.clone()
        } else {
            let mut count = *category_counters.get(&prefix).unwrap_or(&0);
            let candidate = loop {
                let cand = format.format_token_prefix(&prefix, count);
                count += 1;
                if !used_tokens.contains(&cand)
                    && !collides_with_input(text, &cand, format.drift_tolerant)
                {
                    break cand;
                }
            };
            category_counters.insert(prefix, count);
            used_tokens.insert(candidate.clone());
            token_by_key.insert(key, candidate.clone());
            let idx = mappings.len();
            mappings.push(TokenMapping {
                token: candidate.clone(),
                original: orig.to_string(),
                category: span.category,
                custom_category: span.custom_category.clone(),
                count: 0,
            });
            token_to_mapping_idx.insert(candidate.clone(), idx);
            candidate
        };

        if let Some(&idx) = token_to_mapping_idx.get(&token) {
            mappings[idx].count += 1;
        }
        replacements.push(token);
    }

    // Apply in reverse byte-offset order
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for (span, repl) in safe_spans.iter().zip(replacements.iter()) {
        if span.start < cursor {
            continue;
        }
        out.push_str(&text[cursor..span.start]);
        out.push_str(repl);
        cursor = span.end;
    }
    out.push_str(&text[cursor..]);

    MaskResult {
        masked_text: out,
        mappings,
        hit_count: safe_spans.len(),
    }
}

fn find_unmatched_placeholders(text: &str) -> Vec<String> {
    use std::sync::OnceLock;
    static PH_RE: OnceLock<Regex> = OnceLock::new();
    let re = PH_RE.get_or_init(|| {
        Regex::new(r"\[\[\s*[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9]+\s*\]\]|__SYKI_[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9]+__")
            .unwrap()
    });
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for m in re.find_iter(text) {
        let s = m.as_str().to_string();
        if seen.insert(s.clone()) {
            out.push(s);
        }
    }
    out
}

pub fn unmask_text(text: &str, mappings: &[TokenMapping], strict: bool) -> UnmaskResult {
    if text.is_empty() {
        return UnmaskResult {
            restored_text: String::new(),
            restored_count: 0,
            missing_tokens: Vec::new(),
            unused_tokens: mappings.iter().map(|m| m.token.clone()).collect(),
        };
    }
    if mappings.is_empty() {
        return UnmaskResult {
            restored_text: text.to_string(),
            restored_count: 0,
            missing_tokens: find_unmatched_placeholders(text),
            unused_tokens: Vec::new(),
        };
    }

    let mut token_to_orig: HashMap<String, String> = HashMap::new();
    let mut tokens: Vec<String> = Vec::new();
    for m in mappings {
        if m.token.is_empty() {
            continue;
        }
        if !token_to_orig.contains_key(&m.token) {
            tokens.push(m.token.clone());
        }
        token_to_orig.insert(m.token.clone(), m.original.clone());
    }

    if tokens.is_empty() {
        return UnmaskResult {
            restored_text: text.to_string(),
            restored_count: 0,
            missing_tokens: find_unmatched_placeholders(text),
            unused_tokens: Vec::new(),
        };
    }

    // Longest token first
    tokens.sort_by(|a, b| b.len().cmp(&a.len()));

    let mut inner_to_token: HashMap<String, String> = HashMap::new();
    let mut patterns: Vec<String> = Vec::with_capacity(tokens.len());

    for tok in &tokens {
        if !strict && tok.starts_with('[') && tok.ends_with(']') {
            let inner = tok.trim_start_matches('[').trim_end_matches(']').trim();
            if !inner.is_empty() {
                inner_to_token.insert(inner.to_ascii_uppercase(), tok.clone());
                patterns.push(format!(r"(?i)\[\[?\s*{}\s*\]\]?", regex::escape(inner)));
                continue;
            }
        }
        patterns.push(regex::escape(tok));
    }

    let re = Regex::new(&patterns.join("|")).expect("valid unmask regex");
    let mut seen: HashSet<String> = HashSet::new();
    let mut restored_count = 0usize;

    let restored_text = re
        .replace_all(text, |caps: &regex::Captures| -> String {
            let matched = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            if let Some(orig) = token_to_orig.get(matched) {
                seen.insert(matched.to_string());
                restored_count += 1;
                return orig.clone();
            }
            if !strict {
                let norm_inner = matched
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .trim()
                    .to_ascii_uppercase();
                if let Some(canonical) = inner_to_token.get(&norm_inner) {
                    if let Some(orig) = token_to_orig.get(canonical) {
                        seen.insert(canonical.clone());
                        restored_count += 1;
                        return orig.clone();
                    }
                }
            }
            matched.to_string()
        })
        .into_owned();

    let unused_tokens = tokens
        .into_iter()
        .filter(|t| !seen.contains(t))
        .collect();
    let missing_tokens = find_unmatched_placeholders(&restored_text);

    UnmaskResult {
        restored_text,
        restored_count,
        missing_tokens,
        unused_tokens,
    }
}
