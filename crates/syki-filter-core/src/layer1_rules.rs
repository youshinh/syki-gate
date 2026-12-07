use crate::{Category, DetectedSpan, EnabledGroups, Layer};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DictEntry {
    pub term: String,
    pub category: Category,
}

pub fn normalize_dictionary(entries: Vec<DictEntry>) -> Vec<DictEntry> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for mut e in entries {
        let trimmed = e.term.trim().to_string();
        if trimmed.is_empty() || !seen.insert(trimmed.clone()) {
            continue;
        }
        e.term = trimmed;
        out.push(e);
    }
    out.sort_by(|a, b| b.term.len().cmp(&a.term.len()));
    out
}

fn overlaps_any(spans: &[DetectedSpan], start: usize, end: usize) -> bool {
    spans.iter().any(|s| start < s.end && end > s.start)
}

fn prev_char(text: &str, byte_idx: usize) -> Option<char> {
    text[..byte_idx].chars().next_back()
}

fn next_char(text: &str, byte_idx: usize) -> Option<char> {
    text[byte_idx..].chars().next()
}

fn is_ascii_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn is_digit_or_fullwidth(c: char) -> bool {
    c.is_ascii_digit() || ('０'..='９').contains(&c)
}

fn is_hyphen_like(c: char) -> bool {
    matches!(c, '-' | 'ー' | '－' | '−')
}

/// Detect file paths (Windows drive paths, UNC paths, Unix-like rooted/relative paths, file:// URIs)
/// so that `id` / `phone` / `fin` rules do not false-positive on path segments or build numbers.
fn find_protected_path_ranges(text: &str) -> Vec<(usize, usize)> {
    static PATH_RE: OnceLock<Regex> = OnceLock::new();
    let re = PATH_RE.get_or_init(|| {
        Regex::new(
            r#"(?:file:///[^\s"'<>|]+|[A-Za-z]:\\(?:[^\s"'<>|*?]+\\)*[^\s"'<>|*?]*|\\\\[A-Za-z0-9_.-]+\\[^\s"'<>|*?]+|(?:\.\.?/|[A-Za-z0-9_.-]+/)[A-Za-z0-9_./@-]+)"#,
        )
        .unwrap()
    });
    re.find_iter(text)
        .filter(|m| {
            let s = m.as_str();
            // Require at least one separator and path-like length to avoid matching simple fractions
            (s.contains('\\') || s.matches('/').count() >= 2 || s.starts_with("./") || s.starts_with("../") || s.starts_with("file:///"))
                && s.len() >= 4
        })
        .map(|m| (m.start(), m.end()))
        .collect()
}

fn in_ranges(ranges: &[(usize, usize)], start: usize, end: usize) -> bool {
    ranges.iter().any(|&(rs, re)| start >= rs && end <= re)
}

/// Detect Git SHA-1 (40 hex) / SHA-256 (64 hex) / hex literals (`0x...`) ranges
/// so 12/16-digit numeric ID rules do not slice inside hashes.
fn find_hex_hash_ranges(text: &str) -> Vec<(usize, usize)> {
    static HEX_RE: OnceLock<Regex> = OnceLock::new();
    let re = HEX_RE.get_or_init(|| {
        Regex::new(r#"(?:0x[0-9a-fA-F]{8,}|[0-9a-fA-F]{32,64})"#).unwrap()
    });
    re.find_iter(text)
        .filter(|m| {
            let p_ok = prev_char(text, m.start()).map(|c| !c.is_ascii_alphanumeric()).unwrap_or(true);
            let n_ok = next_char(text, m.end()).map(|c| !c.is_ascii_alphanumeric()).unwrap_or(true);
            p_ok && n_ok
        })
        .map(|m| (m.start(), m.end()))
        .collect()
}

const PREFECTURES: &str = "北海道|青森県|岩手県|宮城県|秋田県|山形県|福島県|茨城県|栃木県|群馬県|埼玉県|千葉県|東京都|神奈川県|新潟県|富山県|石川県|福井県|山梨県|長野県|岐阜県|静岡県|愛知県|三重県|滋賀県|京都府|大阪府|兵庫県|奈良県|和歌山県|鳥取県|島根県|岡山県|広島県|山口県|徳島県|香川県|愛媛県|高知県|福岡県|佐賀県|長崎県|熊本県|大分県|宮崎県|鹿児島県|沖縄県";

fn re_key() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?s)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|Bearer[ \t]+[A-Za-z0-9._~+/=-]{12,}|sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{12,}|AIza[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        )
        .unwrap()
    })
}

fn re_email() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap())
}

fn re_address() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let p = format!(
            r"(?:〒\s*[0-9０-９]{{3}}[-ー－−][0-9０-９]{{4}}(?:[ \t\u3000]+[^\s\r\n、。,.()（）「」『』]{{2,40}})?|[0-9０-９]{{3}}[-ー－−][0-9０-９]{{4}}[ \t\u3000]+(?:{PREFECTURES})[^\s\r\n、。,.()（）「」『』]{{2,40}}|(?:{PREFECTURES})[^\s\r\n、。,.()（）「」『』]{{2,30}}[市区町村郡][^\s\r\n、。,.()（）「」『』]*[0-9０-９]+(?:[-ー－−][0-9０-９]+)*(?:[^\s\r\n、。,.()（）「」『』]{{0,20}})?)"
        );
        Regex::new(&p).unwrap()
    })
}

fn re_phone() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:(?:[+＋][8８][1１][-ー－−‐‑‒–—―\s.]?|[0０])(?:[789７８９][0０][-ー－−‐‑‒–—―.\s][0-9０-９]{4}[-ー－−‐‑‒–—―.\s][0-9０-９]{4}|[1１][2２][0０][-ー－−‐‑‒–—―.\s][0-9０-９]{3}[-ー－−‐‑‒–—―.\s][0-9０-９]{3}|[8８][0０]{2}[-ー－−‐‑‒–—―.\s][0-9０-９]{3}[-ー－−‐‑‒–—―.\s][0-9０-９]{4}|[1-9１-９][0-9０-９]{0,3}[-ー－−‐‑‒–—―.\s][0-9０-９]{1,4}[-ー－−‐‑‒–—―.\s][0-9０-９]{3,4})|[(（][0０][1-9１-９][0-9０-９]{0,3}[)）]\s*[0-9０-９]{1,4}[-ー－−‐‑‒–—―.\s]?[0-9０-９]{3,4}|[0０][1-9１-９][0-9０-９]{0,3}[(（][0-9０-９]{1,4}[)）][-ー－−‐‑‒–—―.\s]?[0-9０-９]{3,4}|[0０][5789５７８９][0０][0-9０-９]{8}|[0０][1１][2２][0０][0-9０-９]{6}|[0０][1-9１-９][0-9０-９]{8,9}|\+\d{1,3}[-\s]?\(?\d{2,4}\)?[-\s]?\d{3,4}(?:[-\s]?\d{3,4})?|\(\d{3}\)\s*\d{3}-\d{4})",
        )
        .unwrap()
    })
}

fn re_fin() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:[¥￥]\s*[0-9０-９,，]+(?:\.[0-9０-９]+)?(?:万|億|兆)?円?|[0-9０-９,，]+(?:\.[0-9０-９]+)?(?:万|億|兆)?円|(?:USD|EUR|JPY)\s*[0-9,]+(?:\.[0-9]+)?(?:\s*(?:万|億|M|K))?|\$[0-9,]+(?:\.[0-9]+)?(?:\s*(?:M|K))?)",
        )
        .unwrap()
    })
}

fn re_id_numeric() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:[0-9０-９]{4}(?:[-ー－−\s]?[0-9０-９]{4}){3}|[0-9０-９]{4}[-ー－−][0-9０-９]{4}[-ー－−][0-9０-９]{4}|[0-9０-９]{12})",
        )
        .unwrap()
    })
}

fn re_id_ipv4() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}")
            .unwrap()
    })
}

fn re_id_code() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Z]{2,6}-\d{3,6}(?:-\d{2,6})?").unwrap())
}

fn re_en_org() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:[A-Z][A-Za-z0-9&'\-]*(?:[ \t]+[A-Z&][A-Za-z0-9&'\-]*){0,4}[ \t]+(?:Co\.,[ \t]*Ltd\.?|Corp\.?|Inc\.?|LLC|Ltd\.?|L\.L\.C\.|GmbH|K\.K\.))",
        )
        .unwrap()
    })
}

const EN_ORG_STOP_PREFIXES: &[&str] = &[
    "The", "A", "An", "Please", "With", "At", "From", "To", "In", "On", "For", "By", "And", "Or",
    "If", "As", "Of", "Contact", "Meet", "Call",
];

pub fn detect_layer1_spans(
    text: &str,
    dict: &[DictEntry],
    enabled: EnabledGroups,
) -> Vec<DetectedSpan> {
    if text.is_empty() {
        return Vec::new();
    }

    let mut spans: Vec<DetectedSpan> = Vec::new();
    let norm_dict = normalize_dictionary(dict.to_vec());

    // 1. Custom dictionary (longest-first, priority 2)
    for entry in &norm_dict {
        if !enabled.is_category_enabled(entry.category) {
            continue;
        }
        let mut from = 0;
        while from < text.len() {
            if let Some(rel) = text[from..].find(&entry.term) {
                let start = from + rel;
                let end = start + entry.term.len();
                if !overlaps_any(&spans, start, end) {
                    spans.push(DetectedSpan {
                        start,
                        end,
                        category: entry.category,
                        layer: Layer::Layer1,
                        irreversible: false,
                        priority: 2,
                        score: 1.0,
                    });
                }
                from = end;
            } else {
                break;
            }
        }
    }

    let path_ranges = find_protected_path_ranges(text);
    let hex_ranges = find_hex_hash_ranges(text);

    // 2. Key
    if enabled.is_category_enabled(Category::Key) {
        for m in re_key().find_iter(text) {
            let s = m.start();
            let e = m.end();
            let is_pem = m.as_str().starts_with("-----BEGIN");
            if !is_pem && prev_char(text, s).map(is_ascii_word).unwrap_or(false) {
                continue;
            }
            if !overlaps_any(&spans, s, e) {
                spans.push(DetectedSpan {
                    start: s,
                    end: e,
                    category: Category::Key,
                    layer: Layer::Layer1,
                    irreversible: false,
                    priority: 1,
                    score: 1.0,
                });
            }
        }
    }

    // 3. Email
    if enabled.is_category_enabled(Category::Email) {
        for m in re_email().find_iter(text) {
            let s = m.start();
            let e = m.end();
            if !overlaps_any(&spans, s, e) {
                spans.push(DetectedSpan {
                    start: s,
                    end: e,
                    category: Category::Email,
                    layer: Layer::Layer1,
                    irreversible: false,
                    priority: 1,
                    score: 1.0,
                });
            }
        }
    }

    // 4. Address
    if enabled.is_category_enabled(Category::Address) {
        for m in re_address().find_iter(text) {
            let s = m.start();
            let e = m.end();
            // If match starts with 3-digit postal code without 〒, verify no preceding digit
            let first = m.as_str().chars().next().unwrap_or('\0');
            if is_digit_or_fullwidth(first)
                && prev_char(text, s).map(is_digit_or_fullwidth).unwrap_or(false)
            {
                continue;
            }
            if !overlaps_any(&spans, s, e) {
                spans.push(DetectedSpan {
                    start: s,
                    end: e,
                    category: Category::Address,
                    layer: Layer::Layer1,
                    irreversible: false,
                    priority: 1,
                    score: 1.0,
                });
            }
        }
    }

    // 5. Phone
    if enabled.is_category_enabled(Category::Phone) {
        for m in re_phone().find_iter(text) {
            let s = m.start();
            let e = m.end();
            if in_ranges(&path_ranges, s, e) {
                continue;
            }
            let p_ok = prev_char(text, s)
                .map(|c| !is_digit_or_fullwidth(c) && !c.is_ascii_alphabetic())
                .unwrap_or(true);
            let n_ok = next_char(text, e)
                .map(|c| !is_digit_or_fullwidth(c) && !is_hyphen_like(c) && !c.is_ascii_alphabetic())
                .unwrap_or(true);
            if p_ok && n_ok && !overlaps_any(&spans, s, e) {
                spans.push(DetectedSpan {
                    start: s,
                    end: e,
                    category: Category::Phone,
                    layer: Layer::Layer1,
                    irreversible: false,
                    priority: 1,
                    score: 1.0,
                });
            }
        }
    }

    // 6. Fin
    if enabled.is_category_enabled(Category::Fin) {
        for m in re_fin().find_iter(text) {
            let s = m.start();
            let e = m.end();
            if in_ranges(&path_ranges, s, e) {
                continue;
            }
            let txt = m.as_str();
            let first = txt.chars().next().unwrap_or('\0');
            if is_digit_or_fullwidth(first)
                && prev_char(text, s)
                    .map(|c| c.is_ascii_alphanumeric())
                    .unwrap_or(false)
            {
                continue;
            }
            if first.is_ascii_alphabetic()
                && prev_char(text, s)
                    .map(|c| c.is_ascii_alphabetic())
                    .unwrap_or(false)
            {
                continue;
            }
            if txt.ends_with('円')
                && next_char(text, e)
                    .map(|c| c.is_ascii_alphanumeric())
                    .unwrap_or(false)
            {
                continue;
            }
            if !overlaps_any(&spans, s, e) {
                spans.push(DetectedSpan {
                    start: s,
                    end: e,
                    category: Category::Fin,
                    layer: Layer::Layer1,
                    irreversible: false,
                    priority: 1,
                    score: 1.0,
                });
            }
        }
    }

    // 7. ID (numeric, IPv4, code ID) with path/hash/code-identifier false-positive suppression
    if enabled.is_category_enabled(Category::Id) {
        for m in re_id_numeric().find_iter(text) {
            let s = m.start();
            let e = m.end();
            if in_ranges(&path_ranges, s, e) || in_ranges(&hex_ranges, s, e) {
                continue;
            }
            let p_ok = prev_char(text, s)
                .map(|c| !is_digit_or_fullwidth(c) && !is_hyphen_like(c) && !is_ascii_word(c))
                .unwrap_or(true);
            let n_ok = next_char(text, e)
                .map(|c| !is_digit_or_fullwidth(c) && !is_hyphen_like(c) && !is_ascii_word(c))
                .unwrap_or(true);
            if p_ok && n_ok && !overlaps_any(&spans, s, e) {
                spans.push(DetectedSpan {
                    start: s,
                    end: e,
                    category: Category::Id,
                    layer: Layer::Layer1,
                    irreversible: false,
                    priority: 1,
                    score: 1.0,
                });
            }
        }

        for m in re_id_ipv4().find_iter(text) {
            let s = m.start();
            let e = m.end();
            if in_ranges(&path_ranges, s, e) {
                continue;
            }
            // Suppress version strings like `v1.2.3.4` and multi-dot sequences like `1.2.3.4.5`,
            // while allowing sentence-ending period like `192.168.10.25.`
            let p_ok = prev_char(text, s)
                .map(|c| !c.is_ascii_digit() && c != '.' && c != 'v' && c != 'V')
                .unwrap_or(true);
            let n_ok = match next_char(text, e) {
                None => true,
                Some('.') => text[e + 1..]
                    .chars()
                    .next()
                    .map(|c2| !c2.is_ascii_alphanumeric() && c2 != '.')
                    .unwrap_or(true),
                Some(c) => !c.is_ascii_digit() && c != '.',
            };
            if p_ok && n_ok && !overlaps_any(&spans, s, e) {
                spans.push(DetectedSpan {
                    start: s,
                    end: e,
                    category: Category::Id,
                    layer: Layer::Layer1,
                    irreversible: false,
                    priority: 1,
                    score: 1.0,
                });
            }
        }

        for m in re_id_code().find_iter(text) {
            let s = m.start();
            let e = m.end();
            if in_ranges(&path_ranges, s, e) || in_ranges(&hex_ranges, s, e) {
                continue;
            }
            let p_ok = prev_char(text, s).map(|c| !is_ascii_word(c)).unwrap_or(true);
            let n_ok = next_char(text, e)
                .map(|c| !is_ascii_word(c) && c != '-')
                .unwrap_or(true);
            if p_ok && n_ok && !overlaps_any(&spans, s, e) {
                spans.push(DetectedSpan {
                    start: s,
                    end: e,
                    category: Category::Id,
                    layer: Layer::Layer1,
                    irreversible: false,
                    priority: 1,
                    score: 1.0,
                });
            }
        }
    }

    // 8. English organization suffix helper (e.g. `Acme Cloud Corp.`, `Example Inc.`, `Foo Co., Ltd.`)
    if enabled.is_category_enabled(Category::Org) {
        for m in re_en_org().find_iter(text) {
            let mut s = m.start();
            let e = m.end();
            if in_ranges(&path_ranges, s, e) {
                continue;
            }
            if prev_char(text, s).map(is_ascii_word).unwrap_or(false) {
                continue;
            }
            let n_ok = next_char(text, e)
                .map(|c| !is_ascii_word(c))
                .unwrap_or(true);
            if !n_ok {
                continue;
            }
            // Strip leading English stop-words if captured at sentence start
            loop {
                let sub = &text[s..e];
                let mut trimmed = false;
                for &sw in EN_ORG_STOP_PREFIXES {
                    if let Some(rest) = sub.strip_prefix(sw) {
                        let ws_len = rest.len() - rest.trim_start_matches([' ', '\t']).len();
                        if ws_len > 0 && rest.len() > ws_len {
                            s += sw.len() + ws_len;
                            trimmed = true;
                            break;
                        }
                    }
                }
                if !trimmed {
                    break;
                }
            }
            if s < e && !overlaps_any(&spans, s, e) {
                spans.push(DetectedSpan {
                    start: s,
                    end: e,
                    category: Category::Org,
                    layer: Layer::Layer1,
                    irreversible: false,
                    priority: 1,
                    score: 1.0,
                });
            }
        }
    }

    spans
}
