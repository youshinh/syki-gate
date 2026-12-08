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
    RE.get_or_init(|| {
        Regex::new(
            r"[A-Za-z0-9Ａ-Ｚａ-ｚ０-９._%+\-．＿％＋－]+[@＠](?:[\p{L}\p{N}](?:[\p{L}\p{N}\-－]*[\p{L}\p{N}])?[.．])+[A-Za-zＡ-Ｚａ-ｚ]{2,}",
        )
        .unwrap()
    })
}

fn re_address() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let p = format!(
            r"(?:〒\s*[0-9０-９]{{3}}[-ー－−][0-9０-９]{{4}}(?:[ \t\u3000]+(?:{PREFECTURES})[^\s\r\n、。,.()（）「」『』]{{2,40}})?|[0-9０-９]{{3}}[-ー－−][0-9０-９]{{4}}[ \t\u3000]+(?:{PREFECTURES})[^\s\r\n、。,.()（）「」『』]{{2,40}}|(?:{PREFECTURES})[^\s\r\n、。,.()（）「」『』]{{1,20}}[市区町村郡][^\s\r\n、。,.()（）「」『』]*?[0-9０-９]+(?:[-ー－−][0-9０-９]+)*(?:丁目|番地?|号)?(?:[ \t\u3000]*[^\s\r\n、。,.()（）「」『』]{{1,18}}(?:ビル|マンション|ハイツ|コーポ|タワー|プラザ|アパート|棟|[0-9０-９]+階|[0-9０-９]+F|[0-9０-９]+号室))?)"
        );
        Regex::new(&p).unwrap()
    })
}

fn trim_address_tail(s: &str) -> usize {
    let particles = ["から", "まで", "より", "にて", "の", "で", "に", "へ", "を", "が", "は", "と"];
    let mut end = s.len();
    for p in particles {
        if let Some(pos) = s.find(p) {
            // Only trim if particle appears after some street digits
            if s[..pos].chars().any(|c| c.is_ascii_digit() || ('０'..='９').contains(&c)) {
                end = end.min(pos);
            }
        }
    }
    end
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
            r"(?:[¥￥]\s*[0-9０-９,，]+(?:\.[0-9０-９]+)?(?:万|億|兆)?円?|(?:[0-9０-９,，一二三四五六七八九〇零十百千]+(?:万|億|兆))+[0-9０-９,，一二三四五六七八九〇零十百千]*(?:円|ドル)|[0-9０-９,，]+(?:\.[0-9０-９]+)?(?:(?:万|億|兆)?円|(?:万|億|兆)?ドル)|[一二三四五六七八九〇零十百千万億兆]+円|[@＠]\s*[0-9０-９,，]+(?:\.[0-9０-９]+)?|(?:USD|EUR|JPY)\s*[0-9,]+(?:\.[0-9]+)?(?:\s*(?:万|億|M|K))?|\$\s*[0-9,]+(?:\.[0-9]+)?(?:\s*(?:万|億|M|K))?)",
        )
        .unwrap()
    })
}

fn re_fin_labeled() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:単価|金額|原価|見積額|小計|合計|税込|税抜|price|unit_price|amount|cost|fee|total)(?:["'])?(?:\s*[:=：]\s*|\s*)([0-9０-９]+(?:[,，][0-9０-９]+)*(?:\.[0-9０-９]+)?)"#,
        )
        .unwrap()
    })
}

fn re_org_abbrev() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:[(（](?:株|有|合|資|特有)[)）]|[カユ][)）]|[㈱㈲])\s*[^\s\r\n、。,.()（）「」『』]{2,30}|[^\s\r\n、。,.()（）「」『』]{2,30}(?:[(（](?:株|有|合|資)[)）]|[㈱㈲])",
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
                        custom_category: None, score: 1.0,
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
                    custom_category: None, score: 1.0,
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
                    custom_category: None, score: 1.0,
                });
            }
        }
    }

    // 3b. Org abbreviations (e.g. (株)ツバメ住建, カ）ヤマブキケンソウ)
    if enabled.is_category_enabled(Category::Org) {
        for m in re_org_abbrev().find_iter(text) {
            let s = m.start();
            let e = m.end();
            if in_ranges(&path_ranges, s, e) || overlaps_any(&spans, s, e) {
                continue;
            }
            spans.push(DetectedSpan {
                start: s,
                end: e,
                category: Category::Org,
                layer: Layer::Layer1,
                irreversible: false,
                priority: 2,
                custom_category: None, score: 1.0,
            });
        }
    }

    // 4. Fin (run BEFORE Address so e.g. 128,000円 is never misclassified as Address)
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
            if (txt.ends_with('円') || txt.ends_with("ドル"))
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
                    custom_category: None, score: 1.0,
                });
            }
        }
        for caps in re_fin_labeled().captures_iter(text) {
            if let Some(m) = caps.get(1) {
                let s = m.start();
                let e = m.end();
                if !in_ranges(&path_ranges, s, e) && !overlaps_any(&spans, s, e) {
                    spans.push(DetectedSpan {
                        start: s,
                        end: e,
                        category: Category::Fin,
                        layer: Layer::Layer1,
                        irreversible: false,
                        priority: 1,
                        custom_category: None, score: 1.0,
                    });
                }
            }
        }
        detect_table_financial_spans(text, &path_ranges, &mut spans);
    }

    // 5. Address
    if enabled.is_category_enabled(Category::Address) {
        for m in re_address().find_iter(text) {
            let s = m.start();
            let rel_end = trim_address_tail(m.as_str());
            let e = s + rel_end;
            if e <= s {
                continue;
            }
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
                    custom_category: None, score: 1.0,
                });
            }
        }
    }

    // 6. Phone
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
                    custom_category: None, score: 1.0,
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
                    custom_category: None, score: 1.0,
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
                    custom_category: None, score: 1.0,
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
                    custom_category: None, score: 1.0,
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
                    custom_category: None, score: 1.0,
                });
            }
        }
    }

    spans
}

fn is_fin_header_name(col: &str) -> bool {
    let cleaned = col
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '`')
        .to_ascii_lowercase();
    const FIN_HEADERS: [&str; 21] = [
        "単価", "金額", "原価", "価格", "見積", "小計", "合計", "報酬", "給与", "年俸", "月給",
        "日当", "price", "unit_price", "amount", "cost", "fee", "total", "subtotal", "salary",
        "wage",
    ];
    FIN_HEADERS.iter().any(|h| cleaned == *h || cleaned.contains(h))
}

fn is_numeric_cell(cell: &str) -> bool {
    let t = cell.trim();
    !t.is_empty()
        && t.chars()
            .all(|c| c.is_ascii_digit() || ('０'..='９').contains(&c) || c == ',' || c == '.' || c == '，')
        && t.chars().any(|c| c.is_ascii_digit() || ('０'..='９').contains(&c))
}

fn detect_table_financial_spans(
    text: &str,
    path_ranges: &[(usize, usize)],
    spans: &mut Vec<DetectedSpan>,
) {
    // 1. Line-based CSV / TSV / Markdown tables
    let mut lines: Vec<(usize, &str)> = Vec::new();
    let mut offset = 0usize;
    for raw_line in text.split_inclusive('\n') {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        lines.push((offset, line));
        offset += raw_line.len();
    }
    if offset < text.len() {
        lines.push((offset, &text[offset..]));
    }

    // Detect delimiter-based header at line 0 or Markdown table headers anywhere
    let mut i = 0;
    while i < lines.len() {
        let (_, line) = lines[i];
        let trimmed = line.trim();
        let delim = if trimmed.starts_with('|') && trimmed.ends_with('|') {
            Some('|')
        } else if line.contains('\t') {
            Some('\t')
        } else if line.contains(',') {
            Some(',')
        } else {
            None
        };

        if let Some(d) = delim {
            let cols: Vec<&str> = if d == '|' {
                let inner = trimmed.trim_matches('|');
                inner.split('|').collect()
            } else {
                line.split(d).collect()
            };
            let fin_cols: Vec<usize> = cols
                .iter()
                .enumerate()
                .filter(|(_, c)| is_fin_header_name(c))
                .map(|(idx, _)| idx)
                .collect();

            if !fin_cols.is_empty() {
                let mut j = i + 1;
                while j < lines.len() {
                    let (row_off, row_line) = lines[j];
                    let row_trim = row_line.trim();
                    if row_trim.is_empty() {
                        break;
                    }
                    if d == '|' {
                        if !(row_trim.starts_with('|') && row_trim.ends_with('|')) {
                            break;
                        }
                        if row_trim.chars().all(|c| "|:- \t".contains(c)) {
                            j += 1;
                            continue;
                        }
                    } else if !row_line.contains(d) {
                        break;
                    }

                    // Scan cells with byte offsets
                    let mut cell_start = if d == '|' {
                        row_line.find('|').map(|p| p + 1).unwrap_or(0)
                    } else {
                        0
                    };
                    let row_end_limit = if d == '|' {
                        row_line.rfind('|').unwrap_or(row_line.len())
                    } else {
                        row_line.len()
                    };
                    let slice = &row_line[cell_start..row_end_limit];
                    for (col_idx, cell) in slice.split(d).enumerate() {
                        let cell_len = cell.len();
                        if fin_cols.contains(&col_idx) {
                            let ltrim = cell.trim_start();
                            let lead = cell_len - ltrim.len();
                            let rtrim = ltrim.trim_end();
                            if is_numeric_cell(rtrim) {
                                let abs_s = row_off + cell_start + lead;
                                let abs_e = abs_s + rtrim.len();
                                if !in_ranges(path_ranges, abs_s, abs_e)
                                    && !overlaps_any(spans, abs_s, abs_e)
                                {
                                    spans.push(DetectedSpan {
                                        start: abs_s,
                                        end: abs_e,
                                        category: Category::Fin,
                                        layer: Layer::Layer1,
                                        irreversible: false,
                                        priority: 1,
                                        custom_category: None, score: 1.0,
                                    });
                                }
                            }
                        }
                        cell_start += cell_len + d.len_utf8();
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }

    // 2. SQL INSERT INTO tbl (col1, col2, ...) VALUES (v1, v2, ...)
    static SQL_RE: OnceLock<Regex> = OnceLock::new();
    let sql_re = SQL_RE.get_or_init(|| {
        Regex::new(r#"(?is)INSERT\s+INTO\s+[A-Za-z0-9_.`"]+\s*\(([^)]+)\)\s*VALUES\s*\(([^)]+)\)"#)
            .unwrap()
    });
    for caps in sql_re.captures_iter(text) {
        let (Some(cols_m), Some(vals_m)) = (caps.get(1), caps.get(2)) else {
            continue;
        };
        let fin_cols: Vec<usize> = cols_m
            .as_str()
            .split(',')
            .enumerate()
            .filter(|(_, c)| is_fin_header_name(c))
            .map(|(idx, _)| idx)
            .collect();
        if fin_cols.is_empty() {
            continue;
        }
        let mut cur = vals_m.start();
        for (idx, val) in vals_m.as_str().split(',').enumerate() {
            let vlen = val.len();
            if fin_cols.contains(&idx) {
                let ltrim = val.trim_start();
                let lead = vlen - ltrim.len();
                let rtrim = ltrim.trim_end();
                if is_numeric_cell(rtrim) {
                    let abs_s = cur + lead;
                    let abs_e = abs_s + rtrim.len();
                    if !in_ranges(path_ranges, abs_s, abs_e) && !overlaps_any(spans, abs_s, abs_e) {
                        spans.push(DetectedSpan {
                            start: abs_s,
                            end: abs_e,
                            category: Category::Fin,
                            layer: Layer::Layer1,
                            irreversible: false,
                            priority: 1,
                            custom_category: None, score: 1.0,
                        });
                    }
                }
            }
            cur += vlen + 1;
        }
    }
}

pub fn parse_category_name(name: &str) -> Category {
    match name.trim().to_ascii_lowercase().as_str() {
        "org" | "organization" => Category::Org,
        "person" | "per" => Category::Person,
        "project" | "prj" => Category::Project,
        "email" | "mail" => Category::Email,
        "phone" | "tel" => Category::Phone,
        "address" | "addr" | "loc" => Category::Address,
        "id" => Category::Id,
        "fin" | "financial" | "money" => Category::Fin,
        "key" | "secret" => Category::Key,
        "entity" => Category::Entity,
        _ => Category::Custom,
    }
}

#[derive(Debug, Clone)]
pub struct CustomPatternSpec {
    pub regex: Regex,
    pub category: Category,
    pub custom_category: Option<String>,
    pub columns: Vec<String>,
}

pub fn compile_custom_pattern(
    pattern: &str,
    category: &str,
    columns: Vec<String>,
) -> Result<CustomPatternSpec, String> {
    let regex = Regex::new(pattern).map_err(|e| format!("Invalid custom_pattern '{pattern}': {e}"))?;
    let parsed = parse_category_name(category);
    let trimmed = category.trim();
    let custom_category = if parsed == Category::Custom
        && !trimmed.is_empty()
        && !matches!(trimmed.to_ascii_lowercase().as_str(), "custom" | "カスタム")
    {
        Some(trimmed.to_string())
    } else {
        None
    };
    Ok(CustomPatternSpec {
        regex,
        category: parsed,
        custom_category,
        columns,
    })
}

pub fn compile_regex_list(patterns: &[String]) -> Result<Vec<Regex>, String> {
    patterns
        .iter()
        .map(|p| Regex::new(p).map_err(|e| format!("Invalid exclude_pattern '{p}': {e}")))
        .collect()
}

pub fn detect_custom_pattern_spans(text: &str, specs: &[CustomPatternSpec]) -> Vec<DetectedSpan> {
    let mut out = Vec::new();
    for spec in specs {
        if spec.columns.is_empty() {
            for m in spec.regex.find_iter(text) {
                if m.end() > m.start() {
                    out.push(DetectedSpan {
                        start: m.start(),
                        end: m.end(),
                        category: spec.category,
                        custom_category: spec.custom_category.clone(),
                        layer: Layer::Layer1,
                        irreversible: false,
                        priority: 2,
                        score: 1.0,
                    });
                }
            }
        } else {
            detect_table_custom_spans(text, spec, &mut out);
        }
    }
    out
}

fn detect_table_custom_spans(text: &str, spec: &CustomPatternSpec, out: &mut Vec<DetectedSpan>) {
    let mut lines: Vec<(usize, &str)> = Vec::new();
    let mut offset = 0usize;
    for raw_line in text.split_inclusive('\n') {
        lines.push((offset, raw_line.trim_end_matches(['\r', '\n'])));
        offset += raw_line.len();
    }
    if offset < text.len() {
        lines.push((offset, &text[offset..]));
    }
    let col_targets: Vec<String> = spec.columns.iter().map(|c| c.trim().to_ascii_lowercase()).collect();

    let mut i = 0;
    while i < lines.len() {
        let (_, line) = lines[i];
        let trimmed = line.trim();
        let delim = if trimmed.starts_with('|') && trimmed.ends_with('|') {
            Some('|')
        } else if line.contains('\t') {
            Some('\t')
        } else if line.contains(',') {
            Some(',')
        } else {
            None
        };
        if let Some(d) = delim {
            let cols: Vec<&str> = if d == '|' {
                trimmed.trim_matches('|').split('|').collect()
            } else {
                line.split(d).collect()
            };
            let target_cols: Vec<usize> = cols
                .iter()
                .enumerate()
                .filter(|(_, c)| {
                    let lc = c.trim().trim_matches(|ch| ch == '"' || ch == '\'').to_ascii_lowercase();
                    col_targets.iter().any(|t| lc == *t || lc.contains(t))
                })
                .map(|(idx, _)| idx)
                .collect();
            if !target_cols.is_empty() {
                let mut j = i + 1;
                while j < lines.len() {
                    let (row_off, row_line) = lines[j];
                    let row_trim = row_line.trim();
                    if row_trim.is_empty() {
                        break;
                    }
                    if d == '|' {
                        if !(row_trim.starts_with('|') && row_trim.ends_with('|')) {
                            break;
                        }
                        if row_trim.chars().all(|c| "|:- \t".contains(c)) {
                            j += 1;
                            continue;
                        }
                    } else if !row_line.contains(d) {
                        break;
                    }
                    let mut cell_start = if d == '|' {
                        row_line.find('|').map(|p| p + 1).unwrap_or(0)
                    } else {
                        0
                    };
                    let row_end_limit = if d == '|' {
                        row_line.rfind('|').unwrap_or(row_line.len())
                    } else {
                        row_line.len()
                    };
                    let slice = &row_line[cell_start..row_end_limit];
                    for (col_idx, cell) in slice.split(d).enumerate() {
                        let cell_len = cell.len();
                        if target_cols.contains(&col_idx) {
                            for m in spec.regex.find_iter(cell) {
                                if m.end() > m.start() {
                                    out.push(DetectedSpan {
                                        start: row_off + cell_start + m.start(),
                                        end: row_off + cell_start + m.end(),
                                        category: spec.category,
                                        custom_category: spec.custom_category.clone(),
                                        layer: Layer::Layer1,
                                        irreversible: false,
                                        priority: 2,
                                        score: 1.0,
                                    });
                                }
                            }
                        }
                        cell_start += cell_len + d.len_utf8();
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }
}

#[derive(Debug, Clone, Default)]
pub struct CompiledPatternRules {
    pub custom_patterns: Vec<CustomPatternSpec>,
    pub exclude_terms: Vec<String>,
    pub exclude_regexes: Vec<Regex>,
}

impl CompiledPatternRules {
    pub fn compile(
        custom: &[(&str, &str, Vec<String>)],
        exclude_terms: Vec<String>,
        exclude_patterns: &[String],
    ) -> Result<Self, String> {
        let mut custom_patterns = Vec::with_capacity(custom.len());
        for (pat, cat, cols) in custom {
            custom_patterns.push(compile_custom_pattern(pat, cat, cols.clone())?);
        }
        let exclude_regexes = compile_regex_list(exclude_patterns)?;
        Ok(Self {
            custom_patterns,
            exclude_terms,
            exclude_regexes,
        })
    }

    pub fn detect_custom(&self, text: &str) -> Vec<DetectedSpan> {
        if self.custom_patterns.is_empty() {
            return Vec::new();
        }
        detect_custom_pattern_spans(text, &self.custom_patterns)
    }

    pub fn filter_excluded(&self, text: &str, spans: Vec<DetectedSpan>) -> Vec<DetectedSpan> {
        filter_excluded_spans(text, spans, &self.exclude_terms, &self.exclude_regexes)
    }
}

fn is_ignorable_edge_char(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '、' | '。'
                | '，'
                | '．'
                | ','
                | '.'
                | '：'
                | ':'
                | '；'
                | ';'
                | '！'
                | '!'
                | '？'
                | '?'
                | '「'
                | '」'
                | '『'
                | '』'
                | '('
                | ')'
                | '（'
                | '）'
                | '['
                | ']'
                | '［'
                | '］'
                | '"'
                | '\''
                | '“'
                | '”'
                | '‘'
                | '’'
        )
}

fn trim_ignorable_edges(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    let slice = text.get(start..end)?;
    let leading = slice
        .char_indices()
        .find(|(_, c)| !is_ignorable_edge_char(*c))
        .map(|(i, _)| i)?;
    let trailing_end = slice
        .char_indices()
        .rev()
        .find(|(_, c)| !is_ignorable_edge_char(*c))
        .map(|(i, c)| i + c.len_utf8())?;
    if leading >= trailing_end {
        return None;
    }
    Some((start + leading, start + trailing_end))
}

fn interval_contained_in(sorted_ranges: &[(usize, usize)], start: usize, end: usize) -> bool {
    for &(es, ee) in sorted_ranges {
        if es > start {
            break;
        }
        if end <= ee {
            return true;
        }
    }
    false
}

pub fn filter_excluded_spans(
    text: &str,
    spans: Vec<DetectedSpan>,
    exclude_terms: &[String],
    exclude_regexes: &[Regex],
) -> Vec<DetectedSpan> {
    if (exclude_terms.is_empty() && exclude_regexes.is_empty()) || spans.is_empty() {
        return spans;
    }

    let mut excl_ranges: Vec<(usize, usize)> = Vec::new();
    for term in exclude_terms {
        if term.is_empty() {
            continue;
        }
        for (idx, _) in text.match_indices(term.as_str()) {
            excl_ranges.push((idx, idx + term.len()));
        }
    }
    for re in exclude_regexes {
        for m in re.find_iter(text) {
            if m.end() > m.start() {
                excl_ranges.push((m.start(), m.end()));
            }
        }
    }
    if excl_ranges.is_empty() {
        return spans;
    }
    excl_ranges.sort_unstable();

    spans
        .into_iter()
        .filter(|sp| {
            if sp.layer == Layer::Layer0 {
                return true;
            }
            let Some((ts, te)) = trim_ignorable_edges(text, sp.start, sp.end) else {
                return true;
            };
            !interval_contained_in(&excl_ranges, ts, te)
        })
        .collect()
}
