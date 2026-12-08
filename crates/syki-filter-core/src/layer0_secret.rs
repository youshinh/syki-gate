use crate::{Category, DetectedSpan, Layer};
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

pub const SECRET_WORDS: [&str; 14] = [
    "apikey",
    "api_key",
    "api-key",
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "authorization",
    "private_key",
    "access_key",
    "credential",
    "パスワード",
    "暗証番号",
];

pub const SECRET_QUERY_PARAMS: [&str; 5] = ["key", "sig", "signature", "auth", "authorization"];
pub const MAX_JSON_DEPTH: usize = 64;

pub fn is_secret_key(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SECRET_WORDS.iter().any(|w| lower.contains(w))
}

pub fn is_secret_param(name: &str) -> bool {
    let decoded = percent_decode_plus(name).to_ascii_lowercase();
    SECRET_QUERY_PARAMS.iter().any(|&p| p == decoded) || is_secret_key(&decoded)
}

fn percent_decode_plus(input: &str) -> String {
    let replaced = input.replace('+', " ");
    let bytes = replaced.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or(replaced)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const SUPPORTED_SCHEMES: &[&str] = &[
    "https://",
    "http://",
    "ftps://",
    "ftp://",
    "postgresql://",
    "postgres://",
    "mysql://",
    "rediss://",
    "redis://",
    "mongodb+srv://",
    "mongodb://",
    "amqps://",
    "amqp://",
    "wss://",
    "ws://",
];

fn scheme_prefix_len(s: &str) -> Option<usize> {
    let lower = s.to_ascii_lowercase();
    for &scheme in SUPPORTED_SCHEMES {
        if lower.starts_with(scheme) {
            return Some(scheme.len());
        }
    }
    None
}

pub fn strip_userinfo(s: &str) -> String {
    let Some(scheme_end) = scheme_prefix_len(s) else {
        return s.to_string();
    };
    let rest = &s[scheme_end..];
    let auth_end = rest
        .find(['/', '?', '#', ' ', '\t', '\r', '\n'])
        .unwrap_or(rest.len());
    if let Some(at) = rest[..auth_end].rfind('@') {
        format!("{}{}", &s[..scheme_end], &rest[at + 1..])
    } else {
        s.to_string()
    }
}

pub fn redact_query_secrets(s: &str, repl: &str) -> String {
    if scheme_prefix_len(s).is_none() {
        return s.to_string();
    }
    let Some(q) = s.find('?') else {
        return s.to_string();
    };
    let end = s[q..].find('#').map(|h| q + h).unwrap_or(s.len());
    let query = &s[q + 1..end];
    let mut params: Vec<String> = query.split('&').map(|p| p.to_string()).collect();
    let mut changed = false;
    for p in &mut params {
        if let Some(eq) = p.find('=') {
            let name = &p[..eq];
            let val = &p[eq + 1..];
            if val != repl && is_secret_param(name) {
                *p = format!("{name}={repl}");
                changed = true;
            }
        }
    }
    if changed {
        format!("{}{}{}", &s[..q + 1], params.join("&"), &s[end..])
    } else {
        s.to_string()
    }
}

pub fn strip_url_secrets(s: &str) -> String {
    redact_query_secrets(&strip_userinfo(s), "")
}

pub fn strip_secrets_json(val: &Value) -> Value {
    walk_json(val, false, 0)
}

fn walk_json(val: &Value, under_secret: bool, depth: usize) -> Value {
    if let Value::String(s) = val {
        return if under_secret {
            Value::String(String::new())
        } else {
            Value::String(strip_url_secrets(s))
        };
    }
    if depth > MAX_JSON_DEPTH {
        return Value::Null;
    }
    match val {
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|x| walk_json(x, under_secret, depth + 1))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if k == "__proto__" {
                    continue;
                }
                out.insert(k.clone(), walk_json(v, under_secret || is_secret_key(k), depth + 1));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Detect Layer 0 irreversible secret spans in free-form text:
/// - `http(s)://user:pass@host` userinfo
/// - `http(s)://host/path?key=SECRET` query parameter values
/// - Key-value assignments like `api_key: "..."` / `token=...` / `"password": "..."`
pub fn detect_layer0_spans(text: &str) -> Vec<DetectedSpan> {
    let mut spans = Vec::new();
    detect_url_secret_spans(text, &mut spans);
    detect_oracle_userpass_spans(text, &mut spans);
    detect_service_token_spans(text, &mut spans);
    detect_kv_secret_spans(text, &mut spans);
    spans
}

fn url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:https?|ftps?|postgres(?:ql)?|mysql|rediss?|mongodb(?:\+srv)?|amqps?|wss?)://[^\s<>"'`\)\]}]+"#,
        )
        .unwrap()
    })
}

fn kv_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:^|[\s,;:{(\["'])([A-Za-z0-9_.\-\u3040-\u30FF\u4E00-\u9FFF]*(?:apikey|api_key|api-key|secret|password|passwd|pwd|token|authorization|private_key|access_key|credential|パスワード|暗証番号)[A-Za-z0-9_.\-\u3040-\u30FF\u4E00-\u9FFF]*)(?:["'])?(?:\s*[:=：]\s*|\s*(?:は|が)\s+)(?:"((?:[^"\\\r\n]|\\.){4,})"|'((?:[^'\\\r\n]|\\.){4,})'|((?:Bearer|Basic|Token)[ \t]+[^\s,;}\]"'\r\n]{4,})|([^\s,;}\]"'\r\n]{4,}))"#,
        )
        .unwrap()
    })
}

fn oracle_userpass_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:^|[\s"'`(,;])([A-Za-z0-9_.-]{1,64})/([^\s/@:;"'`(),]{3,64})@(?://)?[A-Za-z0-9_.-]+(?::\d+)?(?:/[A-Za-z0-9_.-]+)?"#,
        )
        .unwrap()
    })
}

fn service_secret_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:sk_(?:live|test)_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+)"#,
        )
        .unwrap()
    })
}

fn detect_oracle_userpass_spans(text: &str, out: &mut Vec<DetectedSpan>) {
    for caps in oracle_userpass_regex().captures_iter(text) {
        if let (Some(u), Some(p)) = (caps.get(1), caps.get(2)) {
            // Skip URL schemes like http:// already handled by detect_url_secret_spans
            if u.as_str().ends_with(':') {
                continue;
            }
            out.push(DetectedSpan {
                start: p.start(),
                end: p.end(),
                category: Category::Key,
                layer: Layer::Layer0,
                irreversible: true,
                priority: 95,
                custom_category: None, score: 1.0,
            });
        }
    }
}

fn detect_service_token_spans(text: &str, out: &mut Vec<DetectedSpan>) {
    for m in service_secret_regex().find_iter(text) {
        out.push(DetectedSpan {
            start: m.start(),
            end: m.end(),
            category: Category::Key,
            layer: Layer::Layer0,
            irreversible: true,
            priority: 95,
            custom_category: None, score: 1.0,
        });
    }
}

fn detect_url_secret_spans(text: &str, out: &mut Vec<DetectedSpan>) {
    for m in url_regex().find_iter(text) {
        let url_start = m.start();
        let url = m.as_str();
        let Some(scheme_end) = scheme_prefix_len(url) else {
            continue;
        };
        let rest = &url[scheme_end..];
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if let Some(at) = rest[..auth_end].rfind('@') {
            if at > 0 {
                out.push(DetectedSpan {
                    start: url_start + scheme_end,
                    end: url_start + scheme_end + at,
                    category: Category::Key,
                    layer: Layer::Layer0,
                    irreversible: true,
                    priority: 100,
                    custom_category: None, score: 1.0,
                });
            }
        }
        if let Some(q) = url.find('?') {
            let frag_end = url[q..].find('#').map(|h| q + h).unwrap_or(url.len());
            let query = &url[q + 1..frag_end];
            let mut offset = q + 1;
            for part in query.split('&') {
                if let Some(eq) = part.find('=') {
                    let name = &part[..eq];
                    let val = &part[eq + 1..];
                    if !val.is_empty() && is_secret_param(name) {
                        let v_start = url_start + offset + eq + 1;
                        let v_end = v_start + val.len();
                        out.push(DetectedSpan {
                            start: v_start,
                            end: v_end,
                            category: Category::Key,
                            layer: Layer::Layer0,
                            irreversible: true,
                            priority: 100,
                            custom_category: None, score: 1.0,
                        });
                    }
                }
                offset += part.len() + 1;
            }
        }
    }
}

fn detect_kv_secret_spans(text: &str, out: &mut Vec<DetectedSpan>) {
    for caps in kv_regex().captures_iter(text) {
        let Some(key_m) = caps.get(1) else {
            continue;
        };
        if !is_secret_key(key_m.as_str()) {
            continue;
        }
        let val_m = caps
            .get(2)
            .or_else(|| caps.get(3))
            .or_else(|| caps.get(4))
            .or_else(|| caps.get(5));
        if let Some(vm) = val_m {
            let v = vm.as_str();
            // Skip obvious placeholder or boolean/numeric settings
            if v.eq_ignore_ascii_case("true")
                || v.eq_ignore_ascii_case("false")
                || v.eq_ignore_ascii_case("null")
                || v.chars().all(|c| c.is_ascii_digit())
            {
                continue;
            }
            out.push(DetectedSpan {
                start: vm.start(),
                end: vm.end(),
                category: Category::Key,
                layer: Layer::Layer0,
                irreversible: true,
                priority: 90,
                custom_category: None, score: 1.0,
            });
        }
    }
}
