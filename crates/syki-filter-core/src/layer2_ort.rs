use crate::{Category, DetectedSpan, FilterError, Layer};
use ort::environment::Environment;
use ort::session::Session;
use ort::value::Tensor;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tokenizers::Tokenizer;

pub const DEFAULT_TAU: f32 = 0.50;
pub const MAX_SEQ_LEN: usize = 512;
pub const STRIDE: usize = 64;

pub const ID2LABEL: [&str; 9] = [
    "O", "B-ORG", "I-ORG", "B-PER", "I-PER", "B-LOC", "I-LOC", "B-ID", "I-ID",
];

pub const PER_HONORIFICS: [&str; 10] = [
    "様", "さん", "氏", "殿", "先生", "部長", "課長", "社長", "くん", "ちゃん",
];

#[derive(Debug, Clone)]
pub struct PiiEngineConfig {
    pub model_path: PathBuf,
    pub tokenizer_path: PathBuf,
    pub manifest_path: Option<PathBuf>,
    pub ort_lib_path: Option<PathBuf>,
    pub intra_threads: usize,
    pub inter_threads: usize,
}

impl PiiEngineConfig {
    pub fn from_dir(dir: &Path, ort_lib_path: Option<PathBuf>) -> Self {
        let manifest = dir.join("manifest.json");
        Self {
            model_path: dir.join("model_int8_full.onnx"),
            tokenizer_path: dir.join("tokenizer.json"),
            manifest_path: manifest.is_file().then_some(manifest),
            ort_lib_path,
            intra_threads: 2,
            inter_threads: 1,
        }
    }
}

#[derive(Debug, Deserialize)]
struct PiiManifest {
    sha256: Option<String>,
    tau: Option<f32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Utf16Span {
    pub start: usize,
    pub end: usize,
    pub text: String,
    pub label: String,
    pub score: f32,
}

#[derive(Debug, Clone)]
pub struct Layer2ExtractResult {
    pub spans: Vec<DetectedSpan>,
    pub truncated: bool,
}

pub struct PiiEngine {
    session: Session,
    tokenizer: Tokenizer,
    tau: f32,
    sha256: String,
}

impl PiiEngine {
    pub fn load(config: &PiiEngineConfig) -> Result<Self, FilterError> {
        let actual_sha = sha256_file(&config.model_path)?;
        let mut tau = DEFAULT_TAU;

        if let Some(ref mpath) = config.manifest_path {
            let raw = fs::read_to_string(mpath)
                .map_err(|e| FilterError::Manifest(format!("read {}: {e}", mpath.display())))?;
            let manifest: PiiManifest = serde_json::from_str(&raw)
                .map_err(|e| FilterError::Manifest(format!("parse {}: {e}", mpath.display())))?;
            if let Some(expected) = manifest.sha256 {
                if !expected.eq_ignore_ascii_case(&actual_sha) {
                    return Err(FilterError::Sha256Mismatch {
                        expected,
                        actual: actual_sha,
                    });
                }
            }
            if let Some(t) = manifest.tau {
                tau = t;
            }
        }

        let env = init_ort_env(config.ort_lib_path.as_deref())?;

        let mut tokenizer = Tokenizer::from_file(&config.tokenizer_path)
            .map_err(|e| FilterError::Tokenizer(format!("{e}")))?;
        // B25: Disable any tokenizer-level truncation (e.g. max_length=512 in tokenizer.json)
        // so the full text enters our sliding-window inference loop.
        let _ = tokenizer.with_truncation(None);

        let intra = config.intra_threads.clamp(1, 16);
        let inter = config.inter_threads.clamp(1, 8);
        let session = Session::builder(&env)
            .map_err(|e| FilterError::Ort(format!("session builder: {e}")))?
            .with_intra_threads(intra)
            .map_err(|e| FilterError::Ort(format!("intra_threads: {e}")))?
            .with_inter_threads(inter)
            .map_err(|e| FilterError::Ort(format!("inter_threads: {e}")))?
            .commit_from_file(&config.model_path)
            .map_err(|e| FilterError::Ort(format!("commit_from_file: {e}")))?;

        Ok(Self {
            session,
            tokenizer,
            tau,
            sha256: actual_sha,
        })
    }

    pub fn model_sha256(&self) -> &str {
        &self.sha256
    }

    pub fn tau(&self) -> f32 {
        self.tau
    }

    /// Extract Layer 2 spans using UTF-8 byte offsets.
    pub fn extract_spans(&mut self, text: &str) -> Result<Vec<DetectedSpan>, FilterError> {
        Ok(self.extract_spans_with_limit(text, None)?.spans)
    }

    /// Extract Layer 2 spans with an optional character limit for truncation detection (D3).
    pub fn extract_spans_with_limit(
        &mut self,
        text: &str,
        max_chars: Option<usize>,
    ) -> Result<Layer2ExtractResult, FilterError> {
        if text.is_empty() {
            return Ok(Layer2ExtractResult {
                spans: Vec::new(),
                truncated: false,
            });
        }

        let (eval_text, truncated) = match max_chars {
            Some(limit) if limit > 0 => {
                if let Some((byte_idx, _)) = text.char_indices().nth(limit) {
                    (&text[..byte_idx], true)
                } else {
                    (text, false)
                }
            }
            _ => (text, false),
        };

        let mut out = self.run_ner_raw(eval_text)?;

        // B17: Enumeration fallback — lines with >=4 list separators (、 / , / ，)
        // often drop later foreign/katakana/English names in sequence tagging.
        // Gate on prose/enum cues or existing Person/Org hits and skip numeric/structured cells
        // so large CSVs do not trigger thousands of redundant ONNX calls (R17).
        let mut enum_cache: HashMap<String, Option<Category>> = HashMap::new();
        let mut line_off = 0usize;
        for raw_line in eval_text.split_inclusive('\n') {
            let line = raw_line.trim_end_matches(['\r', '\n']);
            let sep_count = line.matches(['、', ',', '，']).count();
            if sep_count >= 4 && line.chars().count() <= 2000 {
                let line_end = line_off + line.len();
                let line_po_hits = out
                    .iter()
                    .filter(|sp| {
                        sp.start >= line_off
                            && sp.end <= line_end
                            && matches!(sp.category, Category::Person | Category::Org)
                    })
                    .count();
                let is_enum_candidate = line.contains('、')
                    || line.contains('，')
                    || line_po_hits >= 2
                    || has_enum_cue(line);
                if !is_enum_candidate {
                    line_off += raw_line.len();
                    continue;
                }

                let mut seg_start = 0usize;
                let mut segments: Vec<(usize, &str)> = Vec::new();
                for (idx, ch) in line.char_indices() {
                    if ch == '、' || ch == ',' || ch == '，' {
                        segments.push((seg_start, &line[seg_start..idx]));
                        seg_start = idx + ch.len_utf8();
                    }
                }
                if seg_start <= line.len() {
                    segments.push((seg_start, &line[seg_start..]));
                }
                for (rel_s, raw_seg) in segments {
                    // Strip common prefix like "出席者: " on the first element
                    let (prefix_skip, body_seg) = if rel_s == 0 {
                        if let Some(colon) = raw_seg.find([':', '：']) {
                            let after = colon + raw_seg[colon..].chars().next().unwrap().len_utf8();
                            (after, &raw_seg[after..])
                        } else {
                            (0, raw_seg)
                        }
                    } else {
                        (0, raw_seg)
                    };
                    let ltrim = body_seg.trim_start();
                    let lead = body_seg.len() - ltrim.len();
                    let rtrim = ltrim.trim_end_matches(|c: char| {
                        c.is_whitespace() || c == '。' || c == '.' || c == '；' || c == ';'
                    });
                    let char_len = rtrim.chars().count();
                    if !(2..=40).contains(&char_len) || is_non_name_enum_cell(rtrim) {
                        continue;
                    }
                    let abs_s = line_off + rel_s + prefix_skip + lead;
                    let abs_e = abs_s + rtrim.len();
                    if out.iter().any(|sp| abs_s < sp.end && sp.start < abs_e) {
                        continue;
                    }
                    if let Some(cached_cat) = enum_cache.get(rtrim) {
                        if let Some(cat) = *cached_cat {
                            if eval_text.is_char_boundary(abs_s)
                                && eval_text.is_char_boundary(abs_e)
                                && !out.iter().any(|e| abs_s < e.end && e.start < abs_e)
                            {
                                out.push(DetectedSpan {
                                    start: abs_s,
                                    end: abs_e,
                                    category: cat,
                                    layer: Layer::Layer2,
                                    irreversible: false,
                                    priority: 0,
                                    custom_category: None, score: 0.75,
                                });
                            }
                        }
                        continue;
                    }
                    const CTX: &str = "出席者: ";
                    let probe = format!("{CTX}{rtrim}");
                    let mut found_cat: Option<Category> = None;
                    if let Ok(sub_spans) = self.run_ner_raw(&probe) {
                        for mut sp in sub_spans {
                            if sp.start >= CTX.len()
                                && sp.end <= CTX.len() + rtrim.len()
                                && matches!(sp.category, Category::Person | Category::Org)
                            {
                                found_cat = Some(sp.category);
                                sp.start = abs_s + (sp.start - CTX.len());
                                sp.end = abs_s + (sp.end - CTX.len());
                                if eval_text.is_char_boundary(sp.start)
                                    && eval_text.is_char_boundary(sp.end)
                                    && !out.iter().any(|e| sp.start < e.end && e.start < sp.end)
                                {
                                    out.push(sp);
                                }
                            }
                        }
                    }
                    enum_cache.insert(rtrim.to_string(), found_cat);
                }
            }
            line_off += raw_line.len();
        }
        out.sort_by_key(|s| (s.start, s.end));

        Ok(Layer2ExtractResult {
            spans: out,
            truncated,
        })
    }

    fn run_ner_raw(&mut self, eval_text: &str) -> Result<Vec<DetectedSpan>, FilterError> {
        let enc = self
            .tokenizer
            .encode(eval_text, true)
            .map_err(|e| FilterError::Tokenizer(format!("encode: {e}")))?;

        let all_ids = enc.get_ids();
        let all_mask = enc.get_attention_mask();
        let all_offsets = enc.get_offsets();
        let total_len = all_ids.len();

        let mut token_probs: Vec<(usize, usize, Vec<f32>)> = Vec::new();

        if total_len <= MAX_SEQ_LEN {
            let logits = run_window_logits(&mut self.session, all_ids, all_mask)?;
            for (i, &(s, e)) in all_offsets.iter().enumerate() {
                if e > s {
                    token_probs.push((s, e, softmax_slice(&logits[i])));
                }
            }
        } else {
            // Token-index keyed sliding window with [CLS]/[SEP] re-attachment per window
            let has_special_ends = total_len >= 3
                && all_offsets[0] == (0, 0)
                && all_offsets[total_len - 1] == (0, 0);
            let core_range = if has_special_ends {
                1..(total_len - 1)
            } else {
                0..total_len
            };
            let core_max = if has_special_ends {
                MAX_SEQ_LEN.saturating_sub(2).max(1)
            } else {
                MAX_SEQ_LEN
            };
            let step = core_max.saturating_sub(STRIDE).max(1);
            let mut span_acc: HashMap<usize, (Vec<f32>, f32)> = HashMap::new();

            let mut start_idx = core_range.start;
            while start_idx < core_range.end {
                let end_idx = (start_idx + core_max).min(core_range.end);
                let mut win_ids = Vec::with_capacity((end_idx - start_idx) + 2);
                let mut win_mask = Vec::with_capacity((end_idx - start_idx) + 2);
                if has_special_ends {
                    win_ids.push(all_ids[0]);
                    win_mask.push(all_mask[0]);
                }
                win_ids.extend_from_slice(&all_ids[start_idx..end_idx]);
                win_mask.extend_from_slice(&all_mask[start_idx..end_idx]);
                if has_special_ends {
                    win_ids.push(all_ids[total_len - 1]);
                    win_mask.push(all_mask[total_len - 1]);
                }

                let logits = run_window_logits(&mut self.session, &win_ids, &win_mask)?;
                let core_offset = if has_special_ends { 1 } else { 0 };
                let core_len = end_idx - start_idx;
                let center = core_len as f32 / 2.0;

                for local_i in 0..core_len {
                    let global_i = start_idx + local_i;
                    let (s, e) = all_offsets[global_i];
                    if e <= s {
                        continue;
                    }
                    let dist = (local_i as f32 - center).abs();
                    let weight = (1.0 - dist / center.max(1.0)).max(0.1);
                    let logit_row = &logits[core_offset + local_i];
                    if logit_row.iter().any(|v| !v.is_finite()) {
                        continue;
                    }
                    if let Some((acc_l, acc_w)) = span_acc.get_mut(&global_i) {
                        for (a, &b) in acc_l.iter_mut().zip(logit_row.iter()) {
                            *a += b * weight;
                        }
                        *acc_w += weight;
                    } else {
                        let weighted: Vec<f32> = logit_row.iter().map(|&v| v * weight).collect();
                        span_acc.insert(global_i, (weighted, weight));
                    }
                }
                if end_idx == core_range.end {
                    break;
                }
                start_idx += step;
            }

            let mut ordered_indices: Vec<usize> = span_acc.keys().copied().collect();
            ordered_indices.sort_unstable();
            for global_i in ordered_indices {
                if let Some((acc_l, acc_w)) = span_acc.remove(&global_i) {
                    let avg: Vec<f32> = acc_l.into_iter().map(|v| v / acc_w).collect();
                    let (s, e) = all_offsets[global_i];
                    token_probs.push((s, e, softmax_slice(&avg)));
                }
            }
        }

        let mut raw_tags = Vec::with_capacity(token_probs.len());
        let mut non_o_scores = Vec::with_capacity(token_probs.len());
        for (_, _, probs) in &token_probs {
            let s_non_o = 1.0 - probs[0];
            non_o_scores.push(if s_non_o.is_finite() { s_non_o } else { 0.0 });
            if !s_non_o.is_finite() || s_non_o < self.tau {
                raw_tags.push("O".to_string());
            } else {
                let best_id = (1..ID2LABEL.len())
                    .max_by(|&a, &b| {
                        probs[a]
                            .partial_cmp(&probs[b])
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .unwrap_or(0);
                raw_tags.push(ID2LABEL[best_id].to_string());
            }
        }

        let tags = repair_bio_sequence(&raw_tags);

        struct RawSpan {
            b_start: usize,
            b_end: usize,
            label: String,
            min_score: f32,
        }

        let mut raw_spans: Vec<RawSpan> = Vec::new();
        let mut cur: Option<RawSpan> = None;

        for (idx, tag) in tags.iter().enumerate() {
            let (s, e, _) = &token_probs[idx];
            let score = non_o_scores[idx];
            if tag == "O" {
                if let Some(c) = cur.take() {
                    raw_spans.push(c);
                }
                continue;
            }
            if let Some((prefix, label)) = tag.split_once('-') {
                let start_new = prefix == "B"
                    || cur.as_ref().map(|c| c.label != label).unwrap_or(true);
                if start_new {
                    if let Some(c) = cur.take() {
                        raw_spans.push(c);
                    }
                    cur = Some(RawSpan {
                        b_start: *s,
                        b_end: *e,
                        label: label.to_string(),
                        min_score: score,
                    });
                } else if let Some(c) = cur.as_mut() {
                    c.b_end = c.b_end.max(*e);
                    c.min_score = c.min_score.min(score);
                }
            }
        }
        if let Some(c) = cur.take() {
            raw_spans.push(c);
        }

        let mut out = Vec::with_capacity(raw_spans.len());
        for sp in raw_spans {
            let (mut ts, mut te) =
                trim_span_edges_and_honorifics(eval_text, sp.b_start, sp.b_end, &sp.label);
            if te <= ts {
                continue;
            }
            // B2: Extend ID spans to contiguous ASCII alphanumeric/hyphen token boundaries
            if sp.label == "ID" {
                (ts, te) = extend_id_token_boundaries(eval_text, ts, te);
            }
            if !eval_text.is_char_boundary(ts) {
                return Err(FilterError::InvalidUtf8Boundary {
                    offset: ts,
                    len: eval_text.len(),
                });
            }
            if !eval_text.is_char_boundary(te) {
                return Err(FilterError::InvalidUtf8Boundary {
                    offset: te,
                    len: eval_text.len(),
                });
            }
            let cat = Category::from_label_str(&sp.label).unwrap_or(Category::Entity);
            out.push(DetectedSpan {
                start: ts,
                end: te,
                category: cat,
                layer: Layer::Layer2,
                irreversible: false,
                priority: 0,
                custom_category: None, score: (sp.min_score * 10000.0).round() / 10000.0,
            });
        }

        Ok(coalesce_adjacent_same_category(eval_text, out))
    }
}

fn is_id_cont_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn extend_id_token_boundaries(text: &str, mut s: usize, mut e: usize) -> (usize, usize) {
    let bytes = text.as_bytes();
    if bytes[s..e].iter().any(|b| !b.is_ascii()) {
        return (s, e);
    }
    while s > 0 && is_id_cont_byte(bytes[s - 1]) {
        s -= 1;
    }
    while e < bytes.len() && is_id_cont_byte(bytes[e]) {
        e += 1;
    }
    // Trim leading/trailing '-' or '_'
    while s < e && (bytes[s] == b'-' || bytes[s] == b'_') {
        s += 1;
    }
    while e > s && (bytes[e - 1] == b'-' || bytes[e - 1] == b'_') {
        e -= 1;
    }
    (s, e)
}

fn coalesce_adjacent_same_category(text: &str, mut spans: Vec<DetectedSpan>) -> Vec<DetectedSpan> {
    if spans.len() <= 1 {
        return spans;
    }
    spans.sort_by_key(|s| (s.start, s.end));
    let mut out: Vec<DetectedSpan> = Vec::with_capacity(spans.len());
    for sp in spans {
        if let Some(last) = out.last_mut() {
            if last.category == sp.category && sp.start <= last.end {
                last.end = last.end.max(sp.end);
                last.score = last.score.min(sp.score);
                continue;
            }
            if last.category == Category::Id
                && sp.category == Category::Id
                && sp.start > last.end
                && sp.start - last.end <= 2
                && text[last.end..sp.start]
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                last.end = sp.end;
                last.score = last.score.min(sp.score);
                continue;
            }
        }
        out.push(sp);
    }
    out
}

fn init_ort_env(ort_lib_path: Option<&Path>) -> Result<Environment, FilterError> {
    static ORT_ENV: Mutex<Option<Environment>> = Mutex::new(None);
    let mut guard = ORT_ENV
        .lock()
        .map_err(|_| FilterError::Ort("ORT_ENV mutex poisoned".to_string()))?;
    if let Some(ref env) = *guard {
        return Ok(env.clone());
    }
    let env = if let Some(p) = ort_lib_path {
        ort::init_from(p)
            .map_err(|e| FilterError::Ort(format!("init_from {}: {e}", p.display())))?
            .build()
            .map_err(|e| FilterError::Ort(format!("env build: {e}")))?
    } else {
        ort::init()
            .build()
            .map_err(|e| FilterError::Ort(format!("env init: {e}")))?
    };
    *guard = Some(env.clone());
    Ok(env)
}

pub fn sha256_file(path: &Path) -> Result<String, FilterError> {
    let f = File::open(path)
        .map_err(|e| FilterError::Io(format!("open {}: {e}", path.display())))?;
    let mut reader = BufReader::new(f);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| FilterError::Io(format!("read {}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn softmax_slice(logits: &[f32]) -> Vec<f32> {
    if logits.is_empty() || logits.iter().any(|v| !v.is_finite()) {
        let mut fallback = vec![0.0; logits.len()];
        if !fallback.is_empty() {
            fallback[0] = 1.0; // Fail-safe to "O"
        }
        return fallback;
    }
    let max_v = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let mut exps: Vec<f32> = logits.iter().map(|&v| (v - max_v).exp()).collect();
    let sum: f32 = exps.iter().sum();
    if sum > 0.0 && sum.is_finite() {
        for v in &mut exps {
            *v /= sum;
        }
    } else if !exps.is_empty() {
        exps.fill(0.0);
        exps[0] = 1.0;
    }
    exps
}

fn has_enum_cue(line: &str) -> bool {
    const CUES: &[&str] = &[
        "出席", "参加", "メンバー", "担当", "氏名", "名前", "宛先", "関係", "名簿", "一覧",
        "members", "attendees", "names", "participants", "team", "staff",
    ];
    let lower = line.to_ascii_lowercase();
    CUES.iter().any(|c| lower.contains(c))
}

fn is_non_name_enum_cell(cell: &str) -> bool {
    cell.chars().any(|c| {
        c.is_ascii_digit()
            || ('０'..='９').contains(&c)
            || matches!(
                c,
                '@' | '/' | '\\' | '=' | '{' | '}' | '[' | ']' | '"' | '\'' | '<' | '>' | '|'
                    | '\t' | '#' | '$' | '%' | '*' | '+' | '?'
            )
    })
}

pub fn repair_bio_sequence(tags: &[String]) -> Vec<String> {
    let mut repaired = Vec::with_capacity(tags.len());
    let mut prev_label: Option<&str> = None;
    for tag in tags {
        if tag == "O" {
            repaired.push("O".to_string());
            prev_label = None;
            continue;
        }
        if let Some((prefix, label)) = tag.split_once('-') {
            if prefix == "I" && prev_label != Some(label) {
                repaired.push(format!("B-{label}"));
            } else {
                repaired.push(tag.clone());
            }
            prev_label = Some(label);
        } else {
            repaired.push("O".to_string());
            prev_label = None;
        }
    }
    repaired
}

pub fn trim_span_edges_and_honorifics(
    text: &str,
    mut byte_start: usize,
    mut byte_end: usize,
    label: &str,
) -> (usize, usize) {
    if byte_end <= byte_start || byte_end > text.len() {
        return (byte_start, byte_end);
    }
    if let Some(sub) = text.get(byte_start..byte_end) {
        let ltrimmed = sub.trim_start_matches(|c: char| c.is_whitespace());
        byte_start += sub.len() - ltrimmed.len();
        let rtrimmed = ltrimmed.trim_end_matches(|c: char| c.is_whitespace());
        byte_end = byte_start + rtrimmed.len();
    }
    if label == "PER" && byte_end > byte_start {
        if let Some(mut sub) = text.get(byte_start..byte_end) {
            loop {
                let mut trimmed = false;
                for h in PER_HONORIFICS {
                    if sub.ends_with(h) && sub.len() > h.len() {
                        byte_end -= h.len();
                        sub = &sub[..sub.len() - h.len()];
                        trimmed = true;
                        break;
                    }
                }
                if !trimmed {
                    break;
                }
            }
        }
    }
    (byte_start, byte_end)
}

fn run_window_logits(
    session: &mut Session,
    ids: &[u32],
    mask: &[u32],
) -> Result<Vec<Vec<f32>>, FilterError> {
    let seq_len = ids.len();
    let ids_i64: Vec<i64> = ids.iter().map(|&x| x as i64).collect();
    let mask_i64: Vec<i64> = mask.iter().map(|&x| x as i64).collect();

    let ids_tensor = Tensor::from_array(([1usize, seq_len], ids_i64))
        .map_err(|e| FilterError::Ort(format!("input_ids tensor: {e}")))?;
    let mask_tensor = Tensor::from_array(([1usize, seq_len], mask_i64))
        .map_err(|e| FilterError::Ort(format!("attention_mask tensor: {e}")))?;

    let outputs = session
        .run(ort::inputs![
            "input_ids" => ids_tensor,
            "attention_mask" => mask_tensor,
        ])
        .map_err(|e| FilterError::Ort(format!("run: {e}")))?;

    let (shape, data) = outputs["logits"]
        .try_extract_tensor::<f32>()
        .map_err(|e| FilterError::Ort(format!("extract logits: {e}")))?;

    if shape.len() != 3
        || shape[0] != 1
        || shape[1] as usize != seq_len
        || shape[2] as usize != ID2LABEL.len()
    {
        return Err(FilterError::Ort(format!(
            "unexpected logits shape: {:?}",
            shape
        )));
    }
    let num_labels = ID2LABEL.len();
    let mut rows = Vec::with_capacity(seq_len);
    for t in 0..seq_len {
        let base = t * num_labels;
        rows.push(data[base..base + num_labels].to_vec());
    }
    Ok(rows)
}

/// Optional helper for JS/WebView boundary conversion (UTF-8 byte offset -> UTF-16 code unit offset).
pub fn build_byte_to_utf16_map(text: &str) -> HashMap<usize, usize> {
    let mut map = HashMap::with_capacity(text.len() + 1);
    map.insert(0, 0);
    let mut b = 0usize;
    let mut u16_pos = 0usize;
    for ch in text.chars() {
        b += ch.len_utf8();
        u16_pos += ch.len_utf16();
        map.insert(b, u16_pos);
    }
    map
}

/// Optional helper converting UTF-8 `DetectedSpan`s into UTF-16 `Utf16Span`s.
pub fn spans_to_utf16(text: &str, spans: &[DetectedSpan]) -> Result<Vec<Utf16Span>, FilterError> {
    let map = build_byte_to_utf16_map(text);
    let mut out = Vec::with_capacity(spans.len());
    for sp in spans {
        let u16_start = *map.get(&sp.start).ok_or(FilterError::InvalidUtf8Boundary {
            offset: sp.start,
            len: text.len(),
        })?;
        let u16_end = *map.get(&sp.end).ok_or(FilterError::InvalidUtf8Boundary {
            offset: sp.end,
            len: text.len(),
        })?;
        let slice = text.get(sp.start..sp.end).ok_or(FilterError::InvalidSpanRange {
            start: sp.start,
            end: sp.end,
            len: text.len(),
        })?;
        out.push(Utf16Span {
            start: u16_start,
            end: u16_end,
            text: slice.to_string(),
            label: sp.category.token_prefix().to_string(),
            score: sp.score,
        });
    }
    Ok(out)
}
