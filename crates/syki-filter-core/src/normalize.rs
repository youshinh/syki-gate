use crate::DetectedSpan;

/// B4: Line-ending (CRLF/CR -> LF) and trailing-whitespace normalization
/// with exact UTF-8 byte-offset reverse mapping back to the original string.
pub struct NormalizedText {
    pub text: String,
    start_map: Vec<usize>,
    end_map: Vec<usize>,
}

impl NormalizedText {
    pub fn new(orig: &str) -> Self {
        let trimmed = orig.trim_end_matches(|c: char| c.is_whitespace());
        if trimmed.is_empty() {
            return Self {
                text: String::new(),
                start_map: vec![0],
                end_map: vec![0],
            };
        }

        let mut text = String::with_capacity(trimmed.len());
        let mut start_map = Vec::with_capacity(trimmed.len() + 1);
        let mut end_map = Vec::with_capacity(trimmed.len() + 1);
        end_map.push(0);

        let bytes = trimmed.as_bytes();
        let mut idx = 0;
        while idx < trimmed.len() {
            let ch = trimmed[idx..].chars().next().unwrap();
            let ch_len = ch.len_utf8();
            if ch == '\r' {
                let is_crlf = idx + 1 < trimmed.len() && bytes[idx + 1] == b'\n';
                let orig_s = if is_crlf { idx + 1 } else { idx };
                let orig_e = if is_crlf { idx + 2 } else { idx + 1 };
                text.push('\n');
                start_map.push(orig_s);
                end_map.push(orig_e);
                idx = orig_e;
            } else {
                let orig_s = idx;
                let orig_e = idx + ch_len;
                text.push(ch);
                for _ in 0..ch_len {
                    start_map.push(orig_s);
                    end_map.push(orig_e);
                }
                idx = orig_e;
            }
        }
        start_map.push(trimmed.len());

        Self {
            text,
            start_map,
            end_map,
        }
    }

    pub fn map_span(&self, mut span: DetectedSpan) -> Option<DetectedSpan> {
        if span.start >= span.end || span.end > self.text.len() {
            return None;
        }
        let orig_start = *self.start_map.get(span.start)?;
        let orig_end = *self.end_map.get(span.end)?;
        if orig_end <= orig_start {
            return None;
        }
        span.start = orig_start;
        span.end = orig_end;
        Some(span)
    }

    pub fn map_spans(&self, spans: Vec<DetectedSpan>) -> Vec<DetectedSpan> {
        spans.into_iter().filter_map(|s| self.map_span(s)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Category, Layer};

    #[test]
    fn test_crlf_and_trailing_ws_mapping() {
        let orig = "田中太郎\r\n佐藤花子\r\n  \r\n";
        let norm = NormalizedText::new(orig);
        assert_eq!(norm.text, "田中太郎\n佐藤花子");

        let s2_start = norm.text.find("佐藤花子").unwrap();
        let s2_end = s2_start + "佐藤花子".len();
        let sp = DetectedSpan {
            start: s2_start,
            end: s2_end,
            category: Category::Person,
            layer: Layer::Layer2,
            irreversible: false,
            priority: 0,
            score: 0.99,
            custom_category: None,
        };
        let mapped = norm.map_span(sp).unwrap();
        assert_eq!(&orig[mapped.start..mapped.end], "佐藤花子");
    }
}
