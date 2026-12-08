use crate::{DetectedSpan, FilterError};

/// Merge spans from Layer 0 / Layer 1 / Layer 2.
/// - Validates UTF-8 char boundaries (Fail-Closed).
/// - Sorts by `(start ASC, layer ASC, length DESC)`.
/// - Overlapping spans are merged into union coverage, keeping metadata from the lower layer
///   (Layer 0 > Layer 1 > Layer 2), or higher `priority` within the same layer.
/// - `irreversible` is propagated with logical OR.
pub fn merge_spans(text: &str, spans: Vec<DetectedSpan>) -> Result<Vec<DetectedSpan>, FilterError> {
    if spans.is_empty() {
        return Ok(Vec::new());
    }
    let len = text.len();
    let mut valid: Vec<DetectedSpan> = Vec::with_capacity(spans.len());

    for s in spans {
        if s.start > s.end || s.end > len {
            return Err(FilterError::InvalidSpanRange {
                start: s.start,
                end: s.end,
                len,
            });
        }
        if s.start == s.end {
            continue;
        }
        if !text.is_char_boundary(s.start) {
            return Err(FilterError::InvalidUtf8Boundary {
                offset: s.start,
                len,
            });
        }
        if !text.is_char_boundary(s.end) {
            return Err(FilterError::InvalidUtf8Boundary {
                offset: s.end,
                len,
            });
        }
        valid.push(s);
    }

    if valid.is_empty() {
        return Ok(Vec::new());
    }

    valid.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.layer.cmp(&b.layer))
            .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
    });

    let mut merged: Vec<DetectedSpan> = Vec::with_capacity(valid.len());
    merged.push(valid[0].clone());

    for cur in valid.into_iter().skip(1) {
        let prev = merged.last_mut().unwrap();
        if cur.start < prev.end {
            prev.end = prev.end.max(cur.end);
            let cur_wins = cur.layer < prev.layer
                || (cur.layer == prev.layer && cur.priority > prev.priority);
            let irrev = prev.irreversible || cur.irreversible;
            if cur_wins {
                prev.category = cur.category;
                prev.custom_category = cur.custom_category;
                prev.layer = cur.layer;
                prev.priority = cur.priority;
                prev.score = cur.score;
            }
            prev.irreversible = irrev;
        } else {
            merged.push(cur);
        }
    }

    Ok(merged)
}
