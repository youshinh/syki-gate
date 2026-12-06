use crate::ir::Block;
use crate::GateError;
use syki_filter_core::placeholder::{MaskResult, PlaceholderFormat};
use syki_filter_core::{DetectedSpan, EnabledGroups};

pub struct GateContext {
    pub session_id: String,
    pub raw_text: String,
    pub blocks: Vec<Block>,
    pub enabled: EnabledGroups,
    pub format: PlaceholderFormat,
    pub spans: Vec<DetectedSpan>,
    pub mask_result: Option<MaskResult>,
}

impl GateContext {
    pub fn new(
        session_id: impl Into<String>,
        raw_text: impl Into<String>,
        enabled: EnabledGroups,
        format: PlaceholderFormat,
    ) -> Self {
        let text = raw_text.into();
        let blocks = vec![Block::text("main", text.clone())];
        Self {
            session_id: session_id.into(),
            raw_text: text,
            blocks,
            enabled,
            format,
            spans: Vec::new(),
            mask_result: None,
        }
    }
}

pub trait GateStage: Send + Sync {
    fn name(&self) -> &'static str;
    fn process(&self, ctx: &mut GateContext) -> Result<(), GateError>;
}
