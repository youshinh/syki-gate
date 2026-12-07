use crate::ir::Block;
use crate::GateError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentPolicy {
    pub allowed_roots: Vec<PathBuf>,
    pub max_text_bytes: u64,
    pub max_xlsx_bytes: u64,
    pub allow_hidden_sheets: bool,
    pub allow_hidden_rows: bool,
    pub reject_hardlinks: bool,
}

impl Default for AttachmentPolicy {
    fn default() -> Self {
        Self {
            allowed_roots: Vec::new(),
            max_text_bytes: 10 * 1024 * 1024, // 10 MB
            max_xlsx_bytes: 20 * 1024 * 1024, // 20 MB
            allow_hidden_sheets: false,
            allow_hidden_rows: false,
            reject_hardlinks: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtractedAttachment {
    pub blocks: Vec<Block>,
    pub warnings: Vec<String>,
    pub has_hidden_sheets: bool,
    pub has_comments: bool,
}

pub trait AttachmentExtractor: Send + Sync {
    fn supports(&self, path: &Path) -> bool;
    fn extract(&self, path: &Path, policy: &AttachmentPolicy) -> Result<ExtractedAttachment, GateError>;
}
