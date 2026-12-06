use serde::{Deserialize, Serialize};
use syki_filter_core::{Category, Layer};

/// Phase 1 Intermediate Representation: span replacement unit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplaceSpan {
    pub start: usize,
    pub end: usize,
    pub category: Category,
    pub layer: Layer,
    pub irreversible: bool,
    pub token: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockKind {
    Text,
    Code,
    SheetCell,
}

/// Phase 1 Intermediate Representation: logical text block (document section or spreadsheet cell).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Block {
    pub id: String,
    pub kind: BlockKind,
    pub content: String,
    pub spans: Vec<ReplaceSpan>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteTarget {
    SameWireModel(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateAction {
    Forward,
    Block { reason: String },
    Route { target: RouteTarget, reason: String },
}

impl Block {
    pub fn text(id: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            kind: BlockKind::Text,
            content: content.into(),
            spans: Vec::new(),
        }
    }
}
