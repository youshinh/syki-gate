pub mod layer0_secret;
pub mod layer1_rules;
pub mod layer2_ort;
pub mod merge;
pub mod normalize;
pub mod placeholder;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FilterError {
    #[error("Invalid UTF-8 char boundary at {offset} (text len={len})")]
    InvalidUtf8Boundary { offset: usize, len: usize },
    #[error("Invalid span range {start}..{end} (text len={len})")]
    InvalidSpanRange { start: usize, end: usize, len: usize },
    #[error("Model SHA-256 mismatch: expected {expected}, actual {actual}")]
    Sha256Mismatch { expected: String, actual: String },
    #[error("Model/Tokenizer I/O error: {0}")]
    Io(String),
    #[error("ONNX Runtime error: {0}")]
    Ort(String),
    #[error("Tokenizer error: {0}")]
    Tokenizer(String),
    #[error("Manifest error: {0}")]
    Manifest(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Org,
    Person,
    Project,
    Email,
    Phone,
    Address,
    Id,
    Fin,
    Key,
    Custom,
    Entity,
}

impl Category {
    pub fn token_prefix(self) -> &'static str {
        match self {
            Category::Org => "ORG",
            Category::Person => "PER",
            Category::Project => "PRJ",
            Category::Email => "MAIL",
            Category::Phone => "TEL",
            Category::Address => "ADDR",
            Category::Id => "ID",
            Category::Fin => "FIN",
            Category::Key => "KEY",
            Category::Custom => "CUSTOM",
            Category::Entity => "PII",
        }
    }

    pub fn sanitize_custom_prefix(raw: &str) -> Option<String> {
        let cleaned: String = raw
            .trim()
            .chars()
            .filter_map(|c| {
                if c.is_ascii_alphanumeric() {
                    Some(c.to_ascii_uppercase())
                } else {
                    None
                }
            })
            .collect();
        if cleaned.is_empty()
            || cleaned == "CUSTOM"
            || !cleaned.chars().next()?.is_ascii_alphabetic()
        {
            return None;
        }
        Some(cleaned)
    }

    pub fn ja_label(self) -> &'static str {
        match self {
            Category::Org => "組織",
            Category::Person => "人物",
            Category::Project => "案件",
            Category::Email => "メール",
            Category::Phone => "電話",
            Category::Address => "住所",
            Category::Id => "番号",
            Category::Fin => "金額",
            Category::Key => "キー",
            Category::Custom => "カスタム",
            Category::Entity => "機密",
        }
    }

    pub fn from_label_str(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let stripped = trimmed
            .strip_prefix("B-")
            .or_else(|| trimmed.strip_prefix("I-"))
            .or_else(|| trimmed.strip_prefix("E-"))
            .or_else(|| trimmed.strip_prefix("S-"))
            .or_else(|| trimmed.strip_prefix("b-"))
            .or_else(|| trimmed.strip_prefix("i-"))
            .or_else(|| trimmed.strip_prefix("e-"))
            .or_else(|| trimmed.strip_prefix("s-"))
            .unwrap_or(trimmed);

        if stripped.is_empty() {
            return None;
        }
        match stripped.to_ascii_lowercase().as_str() {
            "o" | "none" => None,
            "org" | "組織" => Some(Category::Org),
            "person" | "per" | "人物" => Some(Category::Person),
            "project" | "prj" | "案件" => Some(Category::Project),
            "email" | "mail" | "メール" => Some(Category::Email),
            "phone" | "tel" | "電話" => Some(Category::Phone),
            "address" | "loc" | "addr" | "住所" => Some(Category::Address),
            "id" | "番号" => Some(Category::Id),
            "fin" | "money" | "amount" | "金額" => Some(Category::Fin),
            "key" | "キー" => Some(Category::Key),
            "custom" | "カスタム" => Some(Category::Custom),
            "unknown" | "unk" | "misc" | "pii" | "entity" | "other" | "機密" => {
                Some(Category::Entity)
            }
            _ => Some(Category::Custom),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Layer {
    Layer0 = 0,
    Layer1 = 1,
    Layer2 = 2,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectedSpan {
    /// UTF-8 byte offset (inclusive)
    pub start: usize,
    /// UTF-8 byte offset (exclusive)
    pub end: usize,
    pub category: Category,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_category: Option<String>,
    pub layer: Layer,
    pub irreversible: bool,
    pub priority: i32,
    pub score: f32,
}

impl DetectedSpan {
    pub fn token_prefix(&self) -> String {
        if self.category == Category::Custom {
            if let Some(ref custom) = self.custom_category {
                if let Some(p) = Category::sanitize_custom_prefix(custom) {
                    return p;
                }
            }
        }
        self.category.token_prefix().to_string()
    }

    pub fn event_category_name(&self) -> String {
        if self.category == Category::Custom {
            if let Some(ref custom) = self.custom_category {
                let t = custom.trim();
                if !t.is_empty() {
                    return t.to_string();
                }
            }
        }
        self.category.token_prefix().to_string()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FilterPreset {
    Minimal,
    Standard,
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnabledGroups {
    pub key: bool,
    pub entities: bool,
    pub contact: bool,
    pub id: bool,
    pub fin: bool,
}

impl Default for EnabledGroups {
    fn default() -> Self {
        Self::from_preset(FilterPreset::Strict)
    }
}

impl EnabledGroups {
    pub fn from_preset(preset: FilterPreset) -> Self {
        match preset {
            FilterPreset::Minimal => Self {
                key: true,
                entities: false,
                contact: false,
                id: false,
                fin: false,
            },
            FilterPreset::Standard => Self {
                key: true,
                entities: false,
                contact: true,
                id: true,
                fin: false,
            },
            FilterPreset::Strict => Self {
                key: true,
                entities: true,
                contact: true,
                id: true,
                fin: true,
            },
        }
    }

    pub fn is_category_enabled(self, cat: Category) -> bool {
        match cat {
            Category::Key => self.key,
            Category::Org | Category::Person | Category::Project | Category::Custom => {
                self.entities
            }
            Category::Email | Category::Phone | Category::Address => self.contact,
            Category::Id => self.id,
            Category::Fin => self.fin,
            Category::Entity => self.entities || self.contact || self.id,
        }
    }

    pub fn needs_layer2(self) -> bool {
        self.entities || self.contact || self.id
    }
}
