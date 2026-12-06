use calamine::{open_workbook, Data, Reader, SheetVisible, Xlsx};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use syki_gate_core::attachment::{AttachmentExtractor, AttachmentPolicy, ExtractedAttachment};
use syki_gate_core::ir::{Block, BlockKind};
use syki_gate_core::GateError;
use zip::ZipArchive;

const TEXT_EXTENSIONS: &[&str] = &[
    "txt", "md", "markdown", "csv", "tsv", "json", "toml", "yaml", "yml", "rs", "js", "jsx", "ts",
    "tsx", "py", "go", "java", "c", "cpp", "h", "hpp", "html", "css", "sql", "sh", "ps1", "xml",
    "log", "ini", "cfg",
];

fn normalize_components(p: &Path) -> Vec<String> {
    p.components()
        .filter_map(|c| match c {
            Component::Prefix(pref) => {
                let s = pref.as_os_str().to_string_lossy();
                let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
                Some(stripped.to_ascii_lowercase())
            }
            Component::RootDir => None,
            Component::CurDir => None,
            Component::ParentDir => Some("..".to_string()),
            Component::Normal(os) => Some(os.to_string_lossy().to_ascii_lowercase()),
        })
        .collect()
}

fn has_ntfs_ads(raw_path: &Path) -> bool {
    let s = raw_path.to_string_lossy();
    // Allow at most a single drive-letter colon at index 1 (e.g. `C:\...`),
    // or `\\?\C:\...` verbatim prefix where drive colon is at index 5.
    for (idx, ch) in s.char_indices() {
        if ch == ':' {
            let is_drive_colon = idx == 1 && s.as_bytes()[0].is_ascii_alphabetic();
            let is_verbatim_drive = idx == 5
                && s.starts_with(r"\\?\")
                && s.as_bytes()[4].is_ascii_alphabetic();
            if !is_drive_colon && !is_verbatim_drive {
                return true;
            }
        }
    }
    false
}

/// Strictly validate a target file path against `AttachmentPolicy` (Fail-Closed):
/// 1. Reject NTFS Alternate Data Streams (any `:` outside drive prefix).
/// 2. Reject empty `allowed_roots`.
/// 3. Canonicalize both `allowed_roots` and target path, absorbing `\\?\` verbatim prefixes & case.
/// 4. Verify component-wise prefix containment.
/// 5. Verify regular file (`is_file()`) and size limit.
pub fn validate_safe_path(
    raw_path: &Path,
    policy: &AttachmentPolicy,
    is_xlsx: bool,
) -> Result<(PathBuf, u64), GateError> {
    if has_ntfs_ads(raw_path) {
        return Err(GateError::PathDenied(format!(
            "NTFS ADS or invalid colon in path: {}",
            raw_path.display()
        )));
    }
    if policy.allowed_roots.is_empty() {
        return Err(GateError::PathDenied(
            "allowed_roots is empty (Fail-Closed)".to_string(),
        ));
    }

    let canon_target = fs::canonicalize(raw_path).map_err(|e| {
        GateError::PathDenied(format!("canonicalize failed for {}: {e}", raw_path.display()))
    })?;

    if has_ntfs_ads(&canon_target) {
        return Err(GateError::PathDenied(format!(
            "Canonical path contains invalid colon: {}",
            canon_target.display()
        )));
    }

    let target_comps = normalize_components(&canon_target);
    let mut allowed = false;
    for root in &policy.allowed_roots {
        let Ok(canon_root) = fs::canonicalize(root) else {
            continue;
        };
        let root_comps = normalize_components(&canon_root);
        if target_comps.len() >= root_comps.len()
            && target_comps[..root_comps.len()] == root_comps[..]
        {
            allowed = true;
            break;
        }
    }

    if !allowed {
        return Err(GateError::PathDenied(format!(
            "Path {} is outside allowed_roots",
            canon_target.display()
        )));
    }

    let meta = fs::symlink_metadata(&canon_target)
        .map_err(|e| GateError::PathDenied(format!("metadata failed: {e}")))?;
    if !meta.is_file() {
        return Err(GateError::PathDenied(format!(
            "Not a regular file: {}",
            canon_target.display()
        )));
    }

    let size = meta.len();
    let limit = if is_xlsx {
        policy.max_xlsx_bytes
    } else {
        policy.max_text_bytes
    };
    if size > limit {
        return Err(GateError::FileTooLarge { size, limit });
    }

    Ok((canon_target, size))
}

fn is_xlsx_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("xlsx"))
        .unwrap_or(false)
}

fn is_text_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| {
            let lower = e.to_ascii_lowercase();
            TEXT_EXTENSIONS.iter().any(|&ext| ext == lower)
        })
        .unwrap_or(false)
}

pub struct SafeAttachmentExtractor;

impl AttachmentExtractor for SafeAttachmentExtractor {
    fn supports(&self, path: &Path) -> bool {
        is_xlsx_path(path) || is_text_path(path)
    }

    fn extract(
        &self,
        path: &Path,
        policy: &AttachmentPolicy,
    ) -> Result<ExtractedAttachment, GateError> {
        let xlsx = is_xlsx_path(path);
        if !xlsx && !is_text_path(path) {
            return Err(GateError::UnsupportedFormat(path.display().to_string()));
        }

        let (canon_path, _size) = validate_safe_path(path, policy, xlsx)?;

        if xlsx {
            extract_xlsx(&canon_path, policy)
        } else {
            extract_text(&canon_path)
        }
    }
}

fn extract_text(path: &Path) -> Result<ExtractedAttachment, GateError> {
    let mut file = File::open(path)?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    let text = String::from_utf8(buf)
        .map_err(|e| GateError::Extraction(format!("Invalid UTF-8 in {}: {e}", path.display())))?;

    Ok(ExtractedAttachment {
        blocks: vec![Block::text("file", text)],
        warnings: Vec::new(),
        has_hidden_sheets: false,
        has_comments: false,
    })
}

fn detect_xlsx_comments(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let Ok(archive) = ZipArchive::new(file) else {
        return false;
    };
    for name in archive.file_names() {
        let lower = name.to_ascii_lowercase();
        if (lower.starts_with("xl/comments") || lower.starts_with("xl/threadedcomments/"))
            && lower.ends_with(".xml")
        {
            return true;
        }
    }
    false
}

fn extract_xlsx(path: &Path, policy: &AttachmentPolicy) -> Result<ExtractedAttachment, GateError> {
    let has_comments = detect_xlsx_comments(path);
    let mut workbook: Xlsx<_> = open_workbook(path)
        .map_err(|e| GateError::Extraction(format!("Failed to open xlsx: {e}")))?;

    let mut has_hidden_sheets = false;
    let mut warnings = Vec::new();
    if has_comments {
        warnings.push("XLSX comments detected (not extracted)".to_string());
    }

    let sheets = workbook.sheets_metadata().to_vec();
    let mut blocks = Vec::new();

    for meta in sheets {
        if meta.visible != SheetVisible::Visible {
            has_hidden_sheets = true;
            if !policy.allow_hidden_sheets {
                continue;
            }
        }
        let range = workbook
            .worksheet_range(&meta.name)
            .map_err(|e| GateError::Extraction(format!("Sheet '{}' read error: {e}", meta.name)))?;

        let mut lines = Vec::new();
        for (r_idx, row) in range.rows().enumerate() {
            let cells: Vec<String> = row
                .iter()
                .map(|c| match c {
                    Data::Empty => String::new(),
                    Data::String(s) => s.clone(),
                    Data::Float(f) => f.to_string(),
                    Data::Int(i) => i.to_string(),
                    Data::Bool(b) => b.to_string(),
                    Data::DateTime(dt) => dt.to_string(),
                    Data::DateTimeIso(s) | Data::DurationIso(s) => s.clone(),
                    Data::Error(e) => format!("#{e:?}"),
                })
                .collect();
            if cells.iter().any(|c| !c.is_empty()) {
                lines.push(format!("R{}: {}", r_idx + 1, cells.join("\t")));
            }
        }

        blocks.push(Block {
            id: meta.name.clone(),
            kind: BlockKind::SheetCell,
            content: lines.join("\n"),
            spans: Vec::new(),
        });
    }

    if has_hidden_sheets && !policy.allow_hidden_sheets {
        warnings.push("Hidden or very-hidden sheets detected and skipped".to_string());
    }

    Ok(ExtractedAttachment {
        blocks,
        warnings,
        has_hidden_sheets,
        has_comments,
    })
}
