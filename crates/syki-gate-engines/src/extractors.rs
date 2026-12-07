use calamine::{open_workbook_from_rs, Data, Reader, SheetVisible, Xlsx};
use std::fs::{self, File};
use std::io::{Cursor, Read};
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

fn normalize_component_str(s: &str) -> String {
    #[cfg(windows)]
    {
        s.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        s.to_string()
    }
}

fn normalize_components(p: &Path) -> Vec<String> {
    p.components()
        .filter_map(|c| match c {
            Component::Prefix(pref) => {
                let s = pref.as_os_str().to_string_lossy();
                let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
                Some(normalize_component_str(stripped))
            }
            Component::RootDir => None,
            Component::CurDir => None,
            Component::ParentDir => Some("..".to_string()),
            Component::Normal(os) => Some(normalize_component_str(&os.to_string_lossy())),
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
    if policy.reject_hardlinks && is_hardlinked(&canon_target)? {
        return Err(GateError::PathDenied(format!(
            "Hardlinked file rejected (Fail-Closed): {}",
            canon_target.display()
        )));
    }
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
            extract_text(&canon_path, policy)
        }
    }
}

const MAX_XLSX_UNCOMPRESSED_HARD_CAP: u64 = 128 * 1024 * 1024;
const MAX_XLSX_ROWS: usize = 200_000;
const MAX_XLSX_CHARS: usize = 16 * 1024 * 1024;

fn extract_text(path: &Path, policy: &AttachmentPolicy) -> Result<ExtractedAttachment, GateError> {
    let file = File::open(path)?;
    let meta_len = file.metadata()?.len();
    if meta_len > policy.max_text_bytes {
        return Err(GateError::FileTooLarge {
            size: meta_len,
            limit: policy.max_text_bytes,
        });
    }
    let mut buf = Vec::with_capacity(meta_len.min(1024 * 1024) as usize);
    file.take(policy.max_text_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > policy.max_text_bytes {
        return Err(GateError::FileTooLarge {
            size: buf.len() as u64,
            limit: policy.max_text_bytes,
        });
    }
    let text = decode_text_bytes(&buf)
        .ok_or_else(|| GateError::Extraction(format!("Unsupported/invalid text encoding in {}", path.display())))?;

    Ok(ExtractedAttachment {
        blocks: vec![Block::text("file", text)],
        warnings: Vec::new(),
        has_hidden_sheets: false,
        has_comments: false,
    })
}

fn is_hardlinked(path: &Path) -> Result<bool, GateError> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        };
        let file = File::open(path)?;
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) };
        if ok == 0 {
            return Err(GateError::PathDenied(format!(
                "GetFileInformationByHandle failed (Fail-Closed): {}",
                path.display()
            )));
        }
        if info.nNumberOfLinks > 1 {
            return Ok(true);
        }
        Ok(false)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(path)?;
        Ok(meta.nlink() > 1)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = path;
        Ok(false)
    }
}

fn decode_text_bytes(buf: &[u8]) -> Option<String> {
    if buf.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return std::str::from_utf8(&buf[3..]).ok().map(|s| s.to_string());
    }
    if buf.starts_with(&[0xFF, 0xFE]) {
        let (cow, _, err) = encoding_rs::UTF_16LE.decode(&buf[2..]);
        return (!err).then(|| cow.into_owned());
    }
    if buf.starts_with(&[0xFE, 0xFF]) {
        let (cow, _, err) = encoding_rs::UTF_16BE.decode(&buf[2..]);
        return (!err).then(|| cow.into_owned());
    }
    if let Ok(s) = std::str::from_utf8(buf) {
        return Some(s.to_string());
    }
    // Heuristic UTF-16 without BOM (lots of zero bytes in even/odd lanes)
    if buf.len() >= 4 && buf.len() % 2 == 0 {
        let even_zeros = buf.iter().step_by(2).filter(|&&b| b == 0).count();
        let odd_zeros = buf.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        let half = buf.len() / 2;
        if odd_zeros > half / 3 && even_zeros < odd_zeros / 2 {
            let (cow, _, err) = encoding_rs::UTF_16LE.decode(buf);
            if !err {
                return Some(cow.into_owned());
            }
        }
        if even_zeros > half / 3 && odd_zeros < even_zeros / 2 {
            let (cow, _, err) = encoding_rs::UTF_16BE.decode(buf);
            if !err {
                return Some(cow.into_owned());
            }
        }
    }
    let (cow, _, err) = encoding_rs::SHIFT_JIS.decode(buf);
    if !err {
        return Some(cow.into_owned());
    }
    None
}

fn inspect_xlsx_archive(
    zip_bytes: &[u8],
    max_uncompressed: u64,
) -> Result<bool, GateError> {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|e| GateError::Extraction(format!("Invalid xlsx zip: {e}")))?;
    let mut total_uncompressed: u64 = 0;
    let mut has_comments = false;

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| GateError::Extraction(format!("Invalid xlsx zip entry: {e}")))?;
        total_uncompressed = total_uncompressed.saturating_add(entry.size());
        if total_uncompressed > max_uncompressed {
            return Err(GateError::FileTooLarge {
                size: total_uncompressed,
                limit: max_uncompressed,
            });
        }
        let lower = entry.name().to_ascii_lowercase();
        if (lower.starts_with("xl/comments") || lower.starts_with("xl/threadedcomments/"))
            && lower.ends_with(".xml")
        {
            has_comments = true;
        }
    }

    Ok(has_comments)
}

fn extract_xlsx(path: &Path, policy: &AttachmentPolicy) -> Result<ExtractedAttachment, GateError> {
    let file = File::open(path)?;
    let meta_len = file.metadata()?.len();
    if meta_len > policy.max_xlsx_bytes {
        return Err(GateError::FileTooLarge {
            size: meta_len,
            limit: policy.max_xlsx_bytes,
        });
    }
    let mut zip_bytes = Vec::with_capacity(meta_len.min(4 * 1024 * 1024) as usize);
    file.take(policy.max_xlsx_bytes.saturating_add(1))
        .read_to_end(&mut zip_bytes)?;
    if zip_bytes.len() as u64 > policy.max_xlsx_bytes {
        return Err(GateError::FileTooLarge {
            size: zip_bytes.len() as u64,
            limit: policy.max_xlsx_bytes,
        });
    }

    let max_uncompressed = policy
        .max_xlsx_bytes
        .saturating_mul(8)
        .min(MAX_XLSX_UNCOMPRESSED_HARD_CAP);
    let has_comments = inspect_xlsx_archive(&zip_bytes, max_uncompressed)?;
    let hidden_sheet_rc = if !policy.allow_hidden_rows {
        collect_xlsx_hidden_rows_cols(&zip_bytes)
    } else {
        Vec::new()
    };

    let mut workbook: Xlsx<_> = open_workbook_from_rs(Cursor::new(zip_bytes))
        .map_err(|e| GateError::Extraction(format!("Failed to open xlsx: {e}")))?;

    let mut has_hidden_sheets = false;
    let mut has_hidden_rc = false;
    let mut warnings = Vec::new();
    if has_comments {
        warnings.push("XLSX comments detected (not extracted)".to_string());
    }

    let sheets = workbook.sheets_metadata().to_vec();
    let mut blocks = Vec::new();
    let mut total_rows: usize = 0;
    let mut total_chars: usize = 0;

    for (sheet_idx, meta) in sheets.into_iter().enumerate() {
        if meta.visible != SheetVisible::Visible {
            has_hidden_sheets = true;
            if !policy.allow_hidden_sheets {
                continue;
            }
        }
        let (hidden_rows, hidden_cols) = hidden_sheet_rc
            .get(sheet_idx)
            .map(|(r, c)| (r.as_slice(), c.as_slice()))
            .unwrap_or((&[], &[]));
        if !hidden_rows.is_empty() || !hidden_cols.is_empty() {
            has_hidden_rc = true;
        }
        let range = workbook
            .worksheet_range(&meta.name)
            .map_err(|e| GateError::Extraction(format!("Sheet '{}' read error: {e}", meta.name)))?;
        let (start_r, start_c) = range.start().unwrap_or((0, 0));

        let mut lines = Vec::new();
        for (r_idx, row) in range.rows().enumerate() {
            let row_1based = start_r as usize + r_idx + 1;
            if hidden_rows.contains(&row_1based) {
                continue;
            }
            total_rows += 1;
            if total_rows > MAX_XLSX_ROWS {
                return Err(GateError::FileTooLarge {
                    size: total_rows as u64,
                    limit: MAX_XLSX_ROWS as u64,
                });
            }
            let cells: Vec<String> = row
                .iter()
                .enumerate()
                .filter(|(c_idx, _)| !hidden_cols.contains(&(start_c as usize + c_idx + 1)))
                .map(|(_, c)| match c {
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
                let line = format!("R{}: {}", r_idx + 1, cells.join("\t"));
                total_chars = total_chars.saturating_add(line.len());
                if total_chars > MAX_XLSX_CHARS {
                    return Err(GateError::FileTooLarge {
                        size: total_chars as u64,
                        limit: MAX_XLSX_CHARS as u64,
                    });
                }
                lines.push(line);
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
    if has_hidden_rc && !policy.allow_hidden_rows {
        warnings.push("Hidden rows or columns detected and skipped".to_string());
    }

    Ok(ExtractedAttachment {
        blocks,
        warnings,
        has_hidden_sheets,
        has_comments,
    })
}

fn collect_xlsx_hidden_rows_cols(zip_bytes: &[u8]) -> Vec<(Vec<usize>, Vec<usize>)> {
    let Ok(mut archive) = ZipArchive::new(Cursor::new(zip_bytes)) else {
        return Vec::new();
    };
    let mut sheet_names: Vec<String> = (0..archive.len())
        .filter_map(|i| archive.by_index(i).ok().map(|e| e.name().to_string()))
        .filter(|n| n.starts_with("xl/worksheets/sheet") && n.ends_with(".xml"))
        .collect();
    sheet_names.sort_by_key(|n| {
        n.strip_prefix("xl/worksheets/sheet")
            .and_then(|s| s.strip_suffix(".xml"))
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(usize::MAX)
    });

    let mut out = Vec::with_capacity(sheet_names.len());
    for sname in sheet_names {
        let mut h_rows = Vec::new();
        let mut h_cols = Vec::new();
        if let Ok(entry) = archive.by_name(&sname) {
            let mut xml = String::new();
            if entry.take(8 * 1024 * 1024).read_to_string(&mut xml).is_ok() {
                for tag in xml.split('<') {
                    if tag.starts_with("row ") {
                        let end = tag.find('>').unwrap_or(tag.len());
                        let attrs = &tag[..end];
                        if attrs.contains("hidden=\"1\"") || attrs.contains("hidden=\"true\"") {
                            if let Some(r) = extract_xml_attr_usize(attrs, "r") {
                                h_rows.push(r);
                            }
                        }
                    } else if tag.starts_with("col ") {
                        let end = tag.find('>').unwrap_or(tag.len());
                        let attrs = &tag[..end];
                        if attrs.contains("hidden=\"1\"") || attrs.contains("hidden=\"true\"") {
                            let min_c = extract_xml_attr_usize(attrs, "min").unwrap_or(0);
                            let max_c = extract_xml_attr_usize(attrs, "max").unwrap_or(min_c);
                            if min_c > 0 && max_c >= min_c && max_c - min_c < 1024 {
                                for c in min_c..=max_c {
                                    h_cols.push(c);
                                }
                            }
                        }
                    }
                }
            }
        }
        out.push((h_rows, h_cols));
    }
    out
}

fn extract_xml_attr_usize(attrs: &str, key: &str) -> Option<usize> {
    let pat = format!("{key}=\"");
    let pos = attrs.find(&pat)?;
    let rest = &attrs[pos + pat.len()..];
    let end = rest.find('"')?;
    rest[..end].parse::<usize>().ok()
}
