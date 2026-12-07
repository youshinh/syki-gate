use std::fs;
use std::io::Write;
use std::path::Path;
use syki_gate_core::attachment::{AttachmentExtractor, AttachmentPolicy};
use syki_gate_core::GateError;
use syki_gate_engines::extractors::{validate_safe_path, SafeAttachmentExtractor};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn build_test_xlsx(path: &Path, include_hidden: bool, include_comment: bool) {
    let file = fs::File::create(path).unwrap();
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default();

    zip.start_file("[Content_Types].xml", opts).unwrap();
    zip.write_all(
        br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#,
    ).unwrap();

    zip.start_file("_rels/.rels", opts).unwrap();
    zip.write_all(
        br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#,
    ).unwrap();

    let sheet2_entry = if include_hidden {
        r#"<sheet name="HiddenSecret" sheetId="2" state="hidden" r:id="rId2"/>"#
    } else {
        ""
    };
    zip.start_file("xl/workbook.xml", opts).unwrap();
    zip.write_all(
        format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="VisibleSheet" sheetId="1" r:id="rId1"/>
    {sheet2_entry}
  </sheets>
</workbook>"#
        )
        .as_bytes(),
    )
    .unwrap();

    zip.start_file("xl/_rels/workbook.xml.rels", opts).unwrap();
    zip.write_all(
        br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
</Relationships>"#,
    ).unwrap();

    zip.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
    zip.write_all(
        br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="inlineStr"><is><t>VisibleData</t></is></c></row>
  </sheetData>
</worksheet>"#,
    )
    .unwrap();

    if include_hidden {
        zip.start_file("xl/worksheets/sheet2.xml", opts).unwrap();
        zip.write_all(
            br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="inlineStr"><is><t>HiddenSecretValue</t></is></c></row>
  </sheetData>
</worksheet>"#,
        )
        .unwrap();
    }

    if include_comment {
        zip.start_file("xl/comments1.xml", opts).unwrap();
        zip.write_all(b"<comments/>").unwrap();
    }

    zip.finish().unwrap();
}

#[test]
fn test_path_validation_ads_outside_root_and_size_limits() {
    let dir = TempDir::new().unwrap();
    let allowed = dir.path().join("allowed");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let ok_file = allowed.join("note.txt");
    fs::write(&ok_file, "hello").unwrap();

    let out_file = outside.join("secret.txt");
    fs::write(&out_file, "secret").unwrap();

    let policy = AttachmentPolicy {
        allowed_roots: vec![allowed.clone()],
        max_text_bytes: 10,
        max_xlsx_bytes: 20,
        allow_hidden_sheets: false,
        ..Default::default()
    };

    // Allowed regular file passes
    assert!(validate_safe_path(&ok_file, &policy, false).is_ok());

    // Outside allowed_roots fails closed
    assert!(matches!(
        validate_safe_path(&out_file, &policy, false),
        Err(GateError::PathDenied(_))
    ));

    // NTFS ADS colon rejected
    let ads_path = Path::new(r"C:\tmp\file.txt:hidden_stream");
    assert!(matches!(
        validate_safe_path(ads_path, &policy, false),
        Err(GateError::PathDenied(_))
    ));

    // Directory (non-regular file) rejected
    assert!(matches!(
        validate_safe_path(&allowed, &policy, false),
        Err(GateError::PathDenied(_))
    ));

    // Size limit exceeded rejected
    let big_file = allowed.join("big.txt");
    fs::write(&big_file, "0123456789abcdef").unwrap();
    assert!(matches!(
        validate_safe_path(&big_file, &policy, false),
        Err(GateError::FileTooLarge { .. })
    ));

    // Windows directory junction pointing outside allowed_roots must be denied (Fail-Closed)
    #[cfg(windows)]
    {
        let junction = allowed.join("escape_link");
        let status = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&outside)
            .status();
        if let Ok(st) = status {
            if st.success() {
                let escaped_target = junction.join("secret.txt");
                assert!(matches!(
                    validate_safe_path(&escaped_target, &policy, false),
                    Err(GateError::PathDenied(_))
                ));
                let _ = fs::remove_dir(&junction);
            }
        }
    }
}

#[test]
fn test_xlsx_visible_sheets_only_and_hidden_comment_warnings() {
    let dir = TempDir::new().unwrap();
    let xlsx_path = dir.path().join("book.xlsx");
    build_test_xlsx(&xlsx_path, true, true);

    let policy = AttachmentPolicy {
        allowed_roots: vec![dir.path().to_path_buf()],
        ..Default::default()
    };

    let extractor = SafeAttachmentExtractor;
    let res = extractor.extract(&xlsx_path, &policy).unwrap();
    assert!(res.has_hidden_sheets);
    assert!(res.has_comments);
    assert_eq!(res.blocks.len(), 1);
    assert_eq!(res.blocks[0].id, "VisibleSheet");
    assert!(res.blocks[0].content.contains("VisibleData"));
    assert!(!res.blocks[0].content.contains("HiddenSecretValue"));
    assert_eq!(res.warnings.len(), 2);
}
