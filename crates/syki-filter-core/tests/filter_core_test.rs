use serde_json::json;
use syki_filter_core::layer0_secret::{
    detect_layer0_spans, redact_query_secrets, strip_secrets_json, strip_userinfo,
};
use syki_filter_core::layer1_rules::{detect_layer1_spans, DictEntry};
use syki_filter_core::layer2_ort::{
    build_byte_to_utf16_map, repair_bio_sequence, spans_to_utf16, trim_span_edges_and_honorifics,
};
use syki_filter_core::merge::merge_spans;
use syki_filter_core::placeholder::{
    index_to_alpha, mask_with_spans, unmask_text, PlaceholderFormat, IRREVERSIBLE_MASK,
};
use syki_filter_core::{Category, DetectedSpan, EnabledGroups, FilterError, Layer};

#[test]
fn test_layer0_secret_strip_and_spans() {
    let cfg = json!({
        "text": { "apiKey": "sk-TEST-12345", "model": "m" },
        "git": "https://user:pass123@github.com/org/repo.git?token=TOK999#frag",
        "num": 256
    });
    let stripped = strip_secrets_json(&cfg);
    assert_eq!(stripped["text"]["apiKey"], "");
    assert_eq!(stripped["text"]["model"], "m");
    assert_eq!(stripped["num"], 256);
    assert_eq!(stripped["git"], "https://github.com/org/repo.git?token=#frag");

    assert_eq!(
        strip_userinfo("https://u:p@example.com/path"),
        "https://example.com/path"
    );
    assert_eq!(
        redact_query_secrets("https://h.example/v1?a=1&key=SECRET#f", ""),
        "https://h.example/v1?a=1&key=#f"
    );

    let text = "接続先: https://admin:pw999@api.example.com/v1?api_key=MYSECRET123";
    let l0 = detect_layer0_spans(text);
    assert_eq!(l0.len(), 2);
    let merged = merge_spans(text, l0).unwrap();
    let res = mask_with_spans(text, &merged, &PlaceholderFormat::default());
    assert!(!res.masked_text.contains("admin:pw999"));
    assert!(!res.masked_text.contains("MYSECRET123"));
    assert!(res.masked_text.contains(IRREVERSIBLE_MASK));
    assert!(res.mappings.is_empty());
}

#[test]
fn test_layer1_rules_and_false_positive_suppression() {
    let input = [
        "連絡: taro@example.co.jp / 090-1234-5678",
        "住所: 〒100-0001 東京都千代田区千代田1-1",
        "金額: ¥120,000 / ID: ORD-2026-551 / IP: 192.168.10.5",
        "キー: sk-proj-abcdef1234567890",
        "誤検知抑制パス: C:\\build\\123456789012\\artifact.txt /var/log/10.0.0.1/app.log",
        "誤検知抑制SHA: commit 0123456789abcdef0123456789abcdef01234567",
        "誤検知抑制バージョン: v1.2.3.4 と変数 var_123456789012",
    ]
    .join("\n");

    let dict = vec![DictEntry {
        term: "株式会社テスト".into(),
        category: Category::Org,
    }];
    let spans = detect_layer1_spans(&input, &dict, EnabledGroups::default());
    let merged = merge_spans(&input, spans).unwrap();
    let res = mask_with_spans(&input, &merged, &PlaceholderFormat::default());

    assert!(res.masked_text.contains("[[MAIL_A]]"));
    assert!(res.masked_text.contains("[[TEL_A]]"));
    assert!(res.masked_text.contains("[[ADDR_A]]"));
    assert!(res.masked_text.contains("[[FIN_A]]"));
    assert!(res.masked_text.contains("[[ID_A]]"));
    assert!(res.masked_text.contains("[[ID_B]]"));
    assert!(res.masked_text.contains("[[KEY_A]]"));

    // Protected paths, Git SHA, version, and code identifier must NOT be masked
    assert!(res.masked_text.contains(r"C:\build\123456789012\artifact.txt"));
    assert!(res.masked_text.contains("/var/log/10.0.0.1/app.log"));
    assert!(res.masked_text.contains("0123456789abcdef0123456789abcdef01234567"));
    assert!(res.masked_text.contains("v1.2.3.4"));
    assert!(res.masked_text.contains("var_123456789012"));

    let restored = unmask_text(&res.masked_text, &res.mappings, false);
    assert_eq!(restored.restored_text, input);
    assert!(restored.missing_tokens.is_empty());
}

#[test]
fn test_layer1_ipv4_trailing_period_and_english_org_suffix() {
    let input = [
        "Please coordinate with Acme Cloud Corp. at 192.168.10.25.",
        "Also check Example Co., Ltd. and TechNova LLC.",
        "Tech stack: Rust 1.100, GitHub Actions, PostgreSQL 16, Axum 0.8, v1.2.3.4, 1.2.3.4.5",
    ]
    .join("\n");

    let spans = detect_layer1_spans(&input, &[], EnabledGroups::default());
    let merged = merge_spans(&input, spans).unwrap();
    let res = mask_with_spans(&input, &merged, &PlaceholderFormat::default());

    assert!(res.masked_text.contains("[[ORG_A]]"), "Acme Cloud Corp. missing: {}", res.masked_text);
    assert!(res.masked_text.contains("[[ID_A]]"), "192.168.10.25 missing: {}", res.masked_text);
    assert!(res.masked_text.contains("[[ORG_B]]"), "Example Co., Ltd. missing: {}", res.masked_text);
    assert!(res.masked_text.contains("[[ORG_C]]"), "TechNova LLC missing: {}", res.masked_text);
    assert!(!res.masked_text.contains("Acme Cloud Corp."));
    assert!(!res.masked_text.contains("192.168.10.25"));

    // Zero false positives on tech stack & version numbers
    assert!(res.masked_text.contains("Rust 1.100"));
    assert!(res.masked_text.contains("GitHub Actions"));
    assert!(res.masked_text.contains("PostgreSQL 16"));
    assert!(res.masked_text.contains("Axum 0.8"));
    assert!(res.masked_text.contains("v1.2.3.4"));
    assert!(res.masked_text.contains("1.2.3.4.5"));
}

#[test]
fn test_merge_layer_priority_and_char_boundary_fail_closed() {
    let text = "秘密URL https://u:pw@example.com と 株式会社山田商事";
    let spans = vec![
        DetectedSpan {
            start: text.find("u:pw").unwrap(),
            end: text.find("u:pw").unwrap() + "u:pw".len(),
            category: Category::Key,
            custom_category: None, layer: Layer::Layer0,
            irreversible: true,
            priority: 100,
            score: 1.0,
        },
        DetectedSpan {
            start: text.find("山田").unwrap(),
            end: text.find("山田").unwrap() + "山田".len(),
            category: Category::Person,
            custom_category: None, layer: Layer::Layer1,
            irreversible: false,
            priority: 2,
            score: 1.0,
        },
        DetectedSpan {
            start: text.find("株式会社山田商事").unwrap(),
            end: text.find("株式会社山田商事").unwrap() + "株式会社山田商事".len(),
            category: Category::Org,
            custom_category: None, layer: Layer::Layer2,
            irreversible: false,
            priority: 0,
            score: 0.9,
        },
    ];
    let merged = merge_spans(text, spans).unwrap();
    assert_eq!(merged.len(), 2);
    assert_eq!(merged[0].layer, Layer::Layer0);
    assert!(merged[0].irreversible);
    // Union coverage with Layer 1 winning over Layer 2
    assert_eq!(&text[merged[1].start..merged[1].end], "株式会社山田商事");
    assert_eq!(merged[1].layer, Layer::Layer1);
    assert_eq!(merged[1].category, Category::Person);

    // Invalid UTF-8 char boundary must Fail-Closed
    let jp = "あいう";
    let bad = vec![DetectedSpan {
        start: 1, // inside 'あ' (3 bytes)
        end: 3,
        category: Category::Person,
        custom_category: None, layer: Layer::Layer2,
        irreversible: false,
        priority: 0,
        score: 0.9,
    }];
    let err = merge_spans(jp, bad).unwrap_err();
    assert!(matches!(err, FilterError::InvalidUtf8Boundary { offset: 1, .. }));
}

#[test]
fn test_placeholder_rollover_collision_proxy_and_unmask() {
    assert_eq!(index_to_alpha(0), "A");
    assert_eq!(index_to_alpha(25), "Z");
    assert_eq!(index_to_alpha(26), "AA");
    assert_eq!(index_to_alpha(27), "AB");

    // Collision skip
    let text = "既出[[ORG_A]]と株式会社テスト";
    let s = text.find("株式会社テスト").unwrap();
    let merged = vec![DetectedSpan {
        start: s,
        end: s + "株式会社テスト".len(),
        category: Category::Org,
        custom_category: None, layer: Layer::Layer2,
        irreversible: false,
        priority: 0,
        score: 0.95,
    }];
    let res = mask_with_spans(text, &merged, &PlaceholderFormat::default());
    assert_eq!(res.masked_text, "既出[[ORG_A]]と[[ORG_B]]");

    // Proxy format (__SYKI_ORG_01__) with strict unmask
    let proxy_res = mask_with_spans(text, &merged, &PlaceholderFormat::proxy_underscore());
    assert_eq!(proxy_res.masked_text, "既出[[ORG_A]]と__SYKI_ORG_01__");
    let strict_unmask = unmask_text(&proxy_res.masked_text, &proxy_res.mappings, true);
    assert_eq!(strict_unmask.restored_text, text);

    // Drift-tolerant unmask + $1 $$ safety
    let dollar_text = "秘密値 $1 $& $$ を太郎へ";
    let ds = dollar_text.find("秘密値 $1 $& $$").unwrap();
    let d_merged = vec![DetectedSpan {
        start: ds,
        end: ds + "秘密値 $1 $& $$".len(),
        category: Category::Project,
        custom_category: None, layer: Layer::Layer1,
        irreversible: false,
        priority: 2,
        score: 1.0,
    }];
    let d_res = mask_with_spans(dollar_text, &d_merged, &PlaceholderFormat::default());
    let drifted = "回答: [ prj_a ] を確認";
    let restored = unmask_text(drifted, &d_res.mappings, false);
    assert_eq!(restored.restored_text, "回答: 秘密値 $1 $& $$ を確認");
}

#[test]
fn test_layer2_helpers_bio_honorifics_and_utf16() {
    let repaired = repair_bio_sequence(&[
        "O".into(),
        "I-PER".into(),
        "I-PER".into(),
        "I-ORG".into(),
    ]);
    assert_eq!(repaired, vec!["O", "B-PER", "I-PER", "B-ORG"]);

    let text = "担当:  山田太郎様 ";
    let s = text.find("  山田太郎様 ").unwrap();
    let e = s + "  山田太郎様 ".len();
    let (ts, te) = trim_span_edges_and_honorifics(text, s, e, "PER");
    assert_eq!(&text[ts..te], "山田太郎");

    let emoji_text = "🚀株式会社テスト\r\n田中様";
    let map = build_byte_to_utf16_map(emoji_text);
    let bs = emoji_text.find("田中").unwrap();
    let be = bs + "田中".len();
    let u16_spans = spans_to_utf16(
        emoji_text,
        &[DetectedSpan {
            start: bs,
            end: be,
            category: Category::Person,
            custom_category: None, layer: Layer::Layer2,
            irreversible: false,
            priority: 0,
            score: 0.99,
        }],
    )
    .unwrap();
    assert_eq!(u16_spans[0].start, map[&bs]);
    assert_eq!(u16_spans[0].end, map[&be]);
    assert_eq!(u16_spans[0].text, "田中");
}

#[test]
fn test_live_model_sliding_window_512_boundary_and_fail_closed_sha() {
    use syki_filter_core::layer2_ort::{PiiEngine, PiiEngineConfig};

    let model_dir_buf = std::env::var_os("SYKI_MODEL_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("models/syki-filter"));
    let ort_dll_buf = std::env::var_os("SYKI_ORT_DLL")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("../../target/release/onnxruntime.dll"));
    let model_dir = model_dir_buf.as_path();
    let ort_dll = ort_dll_buf.as_path();
    if !model_dir.join("model_int8_full.onnx").is_file() || !ort_dll.is_file() {
        return;
    }

    // 1. Fail-Closed on SHA-256 mismatch
    let tmp_dir = std::env::temp_dir().join("syki_gate_sha_test");
    let _ = std::fs::create_dir_all(&tmp_dir);
    let bad_manifest = tmp_dir.join("manifest.json");
    std::fs::write(&bad_manifest, r#"{"sha256":"0000000000000000000000000000000000000000000000000000000000000000","tau":0.5}"#).unwrap();
    let mut bad_cfg = PiiEngineConfig::from_dir(model_dir, Some(ort_dll.to_path_buf()));
    bad_cfg.manifest_path = Some(bad_manifest.clone());
    assert!(matches!(PiiEngine::load(&bad_cfg), Err(FilterError::Sha256Mismatch { .. })));
    let _ = std::fs::remove_file(&bad_manifest);

    // 2. Live 512+ token sliding window boundary test
    let cfg = PiiEngineConfig::from_dir(model_dir, Some(ort_dll.to_path_buf()));
    let mut engine = PiiEngine::load(&cfg).expect("load live PiiEngine");

    let padding = "本日の会議では新しい業務フローとシステム構成について議論を行いました。".repeat(35);
    let long_text = format!(
        "{padding} なお、株式会社銀河ソフトの山田太郎様へ連絡し、東京都千代田区千代田1-1の拠点と連携します。 {padding}"
    );
    let spans = engine.extract_spans(&long_text).expect("extract_spans on >512 tokens");
    let merged = merge_spans(&long_text, spans).expect("merge_spans char boundary valid");
    assert!(merged.iter().any(|s| &long_text[s.start..s.end] == "山田太郎"));
    assert!(merged.iter().any(|s| long_text[s.start..s.end].contains("銀河ソフト")));

    // 3. Measure 500-char CPU latency (P50 / P95) over 20 runs after 3 warmup runs
    let sample_500 = "株式会社銀河ソフトの山田太郎様（東京都千代田区千代田1-1、連絡先 taro@example.co.jp / 090-1234-5678）より、新規案件プロジェクトXに関するお見積り依頼を受領しました。佐藤花子部長と確認のうえ、来週月曜日に御社へご訪問いたします。".repeat(4);
    let sample_500: String = sample_500.chars().take(500).collect();
    assert_eq!(sample_500.chars().count(), 500);

    for _ in 0..3 {
        let _ = engine.extract_spans(&sample_500).unwrap();
    }
    let mut times_ms = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = std::time::Instant::now();
        let _ = engine.extract_spans(&sample_500).unwrap();
        times_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    times_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = times_ms[times_ms.len() / 2];
    let p95_idx = ((times_ms.len() as f64) * 0.95).ceil() as usize - 1;
    let p95 = times_ms[p95_idx.min(times_ms.len() - 1)];
    println!("[BENCH_500_CHARS] runs=20 P50={p50:.2}ms P95={p95:.2}ms min={:.2}ms max={:.2}ms", times_ms[0], times_ms[times_ms.len() - 1]);
}

#[test]
fn test_layer0_extended_schemes_bearer_escaped_quotes_and_drift_collision() {
    let text = [
        "DB: postgres://admin:dbpass99@db.local/app?password=qpass",
        "Cache: redis://:redispw@cache.local:6379",
        "WS: wss://u:wspw@ws.local/s?access_key=wskey99",
        "Auth: token: Bearer abcd1234",
        r#"Escaped: api_key: "ab\"cd1234""#,
    ]
    .join("\n");

    let spans = detect_layer0_spans(&text);
    let merged = merge_spans(&text, spans).unwrap();
    let res = mask_with_spans(&text, &merged, &PlaceholderFormat::default());
    assert!(!res.masked_text.contains("dbpass99"));
    assert!(!res.masked_text.contains("qpass"));
    assert!(!res.masked_text.contains("redispw"));
    assert!(!res.masked_text.contains("wspw"));
    assert!(!res.masked_text.contains("wskey99"));
    assert!(!res.masked_text.contains("abcd1234"));
    assert!(!res.masked_text.contains(r#"ab\"cd1234"#));

    // Drift-tolerant collision skip: `[org_a]` in input must force `[[ORG_B]]`
    let drift_input = "既出 [org_a] と 株式会社テスト";
    let org_s = drift_input.find("株式会社テスト").unwrap();
    let org_spans = vec![DetectedSpan {
        start: org_s,
        end: org_s + "株式会社テスト".len(),
        category: Category::Org,
        custom_category: None, layer: Layer::Layer2,
        irreversible: false,
        priority: 0,
        score: 0.95,
    }];
    let drift_res = mask_with_spans(drift_input, &org_spans, &PlaceholderFormat::default());
    assert_eq!(drift_res.masked_text, "既出 [org_a] と [[ORG_B]]");
}

#[test]
fn test_n1_csv_header_not_masked_and_n2_exclude_terms_overlap() {
    use syki_filter_core::layer1_rules::{detect_layer1_spans, filter_excluded_spans};
    use syki_filter_core::{EnabledGroups, FilterPreset};

    // N1: "単価,品番" header must NOT match re_fin_labeled on the comma
    let csv = "単価,品番\n1000,ABC-123\n";
    let spans = detect_layer1_spans(csv, &[], EnabledGroups::from_preset(FilterPreset::Strict));
    let merged = merge_spans(csv, spans).unwrap();
    let masked = mask_with_spans(csv, &merged, &PlaceholderFormat::default());
    let first_line = masked.masked_text.lines().next().unwrap();
    assert_eq!(first_line, "単価,品番", "CSV header corrupted: {}", first_line);

    // N2: exclude_terms overlap handles narrower ("木" in "笠木", "5905" in "JIS A 5905")
    // and wider ("框。" vs "框") NER spans
    let doc = "建材は笠木と框。およびJIS A 5905を使用。佐藤太郎が担当。";
    let ki_s = doc.find("木と").unwrap();
    let kamachi_s = doc.find("框。").unwrap();
    let jis_s = doc.find("5905").unwrap();
    let per_s = doc.find("佐藤太郎").unwrap();
    let raw_spans = vec![
        DetectedSpan {
            start: ki_s,
            end: ki_s + "木".len(),
            category: Category::Entity,
            custom_category: None, layer: Layer::Layer2,
            irreversible: false,
            priority: 0,
            score: 0.9,
        },
        DetectedSpan {
            start: kamachi_s,
            end: kamachi_s + "框。".len(),
            category: Category::Entity,
            custom_category: None, layer: Layer::Layer2,
            irreversible: false,
            priority: 0,
            score: 0.9,
        },
        DetectedSpan {
            start: jis_s,
            end: jis_s + "5905".len(),
            category: Category::Id,
            custom_category: None, layer: Layer::Layer2,
            irreversible: false,
            priority: 0,
            score: 0.9,
        },
        DetectedSpan {
            start: per_s,
            end: per_s + "佐藤太郎".len(),
            category: Category::Person,
            custom_category: None, layer: Layer::Layer2,
            irreversible: false,
            priority: 0,
            score: 0.99,
        },
    ];
    let terms = vec![
        "笠木".to_string(),
        "框".to_string(),
        "JIS A 5905".to_string(),
    ];
    let kept = filter_excluded_spans(doc, raw_spans, &terms, &[]);
    assert_eq!(kept.len(), 1);
    assert_eq!(&doc[kept[0].start..kept[0].end], "佐藤太郎");
}

#[test]
fn test_v042_exclude_containment_prevents_entity_leak() {
    use syki_filter_core::layer1_rules::{compile_regex_list, filter_excluded_spans};

    let doc = "オーク建材株式会社、メープル 花子、巾木 健太、東京都江東区笠木町1-2-3、FL12-OAK-NA商事株式会社、笠木と廻り縁とJIS A 5905と框。とオーク。";
    let targets = [
        ("オーク建材株式会社", Category::Org, Layer::Layer2),
        ("メープル 花子", Category::Person, Layer::Layer2),
        ("巾木 健太", Category::Person, Layer::Layer2),
        ("東京都江東区笠木町1-2-3", Category::Address, Layer::Layer1),
        ("FL12-OAK-NA商事株式会社", Category::Org, Layer::Layer2),
    ];
    let mut raw_spans: Vec<DetectedSpan> = targets
        .iter()
        .map(|(s, cat, layer)| {
            let st = doc.find(s).unwrap();
            DetectedSpan {
                start: st,
                end: st + s.len(),
                category: *cat,
                custom_category: None,
                layer: *layer,
                irreversible: false,
                priority: 0,
                score: 0.95,
            }
        })
        .collect();

    // Sub-spans / edge-punctuated spans inside exclude terms/patterns must be dropped
    let ki_s = doc.find("木と廻").unwrap();
    let fuchi_s = doc.find("縁とJIS").unwrap();
    let jis_s = doc.find("5905").unwrap();
    let kamachi_s = doc.find("框。").unwrap();
    let oak_s = doc.rfind("オーク").unwrap();
    for (st, len, cat) in [
        (ki_s, "木".len(), Category::Entity),
        (fuchi_s, "縁".len(), Category::Entity),
        (jis_s, "5905".len(), Category::Id),
        (kamachi_s, "框。".len(), Category::Entity),
        (oak_s, "オーク".len(), Category::Entity),
    ] {
        raw_spans.push(DetectedSpan {
            start: st,
            end: st + len,
            category: cat,
            custom_category: None,
            layer: Layer::Layer2,
            irreversible: false,
            priority: 0,
            score: 0.9,
        });
    }

    let terms = vec![
        "オーク".to_string(),
        "メープル".to_string(),
        "巾木".to_string(),
        "笠木".to_string(),
        "廻り縁".to_string(),
        "JIS A 5905".to_string(),
        "框".to_string(),
    ];
    let excl_res = compile_regex_list(&[r"FL\d+-[A-Z]+-[A-Z]+".to_string()]).unwrap();
    let kept = filter_excluded_spans(doc, raw_spans, &terms, &excl_res);
    let kept_texts: Vec<&str> = kept.iter().map(|s| &doc[s.start..s.end]).collect();
    assert_eq!(
        kept_texts,
        vec![
            "オーク建材株式会社",
            "メープル 花子",
            "巾木 健太",
            "東京都江東区笠木町1-2-3",
            "FL12-OAK-NA商事株式会社",
        ]
    );
}

#[test]
fn test_v042_fullwidth_and_idn_email_and_custom_category() {
    use syki_filter_core::layer1_rules::{
        compile_custom_pattern, detect_custom_pattern_spans, detect_layer1_spans,
    };
    use syki_filter_core::{EnabledGroups, FilterPreset};

    let text = "連絡先はｔａｎａｋａ＠ｅｘａｍｐｌｅ．ｃｏ．ｊｐとuser@例え.jpおよびtest@example.comです。";
    let spans = detect_layer1_spans(text, &[], EnabledGroups::from_preset(FilterPreset::Strict));
    let emails: Vec<&str> = spans
        .iter()
        .filter(|s| s.category == Category::Email)
        .map(|s| &text[s.start..s.end])
        .collect();
    assert_eq!(
        emails,
        vec![
            "ｔａｎａｋａ＠ｅｘａｍｐｌｅ．ｃｏ．ｊｐ",
            "user@例え.jp",
            "test@example.com",
        ]
    );

    let spec = compile_custom_pattern(r"SPEC-\d{4}", "tech", vec![]).unwrap();
    let custom_doc = "図面SPEC-1234を参照";
    let custom_spans = detect_custom_pattern_spans(custom_doc, &[spec]);
    assert_eq!(custom_spans.len(), 1);
    assert_eq!(custom_spans[0].token_prefix(), "TECH");
    assert_eq!(custom_spans[0].event_category_name(), "tech");
    let masked = mask_with_spans(custom_doc, &custom_spans, &PlaceholderFormat::default());
    assert_eq!(masked.masked_text, "図面[[TECH_A]]を参照");
    assert_eq!(masked.mappings[0].custom_category.as_deref(), Some("tech"));
}
