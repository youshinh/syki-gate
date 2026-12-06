use std::time::Duration;
use syki_filter_core::placeholder::PlaceholderFormat;
use syki_filter_core::{Category, DetectedSpan, EnabledGroups, Layer};
use syki_gate_core::cache::SpanCache;
use syki_gate_core::vault::{SessionMode, VaultStore};

#[test]
fn test_vault_bijective_per_session_and_lru_ttl() {
    let mut store = VaultStore::new(2, Duration::from_secs(60), PlaceholderFormat::default());

    let t1 = "株式会社アルファへ連絡";
    let s1 = DetectedSpan {
        start: 0,
        end: "株式会社アルファ".len(),
        category: Category::Org,
        layer: Layer::Layer2,
        irreversible: false,
        priority: 0,
        score: 0.95,
    };

    let res1 = store.get_or_create_mut("sess-1").apply_spans(t1, &[s1.clone()]);
    assert_eq!(res1.masked_text, "[[ORG_A]]へ連絡");

    // Second request in same session reuses [[ORG_A]]
    let t2 = "株式会社アルファと株式会社ベータ";
    let s2a = DetectedSpan {
        start: 0,
        end: "株式会社アルファ".len(),
        category: Category::Org,
        layer: Layer::Layer2,
        irreversible: false,
        priority: 0,
        score: 0.95,
    };
    let b_start = t2.find("株式会社ベータ").unwrap();
    let s2b = DetectedSpan {
        start: b_start,
        end: b_start + "株式会社ベータ".len(),
        category: Category::Org,
        layer: Layer::Layer2,
        irreversible: false,
        priority: 0,
        score: 0.95,
    };
    let res2 = store.get_or_create_mut("sess-1").apply_spans(t2, &[s2a, s2b]);
    assert_eq!(res2.masked_text, "[[ORG_A]]と[[ORG_B]]");

    // Different session gets independent numbering [[ORG_A]] for ベータ
    let t3 = "株式会社ベータのみ";
    let s3 = DetectedSpan {
        start: 0,
        end: "株式会社ベータ".len(),
        category: Category::Org,
        layer: Layer::Layer2,
        irreversible: false,
        priority: 0,
        score: 0.95,
    };
    let res3 = store.get_or_create_mut("sess-2").apply_spans(t3, &[s3]);
    assert_eq!(res3.masked_text, "[[ORG_A]]のみ");

    // Unmask in sess-1 restores both
    let unmasked = store
        .get_or_create_mut("sess-1")
        .unmask("回答: [[ORG_B]] と [[ORG_A]]", false);
    assert_eq!(unmasked.restored_text, "回答: 株式会社ベータ と 株式会社アルファ");

    // LRU eviction when max_sessions=2 and sess-3 is added
    let _ = store.get_or_create_mut("sess-3");
    assert_eq!(store.active_sessions(), 2);
}

#[test]
fn test_span_cache_keyed_blake3_salted() {
    let mut cache1 = SpanCache::new(2);
    let cache2 = SpanCache::new(2);
    let dict_hash = [0u8; 32];

    let k1 = cache1.compute_key("hello", EnabledGroups::default(), &dict_hash);
    let k2 = cache2.compute_key("hello", EnabledGroups::default(), &dict_hash);
    // Random per-instance salt ensures different keys across instances
    assert_ne!(k1, k2);

    let span = DetectedSpan {
        start: 0,
        end: 5,
        category: Category::Entity,
        layer: Layer::Layer2,
        irreversible: false,
        priority: 0,
        score: 0.9,
    };
    cache1.insert(k1, vec![span.clone()]);
    assert_eq!(cache1.get(&k1).unwrap(), vec![span]);

    // LRU eviction at capacity 2
    let ka = cache1.compute_key("a", EnabledGroups::default(), &dict_hash);
    let kb = cache1.compute_key("b", EnabledGroups::default(), &dict_hash);
    cache1.insert(ka, vec![]);
    cache1.insert(kb, vec![]);
    assert_eq!(cache1.len(), 2);
    assert!(cache1.get(&k1).is_none());
}

#[test]
fn test_vault_lock_ledger_survives_lru_eviction() {
    let mut store = VaultStore::new(1, Duration::from_secs(60), PlaceholderFormat::default());
    store.lock_session_local_only("sess-locked").unwrap();
    let _ = store.get_or_create_mut("sess-locked");
    // Force LRU eviction by creating another session when max_sessions=1
    let _ = store.get_or_create_mut("sess-other");
    assert_eq!(store.active_sessions(), 1);

    // Lock ledger must still report locked and re-apply lock on recreation
    assert!(store.is_session_local_only_locked("sess-locked"));
    let recreated = store.get_or_create_mut("sess-locked");
    assert!(recreated.is_local_only_locked());
}

#[test]
fn test_session_mode_override() {
    assert_eq!(SessionMode::from_str_opt("minimal"), Some(SessionMode::Minimal));
    assert_eq!(SessionMode::from_str_opt("standard"), Some(SessionMode::Standard));
    assert_eq!(SessionMode::from_str_opt("strict"), Some(SessionMode::Strict));
    assert_eq!(SessionMode::from_str_opt("bypass_pii"), Some(SessionMode::BypassPii));
    assert_eq!(SessionMode::from_str_opt("off"), Some(SessionMode::BypassPii));
    assert_eq!(SessionMode::from_str_opt("invalid"), None);

    let mut store = VaultStore::new(4, Duration::from_secs(60), PlaceholderFormat::default());
    assert_eq!(store.session_mode("s1"), None);

    store.get_or_create_mut("s1").set_mode(Some(SessionMode::BypassPii));
    assert_eq!(store.session_mode("s1"), Some(SessionMode::BypassPii));

    store.get_or_create_mut("s1").set_mode(None);
    assert_eq!(store.session_mode("s1"), None);
}
