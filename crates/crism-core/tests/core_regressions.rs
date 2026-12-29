//! Regression tests for `crism-core` capture/GUID guarantees.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crism_core::ntfs::SidecarStore;
use crism_core::wim::WimReader;
use crism_core::{image_capture, types::EntryMeta};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("crism_core_reg_{tag}_{}_{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap_or(());
    d
}

#[test]
fn sidecar_capture_missing_file_returns_error() {
    let dir = temp_dir("missing_sidecar");
    let cap = dir.join("cap");
    fs::create_dir_all(&cap).unwrap();

    let mut store = SidecarStore::new(&cap);
    let meta = EntryMeta {
        rel_path: "ghost.bin".to_string(),
        file_attributes: 0x20,
        ..EntryMeta::default()
    };
    store.upsert_entry(meta, [0u8; 20], Some("ghost.bin".to_string()));
    store.save().unwrap();

    let out_wim = dir.join("out.wim");
    let res = image_capture(&cap, &out_wim, "ghost-img", None, false);
    assert!(
        res.is_err(),
        "missing sidecar host file must fail, not archive 0 bytes"
    );
    assert!(!out_wim.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn two_image_captures_produce_distinct_guids() {
    let dir = temp_dir("distinct_guids");
    let cap = dir.join("cap");
    fs::create_dir_all(&cap).unwrap();
    fs::write(cap.join("hello.txt"), b"hello crism").unwrap();

    let wim1 = dir.join("one.wim");
    let wim2 = dir.join("two.wim");
    image_capture(&cap, &wim1, "img", None, false).unwrap();
    image_capture(&cap, &wim2, "img", None, false).unwrap();

    let r1 = WimReader::open(&wim1).unwrap();
    let r2 = WimReader::open(&wim2).unwrap();
    assert_ne!(
        r1.header.guid, r2.header.guid,
        "consecutive image captures must emit unique gWIMGuid values"
    );

    let _ = fs::remove_dir_all(&dir);
}
