//! Round 3 errata verification tests (`tests/vectors/errata_round3/manifest.json`).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crism_core::image_capture_with_compression;
use crism_core::ntfs::SidecarStore;
use crism_core::wim::header::{WimCompression, WIM_VERSION_V1_13};
use crism_core::wim::metadata::{SecurityBlock, NO_SECURITY_ID};
use crism_core::wim::WimReader;
use crism_types::vectors::sha256_file;
use crism_types::EntryMeta;
use serde_json::Value;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn round3_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/errata_round3")
}

fn temp_dir(tag: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("crism_round3_{tag}_{}_{n}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    let _ = fs::create_dir_all(&d);
    d
}

#[test]
fn round3_manifest_and_dism_sd_hl_ads_ref_wim(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let dir = round3_dir();
    let manifest_raw = fs::read_to_string(dir.join("manifest.json"))?;
    let manifest: Value = serde_json::from_str(&manifest_raw)?;
    let v = &manifest["vectors"][0];
    let fname = v["file"].as_str().ok_or("missing file")?;
    let expected_size = v["size"].as_u64().ok_or("missing size")?;
    let expected_sha = v["sha256"].as_str().ok_or("missing sha256")?;

    let wim_path = dir.join(fname);
    let (actual_size, actual_sha) = sha256_file(&wim_path)?;
    assert_eq!(actual_size, expected_size);
    assert_eq!(actual_sha, expected_sha);

    let reader = WimReader::open(&wim_path)?;
    assert_eq!(reader.header.version, WIM_VERSION_V1_13);
    assert_eq!(reader.header.compression, WimCompression::None);
    assert_eq!(reader.header.raw_flags, 0x80);

    // XML assertions.
    let img = &reader.xml.images[0];
    assert_eq!(img.dir_count, Some(2));
    assert_eq!(img.file_count, Some(3));
    assert_eq!(img.total_bytes, Some(14656));
    assert_eq!(img.hardlink_bytes, Some(5280));

    // Raw SECURITYBLOCK_DISK assertions.
    let meta_entry = reader
        .lookup
        .metadata_entries()
        .next()
        .ok_or("missing metadata")?;
    let raw_meta = reader.read_lookup_entry(meta_entry)?;
    let read_u32 = |o: usize| {
        u32::from_le_bytes([
            raw_meta[o],
            raw_meta[o + 1],
            raw_meta[o + 2],
            raw_meta[o + 3],
        ])
    };
    let read_u64 = |o: usize| {
        u64::from_le_bytes([
            raw_meta[o],
            raw_meta[o + 1],
            raw_meta[o + 2],
            raw_meta[o + 3],
            raw_meta[o + 4],
            raw_meta[o + 5],
            raw_meta[o + 6],
            raw_meta[o + 7],
        ])
    };
    let read_u16 = |o: usize| u16::from_le_bytes([raw_meta[o], raw_meta[o + 1]]);

    assert_eq!(read_u32(0x00), 328, "dwTotalLength");
    assert_eq!(read_u32(0x04), 2, "dwNumEntries");
    assert_eq!(read_u64(0x08), 152, "liSizes[0]");
    assert_eq!(read_u64(0x10), 152, "liSizes[1]");
    assert_eq!(read_u64(0x08) >> 32, 0);
    assert_eq!(read_u64(0x10) >> 32, 0);

    let (sec_block, dir_start) = SecurityBlock::parse(&raw_meta)?;
    assert_eq!(sec_block.descriptors.len(), 2);
    assert_eq!(dir_start, 328);

    // Check DIRENTRY dwSecurityId invariants and expected assignments.
    let parsed = reader.read_image_metadata(1)?;
    assert_eq!(parsed.root.security_id, 0);
    for (p, entry) in parsed.root.walk() {
        assert!(
            entry.security_id < 2 || entry.security_id == NO_SECURITY_ID,
            "invalid dwSecurityId {} for '{p}'",
            entry.security_id
        );
        match p.as_str() {
            "empty" | "sub" => assert_eq!(entry.security_id, 0, "{p}"),
            "sub/alpha.txt" | "sub/alpha_link.txt" | "sub/beta.bin" => {
                assert_eq!(entry.security_id, 1, "{p}")
            }
            _ => {}
        }
    }

    // Verify beta.bin wStreams == 3: 40/"", 48/"meta", 56/"abcde".
    let sub_off = read_u64(dir_start + 0x10) as usize;
    let mut cur = sub_off;
    let mut real_sub = 0usize;
    while cur != 0 {
        let len = read_u64(cur) as usize;
        if len == 0 {
            break;
        }
        let nlen = read_u16(cur + 0x64) as usize;
        let name = String::from_utf16_lossy(
            &raw_meta[cur + 0x66..cur + 0x66 + nlen]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        );
        if name == "sub" {
            real_sub = read_u64(cur + 0x10) as usize;
            break;
        }
        cur += len;
    }
    assert_ne!(real_sub, 0);

    let mut scur = real_sub;
    let mut saw_beta = false;
    while scur != 0 {
        let len = read_u64(scur) as usize;
        if len == 0 {
            break;
        }
        let nlen = read_u16(scur + 0x64) as usize;
        let name = String::from_utf16_lossy(
            &raw_meta[scur + 0x66..scur + 0x66 + nlen]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        );
        let ws = read_u16(scur + 0x60) as usize;
        let mut s_off = scur + len;
        if name == "beta.bin" {
            assert_eq!(ws, 3);
            let lens: Vec<u64> = (0..3)
                .map(|_| {
                    let sl = read_u64(s_off);
                    s_off += sl as usize;
                    sl
                })
                .collect();
            assert_eq!(lens, vec![40, 48, 56]);
            saw_beta = true;
            break;
        }
        for _ in 0..ws {
            s_off += read_u64(s_off) as usize;
        }
        scur = s_off;
    }
    assert!(saw_beta);
    Ok(())
}

#[test]
fn sidecar_capture_preserves_sd_blobs_and_clamps_missing_sd_index(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    // (a) With sd_index.json + 2 raw self-relative SD blobs.
    let dir_a = temp_dir("with_sd");
    let cap_a = dir_a.join("cap");
    fs::create_dir_all(cap_a.join("sub"))?;
    fs::write(cap_a.join("sub/file.txt"), b"hello sd")?;

    let sd0 = vec![0x01u8, 0x00, 0x04, 0xA0, 0x10, 0x20, 0x30, 0x40];
    let sd1 = vec![0x01u8, 0x00, 0x04, 0xA0, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];
    let mut sc = SidecarStore::new(&cap_a);
    let id0 = sc.register_sd(sd0.clone());
    let id1 = sc.register_sd(sd1.clone());
    assert_eq!((id0, id1), (0, 1));
    sc.upsert_entry(
        EntryMeta {
            rel_path: String::new(),
            file_attributes: 0x10,
            security_id: Some(0),
            ..EntryMeta::default()
        },
        [0u8; 20],
        None,
    );
    sc.upsert_entry(
        EntryMeta {
            rel_path: "sub".to_string(),
            file_attributes: 0x10,
            security_id: Some(0),
            ..EntryMeta::default()
        },
        [0u8; 20],
        None,
    );
    sc.upsert_entry(
        EntryMeta {
            rel_path: "sub/file.txt".to_string(),
            file_attributes: 0x20,
            security_id: Some(1),
            ..EntryMeta::default()
        },
        [0u8; 20],
        None,
    );
    sc.save()?;

    let out_a = dir_a.join("out_a.wim");
    image_capture_with_compression(&cap_a, &out_a, "sd-a", None, false, "none")?;
    let reader_a = WimReader::open(&out_a)?;
    let meta_a = reader_a.read_image_metadata(1)?;
    assert_eq!(meta_a.security_block.descriptors, vec![sd0, sd1]);
    assert_eq!(meta_a.root.security_id, 0);
    for (p, e) in meta_a.root.walk() {
        assert!(e.security_id < 2 || e.security_id == NO_SECURITY_ID, "{p}");
        if p == "sub" {
            assert_eq!(e.security_id, 0);
        } else if p == "sub/file.txt" {
            assert_eq!(e.security_id, 1);
        }
    }

    // (b) Without sd_index.json, entries.jsonl referencing security_id 0 and 1
    //     must safely emit dwNumEntries == 0 and dwSecurityId == 0xFFFFFFFF.
    let dir_b = temp_dir("no_sd_index");
    let cap_b = dir_b.join("cap");
    fs::create_dir_all(cap_b.join("sub"))?;
    fs::write(cap_b.join("sub/file.txt"), b"hello no sd")?;
    let mut sc_b = SidecarStore::new(&cap_b);
    sc_b.upsert_entry(
        EntryMeta {
            rel_path: String::new(),
            file_attributes: 0x10,
            security_id: Some(0),
            ..EntryMeta::default()
        },
        [0u8; 20],
        None,
    );
    sc_b.upsert_entry(
        EntryMeta {
            rel_path: "sub".to_string(),
            file_attributes: 0x10,
            security_id: Some(1),
            ..EntryMeta::default()
        },
        [0u8; 20],
        None,
    );
    sc_b.upsert_entry(
        EntryMeta {
            rel_path: "sub/file.txt".to_string(),
            file_attributes: 0x20,
            security_id: Some(0),
            ..EntryMeta::default()
        },
        [0u8; 20],
        None,
    );
    sc_b.save()?;
    // Remove sd_index.json so sidecar loads with 0 security descriptors.
    fs::remove_file(cap_b.join(".crism-meta/sd_index.json"))?;

    let out_b = dir_b.join("out_b.wim");
    image_capture_with_compression(&cap_b, &out_b, "sd-b", None, false, "none")?;
    let reader_b = WimReader::open(&out_b)?;
    let meta_b = reader_b.read_image_metadata(1)?;
    assert_eq!(meta_b.security_block.descriptors.len(), 0);
    assert_eq!(meta_b.root.security_id, NO_SECURITY_ID);
    for (p, e) in meta_b.root.walk() {
        assert_eq!(
            e.security_id, NO_SECURITY_ID,
            "{p} must clamp to 0xFFFFFFFF"
        );
    }

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    Ok(())
}
