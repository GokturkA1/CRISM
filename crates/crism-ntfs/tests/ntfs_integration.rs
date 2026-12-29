//! Comprehensive M3 integration tests for `crism-ntfs`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::PathBuf;

use crism_ntfs::apply::{ApplyOptions, ApplyPipeline, SidecarFsBackend};
use crism_ntfs::capture::{CaptureOptions, CapturePipeline};
use crism_ntfs::escape::{escape_segment, unescape_segment, validate_relative_path, NameEscaper};
use crism_ntfs::reparse::{
    build_mount_point_reparse, build_symlink_reparse, fixup_reparse, WimReparseStub,
    IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK, IO_REPARSE_TAG_WIM,
    MAX_REPARSE_BUFFER_SIZE, SYMLINK_FLAG_RELATIVE, WIM_REPARSE_STUB_SIZE,
};
use crism_ntfs::sidecar::{SidecarStore, SIDECAR_SCHEMA_VERSION};
use crism_ntfs::virtual_tree::{
    sha1_bytes, VirtualTree, FILE_ATTR_ARCHIVE, FILE_ATTR_DIRECTORY, FILE_ATTR_REPARSE_POINT,
};
use crism_ntfs::wof::{
    decode_wof_compressed_data, encode_wof_compressed_data, WimOverlayEntry, WimOverlayStore,
    WimOverlayTable, WofAlgorithm, ERROR_COMPRESSION_NOT_BENEFICIAL, WIM_OVERLAY_MAX_ENTRIES,
    WIM_OVERLAY_MAX_SIZE, WIM_OVERLAY_MIN_SIZE, WOF_PROVIDER_FILE,
};
use crism_types::vectors::verify_manifest_dir;
use crism_types::{
    AltStream, CrismError, EntryMeta, ExtendedAttr, FileTime, FsBackend, ReparseData, Result,
    WofHint,
};
use crism_wim::{LinkOrReparse, WimReader, NO_SECURITY_ID};

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("vectors")
        .join("base")
}

fn temp_test_dir(tag: &str) -> Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("crism_ntfs_test_{}_{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[derive(Default)]
struct RecordingFsBackend {
    events: Vec<(u8, String)>,
    sd_order: Vec<String>,
    hardlinks: Vec<(String, String)>,
    fail_wof_not_beneficial: bool,
}

impl FsBackend for RecordingFsBackend {
    fn create_dir(&mut self, rel_path: &str, _meta: &EntryMeta) -> Result<()> {
        self.events.push((1, format!("dir:{rel_path}")));
        Ok(())
    }

    fn write_file(&mut self, rel_path: &str, data: &mut dyn Read, _meta: &EntryMeta) -> Result<()> {
        let mut sink = Vec::new();
        data.read_to_end(&mut sink)?;
        self.events.push((2, format!("file:{rel_path}")));
        Ok(())
    }

    fn create_hardlink(&mut self, rel_path: &str, target_rel_path: &str) -> Result<()> {
        self.events
            .push((2, format!("hardlink:{rel_path}->{target_rel_path}")));
        self.hardlinks
            .push((rel_path.to_string(), target_rel_path.to_string()));
        Ok(())
    }

    fn write_alt_stream(
        &mut self,
        rel_path: &str,
        stream_name: &str,
        data: &mut dyn Read,
    ) -> Result<()> {
        let mut sink = Vec::new();
        data.read_to_end(&mut sink)?;
        self.events
            .push((3, format!("ads:{rel_path}:{stream_name}")));
        Ok(())
    }

    fn set_wof_backing(&mut self, rel_path: &str, _hint: &WofHint) -> Result<()> {
        self.events.push((4, format!("wof:{rel_path}")));
        if self.fail_wof_not_beneficial {
            return Err(CrismError::unsupported("not beneficial")
                .with_hresult(ERROR_COMPRESSION_NOT_BENEFICIAL));
        }
        Ok(())
    }

    fn set_reparse(&mut self, rel_path: &str, _reparse: &ReparseData) -> Result<()> {
        self.events.push((5, format!("reparse:{rel_path}")));
        Ok(())
    }

    fn set_object_id(&mut self, rel_path: &str, _id: &[u8; 64]) -> Result<()> {
        self.events.push((6, format!("objid:{rel_path}")));
        Ok(())
    }

    fn set_eas(&mut self, rel_path: &str, _eas: &[ExtendedAttr]) -> Result<()> {
        self.events.push((6, format!("ea:{rel_path}")));
        Ok(())
    }

    fn set_short_name(&mut self, rel_path: &str, short_name: &str) -> Result<()> {
        self.events
            .push((7, format!("short:{rel_path}={short_name}")));
        Ok(())
    }

    fn apply_security(&mut self, rel_path: &str, _sd: &[u8]) -> Result<()> {
        self.events.push((9, format!("sd:{rel_path}")));
        self.sd_order.push(rel_path.to_string());
        Ok(())
    }
}

#[test]
fn sample_wim_to_sidecar_roundtrip() -> Result<()> {
    let vdir = vectors_dir();
    let report = verify_manifest_dir(&vdir)?;
    let sample_entry = report
        .vectors
        .iter()
        .find(|v| v.name == "sample_wim")
        .unwrap();
    let mut reader = WimReader::open(&vdir.join(sample_entry.file.as_deref().unwrap()))?;
    let meta = reader.read_image_metadata(1)?;

    // Convert `sample.wim` metadata into a `VirtualTree` with a deliberately non-canonical SD.
    let mut tree = VirtualTree::new();
    let non_canonical_sd = vec![0x01, 0x00, 0x04, 0x80, 0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99];
    let sd_id = tree.register_sd(non_canonical_sd.clone());

    for (rel_path, entry) in meta.root.walk() {
        let content = if entry.is_dir() {
            None
        } else {
            Some(reader.read_resource_by_hash(&entry.primary_hash())?)
        };
        let mut streams = Vec::new();
        for s in &entry.streams {
            if !s.name.is_empty() {
                let sbytes = reader.read_resource_by_hash(&s.hash)?;
                streams.push(AltStream {
                    name: s.name.clone(),
                    sha1: s.hash,
                    size: sbytes.len() as u64,
                });
            }
        }
        let em = EntryMeta {
            rel_path: rel_path.clone(),
            file_attributes: entry.attributes,
            creation_time: entry.creation_time,
            last_access_time: entry.last_access_time,
            last_write_time: entry.last_write_time,
            short_name: if entry.short_name.is_empty() {
                None
            } else {
                Some(entry.short_name.clone())
            },
            security_id: if entry.security_id == NO_SECURITY_ID {
                Some(sd_id)
            } else {
                Some(entry.security_id)
            },
            hardlink_group: match entry.link_or_reparse {
                LinkOrReparse::HardLink(id) if id != 0 => Some(id),
                _ => None,
            },
            streams,
            ..EntryMeta::default()
        };
        tree.insert(em, content)?;
        for s in &entry.streams {
            if !s.name.is_empty() {
                let sbytes = reader.read_resource_by_hash(&s.hash)?;
                if let Some(node) = tree.get_mut(&rel_path) {
                    node.stream_contents.insert(s.name.clone(), sbytes);
                }
            }
        }
    }

    let out_dir = temp_test_dir("sample_sidecar")?;
    let mut backend = SidecarFsBackend::new(&out_dir)?;
    ApplyPipeline::apply(&tree, &mut backend, &ApplyOptions::default(), None)?;
    let _saved = backend.finish()?;

    // Reload sidecar and verify full fidelity.
    let loaded = SidecarStore::load(&out_dir)?;
    let alpha = loaded.get_entry("dir_a/alpha.txt").unwrap();
    let beta = loaded.get_entry("dir_a/beta_link.txt").unwrap();
    let gamma = loaded.get_entry("dir_a/gamma.bin").unwrap();
    let empty = loaded.get_entry("empty_dir").unwrap();

    assert_eq!(alpha.schema_version, SIDECAR_SCHEMA_VERSION);
    assert_eq!(alpha.meta.hardlink_group, Some(1001));
    assert_eq!(beta.meta.hardlink_group, Some(1001));
    assert_eq!(alpha.primary_sha1, beta.primary_sha1);
    assert_eq!(
        empty.meta.file_attributes & FILE_ATTR_DIRECTORY,
        FILE_ATTR_DIRECTORY
    );

    // Byte-for-byte untouched SD preserved.
    let sd_loaded = loaded.get_sd(alpha.meta.security_id.unwrap()).unwrap();
    assert_eq!(sd_loaded, non_canonical_sd.as_slice());

    // ADS `gamma.bin:meta` (27 bytes) preserved.
    let ads = gamma
        .meta
        .streams
        .iter()
        .find(|s| s.name == "meta")
        .unwrap();
    assert_eq!(ads.size, 27);
    assert_eq!(loaded.get_stream_blob(&ads.sha1).unwrap().len(), 27);

    // Host files physically exist with exact length.
    assert_eq!(fs::read(out_dir.join("dir_a/alpha.txt"))?.len(), 32_768);
    assert_eq!(fs::read(out_dir.join("dir_a/gamma.bin"))?.len(), 1024);

    // Test modification rule (03 §3.2): content/mtime updated while SD/ADS preserved.
    let orig_gamma_sd = gamma.meta.security_id;
    let mut editable = loaded;
    let new_wt = FileTime::from_parts(0x01DC_9999, 0x0000_0001);
    editable.record_file_modification("dir_a/gamma.bin", b"updated", new_wt)?;
    let gamma_after = editable.get_entry("dir_a/gamma.bin").unwrap();
    assert_eq!(gamma_after.primary_sha1, sha1_bytes(b"updated"));
    assert_eq!(gamma_after.meta.last_write_time, new_wt);
    assert_eq!(gamma_after.meta.security_id, orig_gamma_sd);
    assert_eq!(gamma_after.meta.streams.len(), 1);

    // Deleting one hardlink clears singleton hardlink_group on survivor.
    editable.delete_entry("dir_a/beta_link.txt")?;
    assert_eq!(
        editable
            .get_entry("dir_a/alpha.txt")
            .unwrap()
            .meta
            .hardlink_group,
        None
    );

    let _ = fs::remove_dir_all(&out_dir);
    Ok(())
}

#[test]
fn escape_case_collisions_and_traversal_rejection() -> Result<()> {
    let seg = "a:b*c?d<e>f|g%h";
    let esc = escape_segment(seg);
    assert!(!esc.contains(':'));
    assert!(!esc.contains('*'));
    assert!(!esc.contains('?'));
    assert_eq!(unescape_segment(&esc)?, seg);

    let mut escaper = NameEscaper::new();
    let p1 = escaper.escape_path("dir/Foo.txt")?;
    let p2 = escaper.escape_path("dir/foo.txt")?;
    assert_ne!(p1.to_ascii_lowercase(), p2.to_ascii_lowercase());
    assert_eq!(escaper.unescape_path(&p1), Some("dir/Foo.txt"));
    assert_eq!(escaper.unescape_path(&p2), Some("dir/foo.txt"));

    // Path traversal, absolute paths, drive letters, and NUL rejected.
    assert!(validate_relative_path("../secret").is_err());
    assert!(validate_relative_path("a/../../b").is_err());
    assert!(validate_relative_path("/etc/passwd").is_err());
    assert!(validate_relative_path("C:\\Windows\\System32").is_err());
    assert!(validate_relative_path("foo\0bar").is_err());
    Ok(())
}

#[test]
fn reparse_fixup_and_wim_stub_roundtrip() -> Result<()> {
    // 44-byte IO_REPARSE_TAG_WIM round-trip.
    let stub = WimReparseStub {
        mount_guid: "12345678-1234-5678-9ABC-DEF012345678".parse()?,
        file_hash: [0xAB; 20],
    };
    let raw_stub = stub.to_bytes();
    assert_eq!(raw_stub.len(), WIM_REPARSE_STUB_SIZE);
    assert_eq!(WimReparseStub::parse(&raw_stub)?, stub);

    // MOUNT_POINT RP_FIX rewrite.
    let mp = build_mount_point_reparse("\\??\\C:\\Windows\\Target", "C:\\Windows\\Target");
    let mp_fixed = fixup_reparse(&mp, "D:\\Staging\\", true, false, 0)?;
    assert_eq!(mp_fixed.tag, IO_REPARSE_TAG_MOUNT_POINT);
    let sub_len = u16::from_le_bytes([mp_fixed.payload[2], mp_fixed.payload[3]]) as usize;
    let print_off = u16::from_le_bytes([mp_fixed.payload[4], mp_fixed.payload[5]]) as usize;
    let print_len = u16::from_le_bytes([mp_fixed.payload[6], mp_fixed.payload[7]]) as usize;
    assert_eq!(print_off, sub_len + 2);
    let sub_str = String::from_utf16_lossy(
        &mp_fixed.payload[8..8 + sub_len]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect::<Vec<_>>(),
    );
    let print_str = String::from_utf16_lossy(
        &mp_fixed.payload[8 + print_off..8 + print_off + print_len]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect::<Vec<_>>(),
    );
    assert_eq!(sub_str, "\\??\\D:\\Staging\\Windows\\Target");
    assert_eq!(print_str, "D:\\Staging\\Windows\\Target");

    // Absolute SYMLINK is rewritten.
    let abs_sym = build_symlink_reparse("\\??\\C:\\Foo", "C:\\Foo", 0);
    let abs_fixed = fixup_reparse(&abs_sym, "E:\\Mount", true, false, 0)?;
    assert_eq!(abs_fixed.tag, IO_REPARSE_TAG_SYMLINK);
    assert_ne!(abs_fixed.payload, abs_sym.payload);

    // Relative SYMLINK is untouched.
    let rel_sym = build_symlink_reparse("..\\Target", "..\\Target", SYMLINK_FLAG_RELATIVE);
    let rel_fixed = fixup_reparse(&rel_sym, "E:\\Mount", true, false, 0)?;
    assert_eq!(rel_fixed.payload, rel_sym.payload);

    // > 16 KiB buffer rejected.
    let oversized = ReparseData {
        tag: IO_REPARSE_TAG_SYMLINK,
        reserved: 0,
        payload: vec![0u8; MAX_REPARSE_BUFFER_SIZE + 1],
    };
    assert!(fixup_reparse(&oversized, "C:\\", true, false, 0).is_err());

    // Dereference helper clears FILE_ATTRIBUTE_REPARSE_POINT.
    let mut meta = EntryMeta {
        rel_path: "hydrated.bin".to_string(),
        file_attributes: FILE_ATTR_ARCHIVE | FILE_ATTR_REPARSE_POINT,
        reparse: Some(ReparseData {
            tag: IO_REPARSE_TAG_WIM,
            reserved: 0,
            payload: raw_stub.to_vec(),
        }),
        ..EntryMeta::default()
    };
    let hydrated =
        CapturePipeline::dereference_wim_stub(&mut meta, |s| Ok(s.file_hash.to_vec()))?.unwrap();
    assert_eq!(hydrated, vec![0xAB; 20]);
    assert!(meta.reparse.is_none());
    assert_eq!(meta.file_attributes & FILE_ATTR_REPARSE_POINT, 0);

    Ok(())
}

#[test]
fn apply_pipeline_enforces_9_step_order_and_post_order_sd() -> Result<()> {
    let mut tree = VirtualTree::new();
    let sd0 = tree.register_sd(vec![1, 2, 3, 4]);
    tree.get_mut("").unwrap().meta.security_id = Some(sd0);

    tree.insert(
        EntryMeta {
            rel_path: "a".to_string(),
            file_attributes: FILE_ATTR_DIRECTORY,
            security_id: Some(sd0),
            ..EntryMeta::default()
        },
        None,
    )?;
    tree.insert(
        EntryMeta {
            rel_path: "a/b".to_string(),
            file_attributes: FILE_ATTR_DIRECTORY,
            security_id: Some(sd0),
            ..EntryMeta::default()
        },
        None,
    )?;
    let mut file_meta = EntryMeta {
        rel_path: "a/b/file.txt".to_string(),
        file_attributes: FILE_ATTR_ARCHIVE,
        security_id: Some(sd0),
        hardlink_group: Some(7),
        short_name: Some("FILE.TXT".to_string()),
        object_id: Some([0x55; 64]),
        eas: vec![ExtendedAttr {
            name: "ea1".to_string(),
            flags: 0,
            value: b"v1".to_vec(),
        }],
        streams: vec![AltStream {
            name: "ads".to_string(),
            sha1: sha1_bytes(b"ads-data"),
            size: 8,
        }],
        wof_hint: Some(WofHint {
            provider: WOF_PROVIDER_FILE,
            algorithm: 0,
        }),
        reparse: Some(build_symlink_reparse("\\??\\C:\\T", "C:\\T", 0)),
        ..EntryMeta::default()
    };
    file_meta.file_attributes |= FILE_ATTR_REPARSE_POINT;
    tree.insert(file_meta, Some(b"hello".to_vec()))?;
    tree.get_mut("a/b/file.txt")
        .unwrap()
        .stream_contents
        .insert("ads".to_string(), b"ads-data".to_vec());

    // Second file with same hardlink_group AND reparse flag -> must NOT hardlink.
    tree.insert(
        EntryMeta {
            rel_path: "a/b/sym2.txt".to_string(),
            file_attributes: FILE_ATTR_ARCHIVE | FILE_ATTR_REPARSE_POINT,
            hardlink_group: Some(7),
            reparse: Some(build_symlink_reparse("\\??\\C:\\T2", "C:\\T2", 0)),
            ..EntryMeta::default()
        },
        Some(b"world".to_vec()),
    )?;

    let mut recorder = RecordingFsBackend {
        fail_wof_not_beneficial: true,
        ..RecordingFsBackend::default()
    };
    let mut step8_called = false;
    let mut hook = |_p: &str, _m: &EntryMeta| -> Result<()> {
        step8_called = true;
        Ok(())
    };

    ApplyPipeline::apply(
        &tree,
        &mut recorder,
        &ApplyOptions {
            apply_root: "D:\\Target".to_string(),
            rp_fix: true,
            no_rp_fix: false,
            entry_flags: 0,
        },
        Some(&mut hook),
    )?;

    assert!(step8_called);
    // Steps must be monotonically non-decreasing (`1..=9`).
    for pair in recorder.events.windows(2) {
        assert!(
            pair[0].0 <= pair[1].0,
            "step order violated: {:?} before {:?}",
            pair[0],
            pair[1]
        );
    }
    // Reparse conflict suppressed hardlink creation.
    assert!(recorder.hardlinks.is_empty());
    // Post-order security descriptor application: deepest leaf before parent directories.
    let idx_leaf = recorder
        .sd_order
        .iter()
        .position(|p| p == "a/b/file.txt")
        .unwrap();
    let idx_ab = recorder.sd_order.iter().position(|p| p == "a/b").unwrap();
    let idx_a = recorder.sd_order.iter().position(|p| p == "a").unwrap();
    let idx_root = recorder.sd_order.iter().position(|p| p.is_empty()).unwrap();
    assert!(idx_leaf < idx_ab && idx_ab < idx_a && idx_a < idx_root);

    Ok(())
}

#[test]
fn wof_compressed_data_and_wim_overlay_roundtrip_and_bounds() -> Result<()> {
    let data = b"crism-compactos-wof-test-block-".repeat(2000); // ~62 KiB

    for alg in [
        WofAlgorithm::Xpress4k,
        WofAlgorithm::Xpress8k,
        WofAlgorithm::Xpress16k,
        WofAlgorithm::Lzx,
    ] {
        let encoded = encode_wof_compressed_data(&data, alg)?.unwrap();
        let decoded = decode_wof_compressed_data(&encoded, data.len() as u64, alg)?;
        assert_eq!(decoded, data, "WOF round-trip failed for {alg:?}");
    }

    // Non-monotonic chunk offset rejected.
    let mut bad_wof = vec![0u8; 4096];
    bad_wof[0..4].copy_from_slice(&100u32.to_le_bytes());
    bad_wof[4..8].copy_from_slice(&50u32.to_le_bytes()); // goes backwards!
    assert!(decode_wof_compressed_data(&bad_wof, 12_288, WofAlgorithm::Xpress4k).is_err());

    // WimOverlay.dat atomic `.new` -> `.dat` -> `.backup` round-trip.
    let table = WimOverlayTable {
        entries: vec![WimOverlayEntry {
            data_source_id: 42,
            data: vec![0xAA; 16],
        }],
    };
    let dir = temp_test_dir("overlay")?;
    WimOverlayStore::write_atomic(&dir, &table)?;
    assert!(dir.join("WimOverlay.dat").exists());
    assert!(dir.join("WimOverlay.backup").exists());
    assert!(!dir.join("WimOverlay.new").exists());
    assert_eq!(WimOverlayStore::read(&dir)?, table);

    // Bounds & validation checks.
    assert!(WimOverlayTable::parse(&[0u8; WIM_OVERLAY_MIN_SIZE - 1]).is_err());
    assert!(WimOverlayTable::parse(&vec![0u8; WIM_OVERLAY_MAX_SIZE + 1]).is_err());
    let mut bad_magic = table.to_bytes()?;
    bad_magic[0] ^= 0xFF;
    assert!(WimOverlayTable::parse(&bad_magic).is_err());
    let mut bad_esize = table.to_bytes()?;
    bad_esize[0x08..0x0C].copy_from_slice(&0x20u32.to_le_bytes());
    assert!(WimOverlayTable::parse(&bad_esize).is_err());
    let mut bad_ecount = vec![0u8; 64];
    bad_ecount[0..4].copy_from_slice(&crism_ntfs::WIM_OVERLAY_MAGIC.to_le_bytes());
    bad_ecount[0x04..0x08].copy_from_slice(&1u32.to_le_bytes());
    bad_ecount[0x08..0x0C].copy_from_slice(&0x28u32.to_le_bytes());
    bad_ecount[0x0C..0x10].copy_from_slice(&(WIM_OVERLAY_MAX_ENTRIES + 1).to_le_bytes());
    assert!(WimOverlayTable::parse(&bad_ecount).is_err());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn capture_pipeline_exclusions_empty_dirs_and_hardlinks() -> Result<()> {
    let dir = temp_test_dir("capture")?;
    fs::create_dir_all(dir.join("empty_sub"))?;
    fs::create_dir_all(dir.join("System Volume Information"))?;
    fs::write(dir.join("pagefile.sys"), b"skip-me")?;
    fs::write(dir.join("System Volume Information/meta"), b"skip-me")?;
    fs::write(dir.join("keep1.txt"), b"shared-content")?;
    fs::write(dir.join("keep2.txt"), b"shared-content")?;

    let mut tree = CapturePipeline::capture_dir(&dir, &CaptureOptions::default())?;
    assert!(tree.get("pagefile.sys").is_none());
    assert!(tree.get("System Volume Information/meta").is_none());
    assert!(tree.get("empty_sub").is_some());
    assert!(tree.get("keep1.txt").is_some());
    assert!(tree.get("keep2.txt").is_some());
    assert_eq!(
        tree.get("keep1.txt").unwrap().primary_sha1,
        tree.get("keep2.txt").unwrap().primary_sha1
    );

    // Assign hardlink groups only for non-reparse files.
    let mut ids = BTreeMap::new();
    ids.insert("keep1.txt".to_string(), 99);
    ids.insert("keep2.txt".to_string(), 99);
    CapturePipeline::assign_hardlink_groups(&mut tree, &ids);
    assert_eq!(tree.get("keep1.txt").unwrap().meta.hardlink_group, Some(1));
    assert_eq!(tree.get("keep2.txt").unwrap().meta.hardlink_group, Some(1));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
