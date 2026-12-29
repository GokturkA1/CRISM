//! Comprehensive M4 integration tests for `crism-mount`.

use std::fs;
use std::path::PathBuf;

use crism_mount::{
    encode_ads_xattr, encode_sd_xattr, MountRegistry, MountStateMachine, PathGuard, SolidLruCache,
    VirtualMountBackend,
};
use crism_types::vectors::{sha256_file, verify_manifest_dir};
use crism_types::{
    ErrorCategory, FileTime, Guid, ImageHandle, MountBackend, MountId, MountOptions, MountRecord,
    MountState, Result,
};
use crism_wim::{empty_metadata_stream, ImageXml, WimReader, WimWriter, WimXml};

fn sample_wim_path() -> Result<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("vectors")
        .join("base");
    let report = verify_manifest_dir(&dir)?;
    let entry = report
        .vectors
        .iter()
        .find(|v| v.name == "sample_wim")
        .ok_or_else(|| crism_types::CrismError::file_not_found("sample_wim manifest entry"))?;
    let file = entry
        .file
        .as_deref()
        .ok_or_else(|| crism_types::CrismError::invalid_data("sample_wim", "missing file field"))?;
    Ok(dir.join(file))
}

fn temp_test_dir(tag: &str) -> Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("crism_mount_test_{}_{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn mount_rw_discard_leaves_sample_wim_untouched() -> Result<()> {
    let sample = sample_wim_path()?;
    let (orig_sz, orig_sha) = sha256_file(&sample)?;

    let mount_dir = PathBuf::from("/virtual/mnt_discard");
    let mut backend = VirtualMountBackend::default();
    let _id = backend.mount(
        &ImageHandle {
            source_path: sample.clone(),
            image_index: 1,
        },
        &mount_dir,
        &MountOptions::default(),
    )?;

    assert_eq!(
        backend.read_file(&mount_dir, "dir_a/alpha.txt")?.len(),
        32_768
    );
    assert_eq!(
        backend
            .read_alt_stream(&mount_dir, "dir_a/gamma.bin", "meta")?
            .len(),
        27
    );

    backend.write_file(
        &mount_dir,
        "dir_a/gamma.bin",
        b"changed-in-overlay".to_vec(),
        FileTime::from_parts(0x01DC_0001, 0),
    )?;
    backend.write_file(
        &mount_dir,
        "new_dir/hello.txt",
        b"hello".to_vec(),
        FileTime::ZERO,
    )?;
    backend.delete(&mount_dir, "dir_a/beta_link.txt")?;
    assert_eq!(
        backend.read_file(&mount_dir, "dir_a/gamma.bin")?,
        b"changed-in-overlay"
    );
    assert!(backend
        .read_file(&mount_dir, "dir_a/beta_link.txt")
        .is_err());

    // Unmount with discard (`commit = false`).
    backend.unmount(&mount_dir, false, false)?;
    assert!(backend.list_mounts()?.is_empty());

    let (after_sz, after_sha) = sha256_file(&sample)?;
    assert_eq!(orig_sz, after_sz);
    assert_eq!(orig_sha, after_sha);
    Ok(())
}

#[test]
fn mount_rw_commit_and_append_preserve_untouched_metadata() -> Result<()> {
    let sample = sample_wim_path()?;
    let dir = temp_test_dir("commit_append")?;
    let work_wim = dir.join("work.wim");
    fs::copy(&sample, &work_wim)?;

    let mount_dir = dir.join("mnt");
    let mut backend = VirtualMountBackend::default();
    backend.mount(
        &ImageHandle {
            source_path: work_wim.clone(),
            image_index: 1,
        },
        &mount_dir,
        &MountOptions::default(),
    )?;

    backend.write_file(
        &mount_dir,
        "dir_a/gamma.bin",
        b"modified-gamma-payload".to_vec(),
        FileTime::from_parts(0x01DC_1000, 0x0000_0002),
    )?;
    backend.create_dir(&mount_dir, "added_dir")?;
    backend.write_file(
        &mount_dir,
        "added_dir/extra.txt",
        b"brand-new-file".to_vec(),
        FileTime::ZERO,
    )?;
    backend.unmount(&mount_dir, true, false)?;

    // Reopen committed WIM and verify updates + preserved untouched entries.
    let mut reader = WimReader::open(&work_wim)?;
    assert_eq!(reader.header.image_count, 1);
    let meta = reader.read_image_metadata(1)?;
    let walked = meta.root.walk();
    let find = |p: &str| {
        walked
            .iter()
            .find(|(wp, _)| wp == p)
            .map(|(_, e)| *e)
            .unwrap()
    };

    let alpha = find("dir_a/alpha.txt");
    let beta = find("dir_a/beta_link.txt");
    let gamma = find("dir_a/gamma.bin");
    let extra = find("added_dir/extra.txt");
    let empty_dir = find("empty_dir");

    assert!(empty_dir.is_dir());
    assert_eq!(alpha.hardlink_id(), Some(1001));
    assert_eq!(beta.hardlink_id(), Some(1001));
    assert_eq!(
        reader.read_resource_by_hash(&alpha.primary_hash())?.len(),
        32_768
    );
    assert_eq!(
        reader.read_resource_by_hash(&gamma.primary_hash())?,
        b"modified-gamma-payload"
    );
    assert_eq!(
        reader.read_resource_by_hash(&extra.primary_hash())?,
        b"brand-new-file"
    );
    // ADS on modified `gamma.bin` preserved!
    let ads = gamma.streams.iter().find(|s| s.name == "meta").unwrap();
    assert_eq!(reader.read_resource_by_hash(&ads.hash)?.len(), 27);

    // Mount again and commit with `--append` (`image_count == 2`, deduplicated SHA-1).
    let mut backend2 = VirtualMountBackend::default();
    backend2.mount(
        &ImageHandle {
            source_path: work_wim.clone(),
            image_index: 1,
        },
        &mount_dir,
        &MountOptions::default(),
    )?;
    backend2.write_file(
        &mount_dir,
        "added_dir/only_in_img2.txt",
        b"second-image".to_vec(),
        FileTime::ZERO,
    )?;
    backend2.unmount(&mount_dir, true, true)?;

    let reader2 = WimReader::open(&work_wim)?;
    assert_eq!(reader2.header.image_count, 2);
    assert_eq!(reader2.xml.images.len(), 2);
    assert_eq!(reader2.xml.images[1].index, 2);
    // Unchanged `alpha.txt` resource is shared across images (`ref_count` increased!).
    let alpha_entry = reader2.lookup.find_by_hash(&alpha.primary_hash()).unwrap();
    assert!(
        alpha_entry.ref_count >= 4,
        "expected shared ref_count >= 4 across 2 images (2 hardlinks each), got {}",
        alpha_entry.ref_count
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn mounted_ro_rejects_write_and_commit() -> Result<()> {
    let sample = sample_wim_path()?;
    let mount_dir = PathBuf::from("/virtual/mnt_ro");
    let mut backend = VirtualMountBackend::default();
    backend.mount(
        &ImageHandle {
            source_path: sample,
            image_index: 1,
        },
        &mount_dir,
        &MountOptions {
            read_only: true,
            ..MountOptions::default()
        },
    )?;

    assert_eq!(
        backend
            .write_file(&mount_dir, "x.txt", b"no".to_vec(), FileTime::ZERO)
            .unwrap_err()
            .category(),
        ErrorCategory::AccessDenied
    );
    assert_eq!(
        backend
            .unmount(&mount_dir, true, false)
            .unwrap_err()
            .category(),
        ErrorCategory::AccessDenied
    );
    backend.unmount(&mount_dir, false, false)?;
    Ok(())
}

#[test]
fn simulated_commit_failure_preserves_original_sha256() -> Result<()> {
    let sample = sample_wim_path()?;
    let dir = temp_test_dir("commit_fail")?;
    let work_wim = dir.join("work.wim");
    fs::copy(&sample, &work_wim)?;
    let (orig_sz, orig_sha) = sha256_file(&work_wim)?;

    let mount_dir = dir.join("mnt");
    let mut backend = VirtualMountBackend::default();
    backend.mount(
        &ImageHandle {
            source_path: work_wim.clone(),
            image_index: 1,
        },
        &mount_dir,
        &MountOptions::default(),
    )?;
    backend.write_file(&mount_dir, "fail.txt", b"boom".to_vec(), FileTime::ZERO)?;
    backend.set_simulate_commit_error(&mount_dir, true)?;

    assert!(backend.unmount(&mount_dir, true, false).is_err());

    let (after_sz, after_sha) = sha256_file(&work_wim)?;
    assert_eq!(orig_sz, after_sz);
    assert_eq!(orig_sha, after_sha);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn solid_esd_mount_and_lru_cache_eviction() -> Result<()> {
    let dir = temp_test_dir("solid_lru")?;
    let esd_path = dir.join("solid.esd");

    let mut writer = WimWriter::new_solid_esd(4096, Guid::NIL);
    writer.add_image(empty_metadata_stream());
    writer.xml = WimXml {
        images: vec![ImageXml {
            index: 1,
            name: Some("Solid".to_string()),
            ..ImageXml::default()
        }],
        ..WimXml::default()
    };
    let payload: Vec<u8> = (0..12_288).map(|i| ((i * 7) & 0xFF) as u8).collect();
    let esd_bytes = writer.to_solid_esd_bytes(&payload)?;
    fs::write(&esd_path, &esd_bytes)?;

    let mount_dir = dir.join("mnt_esd");
    let mut backend = VirtualMountBackend::default();
    backend.mount(
        &ImageHandle {
            source_path: esd_path,
            image_index: 1,
        },
        &mount_dir,
        &MountOptions {
            read_only: true,
            solid_cache_bytes: Some(8192),
            ..MountOptions::default()
        },
    )?;

    assert_eq!(
        backend.read_solid_range(&mount_dir, 2000, 9000)?,
        payload[2000..11_000]
    );
    backend.unmount(&mount_dir, false, false)?;

    // Directly verify SolidLruCache eviction counters.
    let mut cache = SolidLruCache::new(8192);
    cache.insert(0, vec![1u8; 4096]);
    cache.insert(1, vec![2u8; 4096]);
    assert!(cache.get(0).is_some()); // chunk 0 becomes MRU; chunk 1 becomes LRU
    cache.insert(2, vec![3u8; 4096]); // must evict chunk 1
    assert_eq!(cache.evictions(), 1);
    assert!(cache.get(1).is_none());
    assert!(cache.get(0).is_some());
    assert!(cache.get(2).is_some());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn path_guard_and_xattr_helpers() {
    assert!(PathGuard::resolve_relative("../etc/passwd").is_err());
    assert!(PathGuard::resolve_relative("C:\\Windows").is_err());
    assert!(PathGuard::resolve_relative("/abs/path").is_err());
    assert!(PathGuard::resolve_relative("bad\0name").is_err());

    assert!(PathGuard::resolve_link_target("dir_a", "../../outside").is_err());
    assert!(PathGuard::resolve_link_target("dir_a", "C:\\Windows\\System32").is_err());
    assert!(PathGuard::resolve_link_target("dir_a", "\\??\\C:\\Target").is_err());
    assert!(PathGuard::resolve_link_target("dir_a", "/etc/shadow").is_err());
    assert!(PathGuard::resolve_link_target("dir_a", "sub\\..\\ok\0bad").is_err());

    assert_eq!(
        PathGuard::resolve_link_target("dir_a/sub", "../alpha.txt").unwrap(),
        "dir_a/alpha.txt"
    );

    let (sd_k, sd_v) = encode_sd_xattr(&[1, 2, 3]);
    assert_eq!(sd_k, "user.crism.sd");
    assert_eq!(sd_v, vec![1, 2, 3]);
    let (ads_k, ads_v) = encode_ads_xattr("meta", b"abc");
    assert_eq!(ads_k, "user.crism.ads.meta");
    assert_eq!(ads_v, b"abc");
}

#[test]
fn state_machine_and_stale_cleanup() -> Result<()> {
    assert!(!MountStateMachine::can_transition(
        MountState::Unmounted,
        MountState::Unmounting
    ));
    assert!(!MountStateMachine::can_transition(
        MountState::MountedRo,
        MountState::Committing
    ));
    assert!(MountStateMachine::transition(MountState::MountedRo, MountState::Committing).is_err());

    let dir = temp_test_dir("registry")?;
    let reg_path = dir.join("mounts.json");
    let mut reg = MountRegistry::open(&reg_path)?;
    let stale_id = MountId(Guid::from_fields(1, 2, 3, [4; 8]));
    reg.insert_unchecked(MountRecord {
        id: stale_id,
        source_path: dir.join("a.wim"),
        image_index: 1,
        mount_dir: dir.join("stale"),
        read_only: false,
        state: MountState::Failed,
    })?;
    let mounting_id = MountId(Guid::from_fields(9, 2, 3, [4; 8]));
    reg.insert_unchecked(MountRecord {
        id: mounting_id,
        source_path: dir.join("b.wim"),
        image_index: 1,
        mount_dir: dir.join("half"),
        read_only: true,
        state: MountState::Mounting,
    })?;

    // Reload persisted JSON registry and run cleanup.
    let reloaded = MountRegistry::open(&reg_path)?;
    let mut backend = VirtualMountBackend::new(reloaded);
    assert_eq!(backend.list_mounts()?.len(), 2);
    let cleaned = backend.cleanup()?;
    assert_eq!(cleaned.len(), 2);
    assert!(backend.list_mounts()?.is_empty());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
