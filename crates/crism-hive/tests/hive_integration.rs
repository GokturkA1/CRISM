//! Integration tests for `crism-hive` (REGF reader/writer, XOR-32 checksum,
//! `lf`/`lh`/`li`/`ri`, `db` big data, dirty hive detection, atomic commit/rollback).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crism_hive::checksum::update_base_block_fields;
use crism_hive::{
    compute_xor32_checksum, hive_relative_path, normalize_xor32, verify_base_block,
    OfflineHiveStore, RegfHive, BASE_BLOCK_SIZE, CHECKSUM_OFFSET,
};
use crism_types::{ErrorCategory, HiveName, HiveStore, RegValue, Result};
use sha2::{Digest, Sha256};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> Result<PathBuf> {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "crism-hive-test-{tag}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn sha256_file(path: &Path) -> Result<[u8; 32]> {
    let bytes = fs::read(path)?;
    let digest = Sha256::digest(&bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn assert_hive_error<T>(res: Result<T>) {
    let err = res.err();
    assert!(err.is_some(), "expected HiveError, got Ok");
    if let Some(e) = err {
        assert_eq!(e.category(), ErrorCategory::HiveError);
        assert_eq!(e.dism_exit_code(), 1017);
        assert_eq!(e.posix_exit_code(), 115);
    }
}

#[test]
fn regf_full_crud_all_reg_types_inline_big_data_and_sd() -> Result<()> {
    let dir = temp_test_dir("crud")?;
    let hive_path = dir.join("SOFTWARE");

    let mut hive = RegfHive::create_empty("SOFTWARE", "ROOT")?;
    assert_eq!(hive.header.sequence1, hive.header.sequence2);

    hive.create_key(r"Microsoft\Windows\CurrentVersion\Setup")?;
    hive.create_key(r"Microsoft\Windows\CurrentVersion\EmptyKey")?;
    hive.create_key(r"Microsoft\Alpha")?;

    // Every RegValue variant including inline (<= 4 B) and big-data `db` (> 16 KiB).
    let big_data: Vec<u8> = (0..40_000).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    let raw_custom = vec![0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE];
    let key = r"Microsoft\Windows\CurrentVersion\Setup";

    hive.set_value(key, "NoneVal", &RegValue::None)?;
    hive.set_value(key, "SzVal", &RegValue::String("crism-offline".into()))?;
    hive.set_value(
        key,
        "ExpandVal",
        &RegValue::ExpandString(r"%SystemRoot%\System32".into()),
    )?;
    hive.set_value(key, "InlineBin", &RegValue::Binary(vec![0x11, 0x22, 0x33]))?;
    hive.set_value(key, "DwordVal", &RegValue::Dword(0x1234_5678))?;
    hive.set_value(
        key,
        "MultiVal",
        &RegValue::MultiString(vec!["one".into(), "two".into(), "üç".into()]),
    )?;
    hive.set_value(key, "QwordVal", &RegValue::Qword(0x0102_0304_0506_0708))?;
    hive.set_value(key, "BigDataVal", &RegValue::Binary(big_data.clone()))?;
    hive.set_value(
        key,
        "RawVal",
        &RegValue::Raw {
            reg_type: 99,
            data: raw_custom.clone(),
        },
    )?;

    // Byte-exact self-relative SD preservation.
    let custom_sd = vec![
        0x01, 0x00, 0x04, 0x94, 0x14, 0x00, 0x00, 0x00, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x34, 0x00, 0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD,
    ];
    hive.set_key_security(key, &custom_sd)?;

    // Enumerate & delete a value and a key before commit.
    assert_eq!(hive.enum_values(key)?.len(), 9);
    hive.delete_value(key, "NoneVal")?;
    assert_eq!(hive.enum_values(key)?.len(), 8);
    assert!(hive.get_value(key, "NoneVal")?.is_none());

    hive.delete_key(r"Microsoft\Windows\CurrentVersion\EmptyKey")?;
    assert_eq!(
        hive.enum_keys(r"Microsoft\Windows\CurrentVersion")?,
        vec!["Setup".to_string()]
    );

    assert!(hive.dirty_hbin_count() > 0);
    let committed = hive.prepare_commit_bytes()?;
    assert_eq!(hive.dirty_hbin_count(), 0);
    fs::write(&hive_path, &committed)?;

    // Reopen and validate header, checksum, sequence, all values, and raw SD.
    let reopened = RegfHive::open(&hive_path, "SOFTWARE")?;
    assert!(!reopened.is_dirty());
    assert_eq!(reopened.header.sequence1, 2);
    assert_eq!(reopened.header.sequence2, 2);
    let hdr = verify_base_block(&committed, committed.len(), "SOFTWARE")?;
    assert_eq!(hdr.checksum, reopened.header.checksum);

    assert_eq!(
        reopened.get_value(key, "SzVal")?,
        Some(RegValue::String("crism-offline".into()))
    );
    assert_eq!(
        reopened.get_value(key, "ExpandVal")?,
        Some(RegValue::ExpandString(r"%SystemRoot%\System32".into()))
    );
    assert_eq!(
        reopened.get_value(key, "InlineBin")?,
        Some(RegValue::Binary(vec![0x11, 0x22, 0x33]))
    );
    assert_eq!(
        reopened.get_value(key, "DwordVal")?,
        Some(RegValue::Dword(0x1234_5678))
    );
    assert_eq!(
        reopened.get_value(key, "MultiVal")?,
        Some(RegValue::MultiString(vec![
            "one".into(),
            "two".into(),
            "üç".into()
        ]))
    );
    assert_eq!(
        reopened.get_value(key, "QwordVal")?,
        Some(RegValue::Qword(0x0102_0304_0506_0708))
    );
    assert_eq!(
        reopened.get_value(key, "BigDataVal")?,
        Some(RegValue::Binary(big_data))
    );
    assert_eq!(
        reopened.get_value(key, "RawVal")?,
        Some(RegValue::Raw {
            reg_type: 99,
            data: raw_custom
        })
    );
    assert_eq!(reopened.get_key_security(key)?, Some(custom_sd));

    // Verify sorted `lh` subkey list order (case-insensitive).
    assert_eq!(
        reopened.enum_keys("Microsoft")?,
        vec!["Alpha".to_string(), "Windows".to_string()]
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn xor32_sentinel_remapping_rules() -> Result<()> {
    assert_eq!(normalize_xor32(0x0000_0000), 0x0000_0001);
    assert_eq!(normalize_xor32(0xFFFF_FFFF), 0xFFFF_FFFE);
    assert_eq!(normalize_xor32(0x1234_5678), 0x1234_5678);

    // All-zero base block XOR = 0x0000_0000 -> remapped to 0x0000_0001.
    let zero_block = vec![0u8; BASE_BLOCK_SIZE];
    assert_eq!(compute_xor32_checksum(&zero_block, "TEST")?, 0x0000_0001);

    // Single word set to 0xFFFF_FFFF -> remapped to 0xFFFF_FFFE.
    let mut ffff_block = vec![0u8; BASE_BLOCK_SIZE];
    ffff_block[0..4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    assert_eq!(compute_xor32_checksum(&ffff_block, "TEST")?, 0xFFFF_FFFE);
    Ok(())
}

#[test]
fn subkey_index_lists_lf_lh_li_and_nested_ri() -> Result<()> {
    let mut hive = RegfHive::create_empty("TEST", "ROOT")?;
    let k1 = hive.create_key("One")?.cell_offset;
    let k2 = hive.create_key("Two")?.cell_offset;
    let k3 = hive.create_key("Three")?.cell_offset;
    let root_off = hive.root_key()?.cell_offset;

    // 1. `lf` list.
    let mut lf = Vec::new();
    lf.extend_from_slice(b"lf");
    lf.extend_from_slice(&2u16.to_le_bytes());
    lf.extend_from_slice(&k1.to_le_bytes());
    lf.extend_from_slice(b"One\0");
    lf.extend_from_slice(&k2.to_le_bytes());
    lf.extend_from_slice(b"Two\0");
    let lf_off = hive.alloc_raw_cell_for_test(&lf)?;
    hive.set_key_subkey_list_for_test(root_off, 2, lf_off)?;
    assert_eq!(
        hive.enum_keys("")?,
        vec!["One".to_string(), "Two".to_string()]
    );

    // 2. `li` list.
    let mut li = Vec::new();
    li.extend_from_slice(b"li");
    li.extend_from_slice(&1u16.to_le_bytes());
    li.extend_from_slice(&k3.to_le_bytes());
    let li_off = hive.alloc_raw_cell_for_test(&li)?;
    hive.set_key_subkey_list_for_test(root_off, 1, li_off)?;
    assert_eq!(hive.enum_keys("")?, vec!["Three".to_string()]);

    // 3. Nested `ri` pointing to `[lf, li]`.
    let mut ri = Vec::new();
    ri.extend_from_slice(b"ri");
    ri.extend_from_slice(&2u16.to_le_bytes());
    ri.extend_from_slice(&lf_off.to_le_bytes());
    ri.extend_from_slice(&li_off.to_le_bytes());
    let ri_off = hive.alloc_raw_cell_for_test(&ri)?;
    hive.set_key_subkey_list_for_test(root_off, 3, ri_off)?;
    assert_eq!(
        hive.enum_keys("")?,
        vec!["One".to_string(), "Two".to_string(), "Three".to_string()]
    );

    // 4. Self-referencing cyclic `ri` must fail with HiveError instead of looping.
    let mut cyclic_ri = Vec::new();
    cyclic_ri.extend_from_slice(b"ri");
    cyclic_ri.extend_from_slice(&1u16.to_le_bytes());
    cyclic_ri.extend_from_slice(&0u32.to_le_bytes());
    let cyc_off = hive.alloc_raw_cell_for_test(&cyclic_ri)?;
    let mut patch_ri = Vec::new();
    patch_ri.extend_from_slice(b"ri");
    patch_ri.extend_from_slice(&1u16.to_le_bytes());
    patch_ri.extend_from_slice(&cyc_off.to_le_bytes());
    // Reuse a second cell pointing directly to cyc_off (two-node cycle avoided cleanly via direct overwrite).
    let mut self_ref = Vec::new();
    self_ref.extend_from_slice(b"ri");
    self_ref.extend_from_slice(&1u16.to_le_bytes());
    self_ref.extend_from_slice(&ri_off.to_le_bytes());
    // Overwrite ri's first pointer to point to itself using raw bytes.
    let mut raw = hive.to_bytes_snapshot();
    let ri_file_off = BASE_BLOCK_SIZE + ri_off as usize;
    raw[ri_file_off + 4 + 4..ri_file_off + 4 + 8].copy_from_slice(&ri_off.to_le_bytes());
    update_base_block_fields(
        &mut raw,
        hive.header.sequence1,
        hive.header.sequence2,
        hive.header.root_cell_offset,
        hive.header.hive_bins_data_size,
        "TEST",
    )?;
    let cyc_hive = RegfHive::from_bytes(&raw, "TEST")?;
    assert_hive_error(cyc_hive.enum_keys(""));
    Ok(())
}

#[test]
fn dirty_hive_sequence_mismatch_and_nonempty_log_files() -> Result<()> {
    let dir = temp_test_dir("dirty")?;
    let mut base_hive = RegfHive::create_empty("SYSTEM", "ROOT")?;
    base_hive.set_value("Config", "Mode", &RegValue::String("ok".into()))?;
    let clean_bytes = base_hive.prepare_commit_bytes()?;

    // Case A: Sequence1 != Sequence2.
    let mut mismatch = clean_bytes.clone();
    let next_seq = 99u32;
    update_base_block_fields(
        &mut mismatch,
        next_seq,
        next_seq - 1,
        base_hive.header.root_cell_offset,
        base_hive.header.hive_bins_data_size,
        "SYSTEM",
    )?;
    let mut dirty_seq = RegfHive::from_bytes(&mismatch, "SYSTEM")?;
    assert!(dirty_seq.is_dirty());
    // Read-only inspection succeeds.
    assert_eq!(
        dirty_seq.get_value("Config", "Mode")?,
        Some(RegValue::String("ok".into()))
    );
    // Mutations must fail cleanly with HiveError.
    assert_hive_error(dirty_seq.set_value("Config", "New", &RegValue::Dword(1)));
    assert_hive_error(dirty_seq.create_key("Blocked"));
    assert_hive_error(dirty_seq.prepare_commit_bytes());

    // Case B: Non-empty sibling `.LOG1` file.
    let sys_path = dir.join("SYSTEM");
    fs::write(&sys_path, &clean_bytes)?;
    fs::write(dir.join("SYSTEM.LOG1"), b"pending-log-bytes")?;
    let mut dirty_log = RegfHive::open(&sys_path, "SYSTEM")?;
    assert!(dirty_log.is_dirty());
    assert_eq!(
        dirty_log.get_value("Config", "Mode")?,
        Some(RegValue::String("ok".into()))
    );
    assert_hive_error(dirty_log.set_value("Config", "Blocked", &RegValue::Dword(2)));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn offline_hive_store_multi_hive_commit_and_rollback_sha256() -> Result<()> {
    let dir = temp_test_dir("tx")?;
    let cfg_dir = dir.join("Windows/System32/config");
    fs::create_dir_all(&cfg_dir)?;

    let targets = [
        (HiveName::Software, "SOFTWARE"),
        (HiveName::System, "SYSTEM"),
        (HiveName::Drivers, "DRIVERS"),
    ];
    let mut orig_hashes = Vec::new();
    for (name, label) in targets {
        let mut h = RegfHive::create_empty(label, "ROOT")?;
        h.set_value("Init", "Original", &RegValue::Dword(1))?;
        let path = dir.join(hive_relative_path(name));
        fs::write(&path, h.prepare_commit_bytes()?)?;
        orig_hashes.push((name, path.clone(), sha256_file(&path)?));
    }

    // 1. Simulated failure after writing the first hive must roll back all three byte-for-byte.
    let mut store = OfflineHiveStore::new(&dir);
    let h_sw = store.open_hive(HiveName::Software)?;
    let h_sys = store.open_hive(HiveName::System)?;
    let h_drv = store.open_hive(HiveName::Drivers)?;
    store.set_value(h_sw, "Init", "Changed", RegValue::Dword(2))?;
    store.set_value(h_sys, "Init", "Changed", RegValue::Dword(3))?;
    store.set_value(h_drv, "Init", "Changed", RegValue::Dword(4))?;
    store.set_simulate_commit_error_after(Some(1));
    assert_hive_error(store.commit_all());

    for (_, path, expected_hash) in &orig_hashes {
        assert_eq!(&sha256_file(path)?, expected_hash);
    }

    // 2. Successful commit updates all three hives and creates `*.crism.bak` backups.
    let mut store_ok = OfflineHiveStore::new(&dir);
    let h_sw = store_ok.open_hive(HiveName::Software)?;
    let h_sys = store_ok.open_hive(HiveName::System)?;
    let h_drv = store_ok.open_hive(HiveName::Drivers)?;
    store_ok.set_value(h_sw, "Init", "Committed", RegValue::String("yes".into()))?;
    store_ok.set_value(h_sys, "Init", "Committed", RegValue::String("yes".into()))?;
    store_ok.set_value(h_drv, "Init", "Committed", RegValue::String("yes".into()))?;
    assert_eq!(store_ok.journal().entries().len(), 3);
    store_ok.commit_all()?;
    assert!(store_ok.journal().entries().is_empty());

    for (name, path, _) in &orig_hashes {
        let bak = store_ok.backup_path_for(*name);
        assert!(bak.as_ref().is_some_and(|p| p.exists()));
        let check = RegfHive::open(path, "CHECK")?;
        assert_eq!(
            check.get_value("Init", "Committed")?,
            Some(RegValue::String("yes".into()))
        );
    }

    // Manual rollback restores original SHA-256 hashes again.
    store_ok.rollback_all()?;
    for (_, path, expected_hash) in &orig_hashes {
        assert_eq!(&sha256_file(path)?, expected_hash);
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn negative_and_adversarial_regf_inputs() -> Result<()> {
    let mut hive = RegfHive::create_empty("ADV", "ROOT")?;
    let valid = hive.prepare_commit_bytes()?;

    // Truncated base block.
    assert_hive_error(RegfHive::from_bytes(&valid[..512], "ADV"));

    // Bad magic.
    let mut bad_magic = valid.clone();
    bad_magic[0..4].copy_from_slice(b"NOPE");
    assert_hive_error(RegfHive::from_bytes(&bad_magic, "ADV"));

    // Non-4096-aligned HiveBinsDataSize.
    let mut bad_align = valid.clone();
    update_base_block_fields(
        &mut bad_align,
        hive.header.sequence1,
        hive.header.sequence2,
        hive.header.root_cell_offset,
        4097,
        "ADV",
    )?;
    assert_hive_error(RegfHive::from_bytes(&bad_align, "ADV"));

    // HiveBinsDataSize exceeding file length.
    let mut too_big = valid.clone();
    update_base_block_fields(
        &mut too_big,
        hive.header.sequence1,
        hive.header.sequence2,
        hive.header.root_cell_offset,
        0x10_0000,
        "ADV",
    )?;
    assert_hive_error(RegfHive::from_bytes(&too_big, "ADV"));

    // Bad XOR-32 checksum.
    let mut bad_csum = valid.clone();
    bad_csum[CHECKSUM_OFFSET] ^= 0xFF;
    assert_hive_error(RegfHive::from_bytes(&bad_csum, "ADV"));

    // Out-of-bounds root cell offset.
    let mut bad_root = valid;
    update_base_block_fields(
        &mut bad_root,
        hive.header.sequence1,
        hive.header.sequence2,
        0x00FF_0000,
        hive.header.hive_bins_data_size,
        "ADV",
    )?;
    assert_hive_error(RegfHive::from_bytes(&bad_root, "ADV"));

    Ok(())
}
