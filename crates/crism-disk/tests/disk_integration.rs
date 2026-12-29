//! Integration tests for `crism-disk` (FFU/SFU, VHD v1 BE, VHDX v2 LE).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crism_disk::{FileBlockDevice, MemBlockDevice};
use crism_types::{BlockDevice, Result};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> Result<PathBuf> {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "crism-disk-test-{tag}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn file_block_device_roundtrip() -> Result<()> {
    let dir = temp_test_dir("file-dev")?;
    let path = dir.join("disk.bin");
    let mut dev = FileBlockDevice::create(&path, 8192, 512)?;
    let pattern = vec![0xA5u8; 512];
    dev.write_at(1024, &pattern)?;
    dev.flush()?;

    let ro = FileBlockDevice::open(&path, 512, true)?;
    let mut buf = vec![0u8; 512];
    ro.read_at(1024, &mut buf)?;
    assert_eq!(buf, pattern);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(feature = "ffu")]
mod ffu_tests {
    use std::path::Path;
    use std::sync::Mutex;

    use crism_disk::ffu::SECURITY_SIGNATURE;
    use crism_disk::{
        BlockDataEntry, DeviceTargetInfo, FfuCompression, FfuManifest, FfuManifestParams,
        FfuOptimizer, FfuReader, FfuSplitter, FfuWriteOptions, FfuWriter, MultiStoreExtension,
        DISK_END,
    };
    use crism_types::{NoopSignatureVerifier, SignatureVerifier, VerifyStatus};

    use super::*;

    struct RecordingVerifier {
        calls: Mutex<Vec<(usize, usize)>>,
    }

    impl SignatureVerifier for RecordingVerifier {
        fn verify_ffu_catalog(&self, catalog: &[u8], hash_table: &[u8]) -> Result<VerifyStatus> {
            if let Ok(mut guard) = self.calls.lock() {
                guard.push((catalog.len(), hash_table.len()));
            }
            Ok(VerifyStatus::Verified)
        }

        fn verify_driver_catalog(&self, _cat: &[u8], _inf: &Path) -> Result<VerifyStatus> {
            Ok(VerifyStatus::Unverified)
        }

        fn verify_package_signature(&self, _pkg: &Path) -> Result<VerifyStatus> {
            Ok(VerifyStatus::Unverified)
        }
    }

    fn make_4mib_pattern_device() -> Result<MemBlockDevice> {
        let size = 4 * 1024 * 1024;
        let block = 128 * 1024;
        let mut dev = MemBlockDevice::new(size, 512)?;
        // Block 0: repeating text (compresses well).
        let b0: Vec<u8> = b"CRISM-FFU-BLOCK-0-TEST-DATA-1234"
            .iter()
            .copied()
            .cycle()
            .take(block)
            .collect();
        dev.write_at(0, &b0)?;
        // Block 3: mixed bytes.
        let b3: Vec<u8> = (0..block).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        dev.write_at(3 * block as u64, &b3)?;
        // Last block (31): backup GPT marker for DISK_END test.
        let mut last = vec![0u8; block];
        last[block - 8..].copy_from_slice(b"EFI PART");
        dev.write_at((size - block) as u64, &last)?;
        Ok(dev)
    }

    #[test]
    fn ffu_v1_and_v2_capture_apply_optimize_and_integrity() -> Result<()> {
        let src_dev = make_4mib_pattern_device()?;
        let dir = temp_test_dir("ffu-v1-v2")?;

        // 1. FFU v1 (uncompressed) with DISK_END, catalog, and DeviceTargetInfo passthrough.
        let target_info = DeviceTargetInfo {
            fields: [
                b"Contoso".to_vec(),
                b"ModelX".to_vec(),
                b"Rev1".to_vec(),
                vec![1, 2, 3, 4],
                b"ARM64".to_vec(),
                b"UEFI".to_vec(),
                b"Extra".to_vec(),
            ],
        };
        let opts_v1 = FfuWriteOptions {
            major_version: 1,
            full_flash_major_version: 2,
            catalog: b"DUMMY-CAT-1234".to_vec(),
            device_target_infos: vec![target_info.clone()],
            emit_disk_end_for_last_block: true,
            ..FfuWriteOptions::default()
        };
        let ffu_v1_bytes = FfuWriter::capture_from(&src_dev, &opts_v1)?;
        let reader_v1 = FfuReader::from_bytes(ffu_v1_bytes.clone())?;
        assert!(reader_v1.manifest.raw.contains("IsManiOSStore"));
        assert_eq!(reader_v1.image_header.cb_size, 0x1C);
        assert_eq!(
            reader_v1.image_header.device_target_infos,
            vec![target_info]
        );
        assert!(reader_v1.write_entries.iter().any(|e| matches!(
            e,
            BlockDataEntry::Uncompressed { locations, .. }
                if locations.iter().any(|l| l.access_method == DISK_END)
        )));

        let verifier = RecordingVerifier {
            calls: Mutex::new(Vec::new()),
        };
        let mut dst_v1 = MemBlockDevice::new(4 * 1024 * 1024, 512)?;
        reader_v1.apply_to(&mut dst_v1, true, &verifier)?;
        assert_eq!(dst_v1.as_slice(), src_dev.as_slice());
        assert_eq!(
            verifier.calls.lock().map(|c| c.len()).unwrap_or(0),
            1,
            "SignatureVerifier::verify_ffu_catalog must be called when catalog is present"
        );

        // Corrupt a byte inside the hashed block payload region (`payload_start..file_end`).
        let mut corrupted = ffu_v1_bytes.clone();
        let last_idx = corrupted.len() - 16;
        corrupted[last_idx] ^= 0xFF;
        let bad_reader = FfuReader::from_bytes(corrupted)?;
        let err = bad_reader.verify_integrity().err();
        assert!(err.is_some());
        assert!(err
            .map(|e| e.to_string().contains("IntegrityMismatch"))
            .unwrap_or(false));

        // Corrupting the IMAGE_HEADER signature inside the hashed region is rejected as BadFormat.
        let mut bad_sig = ffu_v1_bytes.clone();
        let pstart = reader_v1.payload_start;
        bad_sig[pstart + 5] ^= 0xFF;
        assert!(FfuReader::from_bytes(bad_sig).is_err());

        // 2. FFU v2 compressed (CompressionAlgorithm == 3 = XPRESS Plain) with Flags bit 0x02 passthrough.
        let opts_v2 = FfuWriteOptions {
            major_version: 1,
            full_flash_major_version: 3,
            compression: FfuCompression::XpressPlain,
            compressed_entry_flags: 0x02,
            ..FfuWriteOptions::default()
        };
        let ffu_v2_path = dir.join("image_v2.ffu");
        FfuWriter::capture_to_path(&src_dev, &ffu_v2_path, &opts_v2)?;
        let reader_v2 = FfuReader::open(&ffu_v2_path)?;
        assert_eq!(
            reader_v2.store_header.compression,
            Some(FfuCompression::XpressPlain)
        );
        assert!(reader_v2.warnings.is_empty());
        assert!(reader_v2
            .write_entries
            .iter()
            .all(|e| matches!(e, BlockDataEntry::Compressed { flags: 0x02, .. })));

        let mut dst_v2 = MemBlockDevice::new(4 * 1024 * 1024, 512)?;
        reader_v2.apply_to(&mut dst_v2, true, &NoopSignatureVerifier)?;
        assert_eq!(dst_v2.as_slice(), src_dev.as_slice());

        // High unknown flag bit emits a warning while preserving value verbatim.
        let opts_warn = FfuWriteOptions {
            compressed_entry_flags: 0x8002,
            ..opts_v2.clone()
        };
        let warn_bytes = FfuWriter::capture_from(&src_dev, &opts_warn)?;
        let warn_reader = FfuReader::from_bytes(warn_bytes)?;
        assert!(!warn_reader.warnings.is_empty());
        assert!(warn_reader
            .write_entries
            .iter()
            .all(|e| matches!(e, BlockDataEntry::Compressed { flags: 0x8002, .. })));

        // Optimize drops all-zero blocks when present.
        let opts_with_zeros = FfuWriteOptions {
            skip_zero_blocks: false,
            ..opts_v2
        };
        let unopt_path = dir.join("unopt.ffu");
        let opt_path = dir.join("opt.ffu");
        FfuWriter::capture_to_path(&src_dev, &unopt_path, &opts_with_zeros)?;
        let dropped = FfuOptimizer::optimize_file(&unopt_path, &opt_path, None)?;
        assert_eq!(dropped, 29);
        let opt_reader = FfuReader::open(&opt_path)?;
        let mut dst_opt = MemBlockDevice::new(4 * 1024 * 1024, 512)?;
        opt_reader.apply_to(&mut dst_opt, true, &NoopSignatureVerifier)?;
        assert_eq!(dst_opt.as_slice(), src_dev.as_slice());

        // Unsupported compression algorithms must be rejected cleanly.
        assert!(FfuCompression::from_code(1).is_err());
        assert!(FfuCompression::from_code(6).is_err());
        assert!(FfuCompression::from_code(0x0001_0003).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn ffu_extension_b_device_path_and_multi_store_rejection() -> Result<()> {
        let dev = make_4mib_pattern_device()?;
        let device_path = r"\\.\PHYSICALDRIVE2".to_string();
        let opts = FfuWriteOptions {
            major_version: 2,
            full_flash_major_version: 2,
            multi_store: Some(MultiStoreExtension {
                number_of_stores: 1,
                store_index: 0,
                store_payload_size: 4 * 1024 * 1024,
                device_path: device_path.clone(),
            }),
            ..FfuWriteOptions::default()
        };
        let bytes = FfuWriter::capture_from(&dev, &opts)?;
        let reader = FfuReader::from_bytes(bytes)?;
        let ext =
            reader.store_header.multi_store.as_ref().ok_or_else(|| {
                crism_types::CrismError::invalid_data("test", "missing multi_store")
            })?;
        assert_eq!(ext.device_path, device_path);

        // Reject NumberOfStores > 1.
        let bad_opts = FfuWriteOptions {
            major_version: 2,
            full_flash_major_version: 2,
            multi_store: Some(MultiStoreExtension {
                number_of_stores: 2,
                store_index: 0,
                store_payload_size: 0,
                device_path: "disk".to_string(),
            }),
            ..FfuWriteOptions::default()
        };
        let bad_bytes = FfuWriter::capture_from(&dev, &bad_opts)?;
        assert!(FfuReader::from_bytes(bad_bytes).is_err());

        // Reject MajorVersion == 2 && FullFlashMajorVersion == 3.
        let invalid_combo = FfuWriteOptions {
            major_version: 2,
            full_flash_major_version: 3,
            ..FfuWriteOptions::default()
        };
        assert!(FfuWriter::capture_from(&dev, &invalid_combo).is_err());
        Ok(())
    }

    #[test]
    fn ffu_sfu_raw_byte_slice_split_and_reassemble() -> Result<()> {
        let dir = temp_test_dir("sfu-split")?;
        let dev = make_4mib_pattern_device()?;
        let src_path = dir.join("full.ffu");
        let opts = FfuWriteOptions {
            major_version: 1,
            full_flash_major_version: 2,
            ..FfuWriteOptions::default()
        };
        FfuWriter::capture_to_path(&dev, &src_path, &opts)?;
        let orig = fs::read(&src_path)?;
        let half = (orig.len() as u64).div_ceil(2);

        let parts = FfuSplitter::split(&src_path, &dir, "chunk", half)?;
        assert_eq!(parts.len(), 2);
        assert!(parts[0].ends_with("chunk.sfu"));
        assert!(parts[1].ends_with("chunk2.sfu"));

        // Verify raw slicing: part 2 must NOT carry an FFU SECURITY_HEADER signature.
        let p2_bytes = fs::read(&parts[1])?;
        assert_ne!(&p2_bytes[0x04..0x10], SECURITY_SIGNATURE);

        let reassembled = dir.join("reassembled.ffu");
        let total = FfuSplitter::reassemble(&parts[0], &reassembled)?;
        assert_eq!(total as usize, orig.len());
        assert_eq!(fs::read(&reassembled)?, orig);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn ffu_manifest_preserves_literal_is_mani_os_store() {
        let m = FfuManifest::build(FfuManifestParams {
            version: "2.0",
            description: "desc",
            platform_id: "plat",
            full_flash_major: 2,
            full_flash_minor: 0,
            sector_size: 512,
            min_sector_count: 8192,
            is_mani_os_store: true,
        });
        assert!(m.raw.contains("IsManiOSStore = True"));
        assert!(!m.raw.contains("IsMainOSStore"));
        assert_eq!(m.get_value("IsManiOSStore"), Some("True"));
    }
}

#[cfg(feature = "vhd")]
mod vhd_tests {
    use crism_disk::vhdx::{VHDX_HEADER1_OFFSET, VHDX_HEADER2_OFFSET, VHDX_HEADER_SIZE};
    use crism_disk::{VhdImage, VhdxImage, VhdxLogOp, VhdxLogReplayer};
    use crism_types::Guid;

    use super::*;

    #[test]
    fn vhd_fixed_dynamic_differencing_and_errors() -> Result<()> {
        let dir = temp_test_dir("vhd-v1")?;
        let gid = Guid::from_fields(0x1111_2222, 0x3333, 0x4444, [1, 2, 3, 4, 5, 6, 7, 8]);
        let size = 4 * 1024 * 1024u64;
        let block = 512 * 1024u32;

        // Fixed VHD round-trip.
        let mut fixed = VhdImage::create_fixed(size, gid)?;
        fixed.write_at(0, b"FIXED-HEADER")?;
        let fixed_path = dir.join("fixed.vhd");
        fixed.save_to_path(&fixed_path)?;
        let fixed_ro = VhdImage::open(&fixed_path)?;
        let mut buf = [0u8; 12];
        fixed_ro.read_at(0, &mut buf)?;
        assert_eq!(&buf, b"FIXED-HEADER");

        // Dynamic VHD parent.
        let mut dyn_parent = VhdImage::create_dynamic(size, block, gid)?;
        dyn_parent.write_at(0, b"PARENT-DATA!")?;
        dyn_parent.write_at(1024 * 1024, b"UNTOUCHED-P!")?;
        let parent_path = dir.join("parent.vhd");
        dyn_parent.save_to_path(&parent_path)?;

        // Differencing child overrides sector 0, inherits offset 1 MiB.
        let child_gid = Guid::from_fields(0xAAAA_BBBB, 0xCCCC, 0xDDDD, [9, 8, 7, 6, 5, 4, 3, 2]);
        let reopened_parent = VhdImage::open(&parent_path)?;
        let mut child =
            VhdImage::create_differencing(reopened_parent, &parent_path, block, child_gid)?;
        child.write_at(0, b"CHILD-WRITE!")?;
        let child_path = dir.join("child.vhd");
        child.save_to_path(&child_path)?;

        let reopened_child = VhdImage::open(&child_path)?;
        reopened_child.read_at(0, &mut buf)?;
        assert_eq!(&buf, b"CHILD-WRITE!");
        reopened_child.read_at(1024 * 1024, &mut buf)?;
        assert_eq!(&buf, b"UNTOUCHED-P!");

        // Merge into standalone Fixed VHD.
        let merged = reopened_child.merge_to_fixed(child_gid)?;
        merged.read_at(0, &mut buf)?;
        assert_eq!(&buf, b"CHILD-WRITE!");
        merged.read_at(1024 * 1024, &mut buf)?;
        assert_eq!(&buf, b"UNTOUCHED-P!");

        // Corrupt footer checksum rejection.
        let mut corrupt = fs::read(&fixed_path)?;
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0x01;
        assert!(VhdImage::from_bytes(corrupt, None).is_err());

        // Missing parent rejection.
        fs::remove_file(&parent_path)?;
        let missing = VhdImage::open(&child_path);
        assert!(missing.is_err());
        assert!(missing
            .err()
            .map(|e| e.to_string().contains("MissingParentDisk"))
            .unwrap_or(false));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn vhdx_fixed_dynamic_diff_seq_selection_and_log_replay() -> Result<()> {
        let dir = temp_test_dir("vhdx-v2")?;
        let gid = Guid::from_fields(0x5555_6666, 0x7777, 0x8888, [0, 1, 2, 3, 4, 5, 6, 7]);
        let size = 4 * 1024 * 1024u64;
        let block = 1024 * 1024u32;

        // Fixed VHDX.
        let mut fixed = VhdxImage::create_fixed(size, block, gid)?;
        fixed.write_at(512, b"VHDX-FIXED!!")?;
        let fixed_path = dir.join("fixed.vhdx");
        fixed.save_to_path(&fixed_path)?;
        let fixed_ro = VhdxImage::open(&fixed_path)?;
        assert_eq!(fixed_ro.active_header.sequence_number, 2);
        let mut buf = [0u8; 12];
        fixed_ro.read_at(512, &mut buf)?;
        assert_eq!(&buf, b"VHDX-FIXED!!");

        // Corrupt Header 2 CRC-32C → falls back cleanly to valid Header 1 (seq 1).
        let mut bad_h2 = fs::read(&fixed_path)?;
        bad_h2[VHDX_HEADER2_OFFSET + 0x20] ^= 0xFF;
        let fallback = VhdxImage::from_bytes(bad_h2, None)?;
        assert_eq!(fallback.active_header.sequence_number, 1);

        // Corrupt both headers → error.
        let mut bad_both = fs::read(&fixed_path)?;
        bad_both[VHDX_HEADER1_OFFSET + 0x10] ^= 0xFF;
        bad_both[VHDX_HEADER2_OFFSET + 0x10] ^= 0xFF;
        assert!(VhdxImage::from_bytes(bad_both, None).is_err());

        // Dynamic + Differencing VHDX chain.
        let mut dyn_parent = VhdxImage::create_dynamic(size, block, gid)?;
        dyn_parent.write_at(0, b"VHDX-PARENT!")?;
        dyn_parent.write_at(2 * 1024 * 1024, b"KEEP-PARENT!")?;
        let parent_path = dir.join("parent.vhdx");
        dyn_parent.save_to_path(&parent_path)?;

        let p_reopen = VhdxImage::open(&parent_path)?;
        let mut diff = VhdxImage::create_differencing(p_reopen, &parent_path, block, gid)?;
        diff.write_at(0, b"VHDX-CHILD!!")?;
        let diff_path = dir.join("child.vhdx");
        diff.save_to_path(&diff_path)?;

        let diff_ro = VhdxImage::open(&diff_path)?;
        diff_ro.read_at(0, &mut buf)?;
        assert_eq!(&buf, b"VHDX-CHILD!!");
        diff_ro.read_at(2 * 1024 * 1024, &mut buf)?;
        assert_eq!(&buf, b"KEEP-PARENT!");

        let merged = diff_ro.merge_to_fixed(gid)?;
        merged.read_at(0, &mut buf)?;
        assert_eq!(&buf, b"VHDX-CHILD!!");
        merged.read_at(2 * 1024 * 1024, &mut buf)?;
        assert_eq!(&buf, b"KEEP-PARENT!");

        // Dirty log: write must be rejected until replay; replay applies both `zero` and `desc`/`data`.
        let mut log_img = VhdxImage::create_fixed(size, block, gid)?;
        let target_data_off = log_img.as_bytes().len() as u64 - size;
        // Write non-zero sentinel bytes directly to payload first so `"zero"` proves it clears them.
        log_img.write_at(0, &[0xAAu8; 4096])?;
        let mut sec4k = [0u8; 4096];
        sec4k[0..8].copy_from_slice(b"LEADBYTE");
        sec4k[8..16].copy_from_slice(b"MIDPAYLD");
        sec4k[4092..4096].copy_from_slice(b"TAIL");

        let log_guid = Guid::from_fields(0xDEAD_BEEF, 0x1234, 0x5678, [1, 1, 2, 2, 3, 3, 4, 4]);
        let log_entry = VhdxLogReplayer::build_log_entry(
            log_guid,
            10,
            0,
            log_img.as_bytes().len() as u64,
            log_img.as_bytes().len() as u64,
            &[
                VhdxLogOp::Zero {
                    file_offset: target_data_off,
                    length: 4096,
                },
                VhdxLogOp::Data {
                    file_offset: target_data_off + 4096,
                    sector_4k: Box::new(sec4k),
                },
            ],
        )?;
        // Verify ERRATA #8b ("zero": +0x08 ZeroLength, +0x10 FileOffset) and
        // #8a ("data": +0x04 SeqHi, +0x08..+0xFFC Data[4084], +0xFFC SeqLo) raw bytes.
        assert_eq!(&log_entry[0x48..0x50], &4096u64.to_le_bytes());
        assert_eq!(&log_entry[0x50..0x58], &target_data_off.to_le_bytes());
        let data_sec = &log_entry[0x1000..0x2000];
        assert_eq!(&data_sec[0x00..0x04], b"data");
        assert_eq!(&data_sec[0x04..0x08], &0u32.to_le_bytes());
        assert_eq!(&data_sec[0x08..0x10], b"MIDPAYLD");
        assert_eq!(&data_sec[0xFFC..0x1000], &10u32.to_le_bytes());
        log_img.stage_dirty_log(log_guid, &log_entry)?;
        assert!(log_img.is_dirty());

        // Write must fail while dirty.
        let write_err = log_img.write_at(0, b"BLOCKED").err();
        assert!(write_err.is_some());
        assert!(write_err
            .map(|e| e.to_string().contains("DirtyLogRequiresReplay"))
            .unwrap_or(false));

        // Replay clears LogGuid and applies both ops.
        let replayed = log_img.replay_log()?;
        assert_eq!(replayed, 1);
        assert!(!log_img.is_dirty());

        let mut zero_check = [0xFFu8; 4096];
        log_img.read_at(0, &mut zero_check)?;
        assert!(zero_check.iter().all(|&b| b == 0));

        let mut data_check = [0u8; 4096];
        log_img.read_at(4096, &mut data_check)?;
        assert_eq!(data_check, sec4k);

        // Writes succeed again after replay.
        log_img.write_at(8192, b"AFTER-REPLAY")?;
        let mut after_buf = [0u8; 12];
        log_img.read_at(8192, &mut after_buf)?;
        assert_eq!(&after_buf, b"AFTER-REPLAY");

        // Ensure VHDX_HEADER_SIZE constant stays exercised.
        assert_eq!(VHDX_HEADER_SIZE, 0x1000);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
