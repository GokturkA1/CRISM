//! Verification tests for all 10 Dirty-Room 26H2 synthetic golden vectors
//! (`tests/vectors/addendum/manifest_addendum.json`).

use std::fs;
use std::path::PathBuf;

use crism_core::codecs::delta::{self, DeltaHeader, CALG_SHA1, CALG_SHA_256};
use crism_core::codecs::lzms;
use crism_core::codecs::lzx::{self, LzxFraming, WIM_WINDOW_SIZE};
use crism_core::codecs::xpress_huff;
use crism_core::wim::header::{
    WimCompression, FLAG_METADATA_ONLY, WIM_VERSION_V0_14_SOLID, WIM_VERSION_V1_13,
};
use crism_core::wim::resource::{sha1_digest, RES_FLAG_METADATA, RES_FLAG_SOLID};
use crism_core::wim::WimReader;
use crism_hive::regf::lh_hash;
use crism_hive::RegfHive;
use crism_types::vectors::sha256_file;
use crism_types::ErrorCategory;
use serde_json::Value;

fn new_vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/addendum")
}

#[test]
fn addendum_manifest_all_9_vectors_and_sha256_verify(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let dir = new_vectors_dir();
    let manifest_raw = fs::read_to_string(dir.join("manifest_addendum.json"))?;
    let manifest: Value = serde_json::from_str(&manifest_raw)?;
    let vectors = manifest["vectors"]
        .as_array()
        .ok_or("missing vectors array")?;
    assert_eq!(vectors.len(), 10, "expected exactly 10 addendum vectors");

    let mut unique_files = std::collections::BTreeSet::new();
    for v in vectors {
        for (file_k, size_k, sha_k) in [
            ("file", "size", "sha256"),
            ("raw_file", "raw_size", "raw_sha256"),
            ("comp_file", "comp_size", "comp_sha256"),
            ("source_file", "source_size", "source_sha256"),
            ("target_file", "target_size", "target_sha256"),
            ("delta_file", "delta_size", "delta_sha256"),
        ] {
            if let Some(fname) = v.get(file_k).and_then(|x| x.as_str()) {
                let p = dir.join(fname);
                let meta = fs::metadata(&p)?;
                let expected_size = v[size_k].as_u64().ok_or("missing size")?;
                let expected_sha = v[sha_k].as_str().ok_or("missing sha256")?;
                assert_eq!(meta.len(), expected_size, "size mismatch for {fname}");
                let (actual_size, actual_sha) = sha256_file(&p)?;
                assert_eq!(actual_size, expected_size, "size mismatch for {fname}");
                assert_eq!(actual_sha, expected_sha, "sha256 mismatch for {fname}");
                let _ = meta;
                unique_files.insert(fname.to_string());
            }
        }
    }
    assert_eq!(unique_files.len(), 16, "expected 16 unique binary files");
    Ok(())
}

#[test]
fn xpress_huff_nb16_boundary_decodes_bit_exact(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let dir = new_vectors_dir();
    let raw = fs::read(dir.join("xpress_huff_nb16_boundary.raw.bin"))?;
    let comp = fs::read(dir.join("xpress_huff_nb16_boundary.comp.bin"))?;
    let decoded = xpress_huff::decompress(&comp, raw.len())?;
    assert_eq!(decoded, raw);
    // Also confirm encoder round-trip on the boundary payload.
    let recompressed = xpress_huff::compress(&raw)?;
    assert_eq!(xpress_huff::decompress(&recompressed, raw.len())?, raw);
    Ok(())
}

#[test]
fn lzms_x86_rip_rel_decodes_bit_exact() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let dir = new_vectors_dir();
    let raw = fs::read(dir.join("lzms_x86_rip_rel.raw.bin"))?;
    let comp = fs::read(dir.join("lzms_x86_rip_rel.lzms"))?;
    let decoded = lzms::decompress(&comp, raw.len())?;
    assert_eq!(decoded, raw);
    Ok(())
}

#[test]
fn lzx_wim_32k_decodes_bit_exact() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let dir = new_vectors_dir();
    let raw = fs::read(dir.join("lzx_wim_32k.raw.bin"))?;
    let comp = fs::read(dir.join("lzx_wim_32k.comp.bin"))?;
    let decoded = lzx::decompress(&comp, raw.len(), WIM_WINDOW_SIZE, LzxFraming::Wim)?;
    assert_eq!(decoded, raw);
    Ok(())
}

#[test]
fn pa30_addendum_vectors_parse_headers_and_gate_body(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let dir = new_vectors_dir();
    let cases = [
        ("pa30_intra.delta.pa30", CALG_SHA_256, true),
        ("pa30_inter_sha1.delta.pa30", CALG_SHA1, false),
        ("pa30_inter_sha256.delta.pa30", CALG_SHA_256, true),
    ];
    for (fname, expected_alg, expect_ft_zero) in cases {
        let bytes = fs::read(dir.join(fname))?;
        let hdr = delta::parse_header(&bytes)?;
        match hdr {
            DeltaHeader::Pa30(h) => {
                assert_eq!(h.raw_prefix_bits, 0, "first3 must be 0b000 for {fname}");
                assert_eq!(
                    h.hash_alg_id, expected_alg,
                    "HashAlgId mismatch for {fname}"
                );
                if expect_ft_zero {
                    assert_eq!(h.file_time, 0, "FileTime must be 0 for {fname}");
                }
            }
            DeltaHeader::Pa31(_) => return Err("expected PA30 header".into()),
        }
        let err = delta::apply_delta(&[], &bytes)
            .err()
            .ok_or("expected err")?;
        assert_eq!(err.category(), ErrorCategory::Unsupported);
    }
    Ok(())
}

#[test]
fn dism_lzx_xpress_huff_and_solid_esd_vectors_verify_end_to_end(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let dir = new_vectors_dir();

    // 1. dism_lzx_sample.wim (26H2 DISM /Compress:max)
    let mut lzx_wim = WimReader::open(&dir.join("dism_lzx_sample.wim"))?;
    assert_eq!(lzx_wim.header.version, WIM_VERSION_V1_13);
    assert_eq!(lzx_wim.header.compression, WimCompression::Lzx);
    lzx_wim.verify_integrity()?;
    let lzx_meta = lzx_wim.read_image_metadata(1)?;
    let walked = lzx_meta.root.walk();
    let paths: Vec<String> = walked.iter().map(|(p, _)| p.clone()).collect();
    assert!(
        paths.iter().any(|p| p == "sub/alpha.txt"),
        "paths={paths:?}"
    );
    assert!(
        paths.iter().any(|p| p == "sub/alpha_link.txt"),
        "paths={paths:?}"
    );
    assert!(paths.iter().any(|p| p == "sub/beta.bin"), "paths={paths:?}");
    assert!(paths.iter().any(|p| p == "empty"), "paths={paths:?}");

    let alpha = walked
        .iter()
        .find(|(p, _)| p == "sub/alpha.txt")
        .ok_or("no alpha")?
        .1;
    let alpha_link = walked
        .iter()
        .find(|(p, _)| p == "sub/alpha_link.txt")
        .ok_or("no alpha_link")?
        .1;
    assert_eq!(alpha.hardlink_id(), alpha_link.hardlink_id());
    assert!(alpha.hardlink_id().is_some());
    assert_eq!(
        lzx_wim.read_resource_by_hash(&alpha.primary_hash())?.len(),
        8200
    );

    let beta = walked
        .iter()
        .find(|(p, _)| p == "sub/beta.bin")
        .ok_or("no beta")?
        .1;
    let meta_stream = beta
        .streams
        .iter()
        .find(|s| s.name == "meta")
        .ok_or("missing :meta ADS on sub/beta.bin")?;
    let meta_bytes = lzx_wim.read_resource_by_hash(&meta_stream.hash)?;
    assert_eq!(beta.primary_hash().len(), 20);
    assert_eq!(
        lzx_wim.read_resource_by_hash(&beta.primary_hash())?.len(),
        4096
    );
    assert_eq!(meta_bytes.len(), 18);

    // 2. dism_xpress_sample.wim (ERRATA #13: 0x20082 -> XPRESS_HUFF 0x0104)
    let mut xp_wim = WimReader::open(&dir.join("dism_xpress_sample.wim"))?;
    assert_eq!(xp_wim.header.version, WIM_VERSION_V1_13);
    assert_eq!(xp_wim.header.compression, WimCompression::Xpress);
    assert_eq!(xp_wim.header.raw_flags, 0x20082);
    xp_wim.verify_integrity()?;
    let xp_meta = xp_wim.read_image_metadata(1)?;
    let xp_walked = xp_meta.root.walk();
    let xp_alpha = xp_walked
        .iter()
        .find(|(p, _)| p == "alpha.txt")
        .ok_or("no alpha.txt in xpress wim")?
        .1;
    let xp_data = xp_wim.read_resource_by_hash(&xp_alpha.primary_hash())?;
    assert_eq!(xp_data.len(), 8200);
    assert_eq!(sha1_digest(&xp_data), xp_alpha.primary_hash());

    // 3. dism_solid_sample.esd (ERRATA #14: 0x0E00 solid sentinel + virtual offset)
    let mut esd = WimReader::open(&dir.join("dism_solid_sample.esd"))?;
    assert_eq!(esd.header.version, WIM_VERSION_V0_14_SOLID);
    assert_eq!(esd.header.compression, WimCompression::Lzms);
    esd.verify_integrity()?;
    let esd_meta = esd.read_image_metadata(1)?;
    for (p, entry) in esd_meta.root.walk() {
        if entry.is_dir() {
            continue;
        }
        let h = entry.primary_hash();
        let data = esd.read_resource_by_hash(&h)?;
        assert_eq!(sha1_digest(&data), h, "SHA-1 mismatch for ESD entry {p}");
        for s in &entry.streams {
            if !s.name.is_empty() && s.hash != [0u8; 20] {
                let sd = esd.read_resource_by_hash(&s.hash)?;
                assert_eq!(
                    sha1_digest(&sd),
                    s.hash,
                    "SHA-1 mismatch for ESD ADS {p}:{}",
                    s.name
                );
            }
        }
    }

    Ok(())
}

#[test]
fn regf_unicode_test_hive_and_invariant_lh_hash(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    // ERRATA #9: Windows invariant $UpCase preserves dotless 'ı' (U+0131).
    assert_eq!(lh_hash("ÖzelÇalışma"), 0xB3DE_D226);
    assert_eq!(lh_hash("Üğşçöı_Test"), 0x335C_2D59);

    let path = new_vectors_dir().join("regf_unicode_test.hiv");
    let hive = RegfHive::open(&path, "regf_unicode_test.hiv")?;
    let subkeys = hive.enum_keys("")?;
    for expected in [
        "ASCII_Key",
        "ÖzelÇalışma",
        "İstanbulŞehir",
        "Üğşçöı_Test",
        "日本語テスト",
    ] {
        assert!(
            subkeys.iter().any(|k| k == expected),
            "missing expected Unicode subkey '{expected}' in {subkeys:?}"
        );
    }
    Ok(())
}

#[test]
fn cli_apply_capture_compress_flags_and_swm_apply(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!("crism_errata_e2e_{}_{n}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;

    let bin = env!("CARGO_BIN_EXE_crism");
    let dism_lzx = new_vectors_dir().join("dism_lzx_sample.wim");
    let applied = tmp.join("applied");

    // 1. Apply dism_lzx_sample.wim via CLI (checks ADS in sidecar + native NTFS ADS on Windows).
    let st = Command::new(bin)
        .args([
            "image",
            "apply",
            "--file",
            &dism_lzx.to_string_lossy(),
            "--index",
            "1",
            "--apply-dir",
            &applied.to_string_lossy(),
            "--check-integrity",
        ])
        .status()?;
    assert_eq!(st.code(), Some(0));
    assert_eq!(fs::read(applied.join("sub/alpha.txt"))?.len(), 8200);
    assert_eq!(fs::read(applied.join("sub/alpha_link.txt"))?.len(), 8200);
    assert_eq!(fs::read(applied.join("sub/beta.bin"))?.len(), 4096);
    assert!(applied.join("empty").is_dir());

    let sidecar = crism_core::ntfs::SidecarStore::load(&applied)?;
    let beta_entry = sidecar
        .get_entry("sub/beta.bin")
        .ok_or("missing sub/beta.bin in sidecar")?;
    let ads = beta_entry
        .meta
        .streams
        .iter()
        .find(|s| s.name == "meta")
        .ok_or("missing :meta ADS in sidecar")?;
    assert_eq!(
        sidecar
            .get_stream_blob(&ads.sha1)
            .ok_or("missing ADS blob in sidecar")?
            .len(),
        18
    );

    #[cfg(windows)]
    {
        let native_ads = format!("{}:meta", applied.join("sub/beta.bin").to_string_lossy());
        if let Ok(bytes) = fs::read(&native_ads) {
            assert_eq!(bytes.len(), 18);
        }
    }

    // 2. Capture with --compress fast (XPRESS_HUFF), max (LZX), none, recovery (LZMS)
    //    and verify DISM XML stats + ADS + hardlink survive round-trip.
    for (mode, expected_comp) in [
        ("none", WimCompression::None),
        ("fast", WimCompression::Xpress),
        ("max", WimCompression::Lzx),
        ("recovery", WimCompression::Lzms),
    ] {
        let out_wim = tmp.join(format!("cap_{mode}.wim"));
        let st = Command::new(bin)
            .args([
                "image",
                "capture",
                "--capture-dir",
                &applied.to_string_lossy(),
                "--file",
                &out_wim.to_string_lossy(),
                "--name",
                &format!("cap-{mode}"),
                "--compress",
                mode,
            ])
            .status()?;
        assert_eq!(st.code(), Some(0), "capture --compress {mode} failed");

        let mut reader = WimReader::open(&out_wim)?;
        assert_eq!(reader.header.compression, expected_comp);
        assert!(reader.integrity.is_some(), "missing rhIntegrity on {mode}");
        reader.verify_integrity()?;
        assert!(
            reader.xml.total_bytes.is_some(),
            "missing <WIM><TOTALBYTES>"
        );
        if mode == "recovery" {
            // ERRATA_26H2_ADDENDUM.md §2.3: real solid ESD records.
            assert_eq!(reader.header.version, WIM_VERSION_V0_14_SOLID);
            let container = reader
                .lookup
                .entries
                .iter()
                .find(|e| e.res_hdr.is_solid() && e.has_zero_hash())
                .ok_or("missing solid container sentinel record")?;
            assert_eq!(container.res_hdr.flags, RES_FLAG_SOLID);
            assert_eq!(container.res_hdr.original_size, 0x0000_0001_0000_0000);
            let vfiles: Vec<_> = reader
                .lookup
                .entries
                .iter()
                .filter(|e| e.res_hdr.is_solid() && !e.has_zero_hash())
                .collect();
            assert!(!vfiles.is_empty(), "missing solid virtual file records");
            for vf in vfiles {
                assert_eq!(vf.res_hdr.flags, RES_FLAG_SOLID);
                assert_eq!(vf.res_hdr.original_size, 0);
            }
            let rec_applied = tmp.join("recovery_applied");
            let st_rec = Command::new(bin)
                .args([
                    "image",
                    "apply",
                    "--file",
                    &out_wim.to_string_lossy(),
                    "--index",
                    "1",
                    "--apply-dir",
                    &rec_applied.to_string_lossy(),
                    "--check-integrity",
                ])
                .status()?;
            assert_eq!(st_rec.code(), Some(0));
            assert_eq!(fs::read(rec_applied.join("sub/alpha.txt"))?.len(), 8200);
            assert_eq!(fs::read(rec_applied.join("sub/beta.bin"))?.len(), 4096);
            assert!(rec_applied.join("empty").is_dir());
        }
        let img_xml = &reader.xml.images[0];
        assert_eq!(img_xml.dir_count, Some(2));
        assert_eq!(img_xml.file_count, Some(3));
        assert_eq!(img_xml.total_bytes, Some(20496));
        assert_eq!(img_xml.hardlink_bytes, Some(8200));
        assert_eq!(img_xml.wimboot, Some(false));

        let meta = reader.read_image_metadata(1)?;
        // Verify empty dir liSubdirOffset points to an 8-byte zero terminator (§2.2).
        let raw_meta = reader.read_lookup_entry(
            reader
                .lookup
                .metadata_entries()
                .next()
                .ok_or("missing metadata")?,
        )?;
        let (_, root_off) = crism_core::wim::metadata::SecurityBlock::parse(&raw_meta)?;
        let root_sub = u64::from_le_bytes(
            raw_meta[root_off + 0x10..root_off + 0x18]
                .try_into()
                .map_err(|_| "slice")?,
        ) as usize;
        // First child in sorted order is "empty".
        let empty_sub = u64::from_le_bytes(
            raw_meta[root_sub + 0x10..root_sub + 0x18]
                .try_into()
                .map_err(|_| "slice")?,
        ) as usize;
        assert_ne!(empty_sub, 0, "empty dir liSubdirOffset must not be 0");
        assert_eq!(
            &raw_meta[empty_sub..empty_sub + 8],
            &0u64.to_le_bytes(),
            "empty dir liSubdirOffset must point to 8-byte zero terminator"
        );
        let beta = meta
            .root
            .walk()
            .into_iter()
            .find(|(p, _)| p == "sub/beta.bin")
            .ok_or("missing sub/beta.bin after recapture")?
            .1;
        let meta_s = beta
            .streams
            .iter()
            .find(|s| s.name == "meta")
            .ok_or("missing :meta ADS after recapture")?;
        assert_eq!(reader.read_resource_by_hash(&meta_s.hash)?.len(), 18);
    }

    // 3. Test --file-size alias on image split (`#CLI-1`).
    let split_base = tmp.join("split.swm");
    let st_split = Command::new(bin)
        .args([
            "image",
            "split",
            "--file",
            &tmp.join("cap_none.wim").to_string_lossy(),
            "--swm-file",
            &split_base.to_string_lossy(),
            "--file-size",
            "1",
        ])
        .status()?;
    assert_eq!(st_split.code(), Some(0));

    // 4. Test multi-part `.swm` apply via `--swm-file` (`#CLI-3`).
    let big_src = tmp.join("big_src.wim");
    {
        use crism_core::wim::metadata::{
            DirEntry, MetadataStream, SecurityBlock, FILE_ATTR_DIRECTORY,
        };
        use crism_core::wim::WimWriter;
        use crism_types::Guid;

        let guid: Guid = "11223344-5566-7788-99AA-BBCCDDEEFF00".parse()?;
        let mut w = WimWriter::new(WimCompression::None, 0, guid);
        let h1 = w.add_resource(vec![0x11u8; 3000]);
        let h2 = w.add_resource(vec![0x22u8; 3000]);
        w.add_image(MetadataStream {
            security_block: SecurityBlock::default(),
            root: DirEntry {
                attributes: FILE_ATTR_DIRECTORY,
                children: vec![
                    DirEntry {
                        file_name: "part_a.bin".into(),
                        attributes: 0x20,
                        hash: h1,
                        ..DirEntry::default()
                    },
                    DirEntry {
                        file_name: "part_b.bin".into(),
                        attributes: 0x20,
                        hash: h2,
                        ..DirEntry::default()
                    },
                ],
                ..DirEntry::default()
            },
        });
        w.write_to_path(&big_src)?;
    }
    let big_reader = WimReader::open(&big_src)?;
    let swm_base = tmp.join("multi.swm");
    let parts = crism_core::wim::split_wim_to_paths(&big_reader, &swm_base, 3600)?;
    assert!(
        parts.len() >= 2,
        "expected multi-part SWM, got {}",
        parts.len()
    );
    // ERRATA_26H2_ADDENDUM.md §2.4: Part 1 carries FLAG_METADATA_ONLY & xml METADATA flag.
    let p1 = WimReader::open(&parts[0])?;
    let p2 = WimReader::open(&parts[1])?;
    assert_ne!(p1.header.raw_flags & FLAG_METADATA_ONLY, 0);
    assert_eq!(p1.header.xml_data.flags, RES_FLAG_METADATA);
    assert_eq!(p2.header.raw_flags & FLAG_METADATA_ONLY, 0);
    assert_eq!(p2.header.xml_data.flags, RES_FLAG_METADATA);

    let swm_applied = tmp.join("swm_applied");
    let swm_pattern = tmp.join("multi*.swm");
    let st_apply = Command::new(bin)
        .args([
            "image",
            "apply",
            "--file",
            &swm_base.to_string_lossy(),
            "--swm-file",
            &swm_pattern.to_string_lossy(),
            "--index",
            "1",
            "--apply-dir",
            &swm_applied.to_string_lossy(),
        ])
        .status()?;
    assert_eq!(st_apply.code(), Some(0));
    assert_eq!(
        fs::read(swm_applied.join("part_a.bin"))?,
        vec![0x11u8; 3000]
    );
    assert_eq!(
        fs::read(swm_applied.join("part_b.bin"))?,
        vec![0x22u8; 3000]
    );

    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}
