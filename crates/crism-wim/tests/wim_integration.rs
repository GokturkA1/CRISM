//! Comprehensive M2 integration tests for `crism-wim`.

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use crism_types::vectors::{sha256_file, verify_manifest_dir};
use crism_types::{
    CipherAlgorithm, EncryptedStreamParams, ErrorCategory, ExtendedAttr, FileTime, Guid, Result,
};
use crism_wim::encrypted::open_with_default_provider;
use crism_wim::header::{
    WimCompression, WimHeader, WimVersionKind, FLAG_COMPRESS_CODEC_6, FLAG_READONLY, FLAG_RP_FIX,
    FLAG_WRITE_IN_PROGRESS, WIM_HEADER_SIZE, WIM_MAGIC, WIM_VERSION_26H2_NON_SOLID,
    WIM_VERSION_26H2_SOLID, WIM_VERSION_V1_13,
};
use crism_wim::lookup::{LookupTable, LOOKUP_ENTRY_SIZE};
use crism_wim::metadata::{
    DirEntry, LinkOrReparse, MetadataStream, SecurityBlock, StreamEntry, TaggedItem,
    FILE_ATTR_DIRECTORY, FILE_ATTR_REPARSE_POINT, NO_SECURITY_ID,
};
use crism_wim::resource::{sha1_digest, ResHdr, RES_FLAG_METADATA};
use crism_wim::solid::AltChunkHeader;
use crism_wim::swm::{split_wim, split_wim_to_paths, SwmReader};
use crism_wim::xml::{ImageXml, InstanceXml, WimXml, UTF16LE_BOM};
use crism_wim::{atomic_write_file, empty_metadata_stream, WimReader, WimWriter};

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("vectors")
        .join("base")
}

fn temp_test_dir(tag: &str) -> Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("crism_wim_test_{}_{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn golden_sample_wim_full_verification() -> Result<()> {
    let dir = vectors_dir();
    let report = verify_manifest_dir(&dir)?;
    let sample_entry = report
        .vectors
        .iter()
        .find(|v| v.name == "sample_wim")
        .unwrap();
    let sample_path = dir.join(sample_entry.file.as_deref().unwrap());

    let mut reader = WimReader::open(&sample_path)?;
    assert_eq!(reader.header.version, WIM_VERSION_V1_13);
    assert_eq!(reader.header.compression, WimCompression::None);
    assert_eq!(reader.header.image_count, 1);
    assert_eq!(reader.header.part_number, 1);
    assert_eq!(reader.header.total_parts, 1);
    assert_eq!(reader.header.boot_index, 0);
    assert!(reader.header.integrity.is_zero());

    // Exact on-disk XML byte count (`1020` B incl. UTF-16LE BOM `FF FE`).
    assert_eq!(reader.raw_xml_bytes.len(), 1020);
    assert_eq!(&reader.raw_xml_bytes[..2], &UTF16LE_BOM);
    assert_eq!(reader.xml.images.len(), 1);

    let paths = reader.list_image_paths(1)?;
    assert!(paths.contains(&"dir_a".to_string()));
    assert!(paths.contains(&"dir_a/alpha.txt".to_string()));
    assert!(paths.contains(&"dir_a/beta_link.txt".to_string()));
    assert!(paths.contains(&"dir_a/gamma.bin".to_string()));
    assert!(paths.contains(&"empty_dir".to_string()));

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
    let empty_dir = find("empty_dir");

    assert!(empty_dir.is_dir());
    assert!(empty_dir.children.is_empty());

    assert_eq!(alpha.hardlink_id(), Some(1001));
    assert_eq!(beta.hardlink_id(), Some(1001));
    assert_eq!(alpha.primary_hash(), beta.primary_hash());

    let alpha_lookup = reader.lookup.find_by_hash(&alpha.primary_hash()).unwrap();
    assert_eq!(alpha_lookup.ref_count, 2);
    let alpha_bytes = reader.read_resource_by_hash(&alpha.primary_hash())?;
    assert_eq!(alpha_bytes.len(), 32_768);

    let gamma_bytes = reader.read_resource_by_hash(&gamma.primary_hash())?;
    assert_eq!(gamma_bytes.len(), 1024);

    // Verify ADS `gamma.bin:meta` (27 bytes).
    let meta_stream = gamma.streams.iter().find(|s| s.name == "meta").unwrap();
    let meta_bytes = reader.read_resource_by_hash(&meta_stream.hash)?;
    assert_eq!(meta_bytes.len(), 27);

    // Metadata re-serialization preserves root DIRENTRY alignment (0x68 = 104 B).
    let reserialized = meta.to_bytes()?;
    let reparsed = MetadataStream::parse(&reserialized)?;
    assert_eq!(reparsed.root.walk().len(), walked.len());

    Ok(())
}

#[test]
fn v1_13_roundtrip_all_codecs_sd_tag3_integrity_and_reparse() -> Result<()> {
    let configs = [
        (WimCompression::None, 0),
        (WimCompression::Xpress, 0x8000),
        (WimCompression::XpressHuff, 0x1000),
        (WimCompression::XpressHuff, 0x2000),
        (WimCompression::XpressHuff, 0x8000),
        (WimCompression::Lzx, 0x8000),
    ];

    let payload_a = b"crism-wim-roundtrip-alpha-payload-".repeat(200);
    let payload_b = vec![0x7Du8; 4096];
    let ads_payload = b"alternate-stream-content".to_vec();
    // Deliberately non-canonical security descriptor blob to prove byte-for-byte preservation.
    let raw_sd_blob = vec![
        0x01, 0x00, 0x04, 0x80, 0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x37, 0xCA, 0xFE, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
    ];
    let tag3_raw = vec![
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x01,
    ];
    let obj_id = [0x44u8; 64];

    for (comp, chunk_size) in configs {
        let guid: Guid = "11223344-5566-7788-99AA-BBCCDDEEFF00".parse()?;
        let mut writer = WimWriter::new(comp, chunk_size, guid);
        writer.set_write_integrity(true);
        writer.integrity_chunk_size = 4096;
        writer.header.boot_index = 1;
        writer.header.set_flag(FLAG_RP_FIX, true);

        let h_a = writer.add_resource(payload_a.clone());
        let _h_a_dup = writer.add_resource(payload_a.clone()); // single-instancing ref_count = 2
        let h_b = writer.add_resource(payload_b.clone());
        let h_ads = writer.add_resource(ads_payload.clone());

        let meta = MetadataStream {
            security_block: SecurityBlock {
                descriptors: vec![raw_sd_blob.clone()],
            },
            root: DirEntry {
                attributes: FILE_ATTR_DIRECTORY,
                security_id: 0,
                children: vec![
                    DirEntry {
                        file_name: "zebra.bin".to_string(),
                        attributes: 0x20,
                        security_id: 0,
                        hash: h_a,
                        link_or_reparse: LinkOrReparse::HardLink(77),
                        tagged_items: vec![
                            TaggedItem::ObjectId(obj_id),
                            TaggedItem::ExtendedAttrs(vec![ExtendedAttr {
                                name: "user.crism".to_string(),
                                flags: 0,
                                value: b"ea-val".to_vec(),
                            }]),
                            TaggedItem::RawTag3(tag3_raw.clone()),
                        ],
                        ..DirEntry::default()
                    },
                    DirEntry {
                        file_name: "Alpha.bin".to_string(),
                        short_name: "ALPHA.BIN".to_string(),
                        attributes: 0x20,
                        security_id: 0,
                        hash: h_b,
                        streams: vec![StreamEntry {
                            reserved: 0,
                            hash: h_ads,
                            name: "meta".to_string(),
                        }],
                        ..DirEntry::default()
                    },
                    // Reparse + hardlink attribute conflict -> reparse must take priority.
                    DirEntry {
                        file_name: "link.sym".to_string(),
                        attributes: FILE_ATTR_REPARSE_POINT | 0x20,
                        security_id: NO_SECURITY_ID,
                        hash: h_a,
                        link_or_reparse: LinkOrReparse::Reparse {
                            tag: 0xA000_000C,
                            reserved: 0x0001,
                        },
                        ..DirEntry::default()
                    },
                    DirEntry {
                        file_name: "case_dir".to_string(),
                        attributes: FILE_ATTR_DIRECTORY,
                        security_id: NO_SECURITY_ID,
                        tagged_items: vec![TaggedItem::CaseSensitive([1, 0, 0, 0])],
                        ..DirEntry::default()
                    },
                ],
                ..DirEntry::default()
            },
        };

        writer.add_image(meta);
        writer.xml = WimXml {
            total_bytes: Some(12345),
            images: vec![ImageXml {
                index: 1,
                name: Some("TestImage".to_string()),
                creation_time: Some(FileTime::from_parts(0x01DB_0001, 0x0203_0405)),
                extra_elements: vec!["<CUSTOM_OS_TAG>keep-me</CUSTOM_OS_TAG>".to_string()],
                ..ImageXml::default()
            }],
            extra_elements: Vec::new(),
        };

        let bytes = writer.to_bytes()?;
        let mut reader = WimReader::from_bytes(bytes, "roundtrip.wim", 1024 * 1024)?;
        assert_eq!(reader.header.compression, comp);
        assert_eq!(reader.header.guid, guid);
        assert_eq!(reader.header.boot_index, 1);
        assert!(reader.header.has_rp_fix());
        reader.verify_integrity()?;

        // Check preserved extra XML element and uppercase 0x{:08X} FILETIME formatting.
        let xml_utf8 = reader.xml.to_utf8()?;
        assert!(xml_utf8.contains("<CUSTOM_OS_TAG>keep-me</CUSTOM_OS_TAG>"));
        assert!(xml_utf8.contains("0x01DB0001"));

        let parsed_meta = reader.read_image_metadata(1)?;
        // Sibling sorting: Alpha.bin < case_dir < link.sym < zebra.bin (UTF-16LE CI).
        let names: Vec<&str> = parsed_meta
            .root
            .children
            .iter()
            .map(|c| c.file_name.as_str())
            .collect();
        assert_eq!(
            names,
            vec!["Alpha.bin", "case_dir", "link.sym", "zebra.bin"]
        );

        // Byte-for-byte security descriptor preservation.
        assert_eq!(
            parsed_meta.security_block.descriptors,
            vec![raw_sd_blob.clone()]
        );

        // Tag 1, Tag 2, Tag 3 (raw passthrough), Tag 4 verified.
        let zebra = &parsed_meta.root.children[3];
        assert!(zebra.tagged_items.contains(&TaggedItem::ObjectId(obj_id)));
        assert!(zebra
            .tagged_items
            .contains(&TaggedItem::RawTag3(tag3_raw.clone())));
        assert!(zebra
            .tagged_items
            .iter()
            .any(|t| matches!(t, TaggedItem::ExtendedAttrs(_))));
        assert!(parsed_meta.root.children[1]
            .tagged_items
            .contains(&TaggedItem::CaseSensitive([1, 0, 0, 0])));

        // Reparse takes priority over hardlink.
        let link = &parsed_meta.root.children[2];
        assert!(link.is_reparse());
        assert_eq!(link.hardlink_id(), None);
        assert_eq!(
            link.link_or_reparse,
            LinkOrReparse::Reparse {
                tag: 0xA000_000C,
                reserved: 0x0001
            }
        );

        // Verify payloads & ADS.
        let alpha = &parsed_meta.root.children[0];
        assert_eq!(alpha.short_name, "ALPHA.BIN");
        assert_eq!(alpha.hash, [0u8; 20], "primary hash moved to streams[0]");
        assert_eq!(
            reader.read_resource_by_hash(&alpha.primary_hash())?,
            payload_b
        );
        let ads = alpha.streams.iter().find(|s| s.name == "meta").unwrap();
        assert_eq!(reader.read_resource_by_hash(&ads.hash)?, ads_payload);
        assert_eq!(reader.read_resource_by_hash(&h_a)?, payload_a);
    }

    Ok(())
}

#[test]
fn v0_14_solid_esd_lzms_cross_chunk_roundtrip() -> Result<()> {
    let guid: Guid = "AABBCCDD-1122-3344-5566-778899AABBCC".parse()?;
    let mut writer = WimWriter::new_solid_esd(4096, guid);
    writer.set_write_integrity(true);
    writer.add_image(empty_metadata_stream());
    writer.xml = WimXml {
        images: vec![ImageXml {
            index: 1,
            name: Some("SolidEsd".to_string()),
            ..ImageXml::default()
        }],
        ..WimXml::default()
    };

    // 10 KiB payload spanning 3 solid LZMS chunks (4K + 4K + 2K).
    let mut solid_payload = Vec::with_capacity(10_240);
    for i in 0..10_240usize {
        solid_payload.push(((i * 13 + (i / 64)) & 0xFF) as u8);
    }

    let esd_bytes = writer.to_solid_esd_bytes(&solid_payload)?;
    // Use tiny LRU cache budget (8 KiB) to exercise eviction across 3 chunks.
    let mut reader = WimReader::from_bytes(esd_bytes, "test.esd", 8192)?;
    assert_eq!(reader.header.version_kind, WimVersionKind::V0_14Solid);
    assert_eq!(reader.header.compression, WimCompression::Lzms);
    reader.verify_integrity()?;

    // Cross-chunk slice spanning chunks 0, 1, and 2.
    let slice = reader.read_solid_range(3000, 6000)?;
    assert_eq!(slice, solid_payload[3000..9000]);
    let full = reader.read_solid_range(0, solid_payload.len() as u64)?;
    assert_eq!(full, solid_payload);

    Ok(())
}

#[test]
fn multi_instance_26h2_header_and_xml_passthrough() -> Result<()> {
    for ver in [WIM_VERSION_26H2_NON_SOLID, WIM_VERSION_26H2_SOLID] {
        let guid: Guid = "01020304-0506-0708-090A-0B0C0D0E0F10".parse()?;
        let mut header = WimHeader::new(ver, WimCompression::Lzx, 0x8000, guid, 1);
        header.multi_instance_flags_hi = 0xBEEF;
        header.unused = [0xA5; 60];

        let mut writer = WimWriter::with_header(header);
        writer.add_image(empty_metadata_stream());
        writer.xml = WimXml {
            images: vec![ImageXml {
                index: 1,
                name: Some("Win26H2".to_string()),
                instances: vec![InstanceXml {
                    index: 1,
                    dir_count: Some(12),
                    file_count: Some(34),
                    total_bytes: Some(56789),
                    hardlink_bytes: Some(1024),
                    creation_time: Some(FileTime::from_parts(0x01DC_0000, 0x1111_2222)),
                    last_modification_time: Some(FileTime::from_parts(0x01DC_0000, 0x3333_4444)),
                    extra_elements: vec!["<INST_EXTRA>ok</INST_EXTRA>".to_string()],
                }],
                ..ImageXml::default()
            }],
            ..WimXml::default()
        };

        let bytes = writer.to_bytes()?;
        let reader = WimReader::from_bytes(bytes, "multi.wim", 1024 * 1024)?;
        assert_eq!(reader.header.version, ver);
        assert_eq!(reader.header.compression, WimCompression::Lzx);
        assert_eq!(reader.header.multi_instance_flags_hi, 0xBEEF);
        assert_eq!(reader.header.unused, [0xA5; 60]);
        assert!(reader.header.version_kind.is_multi_instance());
        assert_eq!(reader.xml.images[0].instances.len(), 1);
        assert_eq!(reader.xml.images[0].instances[0].file_count, Some(34));
        assert!(reader
            .xml
            .to_utf8()?
            .contains("<INST_EXTRA>ok</INST_EXTRA>"));
    }

    Ok(())
}

#[test]
fn swm_3_part_split_merge_and_edge_cases() -> Result<()> {
    let guid: Guid = "FEDCBA98-7654-3210-0123-456789ABCDEF".parse()?;
    let mut writer = WimWriter::new(WimCompression::None, 0, guid);
    writer.header.boot_index = 1;

    let res1 = vec![0x11u8; 3000];
    let res2 = vec![0x22u8; 3000];
    let res3_huge = vec![0x33u8; 7000]; // exceeds max_part_bytes; must remain unsplit alone
    let h1 = writer.add_resource(res1.clone());
    let h2 = writer.add_resource(res2.clone());
    let h3 = writer.add_resource(res3_huge.clone());

    let mut meta = empty_metadata_stream();
    meta.root.children.push(DirEntry {
        file_name: "a.bin".to_string(),
        hash: h1,
        ..DirEntry::default()
    });
    meta.root.children.push(DirEntry {
        file_name: "b.bin".to_string(),
        hash: h2,
        ..DirEntry::default()
    });
    meta.root.children.push(DirEntry {
        file_name: "huge.bin".to_string(),
        hash: h3,
        ..DirEntry::default()
    });
    writer.add_image(meta);
    writer.xml = WimXml {
        images: vec![ImageXml {
            index: 1,
            name: Some("SplitTest".to_string()),
            ..ImageXml::default()
        }],
        ..WimXml::default()
    };

    let full_bytes = writer.to_bytes()?;
    let full_reader = WimReader::from_bytes(full_bytes, "source.wim", 1024 * 1024)?;

    let parts = split_wim(&full_reader, 4500)?;
    assert!(parts.len() >= 3, "expected >= 3 parts, got {}", parts.len());

    let dir = temp_test_dir("swm")?;
    let base_swm = dir.join("foo.swm");
    let written = split_wim_to_paths(&full_reader, &base_swm, 4500)?;
    assert_eq!(written.len(), parts.len());
    assert!(written[0].ends_with("foo.swm"));
    assert!(written[1].ends_with("foo2.swm"));
    assert!(written[2].ends_with("foo3.swm"));

    let swm = SwmReader::open(&base_swm)?;
    assert_eq!(swm.guid, guid);
    assert_eq!(swm.read_resource_by_hash(&h1)?, res1);
    assert_eq!(swm.read_resource_by_hash(&h2)?, res2);
    assert_eq!(swm.read_resource_by_hash(&h3)?, res3_huge);
    assert_eq!(swm.read_image_metadata(1)?.root.children.len(), 3);

    // Missing part triggers FileNotFound.
    fs::remove_file(&written[1])?;
    let missing_err = SwmReader::open(&base_swm).unwrap_err();
    assert_eq!(missing_err.category(), ErrorCategory::FileNotFound);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn atomic_write_preserves_original_on_error() -> Result<()> {
    let dir = temp_test_dir("atomic")?;
    let target = dir.join("orig.wim");
    let orig_data = b"original-immutable-payload";
    atomic_write_file(&target, orig_data)?;
    let (orig_sz, orig_sha) = sha256_file(&target)?;

    // Attempt atomic write to a directory path (guaranteed rename failure).
    let dir_target = dir.join("is_a_dir");
    fs::create_dir_all(&dir_target)?;
    assert!(atomic_write_file(&dir_target, b"bad").is_err());

    // Original file remains untouched byte-for-byte.
    let (after_sz, after_sha) = sha256_file(&target)?;
    assert_eq!(orig_sz, after_sz);
    assert_eq!(orig_sha, after_sha);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn negative_and_adversarial_wim_inputs() {
    // Bad magic.
    let mut bad_magic = vec![0u8; WIM_HEADER_SIZE];
    bad_magic[0..8].copy_from_slice(b"NOTAWIM!");
    assert_eq!(
        WimHeader::parse(&bad_magic, bad_magic.len() as u64, "bad")
            .unwrap_err()
            .category(),
        ErrorCategory::BadFormat
    );

    // cbSize < 0xD0.
    let mut small_cb = vec![0u8; WIM_HEADER_SIZE];
    small_cb[0..8].copy_from_slice(&WIM_MAGIC);
    small_cb[0x08..0x0C].copy_from_slice(&0xC0u32.to_le_bytes());
    assert!(WimHeader::parse(&small_cb, small_cb.len() as u64, "small").is_err());

    // Invalid dwCompressionSize for v1.13.
    let mut bad_cs = vec![0u8; WIM_HEADER_SIZE];
    bad_cs[0..8].copy_from_slice(&WIM_MAGIC);
    bad_cs[0x08..0x0C].copy_from_slice(&(WIM_HEADER_SIZE as u32).to_le_bytes());
    bad_cs[0x0C..0x10].copy_from_slice(&WIM_VERSION_V1_13.to_le_bytes());
    bad_cs[0x14..0x18].copy_from_slice(&0x4000u32.to_le_bytes());
    assert!(WimHeader::parse(&bad_cs, bad_cs.len() as u64, "badcs").is_err());

    // Codec 6 (standard 0x00400000 and 26H2 shifted 0x0040) -> UnsupportedCompression.
    let mut c6 = bad_cs.clone();
    c6[0x10..0x14].copy_from_slice(&FLAG_COMPRESS_CODEC_6.to_le_bytes());
    c6[0x14..0x18].copy_from_slice(&0x8000u32.to_le_bytes());
    assert_eq!(
        WimHeader::parse(&c6, c6.len() as u64, "c6")
            .unwrap_err()
            .category(),
        ErrorCategory::Unsupported
    );

    let mut c6_26h2 = c6.clone();
    c6_26h2[0x0C..0x10].copy_from_slice(&WIM_VERSION_26H2_NON_SOLID.to_le_bytes());
    c6_26h2[0x10..0x14].copy_from_slice(&0x0040u32.to_le_bytes());
    assert_eq!(
        WimHeader::parse(&c6_26h2, c6_26h2.len() as u64, "c6_26h2")
            .unwrap_err()
            .category(),
        ErrorCategory::Unsupported
    );

    // Overflowing RESHDR.
    let overflow_hdr = ResHdr {
        size: 100,
        flags: 0,
        offset: u64::MAX - 10,
        original_size: 100,
    };
    assert!(overflow_hdr.validate_bounds(1024, "test").is_err());

    // metadata.dwRefCount mismatch.
    let mut lt = vec![0u8; LOOKUP_ENTRY_SIZE];
    let meta_res = ResHdr {
        size: 10,
        flags: RES_FLAG_METADATA,
        offset: 0,
        original_size: 10,
    };
    lt[0..24].copy_from_slice(&meta_res.to_bytes());
    lt[0x18..0x1A].copy_from_slice(&1u16.to_le_bytes());
    lt[0x1A..0x1E].copy_from_slice(&2u32.to_le_bytes()); // ref_count=2
    lt[0x1E..0x32].copy_from_slice(&sha1_digest(b"m"));
    assert!(LookupTable::parse(&lt, 1, 1).is_err());

    // SECURITYBLOCK liSizes[0] >> 32 != 0.
    let mut bad_sec_hi = vec![0u8; 24];
    bad_sec_hi[0..4].copy_from_slice(&16u32.to_le_bytes());
    bad_sec_hi[4..8].copy_from_slice(&1u32.to_le_bytes());
    bad_sec_hi[8..16].copy_from_slice(&(1u64 << 32).to_le_bytes());
    assert!(SecurityBlock::parse(&bad_sec_hi).is_err());

    // SECURITYBLOCK padding >= 8.
    let mut bad_sec_pad = vec![0u8; 32];
    bad_sec_pad[0..4].copy_from_slice(&16u32.to_le_bytes());
    bad_sec_pad[4..8].copy_from_slice(&0u32.to_le_bytes());
    assert!(SecurityBlock::parse(&bad_sec_pad).is_err());

    // Odd wStreamNameLength in STREAMENTRY.
    let mut bad_stream = vec![0u8; 8 + 104 + 40 + 8];
    bad_stream[0..4].copy_from_slice(&8u32.to_le_bytes());
    bad_stream[8..16].copy_from_slice(&104u64.to_le_bytes());
    bad_stream[8 + 0x60..8 + 0x62].copy_from_slice(&1u16.to_le_bytes()); // wStreams = 1
    let s_off = 8 + 104;
    bad_stream[s_off..s_off + 8].copy_from_slice(&40u64.to_le_bytes());
    bad_stream[s_off + 0x24..s_off + 0x26].copy_from_slice(&3u16.to_le_bytes()); // odd!
    assert!(MetadataStream::parse(&bad_stream).is_err());

    // ALT_CHUNK_HEADER.ChunkSize == 0.
    let bad_solid = vec![0u8; 32];
    assert!(AltChunkHeader::parse(&bad_solid).is_err());

    // WRITE_IN_PROGRESS opens with warning (not rejected).
    let mut wip_writer = WimWriter::new(WimCompression::None, 0, Guid::NIL);
    wip_writer
        .header
        .set_flag(FLAG_WRITE_IN_PROGRESS | FLAG_READONLY, true);
    wip_writer.add_image(empty_metadata_stream());
    let wip_bytes = wip_writer.to_bytes().unwrap();
    let wip_reader = WimReader::from_bytes(wip_bytes, "wip.wim", 4096).unwrap();
    assert!(!wip_reader.warnings.is_empty());
    assert!(wip_reader.header.is_readonly());

    // Corrupted SHA-1 integrity chunk rejected.
    let mut int_writer = WimWriter::new(WimCompression::None, 0, Guid::NIL);
    int_writer.set_write_integrity(true);
    int_writer.add_resource(vec![0xAB; 512]);
    int_writer.add_image(empty_metadata_stream());
    let mut int_bytes = int_writer.to_bytes().unwrap();
    int_bytes[WIM_HEADER_SIZE + 10] ^= 0xFF;
    let bad_int_reader = WimReader::from_bytes(int_bytes, "badint.wim", 4096).unwrap();
    assert_eq!(
        bad_int_reader.verify_integrity().unwrap_err().category(),
        ErrorCategory::InvalidData
    );

    // Unconfigured EncryptedStreamProvider returns Unsupported (50).
    let params = EncryptedStreamParams {
        algorithm: CipherAlgorithm::Aes256Ctr,
        key: vec![0u8; 32],
        iv_or_nonce: None,
        header_offset: 0,
    };
    let enc_err =
        open_with_default_provider(Box::new(Cursor::new(Vec::<u8>::new())), &params).unwrap_err();
    assert_eq!(enc_err.category(), ErrorCategory::Unsupported);
    assert_eq!(enc_err.dism_exit_code(), 50);
}
