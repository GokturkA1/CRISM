//! Golden vector, synthetic round-trip, and negative/adversarial tests for `crism-codecs`.

use std::fs;
use std::path::PathBuf;

use crism_codecs::delta::{
    apply_delta, parse_header, parse_patch_prefix, DeltaHeader, LsbBitReader, CALG_SHA1,
    CALG_SHA_256,
};
use crism_codecs::{lzms, lzx, xpress_huff, xpress_plain};
use crism_types::vectors::{bytes_to_hex_lower, verify_manifest_dir};
use crism_types::{ErrorCategory, Result};

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("vectors")
        .join("base")
}

fn lcg_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.push((state >> 33) as u8);
    }
    out
}

fn repetitive_text(len: usize) -> Vec<u8> {
    const PATTERN: &[u8] = b"crism-clean-room-codec-verification-line-0123456789ABCDEF\n";
    PATTERN.iter().copied().cycle().take(len).collect()
}

fn x86_like_bytes(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut i = 0usize;
    while out.len() < len {
        match i % 4 {
            0 => {
                // CALL rel32
                out.push(0xE8);
                let rel = ((i as i32) * 17) & 0x0FFF;
                out.extend_from_slice(&rel.to_le_bytes());
            }
            1 => {
                // MOV rax, [rip+disp32]
                out.extend_from_slice(&[0x48, 0x8B, 0x05]);
                let disp = ((i as i32) * 13) & 0x0FFF;
                out.extend_from_slice(&disp.to_le_bytes());
            }
            2 => {
                // LEA rcx, [rip+disp32]
                out.extend_from_slice(&[0x48, 0x8D, 0x0D]);
                let disp = ((i as i32) * 7) & 0x0FFF;
                out.extend_from_slice(&disp.to_le_bytes());
            }
            _ => {
                // CALL [rip+disp32] + padding
                out.extend_from_slice(&[0xFF, 0x15, 0x10, 0x00, 0x00, 0x00, 0x90, 0xC3]);
            }
        }
        i += 1;
    }
    out.truncate(len);
    out
}

#[test]
fn golden_17_codec_vectors_decode_bit_exact() -> Result<()> {
    let dir = vectors_dir();
    let report = verify_manifest_dir(&dir)?;
    let mut codec_checked = 0usize;

    for entry in &report.vectors {
        match entry.format.as_str() {
            "xpress_plain" => {
                let raw = fs::read(dir.join(entry.raw_file.as_deref().unwrap()))?;
                let comp = fs::read(dir.join(entry.comp_file.as_deref().unwrap()))?;
                let decoded = xpress_plain::decompress(&comp, raw.len())?;
                assert_eq!(
                    decoded, raw,
                    "xpress_plain decode mismatch for {}",
                    entry.name
                );
                codec_checked += 1;
            }
            "xpress_huffman" => {
                let raw = fs::read(dir.join(entry.raw_file.as_deref().unwrap()))?;
                let comp = fs::read(dir.join(entry.comp_file.as_deref().unwrap()))?;
                let decoded = xpress_huff::decompress(&comp, raw.len())?;
                assert_eq!(
                    decoded, raw,
                    "xpress_huff decode mismatch for {}",
                    entry.name
                );
                codec_checked += 1;
            }
            "lzx_15_32k" => {
                let raw = fs::read(dir.join(entry.raw_file.as_deref().unwrap()))?;
                let comp = fs::read(dir.join(entry.comp_file.as_deref().unwrap()))?;
                let decoded = lzx::decompress(&comp, raw.len(), 32768, lzx::LzxFraming::Cab)?;
                assert_eq!(decoded, raw, "lzx decode mismatch for {}", entry.name);
                codec_checked += 1;
            }
            "lzms_raw" => {
                let raw = fs::read(dir.join(entry.raw_file.as_deref().unwrap()))?;
                let comp = fs::read(dir.join(entry.comp_file.as_deref().unwrap()))?;
                let decoded = lzms::decompress(&comp, raw.len())?;
                assert_eq!(decoded, raw, "lzms decode mismatch for {}", entry.name);
                codec_checked += 1;
            }
            _ => {}
        }
    }

    assert_eq!(codec_checked, 17);
    Ok(())
}

#[test]
fn golden_2_pa30_vectors_parse_header_and_gate_patch_body() -> Result<()> {
    let dir = vectors_dir();
    let report = verify_manifest_dir(&dir)?;
    let mut delta_checked = 0usize;
    let mut patch_buffers = Vec::new();

    for entry in &report.vectors {
        if entry.format != "msdelta_pa30" && entry.format != "updatecompression_pa30_sha256" {
            continue;
        }
        let source = fs::read(dir.join(entry.source_file.as_deref().unwrap()))?;
        let target = fs::read(dir.join(entry.target_file.as_deref().unwrap()))?;
        let delta = fs::read(dir.join(entry.delta_file.as_deref().unwrap()))?;

        let DeltaHeader::Pa30(header) = parse_header(&delta)? else {
            panic!("expected PA30 header for {}", entry.name);
        };
        assert_eq!(header.raw_prefix_bits, 0);
        assert_eq!(header.version, 1);
        assert_eq!(header.file_type, 1); // DELTA_FILE_TYPE_RAW
        assert_eq!(header.flags, 0);
        assert_eq!(header.target_size as usize, target.len());
        assert!(header.preprocess_buffer.is_empty());
        assert_eq!(header.patch_buffer.len(), 77);

        if entry.format == "msdelta_pa30" {
            assert_eq!(header.hash_alg_id, CALG_SHA1);
            assert_eq!(header.target_hash.len(), 20);
        } else {
            assert_eq!(header.hash_alg_id, CALG_SHA_256);
            assert_eq!(header.target_hash.len(), 32);
            assert_eq!(
                header.file_time, 0,
                "26H2 UpdateCompression writes FileTime = 0"
            );
            assert_eq!(
                bytes_to_hex_lower(&header.target_hash),
                entry.target_sha256.as_deref().unwrap()
            );
        }

        // Clean-room gate: `PatchBuffer` starts with `0xB7` (non-zero first BitReadInt),
        // so both `parse_patch_prefix` and `apply_delta` return explicit `Unsupported`
        // rather than guessing undocumented RIFT Huffman / Pseudo-LZX constants.
        let prefix_err = parse_patch_prefix(&header.patch_buffer).unwrap_err();
        assert_eq!(prefix_err.category(), ErrorCategory::Unsupported);
        let apply_err = apply_delta(&source, &delta).unwrap_err();
        assert_eq!(apply_err.category(), ErrorCategory::Unsupported);

        patch_buffers.push(header.patch_buffer);
        delta_checked += 1;
    }

    assert_eq!(delta_checked, 2);
    assert_eq!(patch_buffers[0], patch_buffers[1]);
    Ok(())
}

#[test]
fn synthetic_patch_prefix_rift_zero_default_composite() -> Result<()> {
    // BitReadInt(0) = `1` + `0000` (5 bits), followed by compositeFormat `use_default = 1` (1 bit).
    // Packed LSB-first: bits 0..6 = `1_0000_1` = 0b10_0001 = 0x21.
    let prefix = parse_patch_prefix(&[0x21, 0x00])?;
    assert_eq!(prefix.rift_entry_count, 0);
    assert!(prefix.composite.use_default);
    assert_eq!(prefix.composite.block_offsets, vec![0]);
    assert_eq!(prefix.composite.code_lengths.len(), 1);
    assert_eq!(prefix.composite.code_lengths[0].len(), 872);
    assert_eq!(prefix.composite.code_lengths[0][0], 9);
    assert_eq!(prefix.composite.code_lengths[0][424], 10);
    assert_eq!(prefix.composite.code_lengths[0][600], 8);
    assert_eq!(prefix.composite.code_lengths[0][856], 4);
    assert_eq!(prefix.payload_bit_offset, 6);
    Ok(())
}

#[test]
fn synthetic_roundtrips_all_codecs() -> Result<()> {
    let sizes = [0, 1, 6, 7, 17, 18, 280, 281, 4096, 32768, 65540, 131072];

    for &size in &sizes {
        let datasets = [
            ("rle", vec![0x42u8; size]),
            ("text", repetitive_text(size)),
            (
                "lcg",
                lcg_bytes(size, 0xC0DE_CAFE_1234_5678 ^ (size as u64)),
            ),
            ("x86", x86_like_bytes(size)),
        ];

        for (label, data) in datasets {
            // XPRESS Plain
            let xp = xpress_plain::compress(&data)?;
            let xp_dec = xpress_plain::decompress(&xp, data.len())?;
            assert_eq!(
                xp_dec, data,
                "xpress_plain round-trip failed ({label}, {size})"
            );

            // XPRESS Huffman
            let xh = xpress_huff::compress(&data)?;
            let xh_dec = xpress_huff::decompress(&xh, data.len())?;
            assert_eq!(
                xh_dec, data,
                "xpress_huff round-trip failed ({label}, {size})"
            );

            // LZX (CAB framing)
            let lc = lzx::compress(&data, lzx::LzxOptions::cab_32k())?;
            let lc_dec = lzx::decompress(&lc, data.len(), 32768, lzx::LzxFraming::Cab)?;
            assert_eq!(lc_dec, data, "lzx CAB round-trip failed ({label}, {size})");

            // LZX (WIM framing)
            let lw = lzx::compress(&data, lzx::LzxOptions::wim())?;
            let lw_dec = lzx::decompress(&lw, data.len(), 32768, lzx::LzxFraming::Wim)?;
            assert_eq!(lw_dec, data, "lzx WIM round-trip failed ({label}, {size})");

            // LZMS
            let lz = lzms::compress(&data)?;
            let lz_dec = lzms::decompress(&lz, data.len())?;
            assert_eq!(lz_dec, data, "lzms round-trip failed ({label}, {size})");
        }
    }

    Ok(())
}

#[test]
fn xpress_huff_overflow_branches_roundtrip() -> Result<()> {
    // `b < 255` branch: match_len in 18..=272 (here 100 bytes total = 1 lit + 99 match).
    let mut b_lt_255 = vec![b'A'; 100];
    b_lt_255[99] = b'B';
    let c1 = xpress_huff::compress(&b_lt_255)?;
    assert_eq!(xpress_huff::decompress(&c1, b_lt_255.len())?, b_lt_255);

    // `b == 255, v == 0` (u32 overflow) branch: match_len >= 65539.
    let u32_rle = vec![b'Z'; 70_000];
    let c2 = xpress_huff::compress(&u32_rle)?;
    assert!(
        c2.len() < 300,
        "expected compact encoding for 70k RLE, got {}",
        c2.len()
    );
    assert_eq!(xpress_huff::decompress(&c2, u32_rle.len())?, u32_rle);

    Ok(())
}

#[test]
fn negative_and_adversarial_inputs_fail_safely() {
    // XPRESS Plain: truncated, invalid offset, output overflow.
    assert!(xpress_plain::decompress(&[0x80, 0x00, 0x00, 0x00], 16).is_err());
    assert!(xpress_plain::decompress(&[0x80, 0x00, 0x00, 0x00, 0x08, 0x00], 16).is_err());
    assert!(xpress_plain::decompress(&[0x00, 0x00, 0x00, 0x00, 0x41], 0).is_err());

    // XPRESS Huffman: invalid Kraft table (all zeros).
    let bad_kraft = vec![0u8; 264];
    assert!(xpress_huff::decompress(&bad_kraft, 16).is_err());
    // Over-subscribed Kraft table (all 1-bit lengths).
    let over_kraft = vec![0x11u8; 264];
    assert!(xpress_huff::decompress(&over_kraft, 16).is_err());
    // Truncated header.
    assert!(xpress_huff::decompress(&[0u8; 100], 16).is_err());

    // LZX: invalid window sizes (not power of 2, too small, too large).
    assert!(lzx::decompress(&[0u8; 8], 16, 2048, lzx::LzxFraming::Wim).is_err());
    assert!(lzx::decompress(&[0u8; 8], 16, 131_072, lzx::LzxFraming::Wim).is_err());
    assert!(lzx::decompress(&[0u8; 8], 16, 12_000, lzx::LzxFraming::Wim).is_err());

    // LZMS: > 64 MiB limit, < 4 bytes non-raw, odd compressed length, cursor collision.
    assert!(lzms::decompress(&[0u8; 8], lzms::MAX_UNCOMPRESSED_SIZE + 1).is_err());
    assert!(lzms::decompress(&[1, 2], 16).is_err());
    assert!(lzms::decompress(&[1, 2, 3, 4, 5], 16).is_err());
    // Tight garbage stream must fail safely (never panic).
    assert!(lzms::decompress(&[0xFF, 0xFF, 0xFF, 0xFF], 1024).is_err());

    // Delta: PA19 rejected, unknown magic rejected, PA31 version > 1 rejected.
    let mut pa19 = b"PA19".to_vec();
    pa19.extend_from_slice(&[0u8; 16]);
    let err19 = parse_header(&pa19).unwrap_err();
    assert_eq!(err19.category(), ErrorCategory::Unsupported);

    let mut pa31_v2 = b"PA31".to_vec();
    pa31_v2.extend_from_slice(&0u64.to_le_bytes());
    // BitReadInt encoding for value 2: prefix bit 1 (0 zeros) + 4 bits `0010` = 0b00101 = 0x05.
    pa31_v2.extend_from_slice(&[0x05, 0x00, 0x00, 0x00]);
    let err31 = parse_header(&pa31_v2).unwrap_err();
    assert_eq!(err31.category(), ErrorCategory::Unsupported);

    // PA31 version 1 skeleton is accepted.
    let mut pa31_v1 = b"PA31".to_vec();
    pa31_v1.extend_from_slice(&0u64.to_le_bytes());
    // BitReadInt encoding for value 1: prefix bit 1 + 4 bits `0001` = 0b00011 = 0x03.
    pa31_v1.extend_from_slice(&[0x03, 0x00, 0x00, 0x00]);
    assert!(matches!(parse_header(&pa31_v1), Ok(DeltaHeader::Pa31(_))));

    // BitReadInt u == 16 rejection (16 zero bits).
    let mut br = LsbBitReader::new(&[0u8; 8]);
    assert!(br.read_int().is_err());

    // Negative/overflowing TargetSize inside PA30 header:
    // 3-bit prefix (000) + Version=0 + FileType=0 + Flags=0 + TargetSize=u64::MAX.
    let mut bad_ts = b"PA30".to_vec();
    bad_ts.extend_from_slice(&0u64.to_le_bytes());
    let mut bits = vec![false; 3];
    for _ in 0..3 {
        bits.push(true);
        bits.extend_from_slice(&[false; 4]);
    }
    bits.extend_from_slice(&[false; 15]);
    bits.push(true);
    bits.extend_from_slice(&[true; 64]);
    let mut packed = vec![0u8; bits.len().div_ceil(8)];
    for (idx, &b) in bits.iter().enumerate() {
        if b {
            packed[idx / 8] |= 1 << (idx % 8);
        }
    }
    bad_ts.extend_from_slice(&packed);
    assert!(parse_header(&bad_ts).is_err());
}
