//! Round 2 errata verification tests (`tests/vectors/errata_round2/manifest.json`).

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use crism_core::codecs::xpress_huff;
use crism_core::wim::header::{WimCompression, WIM_VERSION_V1_13};
use crism_core::wim::metadata::{
    DirEntry, LinkOrReparse, MetadataStream, SecurityBlock, StreamEntry, FILE_ATTR_DIRECTORY,
};
use crism_core::wim::WimReader;
use crism_types::vectors::sha256_file;
use serde_json::Value;

fn round2_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/errata_round2")
}

#[test]
fn round2_manifest_all_3_vectors_and_sha256_verify(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let dir = round2_dir();
    let manifest_raw = fs::read_to_string(dir.join("manifest.json"))?;
    let manifest: Value = serde_json::from_str(&manifest_raw)?;
    let vectors = manifest["vectors"]
        .as_array()
        .ok_or("missing vectors array")?;
    assert_eq!(vectors.len(), 3, "expected exactly 3 round 2 vectors");

    let mut unique_files = BTreeSet::new();
    for v in vectors {
        for (fk, sk, hk) in [
            ("file", "size", "sha256"),
            ("raw_file", "raw_size", "raw_sha256"),
            ("comp_file", "comp_size", "comp_sha256"),
        ] {
            if let Some(fname) = v.get(fk).and_then(|x| x.as_str()) {
                let p = dir.join(fname);
                let expected_size = v[sk].as_u64().ok_or("missing size")?;
                let expected_sha = v[hk].as_str().ok_or("missing sha256")?;
                let (actual_size, actual_sha) = sha256_file(&p)?;
                assert_eq!(actual_size, expected_size, "size mismatch for {fname}");
                assert_eq!(actual_sha, expected_sha, "sha256 mismatch for {fname}");
                unique_files.insert(fname.to_string());
            }
        }
    }
    assert_eq!(unique_files.len(), 5, "expected 5 unique binary files");
    Ok(())
}

#[test]
fn xpress_huff_tail_pad_decode_and_encoder_tail_invariant(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let dir = round2_dir();
    let raw = fs::read(dir.join("xpress_huff_tail_pad.raw.bin"))?;
    let comp = fs::read(dir.join("xpress_huff_tail_pad.comp.bin"))?;
    assert_eq!(raw.len(), 1507);
    assert_eq!(comp.len(), 273);
    assert_eq!(&comp[comp.len() - 2..], &[0x00, 0x00]);

    let decoded = xpress_huff::decompress(&comp, raw.len())?;
    assert_eq!(decoded, raw);

    // Encoder round-trip on the exact tail-pad vector payload.
    let recompressed = xpress_huff::compress(&raw)?;
    assert_eq!(
        recompressed.get(recompressed.len().saturating_sub(2)..),
        Some(&[0x00, 0x00][..]),
        "encoder output must keep trailing 0x0000 prefetch word when nb < 16"
    );
    assert_eq!(xpress_huff::decompress(&recompressed, raw.len())?, raw);

    // Synthetic check verifying `compress()` ends with 0x0000 and round-trips cleanly.
    let mut synth = b"ABCDEFGHIJKLMNOP".to_vec();
    synth.extend(std::iter::repeat_n(b'Z', 1491));
    let synth_comp = xpress_huff::compress(&synth)?;
    assert!(synth_comp.len() < synth.len());
    assert_eq!(
        &synth_comp[synth_comp.len() - 2..],
        &[0x00, 0x00],
        "synthetic nb < 16 compressed stream must preserve trailing 0x0000 word"
    );
    assert_eq!(xpress_huff::decompress(&synth_comp, synth.len())?, synth);
    Ok(())
}

#[test]
fn xpress_huff_meta_eof_treats_sym256_as_match_before_end(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let dir = round2_dir();
    let raw = fs::read(dir.join("xpress_huff_meta_eof.raw.bin"))?;
    let comp = fs::read(dir.join("xpress_huff_meta_eof.comp.bin"))?;
    assert_eq!(comp.len(), 442);
    assert_eq!(raw.len(), 704);

    let decoded = xpress_huff::decompress(&comp, raw.len())?;
    assert_eq!(decoded, raw);

    let (actual_len, actual_sha) = sha256_file(&dir.join("xpress_huff_meta_eof.raw.bin"))?;
    assert_eq!(actual_len, 704);
    assert_eq!(
        actual_sha,
        "45474562d089005f2ed69960acb6442071a5ecdd02dfb8bdf76bc7935cb2c014"
    );

    // Ensure sym==256 at out_pos==0 still errors safely (offset 1 > out_pos 0).
    let mut bad_zero_eof = vec![0u8; 256 + 4];
    bad_zero_eof[128] = 0x01; // sym 256 => len 1
    bad_zero_eof[129] = 0x10; // sym 257 => len 1 (Kraft full)
    assert!(xpress_huff::decompress(&bad_zero_eof, 16).is_err());
    Ok(())
}

#[test]
fn dism_hl_ads_ref_wim_and_streamentry_explicit_null_terminator(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let path = round2_dir().join("dism_hl_ads_ref.wim");
    let reader = WimReader::open(&path)?;
    assert_eq!(reader.header.version, WIM_VERSION_V1_13);
    assert_eq!(reader.header.compression, WimCompression::None);
    assert_eq!(reader.header.raw_flags, 0x80); // FLAG_RP_FIX

    // XML counts.
    let img_xml = &reader.xml.images[0];
    assert_eq!(img_xml.dir_count, Some(2));
    assert_eq!(img_xml.file_count, Some(3));
    assert_eq!(img_xml.total_bytes, Some(14656));
    assert_eq!(img_xml.hardlink_bytes, Some(5280));

    // Lookup check: single data entry for alpha hardlink pair with refcnt=2, size=5280.
    let hl_entry = reader
        .lookup
        .entries
        .iter()
        .find(|e| !e.res_hdr.is_metadata() && e.res_hdr.size == 5280)
        .ok_or("missing 5280-byte hardlink resource lookup entry")?;
    assert_eq!(hl_entry.ref_count, 2);

    // Raw metadata byte checks against ERRATA_ROUND2.md §3.
    let meta_entry = reader
        .lookup
        .metadata_entries()
        .next()
        .ok_or("missing metadata entry")?;
    let raw_meta = reader.read_lookup_entry(meta_entry)?;
    let (_, root_off) = SecurityBlock::parse(&raw_meta)?;

    let read_u64 = |off: usize| -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&raw_meta[off..off + 8]);
        u64::from_le_bytes(b)
    };
    let read_u32 = |off: usize| -> u32 {
        let mut b = [0u8; 4];
        b.copy_from_slice(&raw_meta[off..off + 4]);
        u32::from_le_bytes(b)
    };
    let read_u16 = |off: usize| -> u16 {
        let mut b = [0u8; 2];
        b.copy_from_slice(&raw_meta[off..off + 2]);
        u16::from_le_bytes(b)
    };

    // Walk root children: "empty" and "sub".
    let mut off = read_u64(root_off + 0x10) as usize;
    let mut sub_off = 0usize;
    let mut saw_empty = false;
    while off != 0 {
        let len = read_u64(off) as usize;
        if len == 0 {
            break;
        }
        let name_len = read_u16(off + 0x64) as usize;
        let name = String::from_utf16_lossy(
            &raw_meta[off + 0x66..off + 0x66 + name_len]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        );
        if name == "empty" {
            let empty_sub = read_u64(off + 0x10) as usize;
            assert_ne!(empty_sub, 0);
            assert_eq!(read_u64(empty_sub), 0);
            saw_empty = true;
        } else if name == "sub" {
            sub_off = read_u64(off + 0x10) as usize;
        }
        let w_streams = read_u16(off + 0x60) as usize;
        let mut next = off + len;
        for _ in 0..w_streams {
            next += read_u64(next) as usize;
        }
        off = next;
    }
    assert!(saw_empty, "missing empty/ dir");
    assert_ne!(sub_off, 0, "missing sub/ dir");

    // Walk sub/ children: alpha.txt, alpha_link.txt, beta.bin.
    let mut soff = sub_off;
    let mut hl_ids = Vec::new();
    let mut saw_beta = false;
    while soff != 0 {
        let len = read_u64(soff) as usize;
        if len == 0 {
            break;
        }
        let name_len = read_u16(soff + 0x64) as usize;
        let name = String::from_utf16_lossy(
            &raw_meta[soff + 0x66..soff + 0x66 + name_len]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>(),
        );
        let w_streams = read_u16(soff + 0x60) as usize;
        if name == "alpha.txt" || name == "alpha_link.txt" {
            assert_eq!(read_u32(soff + 0x54), 0, "+0x54 dwUnused must be 0");
            hl_ids.push(read_u64(soff + 0x58));
        } else if name == "beta.bin" {
            assert_eq!(&raw_meta[soff + 0x40..soff + 0x54], &[0u8; 20]);
            assert_eq!(w_streams, 2);
            let s0 = soff + len;
            let s0_len = read_u64(s0);
            let s0_name_len = read_u16(s0 + 0x24);
            assert_eq!(s0_len, 40);
            assert_eq!(s0_name_len, 0);
            let s1 = s0 + s0_len as usize;
            let s1_len = read_u64(s1);
            let s1_name_len = read_u16(s1 + 0x24);
            assert_eq!(s1_len, 48);
            assert_eq!(s1_name_len, 8);
            saw_beta = true;
        }
        let mut next = soff + len;
        for _ in 0..w_streams {
            next += read_u64(next) as usize;
        }
        soff = next;
    }
    assert_eq!(hl_ids, vec![0x0159_0000_0003_A5DC, 0x0159_0000_0003_A5DC]);
    assert!(saw_beta);

    // Round-trip our writer with explicit NUL terminators on stream names whose
    // `38 + 2*k` byte lengths are exact multiples of 8 (1 char = 40, 5 chars = 48).
    let meta = MetadataStream {
        security_block: SecurityBlock::default(),
        root: DirEntry {
            attributes: FILE_ATTR_DIRECTORY,
            children: vec![DirEntry {
                file_name: "beta.bin".to_string(),
                attributes: 0x20,
                hash: [0x11u8; 20],
                link_or_reparse: LinkOrReparse::HardLink(0),
                streams: vec![
                    StreamEntry {
                        reserved: 0,
                        hash: [0x22u8; 20],
                        name: "meta".to_string(),
                    },
                    StreamEntry {
                        reserved: 0,
                        hash: [0x33u8; 20],
                        name: "a".to_string(),
                    },
                    StreamEntry {
                        reserved: 0,
                        hash: [0x44u8; 20],
                        name: "abcde".to_string(),
                    },
                ],
                ..DirEntry::default()
            }],
            ..DirEntry::default()
        },
    };
    let encoded = meta.to_bytes()?;
    let (_, r_off) = SecurityBlock::parse(&encoded)?;
    let r_sub = u64::from_le_bytes(encoded[r_off + 0x10..r_off + 0x18].try_into()?) as usize;
    let de_len = u64::from_le_bytes(encoded[r_sub..r_sub + 8].try_into()?) as usize;
    let mut cur = r_sub + de_len;
    let expected = [
        ("", 40u64, 38usize),
        ("meta", 48u64, 46usize),
        ("a", 48u64, 40usize),
        ("abcde", 56u64, 48usize),
    ];
    for (name, exp_len, nul_off) in expected {
        let slen = u64::from_le_bytes(encoded[cur..cur + 8].try_into()?);
        assert_eq!(slen, exp_len, "STREAMENTRY liLength mismatch for '{name}'");
        assert_eq!(
            &encoded[cur + nul_off..cur + nul_off + 2],
            &[0x00, 0x00],
            "missing explicit UTF-16LE NUL terminator for '{name}'"
        );
        cur += slen as usize;
    }

    // Parse back and verify lossless metadata names.
    let reparsed = MetadataStream::parse(&encoded)?;
    let child = &reparsed.root.children[0];
    let names: Vec<&str> = child.streams.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, vec!["", "meta", "a", "abcde"]);
    Ok(())
}
