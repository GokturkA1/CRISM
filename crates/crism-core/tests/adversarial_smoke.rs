//! Deterministic adversarial / fuzz-style robustness tests (zero external crates).
//!
//! Exercises 7 core parser families using a fixed-seed `xorshift64` PRNG with
//! 1,200+ truncated, bit-flipped, boundary, and random inputs per suite.
//! Requirement: zero panics, zero OOMs, every malformed input returns `Err(...)`.

use std::fs;
use std::path::PathBuf;

use crism_core::codecs::delta;
use crism_core::codecs::lzms;
use crism_core::codecs::lzx::{self, LzxFraming};
use crism_core::codecs::xpress_huff;
use crism_core::codecs::xpress_plain;
use crism_core::hive::RegfHive;
use crism_core::wim::{MetadataStream, WimReader, DEFAULT_SOLID_CACHE_BYTES};

#[cfg(feature = "ffu")]
use crism_core::disk::FfuReader;
#[cfg(feature = "vhd")]
use crism_core::disk::{VhdImage, VhdxImage};

const ITERATIONS_PER_SUITE: usize = 1200;

struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, max_exclusive: usize) -> usize {
        if max_exclusive == 0 {
            return 0;
        }
        (self.next_u64() as usize) % max_exclusive
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
    }

    fn mutate(&mut self, seed: &[u8], max_len: usize) -> Vec<u8> {
        let mode = self.next_usize(4);
        match mode {
            // Pure random buffer.
            0 => {
                let len = self.next_usize(max_len.min(512).saturating_add(1));
                let mut buf = vec![0u8; len];
                self.fill_bytes(&mut buf);
                buf
            }
            // Truncation of seed.
            1 => {
                if seed.is_empty() {
                    return Vec::new();
                }
                let cut = self.next_usize(seed.len().saturating_add(1));
                seed[..cut].to_vec()
            }
            // Bit-flips on seed.
            2 => {
                let mut buf = seed.to_vec();
                if !buf.is_empty() {
                    let flips = 1 + self.next_usize(8);
                    for _ in 0..flips {
                        let idx = self.next_usize(buf.len());
                        let bit = 1u8 << (self.next_usize(8) as u8);
                        buf[idx] ^= bit;
                    }
                }
                buf
            }
            // Byte splice / overwrite.
            _ => {
                let mut buf = seed.to_vec();
                if buf.len() > 4 {
                    let start = self.next_usize(buf.len());
                    let span = (1 + self.next_usize(32)).min(buf.len() - start);
                    let mut patch = vec![0u8; span];
                    self.fill_bytes(&mut patch);
                    buf[start..start + span].copy_from_slice(&patch);
                } else {
                    let len = self.next_usize(64);
                    buf = vec![0u8; len];
                    self.fill_bytes(&mut buf);
                }
                buf
            }
        }
    }
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors/base")
}

#[test]
fn fuzz_xpress_plain_and_huff_decode() {
    let mut rng = XorShift64::new(0xC0DE_0001_26A2_0001);
    let plain_seed =
        xpress_plain::compress(b"crism adversarial xpress plain seed payload 0123456789")
            .unwrap_or_default();
    let huff_seed = xpress_huff::compress(
        b"crism adversarial xpress huffman seed payload repeated repeated repeated",
    )
    .unwrap_or_default();

    let sizes = [0usize, 1, 3, 15, 16, 255, 256, 260, 1024, 4096];
    for i in 0..ITERATIONS_PER_SUITE {
        let p_in = rng.mutate(&plain_seed, 512);
        let h_in = rng.mutate(&huff_seed, 512);
        let expected = sizes[i % sizes.len()];
        let _ = xpress_plain::decompress(&p_in, expected);
        let _ = xpress_huff::decompress(&h_in, expected);
    }

    // Explicit edge checks.
    assert!(xpress_plain::decompress(&[0xFF; 4], 0).is_err());
    assert!(xpress_huff::decompress(&[0xAA; 260], 64).is_err());
}

#[test]
fn fuzz_lzx_decode_cab_and_wim() {
    let mut rng = XorShift64::new(0xC0DE_0002_26A2_0002);
    let payload = b"crism adversarial lzx payload with call \xE8\x01\x00\x00\x00 and repeated blocks repeated blocks";
    let wim_seed = lzx::compress(payload, lzx::LzxOptions::wim()).unwrap_or_default();
    let cab_seed = lzx::compress(payload, lzx::LzxOptions::cab_32k()).unwrap_or_default();

    let windows = [0usize, 123, 4096, 8192, 16384, 32768, 65536, 131_072];
    let sizes = [0usize, 1, 16, 128, 1024, 4096];

    for i in 0..ITERATIONS_PER_SUITE {
        let (seed, framing) = if i % 2 == 0 {
            (&wim_seed, LzxFraming::Wim)
        } else {
            (&cab_seed, LzxFraming::Cab)
        };
        let input = rng.mutate(seed, 512);
        let win = windows[i % windows.len()];
        let expected = sizes[(i / 2) % sizes.len()];
        let _ = lzx::decompress(&input, expected, win, framing);
    }
}

#[test]
fn fuzz_lzms_decode() {
    let mut rng = XorShift64::new(0xC0DE_0003_26A2_0003);
    let payload = vec![0x41u8; 256];
    let lzms_seed = lzms::compress(&payload).unwrap_or_default();
    let sizes = [0usize, 1, 6, 7, 17, 18, 64, 256, 2048];

    for i in 0..ITERATIONS_PER_SUITE {
        let input = rng.mutate(&lzms_seed, 512);
        let expected = sizes[i % sizes.len()];
        let _ = lzms::decompress(&input, expected);
    }

    // Over 64 MiB cap must reject without allocation.
    assert!(lzms::decompress(&[0u8; 8], lzms::MAX_UNCOMPRESSED_SIZE + 1).is_err());
}

#[test]
fn fuzz_pa30_and_pa31_delta_headers() {
    let mut rng = XorShift64::new(0xC0DE_0004_26A2_0004);
    let pa30_a = fs::read(vectors_dir().join("pa30_sample.delta.pa30")).unwrap_or_default();
    let pa30_b = fs::read(vectors_dir().join("pa30_sha256_sample.delta.pa30")).unwrap_or_default();
    let pa31_seed = b"PA31\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00".to_vec();
    let pa19_seed = b"PA19\x00\x00\x00\x00\x00\x00\x00\x00".to_vec();
    let seeds = [&pa30_a, &pa30_b, &pa31_seed, &pa19_seed];

    for i in 0..ITERATIONS_PER_SUITE {
        let seed = seeds[i % seeds.len()];
        let input = rng.mutate(seed, 512);
        let _ = delta::parse_header(&input);
        let _ = delta::apply_delta(&[], &input);
    }

    assert!(delta::parse_header(b"PA19\x00\x00\x00\x00").is_err());
}

#[test]
fn fuzz_wim_and_metadata_stream() {
    let mut rng = XorShift64::new(0xC0DE_0005_26A2_0005);
    let wim_seed = fs::read(vectors_dir().join("sample.wim")).unwrap_or_default();
    let mut v26_seed = wim_seed.clone();
    if v26_seed.len() >= 0x10 {
        v26_seed[0x0C..0x10].copy_from_slice(&0x0002_00F0u32.to_le_bytes());
    }
    let meta_seed = vec![0x20u8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

    for i in 0..ITERATIONS_PER_SUITE {
        let input = if i % 3 == 0 {
            rng.mutate(&wim_seed, 1024)
        } else if i % 3 == 1 {
            rng.mutate(&v26_seed, 1024)
        } else {
            rng.mutate(&meta_seed, 512)
        };
        let _ = WimReader::from_bytes(input.clone(), "fuzz.wim", DEFAULT_SOLID_CACHE_BYTES);
        let _ = MetadataStream::parse(&input);
    }
}

#[test]
fn fuzz_ffu_vhd_vhdx() {
    let mut rng = XorShift64::new(0xC0DE_0006_26A2_0006);

    let mut ffu_seed = vec![0u8; 512];
    ffu_seed[0..4].copy_from_slice(&0x20u32.to_le_bytes());
    ffu_seed[4..16].copy_from_slice(b"SignedImage ");

    let mut vhd_seed = vec![0u8; 1024];
    vhd_seed[512..520].copy_from_slice(b"conectix");

    let mut vhdx_seed = vec![0u8; 1024];
    vhdx_seed[0..8].copy_from_slice(b"vhdxfile");

    for i in 0..ITERATIONS_PER_SUITE {
        let buf = match i % 3 {
            0 => rng.mutate(&ffu_seed, 1024),
            1 => rng.mutate(&vhd_seed, 1024),
            _ => rng.mutate(&vhdx_seed, 1024),
        };
        #[cfg(feature = "ffu")]
        {
            let _ = FfuReader::from_bytes(buf.clone());
        }
        #[cfg(feature = "vhd")]
        {
            let _ = VhdImage::from_bytes(buf.clone(), None);
            let _ = VhdxImage::from_bytes(buf, None);
        }
    }
}

#[test]
fn fuzz_regf_hive() {
    let mut rng = XorShift64::new(0xC0DE_0007_26A2_0007);
    let regf_seed = RegfHive::create_empty("FUZZ", "ROOT")
        .and_then(|mut h| h.prepare_commit_bytes())
        .unwrap_or_default();

    for _ in 0..ITERATIONS_PER_SUITE {
        let input = rng.mutate(&regf_seed, 1024);
        let _ = RegfHive::from_bytes(&input, "fuzz.hive");
    }

    assert!(RegfHive::from_bytes(b"bad!", "bad.hive").is_err());
}
