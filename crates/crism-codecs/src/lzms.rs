//! Pure-Rust LZMS (Codec ID `3`, ESD solid primary codec) decoder and encoder.
//!
//! Reference: `specs_26H2/02_compression_codecs.md` §5.

use crism_types::{CrismError, Result};

const CODEC_NAME: &str = "lzms";
/// Maximum uncompressed LZMS chunk size (`64 MiB`).
pub const MAX_UNCOMPRESSED_SIZE: usize = 0x0400_0000;
const MIN_COMPRESSED_SIZE: usize = 4;

const MAX_CODE_LEN: usize = 15;
const FAST_BITS: usize = 10;
const FAST_SIZE: usize = 1 << FAST_BITS; // 1024

const LITERAL_SYMS: usize = 256;
const LENGTH_SYMS: usize = 54;
const DELTA_POWER_SYMS: usize = 8;
const MAX_OFFSET_SLOTS: usize = 729;

const LITERAL_REBUILD: u32 = 1024;
const OFFSET_REBUILD: u32 = 1024;
const LENGTH_REBUILD: u32 = 512;
const DELTA_OFFSET_REBUILD: u32 = 1024;
const DELTA_POWER_REBUILD: u32 = 512;

/// RLE description of the 729 LZ/Delta offset intervals (`02 §5.4`).
const POS_BASE_RLE: &[(u8, usize)] = &[
    (0, 8),
    (2, 9),
    (3, 7),
    (4, 10),
    (5, 15),
    (6, 15),
    (7, 20),
    (8, 20),
    (9, 30),
    (10, 33),
    (11, 40),
    (12, 42),
    (13, 45),
    (14, 60),
    (15, 73),
    (16, 80),
    (17, 85),
    (18, 95),
    (19, 42),
];

/// Verified 55-entry length base table (54 symbols + sentinel, `02 §5.4`).
const LENGTH_BASES: [u32; 55] = [
    1,
    2,
    3,
    4,
    5,
    6,
    7,
    8,
    9,
    10,
    11,
    12,
    13,
    14,
    15,
    16,
    17,
    18,
    19,
    20,
    21,
    22,
    23,
    24,
    25,
    26,
    27,
    29,
    31,
    33,
    35,
    39,
    43,
    47,
    51,
    55,
    59,
    67,
    75,
    83,
    91,
    107,
    123,
    139,
    155,
    171,
    203,
    235,
    299,
    427,
    683,
    1195,
    2219,
    67_755,
    1_073_809_579,
];

/// Verified 9-entry delta power base table (8 symbols + sentinel, `02 §5.4`).
const DELTA_POWER_BASES: [u32; 9] = [0, 1, 2, 3, 4, 5, 6, 7, 8];

/// Builds the full 730-entry `position_base` table (`1..=67_364_005`).
fn build_position_bases() -> Vec<u32> {
    let mut bases = Vec::with_capacity(MAX_OFFSET_SLOTS + 1);
    let mut cur = 1u32;
    bases.push(cur);
    for &(eb, count) in POS_BASE_RLE {
        let step = 1u32 << eb;
        for _ in 0..count {
            cur = cur.saturating_add(step);
            bases.push(cur);
        }
    }
    bases
}

fn active_offset_symbols(pos_bases: &[u32], uncomp_len: usize) -> usize {
    if uncomp_len <= 2 {
        return 1;
    }
    let ul = uncomp_len as u32;
    let count = pos_bases.iter().skip(1).take_while(|&&b| b < ul).count();
    (count + 1).min(MAX_OFFSET_SLOTS)
}

/// Decompresses an LZMS raw block into exactly `expected_len` bytes.
pub fn decompress(src: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    if expected_len > MAX_UNCOMPRESSED_SIZE {
        return Err(CrismError::codec_failure(
            CODEC_NAME,
            0,
            format!("uncompressed size {expected_len} exceeds 64 MiB limit"),
        ));
    }
    if expected_len == 0 {
        return if src.is_empty() {
            Ok(Vec::new())
        } else {
            Err(CrismError::codec_failure(
                CODEC_NAME,
                0,
                "non-empty input for zero-length output",
            ))
        };
    }

    // Raw fallback rule: comp_len == uncomp_len.
    if src.len() == expected_len {
        return Ok(src.to_vec());
    }
    if src.len() > expected_len {
        return Err(CrismError::codec_failure(
            CODEC_NAME,
            0,
            format!(
                "compressed size {} exceeds uncompressed size {expected_len}",
                src.len()
            ),
        ));
    }
    if src.len() < MIN_COMPRESSED_SIZE {
        return Err(CrismError::codec_failure(
            CODEC_NAME,
            0,
            format!("compressed block too short: {} bytes (< 4)", src.len()),
        ));
    }
    if (src.len() & 1) != 0 {
        return Err(CrismError::codec_failure(
            CODEC_NAME,
            0,
            format!(
                "compressed LZMS block length {} is not 16-bit aligned",
                src.len()
            ),
        ));
    }

    let pos_bases = build_position_bases();
    let offset_syms = active_offset_symbols(&pos_bases, expected_len);

    let mut range_dec = RangeDecoder::new(src)?;
    let mut huff_rd = BackwardBitReader::new(src)?;

    // Adaptive binary probability models.
    let mut main_models = [ProbModel::new(); 16];
    let mut match_models = [ProbModel::new(); 32];
    let mut lz_rep0_models = [ProbModel::new(); 64];
    let mut lz_rep1_models = [ProbModel::new(); 64];
    let mut lz_rep2_models = [ProbModel::new(); 64];
    let mut delta_rep0_models = [ProbModel::new(); 64];
    let mut delta_rep1_models = [ProbModel::new(); 64];
    let mut delta_rep2_models = [ProbModel::new(); 64];

    // History shift registers.
    let mut main_state: usize = 0;
    let mut match_state: usize = 0;
    let mut lz_is_rep_state: usize = 0;
    let mut lz_rep0_state: usize = 0;
    let mut lz_rep1_state: usize = 0;
    let mut delta_is_rep_state: usize = 0;
    let mut delta_rep0_state: usize = 0;
    let mut delta_rep1_state: usize = 0;

    // Delayed 4-slot LRU queues.
    let mut lz_lru: [u32; 4] = [1, 2, 3, 4];
    let mut prev_lz: u32 = 0;
    let mut delta_lru: [(i32, u32); 4] = [(0, 1), (0, 2), (0, 3), (0, 4)];
    let mut prev_delta: (i32, u32) = (0, 0);

    // 5 adaptive canonical Huffman trees with exact rebuild thresholds.
    let mut lit_tree = AdaptiveHuffman::new(LITERAL_SYMS, LITERAL_REBUILD)?;
    let mut lz_off_tree = AdaptiveHuffman::new(offset_syms, OFFSET_REBUILD)?;
    let mut len_tree = AdaptiveHuffman::new(LENGTH_SYMS, LENGTH_REBUILD)?;
    let mut delta_off_tree = AdaptiveHuffman::new(offset_syms, DELTA_OFFSET_REBUILD)?;
    let mut delta_pow_tree = AdaptiveHuffman::new(DELTA_POWER_SYMS, DELTA_POWER_REBUILD)?;

    let mut out = Vec::with_capacity(expected_len);

    while out.len() < expected_len {
        let mut cur_lz: u32 = 0;
        let mut cur_delta: (i32, u32) = (0, 0);

        let is_match = range_dec.decode_bit(&mut main_models[main_state & 0x0F], &huff_rd)?;
        main_state = (main_state << 1) | usize::from(is_match);

        if !is_match {
            let sym = lit_tree.decode(&mut huff_rd, range_dec.consumed_boundary())?;
            out.push(sym as u8);
        } else {
            let is_delta = range_dec.decode_bit(&mut match_models[match_state & 0x1F], &huff_rd)?;
            match_state = (match_state << 1) | usize::from(is_delta);

            if !is_delta {
                // LZ match.
                let is_rep =
                    range_dec.decode_bit(&mut lz_rep0_models[lz_is_rep_state & 0x3F], &huff_rd)?;
                lz_is_rep_state = (lz_is_rep_state << 1) | usize::from(is_rep);

                let offset = if !is_rep {
                    let slot = lz_off_tree.decode(&mut huff_rd, range_dec.consumed_boundary())?;
                    read_slot_value(
                        slot,
                        &pos_bases,
                        &mut huff_rd,
                        range_dec.consumed_boundary(),
                    )?
                } else {
                    let not_lru0 = range_dec
                        .decode_bit(&mut lz_rep1_models[lz_rep0_state & 0x3F], &huff_rd)?;
                    lz_rep0_state = (lz_rep0_state << 1) | usize::from(not_lru0);

                    let idx = if !not_lru0 {
                        0usize
                    } else {
                        let is_lru2 = range_dec
                            .decode_bit(&mut lz_rep2_models[lz_rep1_state & 0x3F], &huff_rd)?;
                        lz_rep1_state = (lz_rep1_state << 1) | usize::from(is_lru2);
                        if !is_lru2 {
                            1usize
                        } else {
                            2usize
                        }
                    };
                    let val = lz_lru[idx];
                    // Remove selected entry from LRU; delayed push inserts cur_lz at end of next step.
                    for j in idx..3 {
                        lz_lru[j] = lz_lru[j + 1];
                    }
                    lz_lru[3] = 0;
                    val
                };
                cur_lz = offset;

                let len_slot = len_tree.decode(&mut huff_rd, range_dec.consumed_boundary())?;
                let match_len = read_slot_value(
                    len_slot,
                    &LENGTH_BASES,
                    &mut huff_rd,
                    range_dec.consumed_boundary(),
                )? as usize;

                let off = offset as usize;
                if off == 0 || off > out.len() {
                    return Err(CrismError::codec_failure(
                        CODEC_NAME,
                        0,
                        format!("invalid LZ offset {off} at out_pos {}", out.len()),
                    ));
                }
                let new_len = out.len().checked_add(match_len).ok_or_else(|| {
                    CrismError::codec_failure(CODEC_NAME, 0, "LZ output length overflow")
                })?;
                if new_len > expected_len {
                    return Err(CrismError::codec_failure(
                        CODEC_NAME,
                        0,
                        format!("LZ match overflows output: {new_len} > {expected_len}"),
                    ));
                }

                for _ in 0..match_len {
                    let src_idx = out.len() - off;
                    let byte = out[src_idx];
                    out.push(byte);
                }
            } else {
                // Delta match.
                let is_rep = range_dec
                    .decode_bit(&mut delta_rep0_models[delta_is_rep_state & 0x3F], &huff_rd)?;
                delta_is_rep_state = (delta_is_rep_state << 1) | usize::from(is_rep);

                let (power, offset) = if !is_rep {
                    let pow_slot =
                        delta_pow_tree.decode(&mut huff_rd, range_dec.consumed_boundary())?;
                    let pow = read_slot_value(
                        pow_slot,
                        &DELTA_POWER_BASES,
                        &mut huff_rd,
                        range_dec.consumed_boundary(),
                    )? as i32;
                    let off_slot =
                        delta_off_tree.decode(&mut huff_rd, range_dec.consumed_boundary())?;
                    let off = read_slot_value(
                        off_slot,
                        &pos_bases,
                        &mut huff_rd,
                        range_dec.consumed_boundary(),
                    )?;
                    (pow, off)
                } else {
                    let not_lru0 = range_dec
                        .decode_bit(&mut delta_rep1_models[delta_rep0_state & 0x3F], &huff_rd)?;
                    delta_rep0_state = (delta_rep0_state << 1) | usize::from(not_lru0);

                    let idx = if !not_lru0 {
                        0usize
                    } else {
                        let is_lru2 = range_dec.decode_bit(
                            &mut delta_rep2_models[delta_rep1_state & 0x3F],
                            &huff_rd,
                        )?;
                        delta_rep1_state = (delta_rep1_state << 1) | usize::from(is_lru2);
                        if !is_lru2 {
                            1usize
                        } else {
                            2usize
                        }
                    };
                    let val = delta_lru[idx];
                    for j in idx..3 {
                        delta_lru[j] = delta_lru[j + 1];
                    }
                    delta_lru[3] = (0, 0);
                    val
                };
                cur_delta = (power, offset);

                let len_slot = len_tree.decode(&mut huff_rd, range_dec.consumed_boundary())?;
                let match_len = read_slot_value(
                    len_slot,
                    &LENGTH_BASES,
                    &mut huff_rd,
                    range_dec.consumed_boundary(),
                )? as usize;

                if !(0..=7).contains(&power) {
                    return Err(CrismError::codec_failure(
                        CODEC_NAME,
                        0,
                        format!("invalid delta power {power}"),
                    ));
                }
                let span = 1usize << (power as u32);
                let raw_offset = (offset as usize).checked_shl(power as u32).ok_or_else(|| {
                    CrismError::codec_failure(CODEC_NAME, 0, "delta raw_offset overflow")
                })?;
                let back_limit = raw_offset.checked_add(span).ok_or_else(|| {
                    CrismError::codec_failure(CODEC_NAME, 0, "delta back_limit overflow")
                })?;
                if back_limit > out.len() {
                    return Err(CrismError::codec_failure(
                        CODEC_NAME,
                        0,
                        format!(
                            "delta match out of bounds: raw_offset+span {back_limit} > out_pos {}",
                            out.len()
                        ),
                    ));
                }
                let new_len = out.len().checked_add(match_len).ok_or_else(|| {
                    CrismError::codec_failure(CODEC_NAME, 0, "delta output overflow")
                })?;
                if new_len > expected_len {
                    return Err(CrismError::codec_failure(
                        CODEC_NAME,
                        0,
                        format!("delta match overflows output: {new_len} > {expected_len}"),
                    ));
                }

                for _ in 0..match_len {
                    let pos = out.len();
                    let b = out[pos - span]
                        .wrapping_add(out[pos - raw_offset].wrapping_sub(out[pos - back_limit]));
                    out.push(b);
                }
            }
        }

        // 1-step delayed push into 4-slot LRU queues.
        if prev_lz != 0 {
            lz_lru.copy_within(0..3, 1);
            lz_lru[0] = prev_lz;
        }
        if prev_delta.1 != 0 {
            delta_lru.copy_within(0..3, 1);
            delta_lru[0] = prev_delta;
        }
        prev_lz = cur_lz;
        prev_delta = cur_delta;
    }

    // Unconditional x86/x64 inverse prefilter when uncompressed length > 17.
    if expected_len > 17 {
        x86_prefilter_inverse(&mut out);
    }

    Ok(out)
}

/// Compresses `src` into a raw LZMS block (literal + LZ match encoding).
///
/// Falls back to an uncompressed copy when `src.len() < 7`, when streams meet,
/// or when the encoded output does not strictly shrink `src`.
pub fn compress(src: &[u8]) -> Result<Vec<u8>> {
    if src.len() > MAX_UNCOMPRESSED_SIZE {
        return Err(CrismError::codec_failure(
            CODEC_NAME,
            0,
            format!("input size {} exceeds 64 MiB limit", src.len()),
        ));
    }
    if src.len() < 7 {
        return Ok(src.to_vec());
    }

    let mut work = src.to_vec();
    if work.len() > 17 {
        x86_prefilter_forward(&mut work);
    }

    let pos_bases = build_position_bases();
    let offset_syms = active_offset_symbols(&pos_bases, work.len());

    let mut range_enc = RangeEncoder::new();
    let mut huff_wr = BackwardBitWriter::new();

    let mut main_models = [ProbModel::new(); 16];
    let mut match_models = [ProbModel::new(); 32];
    let mut lz_rep0_models = [ProbModel::new(); 64];
    let mut lz_rep1_models = [ProbModel::new(); 64];
    let mut lz_rep2_models = [ProbModel::new(); 64];

    let mut main_state: usize = 0;
    let mut match_state: usize = 0;
    let mut lz_is_rep_state: usize = 0;
    let mut lz_rep0_state: usize = 0;
    let mut lz_rep1_state: usize = 0;

    let mut lz_lru: [u32; 4] = [1, 2, 3, 4];
    let mut prev_lz: u32 = 0;

    let mut lit_tree = AdaptiveHuffman::new(LITERAL_SYMS, LITERAL_REBUILD)?;
    let mut lz_off_tree = AdaptiveHuffman::new(offset_syms, OFFSET_REBUILD)?;
    let mut len_tree = AdaptiveHuffman::new(LENGTH_SYMS, LENGTH_REBUILD)?;

    const HASH_BITS: usize = 12;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    let mut head = vec![u32::MAX; HASH_SIZE];
    let mut prev = vec![u32::MAX; work.len()];

    let mut pos = 0usize;
    while pos < work.len() {
        let mut cur_lz: u32 = 0;
        let best = find_lzms_match(&work, pos, &mut head, &mut prev, &lz_lru, HASH_BITS);

        if let Some((offset, match_len)) = best {
            range_enc.encode_bit(&mut main_models[main_state & 0x0F], true);
            main_state = (main_state << 1) | 1;
            range_enc.encode_bit(&mut match_models[match_state & 0x1F], false);
            match_state <<= 1;

            let rep_idx = (0..3).find(|&i| lz_lru[i] == offset as u32 && lz_lru[i] != 0);
            if let Some(idx) = rep_idx {
                range_enc.encode_bit(&mut lz_rep0_models[lz_is_rep_state & 0x3F], true);
                lz_is_rep_state = (lz_is_rep_state << 1) | 1;
                if idx == 0 {
                    range_enc.encode_bit(&mut lz_rep1_models[lz_rep0_state & 0x3F], false);
                    lz_rep0_state <<= 1;
                } else {
                    range_enc.encode_bit(&mut lz_rep1_models[lz_rep0_state & 0x3F], true);
                    lz_rep0_state = (lz_rep0_state << 1) | 1;
                    let is_2 = idx == 2;
                    range_enc.encode_bit(&mut lz_rep2_models[lz_rep1_state & 0x3F], is_2);
                    lz_rep1_state = (lz_rep1_state << 1) | usize::from(is_2);
                }
                for j in idx..3 {
                    lz_lru[j] = lz_lru[j + 1];
                }
                lz_lru[3] = 0;
            } else {
                range_enc.encode_bit(&mut lz_rep0_models[lz_is_rep_state & 0x3F], false);
                lz_is_rep_state <<= 1;
                let (slot, eb, extra) = encode_slot(offset as u32, &pos_bases)?;
                lz_off_tree.encode(slot, &mut huff_wr)?;
                if eb > 0 {
                    huff_wr.write_extra_bits(extra, eb);
                }
            }
            cur_lz = offset as u32;

            let (len_slot, len_eb, len_extra) = encode_slot(match_len as u32, &LENGTH_BASES)?;
            len_tree.encode(len_slot, &mut huff_wr)?;
            if len_eb > 0 {
                huff_wr.write_extra_bits(len_extra, len_eb);
            }

            let limit = pos + match_len;
            if match_len <= 256 {
                for idx in (pos + 1)..limit {
                    insert_hash3(&work, idx, &mut head, &mut prev, HASH_BITS);
                }
            }
            pos = limit;
        } else {
            range_enc.encode_bit(&mut main_models[main_state & 0x0F], false);
            main_state <<= 1;
            lit_tree.encode(usize::from(work[pos]), &mut huff_wr)?;
            pos += 1;
        }

        if prev_lz != 0 {
            lz_lru.copy_within(0..3, 1);
            lz_lru[0] = prev_lz;
        }
        prev_lz = cur_lz;
    }

    let forward_bytes = range_enc.finish();
    let backward_bytes = huff_wr.finish();
    let combined_len = forward_bytes.len().saturating_add(backward_bytes.len());

    if combined_len >= src.len() {
        return Ok(src.to_vec());
    }

    let mut out = Vec::with_capacity(combined_len);
    out.extend_from_slice(&forward_bytes);
    out.extend_from_slice(&backward_bytes);
    Ok(out)
}

fn find_lzms_match(
    data: &[u8],
    pos: usize,
    head: &mut [u32],
    prev: &mut [u32],
    lz_lru: &[u32; 4],
    hash_bits: usize,
) -> Option<(usize, usize)> {
    let remaining = data.len().saturating_sub(pos);
    if remaining < 2 {
        return None;
    }
    let max_len = remaining.min(MAX_UNCOMPRESSED_SIZE);

    let mut best_len = 0usize;
    let mut best_off = 0usize;

    // Favor repeat offsets (indices 0..3) when matching length >= 2.
    for &rep in &lz_lru[..3] {
        let off = rep as usize;
        if off > 0 && off <= pos {
            let cand = pos - off;
            let mut len = 0usize;
            while len < max_len && data[cand + len] == data[pos + len] {
                len += 1;
            }
            if len >= 2 && len > best_len {
                best_len = len;
                best_off = off;
            }
        }
    }

    if remaining >= 3 {
        let h = hash3(data, pos, hash_bits);
        let mut candidate = head[h];
        prev[pos] = candidate;
        head[h] = pos as u32;

        let mut steps = 0usize;
        while candidate != u32::MAX && steps < 24 {
            let cand = candidate as usize;
            if cand >= pos {
                break;
            }
            if data[cand] == data[pos]
                && data[cand + 1] == data[pos + 1]
                && data[cand + 2] == data[pos + 2]
            {
                let mut len = 3usize;
                while len < max_len && data[cand + len] == data[pos + len] {
                    len += 1;
                }
                if len > best_len {
                    best_len = len;
                    best_off = pos - cand;
                    if len == max_len {
                        break;
                    }
                }
            }
            candidate = prev[cand];
            steps += 1;
        }
    }

    if best_len >= 3 || (best_len == 2 && lz_lru[..3].contains(&(best_off as u32))) {
        Some((best_off, best_len))
    } else {
        None
    }
}

fn insert_hash3(data: &[u8], pos: usize, head: &mut [u32], prev: &mut [u32], hash_bits: usize) {
    if pos + 2 < data.len() {
        let h = hash3(data, pos, hash_bits);
        prev[pos] = head[h];
        head[h] = pos as u32;
    }
}

fn hash3(data: &[u8], pos: usize, hash_bits: usize) -> usize {
    let key =
        u32::from(data[pos]) | (u32::from(data[pos + 1]) << 8) | (u32::from(data[pos + 2]) << 16);
    ((key.wrapping_mul(0x9E37_79B1)) >> (32 - hash_bits)) as usize
}

// -----------------------------------------------------------------------------
// Adaptive binary probability model (6-bit precision)
// -----------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct ProbModel {
    count: i32,
    window: u64,
}

impl ProbModel {
    const fn new() -> Self {
        Self {
            count: 48,
            window: 0x0000_0000_5555_5555,
        }
    }

    const fn prob(self) -> u32 {
        if self.count < 1 {
            1
        } else if self.count > 63 {
            63
        } else {
            self.count as u32
        }
    }

    fn update(&mut self, bit: bool) {
        let msb_set = (self.window as i64) < 0;
        if !bit {
            if msb_set {
                self.count += 1;
            }
            self.window <<= 1;
        } else {
            if !msb_set {
                self.count -= 1;
            }
            self.window = (self.window << 1) | 1;
        }
    }
}

// -----------------------------------------------------------------------------
// Forward 16-bit LE range coder
// -----------------------------------------------------------------------------

struct RangeDecoder<'a> {
    src: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> RangeDecoder<'a> {
    fn new(src: &'a [u8]) -> Result<Self> {
        let w0 = read_u16_le(src, 0)?;
        let w1 = read_u16_le(src, 2)?;
        Ok(Self {
            src,
            pos: 4,
            range: 0xFFFF_FFFF,
            code: (u32::from(w0) << 16) | u32::from(w1),
        })
    }

    fn consumed_boundary(&self) -> usize {
        self.pos.saturating_sub(4)
    }

    fn decode_bit(&mut self, model: &mut ProbModel, huff: &BackwardBitReader<'_>) -> Result<bool> {
        let p = model.prob();
        let bound = (self.range >> 6).wrapping_mul(p);
        let bit = if self.code < bound {
            self.range = bound;
            false
        } else {
            self.range -= bound;
            self.code -= bound;
            true
        };
        model.update(bit);

        while self.range < 0x1_0000 {
            if self.pos + 2 > self.src.len() {
                return Err(CrismError::codec_failure(
                    CODEC_NAME,
                    0,
                    "range coder read past end of compressed buffer",
                ));
            }
            let next_word = read_u16_le(self.src, self.pos)?;
            self.pos += 2;
            if self.consumed_boundary() >= huff.active_byte_pos() {
                return Err(CrismError::codec_failure(
                    CODEC_NAME,
                    0,
                    "LZMS forward range cursor collided with backward Huffman cursor",
                ));
            }
            self.range <<= 16;
            self.code = (self.code << 16) | u32::from(next_word);
        }

        Ok(bit)
    }
}

struct RangeEncoder {
    low: u64,
    range: u32,
    pending_ff: usize,
    cache: Option<u16>,
    out: Vec<u8>,
}

impl RangeEncoder {
    fn new() -> Self {
        Self {
            low: 0,
            range: 0xFFFF_FFFF,
            pending_ff: 0,
            cache: None,
            out: Vec::new(),
        }
    }

    fn encode_bit(&mut self, model: &mut ProbModel, bit: bool) {
        let p = model.prob();
        let bound = (self.range >> 6).wrapping_mul(p);
        if !bit {
            self.range = bound;
        } else {
            self.low += u64::from(bound);
            self.range -= bound;
        }
        model.update(bit);

        while self.range < 0x1_0000 {
            self.shift_low();
            self.range <<= 16;
        }
    }

    fn shift_low(&mut self) {
        let carry = (self.low >> 32) as u16;
        let top = ((self.low >> 16) & 0xFFFF) as u16;
        if top != 0xFFFF || carry != 0 {
            if let Some(prev) = self.cache.take() {
                self.emit_u16(prev.wrapping_add(carry));
            }
            for _ in 0..self.pending_ff {
                self.emit_u16(0xFFFFu16.wrapping_add(carry));
            }
            self.pending_ff = 0;
            self.cache = Some(top);
        } else {
            self.pending_ff += 1;
        }
        self.low = (self.low & 0xFFFF) << 16;
    }

    fn emit_u16(&mut self, word: u16) {
        self.out.extend_from_slice(&word.to_le_bytes());
    }

    fn finish(mut self) -> Vec<u8> {
        // Flush full 32-bit state (2 words + cache) matching decoder's initial 2-word prefetch.
        for _ in 0..3 {
            self.shift_low();
        }
        if let Some(last) = self.cache.take() {
            self.emit_u16(last);
        }
        for _ in 0..self.pending_ff {
            self.emit_u16(0xFFFF);
        }
        self.out
    }
}

// -----------------------------------------------------------------------------
// Backward 16-bit LE MSB-first Huffman bitstream
// -----------------------------------------------------------------------------

struct BackwardBitReader<'a> {
    src: &'a [u8],
    word_idx: isize,
    acc: u32,
    bits_left: i32,
}

impl<'a> BackwardBitReader<'a> {
    fn new(src: &'a [u8]) -> Result<Self> {
        let n_words = src.len() / 2;
        if n_words < 2 {
            return Err(CrismError::codec_failure(
                CODEC_NAME,
                0,
                "LZMS buffer too short for backward Huffman prefetch",
            ));
        }
        let w_last = read_u16_le(src, (n_words - 1) * 2)?;
        let w_prev = read_u16_le(src, (n_words - 2) * 2)?;
        Ok(Self {
            src,
            word_idx: (n_words as isize) - 3,
            acc: (u32::from(w_last) << 16) | u32::from(w_prev),
            bits_left: 16,
        })
    }

    /// Byte offset marking the furthest backward word already consumed into the buffer.
    fn active_byte_pos(&self) -> usize {
        if self.word_idx < -2 {
            0
        } else {
            ((self.word_idx + 3) as usize).saturating_mul(2)
        }
    }

    fn peek_bits(&self, n: u8) -> u32 {
        self.acc >> (32 - u32::from(n))
    }

    fn consume_bits(&mut self, n: u8, range_boundary: usize) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        let ni = i32::from(n);
        self.acc <<= u32::from(n);
        self.bits_left -= ni;
        if self.bits_left < 0 {
            let next_word = if self.word_idx >= 0 {
                let byte_off = (self.word_idx as usize) * 2;
                if byte_off < range_boundary {
                    return Err(CrismError::codec_failure(
                        CODEC_NAME,
                        0,
                        "LZMS backward Huffman cursor collided with forward range cursor",
                    ));
                }
                let w = read_u16_le(self.src, byte_off)?;
                self.word_idx -= 1;
                w
            } else {
                // Allow trailing zero bits for the very last symbol inside the prefetched accumulator.
                0
            };
            let shift = (-self.bits_left) as u32;
            self.acc = self.acc.wrapping_add(u32::from(next_word) << shift);
            self.bits_left += 16;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8, range_boundary: usize) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        let val = self.peek_bits(n);
        self.consume_bits(n, range_boundary)?;
        Ok(val)
    }

    fn read_extra_bits(&mut self, eb: u8, range_boundary: usize) -> Result<u32> {
        if eb == 0 {
            Ok(0)
        } else if eb <= 16 {
            self.read_bits(eb, range_boundary)
        } else {
            let hi = self.read_bits(16, range_boundary)?;
            let lo_bits = eb - 16;
            let lo = self.read_bits(lo_bits, range_boundary)?;
            Ok((hi << u32::from(lo_bits)) | lo)
        }
    }
}

struct BackwardBitWriter {
    words: Vec<u16>,
    acc: u32,
    bits_used: u8,
}

impl BackwardBitWriter {
    fn new() -> Self {
        Self {
            words: Vec::new(),
            acc: 0,
            bits_used: 0,
        }
    }

    fn write_bits(&mut self, value: u32, nbits: u8) {
        if nbits == 0 {
            return;
        }
        let mask = (1u32 << nbits) - 1;
        let v = value & mask;
        let shift = 32 - u32::from(self.bits_used + nbits);
        self.acc |= v << shift;
        self.bits_used += nbits;

        while self.bits_used >= 16 {
            let word = (self.acc >> 16) as u16;
            self.words.push(word);
            self.acc <<= 16;
            self.bits_used -= 16;
        }
    }

    fn write_extra_bits(&mut self, value: u32, eb: u8) {
        if eb == 0 {
            return;
        }
        if eb <= 16 {
            self.write_bits(value, eb);
        } else {
            let lo_bits = eb - 16;
            self.write_bits(value >> lo_bits, 16);
            self.write_bits(value & ((1u32 << lo_bits) - 1), lo_bits);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits_used > 0 {
            self.words.push((self.acc >> 16) as u16);
        }
        // Decoder always prefetches two trailing u16 words.
        while self.words.len() < 2 {
            self.words.push(0);
        }
        // Reverse word order so decoder reading from end sees words in emission order.
        let mut out = Vec::with_capacity(self.words.len() * 2);
        for &w in self.words.iter().rev() {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }
}

fn read_slot_value(
    slot: usize,
    bases: &[u32],
    huff: &mut BackwardBitReader<'_>,
    range_boundary: usize,
) -> Result<u32> {
    let base = *bases
        .get(slot)
        .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "LZMS slot index out of bounds"))?;
    let next = *bases.get(slot + 1).ok_or_else(|| {
        CrismError::codec_failure(CODEC_NAME, 0, "LZMS slot sentinel out of bounds")
    })?;
    let span = next.saturating_sub(base);
    let extra = if span <= 1 {
        0u32
    } else {
        let eb = (u32::BITS - 1 - span.leading_zeros()) as u8;
        huff.read_extra_bits(eb, range_boundary)?
    };
    base.checked_add(extra)
        .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "LZMS slot value overflow"))
}

fn encode_slot(value: u32, bases: &[u32]) -> Result<(usize, u8, u32)> {
    let num_slots = bases.len().saturating_sub(1);
    let mut lo = 0usize;
    let mut hi = num_slots;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if bases[mid + 1] <= value {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo >= num_slots {
        return Err(CrismError::codec_failure(
            CODEC_NAME,
            0,
            format!("value {value} exceeds LZMS base table"),
        ));
    }
    let base = bases[lo];
    let span = bases[lo + 1].saturating_sub(base);
    let eb = if span <= 1 {
        0u8
    } else {
        (u32::BITS - 1 - span.leading_zeros()) as u8
    };
    Ok((lo, eb, value - base))
}

// -----------------------------------------------------------------------------
// Adaptive canonical Huffman tree (exact radix sort, reverse LUT from 0x3FF down)
// -----------------------------------------------------------------------------

struct AdaptiveHuffman {
    num_syms: usize,
    threshold: u32,
    since_rebuild: u32,
    freqs: Vec<u16>,
    lengths: Vec<u8>,
    codes: Vec<u16>,
    /// Fast 10-bit lookup (`0` = fallback to slow path); entry packs `(sym << 4) | len`.
    fast_lut: Vec<u16>,
    /// Slow-path canonical decode descriptors for lengths `11..=15`.
    slow_first_code: [u32; MAX_CODE_LEN + 1],
    slow_first_sym: [usize; MAX_CODE_LEN + 1],
    slow_counts: [usize; MAX_CODE_LEN + 1],
    slow_symbols: Vec<usize>,
}

impl AdaptiveHuffman {
    fn new(num_syms: usize, threshold: u32) -> Result<Self> {
        let mut tree = Self {
            num_syms,
            threshold,
            since_rebuild: 0,
            freqs: vec![1u16; num_syms],
            lengths: vec![0u8; num_syms],
            codes: vec![0u16; num_syms],
            fast_lut: vec![0u16; FAST_SIZE],
            slow_first_code: [0; MAX_CODE_LEN + 1],
            slow_first_sym: [0; MAX_CODE_LEN + 1],
            slow_counts: [0; MAX_CODE_LEN + 1],
            slow_symbols: Vec::new(),
        };
        tree.rebuild()?;
        Ok(tree)
    }

    fn decode(&mut self, huff: &mut BackwardBitReader<'_>, range_boundary: usize) -> Result<usize> {
        let sym = if self.num_syms == 1 {
            0usize
        } else {
            let peek10 = huff.peek_bits(FAST_BITS as u8) as usize;
            let entry = self.fast_lut[peek10];
            if entry != 0 {
                let len = (entry & 0x0F) as u8;
                let s = usize::from(entry >> 4);
                huff.consume_bits(len, range_boundary)?;
                s
            } else {
                let peek15 = huff.peek_bits(MAX_CODE_LEN as u8);
                let mut found = None;
                for len in (FAST_BITS + 1)..=MAX_CODE_LEN {
                    let code = peek15 >> (MAX_CODE_LEN - len);
                    let fc = self.slow_first_code[len];
                    if code >= fc {
                        let idx = (code - fc) as usize;
                        if idx < self.slow_counts[len] {
                            let s = self.slow_symbols[self.slow_first_sym[len] + idx];
                            huff.consume_bits(len as u8, range_boundary)?;
                            found = Some(s);
                            break;
                        }
                    }
                }
                found.ok_or_else(|| {
                    CrismError::codec_failure(CODEC_NAME, 0, "invalid LZMS Huffman code")
                })?
            }
        };

        self.on_symbol(sym)?;
        Ok(sym)
    }

    fn encode(&mut self, sym: usize, huff: &mut BackwardBitWriter) -> Result<()> {
        if sym >= self.num_syms {
            return Err(CrismError::codec_failure(
                CODEC_NAME,
                0,
                "LZMS Huffman symbol out of bounds",
            ));
        }
        if self.num_syms > 1 {
            let code = self.codes[sym];
            let len = self.lengths[sym];
            huff.write_bits(u32::from(code), len);
        }
        self.on_symbol(sym)
    }

    fn on_symbol(&mut self, sym: usize) -> Result<()> {
        self.freqs[sym] = self.freqs[sym].saturating_add(1);
        self.since_rebuild = self.since_rebuild.saturating_add(1);
        if self.since_rebuild >= self.threshold {
            self.rebuild()?;
            for f in &mut self.freqs {
                *f = (*f >> 1) + 1;
            }
            self.since_rebuild = 0;
        }
        Ok(())
    }

    fn rebuild(&mut self) -> Result<()> {
        let n = self.num_syms;
        if n <= 1 {
            self.lengths.fill(0);
            self.codes.fill(0);
            return Ok(());
        }

        let mut work_freqs = self.freqs.clone();
        loop {
            let sorted = radix_sort_symbols(&work_freqs);
            let lens = compute_lengths_from_sorted(&sorted, &work_freqs, n);
            let max_len = lens.iter().copied().max().unwrap_or(0);
            if usize::from(max_len) <= MAX_CODE_LEN {
                self.lengths = lens;
                break;
            }
            for f in &mut work_freqs {
                *f = (*f).saturating_add(1) >> 1;
            }
        }

        // Standard canonical code assignment from length 1 up to 15:
        // shortest codes occupy the lowest bit prefixes, matching the golden LZMS streams.
        self.codes.fill(0);
        self.fast_lut.fill(0);
        self.slow_first_code.fill(0);
        self.slow_first_sym.fill(0);
        self.slow_counts.fill(0);
        self.slow_symbols.clear();

        let mut next_code = 0u32;
        let mut sym_cursor = 0usize;
        for len in 1..=MAX_CODE_LEN {
            let len_u8 = len as u8;
            let first_code = next_code;
            let first_sym = sym_cursor;
            let mut count = 0usize;

            for sym in 0..n {
                if self.lengths[sym] != len_u8 {
                    continue;
                }
                let code = next_code;
                self.codes[sym] = code as u16;
                next_code += 1;
                count += 1;

                if len <= FAST_BITS {
                    let shift = FAST_BITS - len;
                    let start = (code as usize) << shift;
                    let end = start + (1usize << shift);
                    let entry = ((sym as u16) << 4) | u16::from(len_u8);
                    if let Some(slice) = self.fast_lut.get_mut(start..end) {
                        slice.fill(entry);
                    }
                } else {
                    self.slow_symbols.push(sym);
                    sym_cursor += 1;
                }
            }

            if len > FAST_BITS {
                self.slow_first_code[len] = first_code;
                self.slow_first_sym[len] = first_sym;
                self.slow_counts[len] = count;
            }
            next_code <<= 1;
        }

        Ok(())
    }
}

/// Two-pass stable radix sort (`freq & 0xFF`, then `freq >> 8`) ordering symbols
/// by ascending frequency with ties broken by ascending symbol index.
fn radix_sort_symbols(freqs: &[u16]) -> Vec<usize> {
    let n = freqs.len();
    let mut order: Vec<usize> = (0..n).collect();
    let mut tmp = vec![0usize; n];
    let mut buckets = [0usize; 256];

    // Pass 1: low byte.
    for &sym in &order {
        buckets[usize::from(freqs[sym] & 0xFF)] += 1;
    }
    let mut sum = 0usize;
    for b in &mut buckets {
        let c = *b;
        *b = sum;
        sum += c;
    }
    for &sym in &order {
        let key = usize::from(freqs[sym] & 0xFF);
        tmp[buckets[key]] = sym;
        buckets[key] += 1;
    }

    // Pass 2: high byte.
    buckets.fill(0);
    for &sym in &tmp {
        buckets[usize::from(freqs[sym] >> 8)] += 1;
    }
    sum = 0;
    for b in &mut buckets {
        let c = *b;
        *b = sum;
        sum += c;
    }
    for &sym in &tmp {
        let key = usize::from(freqs[sym] >> 8);
        order[buckets[key]] = sym;
        buckets[key] += 1;
    }

    order
}

/// Builds Huffman code lengths in O(N) using the classic two-queue algorithm
/// over pre-sorted leaf frequencies.
fn compute_lengths_from_sorted(sorted: &[usize], freqs: &[u16], num_syms: usize) -> Vec<u8> {
    let mut weights = Vec::with_capacity(num_syms * 2);
    let mut left = Vec::with_capacity(num_syms * 2);
    let mut right = Vec::with_capacity(num_syms * 2);

    let mut leaf_idx = 0usize;
    let mut internal_idx = num_syms;
    let mut total_nodes = num_syms;

    for &sym in sorted {
        weights.push(u32::from(freqs[sym]));
        left.push(usize::MAX);
        right.push(usize::MAX);
    }

    let pop_min = |weights: &[u32], li: &mut usize, ii: &mut usize, tn: usize| -> usize {
        let has_leaf = *li < num_syms;
        let has_int = *ii < tn;
        if has_leaf && (!has_int || weights[*li] <= weights[*ii]) {
            let id = *li;
            *li += 1;
            id
        } else {
            let id = *ii;
            *ii += 1;
            id
        }
    };

    for _ in 0..(num_syms - 1) {
        let a = pop_min(&weights, &mut leaf_idx, &mut internal_idx, total_nodes);
        let b = pop_min(&weights, &mut leaf_idx, &mut internal_idx, total_nodes);
        weights.push(weights[a] + weights[b]);
        left.push(a);
        right.push(b);
        total_nodes += 1;
    }

    let root = total_nodes - 1;
    let mut depths = vec![0u8; num_syms];
    let mut stack = vec![(root, 0u8)];
    while let Some((node, d)) = stack.pop() {
        if node < num_syms {
            depths[sorted[node]] = d.max(1);
        } else {
            let nd = d.saturating_add(1);
            stack.push((left[node], nd));
            stack.push((right[node], nd));
        }
    }

    depths
}

// -----------------------------------------------------------------------------
// Unconditional x86 / x64 prefilter (`uncomp_len > 17`, `02 §5.5`)
// -----------------------------------------------------------------------------

/// Forward x86/x64 relative-to-absolute displacement filter used by LZMS encoder.
pub fn x86_prefilter_forward(data: &mut [u8]) {
    x86_prefilter_impl(data, true);
}

/// Inverse x86/x64 absolute-to-relative displacement filter used by LZMS decoder.
pub fn x86_prefilter_inverse(data: &mut [u8]) {
    x86_prefilter_impl(data, false);
}

fn x86_prefilter_impl(data: &mut [u8], forward: bool) {
    if data.len() <= 17 {
        return;
    }

    let mut table = vec![0xFFFF_0000u32; 65_536];
    let mut last_hit: u32 = 0xFFFF_FC00; // -1024 as wrapping u32
    let mut pos: usize = 1;

    while pos + 16 < data.len() {
        let b0 = data[pos];
        let matched: Option<(usize, u32, usize)> = match b0 {
            // CALL rel32
            0xE8 => Some((1, 0x200, 4)),
            // JMP rel32 (skip without modifying)
            0xE9 => {
                pos += 5;
                continue;
            }
            // MOV r64, [rip+disp32]
            0x48 if data[pos + 1] == 0x8B && (data[pos + 2] == 0x05 || data[pos + 2] == 0x0D) => {
                Some((3, 0x400, 6))
            }
            // LEA r64, [rip+disp32]
            0x48 | 0x4C if data[pos + 1] == 0x8D && (data[pos + 2] & 0x07) == 0x05 => {
                Some((3, 0x400, 6))
            }
            // LOCK ADD [rip+disp32]
            0xF0 if data[pos + 1] == 0x83 && data[pos + 2] == 0x05 => Some((3, 0x400, 6)),
            // CALL [rip+disp32]
            0xFF if data[pos + 1] == 0x15 => Some((2, 0x400, 5)),
            _ => None,
        };

        if let Some((disp_off, window, step)) = matched {
            let dpos = pos + disp_off;
            let disp =
                i32::from_le_bytes([data[dpos], data[dpos + 1], data[dpos + 2], data[dpos + 3]]);
            let pos_u32 = pos as u32;

            // Only positions within `window` of `last_hit` were transformed by the encoder.
            let orig_disp = if pos_u32.wrapping_sub(last_hit) < window {
                if forward {
                    let updated = disp.wrapping_add(pos_u32 as i32);
                    data[dpos..dpos + 4].copy_from_slice(&updated.to_le_bytes());
                    disp
                } else {
                    let restored = disp.wrapping_sub(pos_u32 as i32);
                    data[dpos..dpos + 4].copy_from_slice(&restored.to_le_bytes());
                    restored
                }
            } else {
                disp
            };

            let target16 = (pos_u32 as u16).wrapping_add(orig_disp as u16) as usize;
            let prev = table[target16];
            table[target16] = pos_u32;
            if pos_u32.wrapping_sub(prev) <= 0xFFFF {
                last_hit = pos_u32;
            }

            pos += step + 1;
        } else {
            pos += 1;
        }
    }
}

fn read_u16_le(src: &[u8], offset: usize) -> Result<u16> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "u16 read offset overflow"))?;
    let bytes = src
        .get(offset..end)
        .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "unexpected end of LZMS input"))?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}
