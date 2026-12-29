//! Pure-Rust XPRESS Huffman (`0x0104`, MS-XCA Huffman) decoder and encoder.
//!
//! Reference: `specs_26H2/02_compression_codecs.md` §3.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use crism_types::{CrismError, Result};

const CODEC_NAME: &str = "xpress_huff";
const NUM_SYMBOLS: usize = 512;
const TABLE_BYTES: usize = NUM_SYMBOLS / 2; // 256
const MAX_CODE_LEN: usize = 15;
const KRAFT_TOTAL: u32 = 1 << MAX_CODE_LEN; // 32768
const EOF_SYMBOL: usize = 256;
const MIN_MATCH: usize = 3;
const MAX_OFFSET: usize = 65535;
const HASH_BITS: usize = 12;
const HASH_SIZE: usize = 1 << HASH_BITS;
const HASH_MASK: usize = HASH_SIZE - 1;
const MAX_CHAIN_STEPS: usize = 32;

/// Decompresses an XPRESS Huffman (`0x0104`) block into exactly `expected_len` bytes.
///
/// If `src.len() == expected_len`, the block is treated as uncompressed (raw fallback).
pub fn decompress(src: &[u8], expected_len: usize) -> Result<Vec<u8>> {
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

    if src.len() == expected_len {
        return Ok(src.to_vec());
    }

    if src.len() < TABLE_BYTES + 4 {
        return Err(CrismError::codec_failure(
            CODEC_NAME,
            0,
            format!("input too short for Huffman header: {} bytes", src.len()),
        ));
    }

    let lengths = unpack_code_lengths(src)?;
    let lut = build_decode_lut(&lengths)?;

    let mut pos = TABLE_BYTES;
    let w0 = read_u16_le(src, &mut pos)?;
    let w1 = read_u16_le(src, &mut pos)?;
    let mut bitbuf: u32 = (u32::from(w0) << 16) | u32::from(w1);
    let mut bits_left: i32 = 32;

    let mut out = Vec::with_capacity(expected_len);

    loop {
        if bits_left < 15 && pos + 2 <= src.len() {
            let w = read_u16_le(src, &mut pos)?;
            let shift = 16 - bits_left;
            if shift >= 0 {
                bitbuf |= u32::from(w) << (shift as u32);
            }
            bits_left += 16;
        }

        let peek_idx = (bitbuf >> (32 - MAX_CODE_LEN)) as usize;
        let entry = *lut.get(peek_idx).ok_or_else(|| {
            CrismError::codec_failure(CODEC_NAME, 0, "Huffman LUT index out of bounds")
        })?;
        let sym = usize::from(entry >> 4);
        let code_len = i32::from(entry & 0x0F);

        if code_len == 0 || code_len > bits_left {
            return Err(CrismError::codec_failure(
                CODEC_NAME,
                0,
                "invalid Huffman code or unexpected end of bitstream",
            ));
        }

        bitbuf <<= code_len as u32;
        bits_left -= code_len;

        // ERRATA_26H2_ADDENDUM.md §2.1: refill ONLY when bits_left < 16 (never when == 16).
        if bits_left < 16 && pos + 2 <= src.len() {
            let w = read_u16_le(src, &mut pos)?;
            let shift = 16 - bits_left;
            if shift >= 0 {
                bitbuf |= u32::from(w) << (shift as u32);
            }
            bits_left += 16;
        }

        if sym < 256 {
            if out.len() >= expected_len {
                return Err(CrismError::codec_failure(
                    CODEC_NAME,
                    0,
                    format!("output overflow at literal (expected {expected_len})"),
                ));
            }
            out.push(sym as u8);
            continue;
        }

        // ERRATA_ROUND2.md §2: `sym == 256` is only EOF once `out.len() >= expected_len`;
        // while `out.len() < expected_len`, it decodes as a normal LZ match (`lb=0, ob=0`
        // => `match_len=3, distance=1`).
        if sym == EOF_SYMBOL && out.len() >= expected_len {
            return Ok(out);
        }

        let match_sym = sym - 256;
        let offset_bits = match_sym >> 4;
        let length_raw = match_sym & 0x0F;

        let match_len = if length_raw < 15 {
            length_raw + MIN_MATCH
        } else {
            let b = read_u8(src, &mut pos)?;
            if b < 255 {
                usize::from(b)
                    .checked_add(18)
                    .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "length overflow"))?
            } else {
                let v = read_u16_le(src, &mut pos)?;
                if v != 0 {
                    usize::from(v).checked_add(3).ok_or_else(|| {
                        CrismError::codec_failure(CODEC_NAME, 0, "length overflow")
                    })?
                } else {
                    let w = read_u32_le(src, &mut pos)?;
                    usize::try_from(w)
                        .ok()
                        .and_then(|n| n.checked_add(3))
                        .ok_or_else(|| {
                            CrismError::codec_failure(CODEC_NAME, 0, "length overflow")
                        })?
                }
            }
        };

        if bits_left < (offset_bits as i32) && pos + 2 <= src.len() {
            let w = read_u16_le(src, &mut pos)?;
            let shift = 16 - bits_left;
            if shift >= 0 {
                bitbuf |= u32::from(w) << (shift as u32);
            }
            bits_left += 16;
        }

        let offset_extra = if offset_bits == 0 {
            0usize
        } else {
            let ob = offset_bits as i32;
            if ob > bits_left {
                return Err(CrismError::codec_failure(
                    CODEC_NAME,
                    0,
                    "unexpected end of bitstream while reading match offset",
                ));
            }
            let val = (bitbuf >> (32 - (ob as u32))) as usize;
            bitbuf <<= ob as u32;
            bits_left -= ob;
            val
        };

        // ERRATA_26H2_ADDENDUM.md §2.1: refill ONLY when bits_left < 16 (never when == 16).
        if bits_left < 16 && pos + 2 <= src.len() {
            let w = read_u16_le(src, &mut pos)?;
            let shift = 16 - bits_left;
            if shift >= 0 {
                bitbuf |= u32::from(w) << (shift as u32);
            }
            bits_left += 16;
        }

        let offset = (1usize << offset_bits) | offset_extra;
        if offset == 0 || offset > out.len() {
            return Err(CrismError::codec_failure(
                CODEC_NAME,
                0,
                format!(
                    "invalid back-reference offset {offset} at out_pos {}",
                    out.len()
                ),
            ));
        }

        let new_len = out
            .len()
            .checked_add(match_len)
            .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "output length overflow"))?;
        if new_len > expected_len {
            return Err(CrismError::codec_failure(
                CODEC_NAME,
                0,
                format!("output overflow: {new_len} > {expected_len}"),
            ));
        }

        for _ in 0..match_len {
            let src_idx = out
                .len()
                .checked_sub(offset)
                .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "offset underflow"))?;
            let byte = *out.get(src_idx).ok_or_else(|| {
                CrismError::codec_failure(CODEC_NAME, 0, "back-reference index out of bounds")
            })?;
            out.push(byte);
        }
    }
}

/// Compresses `src` into an independent XPRESS Huffman (`0x0104`) block.
///
/// Falls back to returning an uncompressed copy if compression does not reduce size.
pub fn compress(src: &[u8]) -> Result<Vec<u8>> {
    if src.is_empty() {
        return Ok(Vec::new());
    }

    let tokens = lz77_tokenize(src)?;
    let mut freqs = [0u64; NUM_SYMBOLS];
    for tok in &tokens {
        freqs[tok.symbol] = freqs[tok.symbol].saturating_add(1);
    }
    // EOF symbol is always written once.
    freqs[EOF_SYMBOL] = freqs[EOF_SYMBOL].saturating_add(1);

    let lengths = build_limited_code_lengths(&freqs)?;
    let codes = build_canonical_codes(&lengths)?;

    let mut out = Vec::with_capacity(TABLE_BYTES + src.len());
    pack_code_lengths(&lengths, &mut out);

    // Reserve two prefetched u16 LE word slots matching the decoder's startup layout.
    let mut writer = XpressHuffBitWriter::new(out);

    for tok in &tokens {
        let (code, len) = codes[tok.symbol];
        writer.write_bits(u32::from(code), len)?;

        if tok.symbol >= 256 {
            if let Some(ref extra_len) = tok.extra_len_bytes {
                writer.write_raw_bytes(extra_len)?;
            }
            if tok.offset_bits > 0 {
                writer.write_bits(tok.offset_extra, tok.offset_bits)?;
            }
        }
    }

    let (eof_code, eof_len) = codes[EOF_SYMBOL];
    writer.write_bits(u32::from(eof_code), eof_len)?;
    let out = writer.finish()?;

    if out.len() >= src.len() {
        Ok(src.to_vec())
    } else {
        Ok(out)
    }
}

#[derive(Clone)]
struct Token {
    symbol: usize,
    offset_bits: u8,
    offset_extra: u32,
    extra_len_bytes: Option<Vec<u8>>,
}

fn lz77_tokenize(src: &[u8]) -> Result<Vec<Token>> {
    let mut tokens = Vec::with_capacity(src.len());
    let mut head = vec![u32::MAX; HASH_SIZE];
    let mut prev = vec![u32::MAX; src.len()];
    let mut pos = 0usize;

    while pos < src.len() {
        let best = find_best_match(src, pos, &mut head, &mut prev);
        if let Some((offset, match_len)) = best {
            let offset_bits = (usize::BITS - 1 - offset.leading_zeros()) as u8;
            let base = 1usize << offset_bits;
            let offset_extra = (offset - base) as u32;

            let (length_raw, extra_len_bytes) = if match_len - MIN_MATCH < 15 {
                (match_len - MIN_MATCH, None)
            } else if match_len < 273 {
                (15, Some(vec![(match_len - 18) as u8]))
            } else if match_len <= usize::from(u16::MAX) + 3 {
                let v = (match_len - 3) as u16;
                let le = v.to_le_bytes();
                (15, Some(vec![255, le[0], le[1]]))
            } else {
                let w = u32::try_from(match_len - 3).map_err(|_| {
                    CrismError::codec_failure(CODEC_NAME, 0, "match length exceeds u32")
                })?;
                let le = w.to_le_bytes();
                (15, Some(vec![255, 0, 0, le[0], le[1], le[2], le[3]]))
            };

            let symbol = 256 + (usize::from(offset_bits) << 4) + length_raw;
            tokens.push(Token {
                symbol,
                offset_bits,
                offset_extra,
                extra_len_bytes,
            });

            let insert_limit = pos.saturating_add(match_len).min(src.len());
            if match_len <= 256 {
                let mut idx = pos.saturating_add(1);
                while idx < insert_limit {
                    insert_hash(src, idx, &mut head, &mut prev);
                    idx = idx.saturating_add(1);
                }
            }
            pos = insert_limit;
        } else {
            let b = *src.get(pos).ok_or_else(|| {
                CrismError::codec_failure(CODEC_NAME, 0, "source index out of bounds")
            })?;
            tokens.push(Token {
                symbol: usize::from(b),
                offset_bits: 0,
                offset_extra: 0,
                extra_len_bytes: None,
            });
            pos = pos.saturating_add(1);
        }
    }

    Ok(tokens)
}

fn find_best_match(
    src: &[u8],
    pos: usize,
    head: &mut [u32],
    prev: &mut [u32],
) -> Option<(usize, usize)> {
    let remaining = src.len().saturating_sub(pos);
    if remaining < MIN_MATCH {
        return None;
    }

    let hash = hash3(src, pos)?;
    let mut candidate = *head.get(hash)?;
    prev[pos] = candidate;
    head[hash] = pos as u32;

    let min_pos = pos.saturating_sub(MAX_OFFSET);
    let max_len = remaining.min(usize::try_from(u32::MAX).unwrap_or(usize::MAX));
    let mut best_len = MIN_MATCH - 1;
    let mut best_offset = 0usize;
    let mut steps = 0usize;

    while candidate != u32::MAX && steps < MAX_CHAIN_STEPS {
        let cand = candidate as usize;
        if cand < min_pos || cand >= pos {
            break;
        }

        let offset = pos - cand;
        if src.get(cand) == src.get(pos)
            && src.get(cand + 1) == src.get(pos + 1)
            && src.get(cand + 2) == src.get(pos + 2)
        {
            let mut len = MIN_MATCH;
            while len < max_len && src.get(cand + len) == src.get(pos + len) {
                len += 1;
            }
            if len > best_len {
                best_len = len;
                best_offset = offset;
                if len == max_len {
                    break;
                }
            }
        }

        candidate = *prev.get(cand)?;
        steps += 1;
    }

    if best_len >= MIN_MATCH && !(best_offset == 1 && best_len == 3) {
        Some((best_offset, best_len))
    } else {
        None
    }
}

fn insert_hash(src: &[u8], pos: usize, head: &mut [u32], prev: &mut [u32]) {
    if let Some(hash) = hash3(src, pos) {
        if let (Some(head_slot), Some(prev_slot)) = (head.get_mut(hash), prev.get_mut(pos)) {
            *prev_slot = *head_slot;
            *head_slot = pos as u32;
        }
    }
}

fn hash3(src: &[u8], pos: usize) -> Option<usize> {
    let b0 = u32::from(*src.get(pos)?);
    let b1 = u32::from(*src.get(pos.checked_add(1)?)?);
    let b2 = u32::from(*src.get(pos.checked_add(2)?)?);
    let key = b0 | (b1 << 8) | (b2 << 16);
    let mixed = key.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS);
    Some((mixed as usize) & HASH_MASK)
}

/// MSB-first `u16 LE` bit writer that preserves exact interleaving of raw byte
/// extensions with the decoder's `2 × u16 LE` prefetch window.
struct XpressHuffBitWriter {
    out: Vec<u8>,
    bitbuf: u32,
    bits_used: u32,
    slot0: usize,
    slot1: usize,
}

impl XpressHuffBitWriter {
    fn new(mut out: Vec<u8>) -> Self {
        let slot0 = out.len();
        out.extend_from_slice(&0u16.to_le_bytes());
        let slot1 = out.len();
        out.extend_from_slice(&0u16.to_le_bytes());
        Self {
            out,
            bitbuf: 0,
            bits_used: 0,
            slot0,
            slot1,
        }
    }

    fn write_bits(&mut self, value: u32, nbits: u8) -> Result<()> {
        if nbits == 0 {
            return Ok(());
        }
        let n = u32::from(nbits);
        let mask = if n == 32 { u32::MAX } else { (1u32 << n) - 1 };
        let masked = value & mask;
        let shift = 32u32
            .checked_sub(self.bits_used + n)
            .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "bitbuf overflow"))?;
        self.bitbuf |= masked << shift;
        self.bits_used += n;

        // Match `bits_left < 16` refill rule on encoder side so `extra_len_bytes`
        // land strictly before any prefetch allocated when `bits_left` drops below 16.
        while self.bits_used > 16 {
            let word = (self.bitbuf >> 16) as u16;
            self.bitbuf <<= 16;
            self.bits_used -= 16;

            // Fill slot0 first, then slot1, then allocate a new u16 slot at the tail.
            let target = self.slot0;
            patch_u16_le(&mut self.out, target, word)?;
            self.slot0 = self.slot1;
            self.slot1 = self.out.len();
            self.out.extend_from_slice(&0u16.to_le_bytes());
        }
        Ok(())
    }

    fn write_raw_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    fn finish(mut self) -> Result<Vec<u8>> {
        if self.bits_used > 0 {
            let word = (self.bitbuf >> 16) as u16;
            patch_u16_le(&mut self.out, self.slot0, word)?;
            // ERRATA_ROUND2.md §1: retain the trailing `slot1` `[0, 0]` prefetch word
            // when `bits_used > 0` (`nb < 16` after the last token/off_extra).
        } else {
            // Trim empty trailing placeholder words if they sit at the very end.
            if self.slot1 + 2 == self.out.len() && self.out[self.slot1..self.slot1 + 2] == [0, 0] {
                self.out.truncate(self.slot1);
            }
            if self.slot0 + 2 == self.out.len() && self.out[self.slot0..self.slot0 + 2] == [0, 0] {
                self.out.truncate(self.slot0);
            }
        }
        Ok(self.out)
    }
}

fn patch_u16_le(out: &mut [u8], pos: usize, value: u16) -> Result<()> {
    let end = pos
        .checked_add(2)
        .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "u16 patch offset overflow"))?;
    let slice = out
        .get_mut(pos..end)
        .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "u16 patch out of bounds"))?;
    slice.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn unpack_code_lengths(src: &[u8]) -> Result<[u8; NUM_SYMBOLS]> {
    let table = src
        .get(..TABLE_BYTES)
        .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "missing Huffman table"))?;
    let mut lengths = [0u8; NUM_SYMBOLS];
    for (i, &byte) in table.iter().enumerate() {
        lengths[i * 2] = byte & 0x0F;
        lengths[i * 2 + 1] = byte >> 4;
    }
    Ok(lengths)
}

fn pack_code_lengths(lengths: &[u8; NUM_SYMBOLS], out: &mut Vec<u8>) {
    for i in 0..TABLE_BYTES {
        let lo = lengths[i * 2] & 0x0F;
        let hi = lengths[i * 2 + 1] & 0x0F;
        out.push(lo | (hi << 4));
    }
}

/// Builds a 15-bit direct lookup table mapping peeked bits to `(symbol << 4) | code_len`.
///
/// Validates Kraft equality: `sum(2^(15 - len[i]) for len[i] > 0) == 2^15`.
fn build_decode_lut(lengths: &[u8; NUM_SYMBOLS]) -> Result<Vec<u16>> {
    let mut kraft: u32 = 0;
    let mut active = 0usize;
    for &len in lengths {
        if len == 0 {
            continue;
        }
        if usize::from(len) > MAX_CODE_LEN {
            return Err(CrismError::codec_failure(
                CODEC_NAME,
                0,
                format!("code length {len} exceeds maximum {MAX_CODE_LEN}"),
            ));
        }
        active += 1;
        let weight = 1u32 << (MAX_CODE_LEN - usize::from(len));
        kraft = kraft.checked_add(weight).ok_or_else(|| {
            CrismError::codec_failure(CODEC_NAME, 0, "Kraft sum overflow in Huffman table")
        })?;
    }

    if active == 0 || kraft != KRAFT_TOTAL {
        return Err(CrismError::codec_failure(
            CODEC_NAME,
            0,
            format!("invalid Huffman table: Kraft sum {kraft} != {KRAFT_TOTAL}"),
        ));
    }

    let mut lut = vec![0u16; KRAFT_TOTAL as usize];
    let mut next_pos = 0usize;
    for len in 1..=(MAX_CODE_LEN as u8) {
        let span = 1usize << (MAX_CODE_LEN - usize::from(len));
        for (sym, &sym_len) in lengths.iter().enumerate() {
            if sym_len != len {
                continue;
            }
            let entry = ((sym as u16) << 4) | u16::from(len);
            let end = next_pos.checked_add(span).ok_or_else(|| {
                CrismError::codec_failure(CODEC_NAME, 0, "Huffman LUT span overflow")
            })?;
            let slice = lut
                .get_mut(next_pos..end)
                .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "Huffman LUT overflow"))?;
            slice.fill(entry);
            next_pos = end;
        }
    }

    if next_pos != KRAFT_TOTAL as usize {
        return Err(CrismError::codec_failure(
            CODEC_NAME,
            0,
            "incomplete Huffman LUT construction",
        ));
    }

    Ok(lut)
}

fn build_canonical_codes(lengths: &[u8; NUM_SYMBOLS]) -> Result<[(u16, u8); NUM_SYMBOLS]> {
    let mut codes = [(0u16, 0u8); NUM_SYMBOLS];
    let mut next_code = 0u32;

    for len in 1..=(MAX_CODE_LEN as u8) {
        for (sym, &sym_len) in lengths.iter().enumerate() {
            if sym_len != len {
                continue;
            }
            codes[sym] = (next_code as u16, len);
            next_code = next_code.checked_add(1).ok_or_else(|| {
                CrismError::codec_failure(CODEC_NAME, 0, "canonical code overflow")
            })?;
        }
        next_code <<= 1;
    }

    Ok(codes)
}

/// Computes length-limited (`<= 15` bits) canonical Huffman code lengths satisfying Kraft equality.
fn build_limited_code_lengths(freqs: &[u64; NUM_SYMBOLS]) -> Result<[u8; NUM_SYMBOLS]> {
    let mut active: Vec<(u64, usize)> = freqs
        .iter()
        .enumerate()
        .filter_map(|(sym, &freq)| if freq > 0 { Some((freq, sym)) } else { None })
        .collect();

    let mut lengths = [0u8; NUM_SYMBOLS];
    if active.is_empty() {
        return Err(CrismError::codec_failure(
            CODEC_NAME,
            0,
            "cannot build Huffman tree for empty alphabet",
        ));
    }

    // With EOF symbol always present, we should have >= 2 active symbols.
    // Guard single-symbol case by assigning a second unused symbol.
    if active.len() == 1 {
        let only_sym = active[0].1;
        let spare = if only_sym == 0 { 1 } else { 0 };
        active.push((1, spare));
    }

    // Iteratively build standard Huffman tree, scaling frequencies if max depth > 15.
    let mut scaled: Vec<(u64, usize)> = active;
    loop {
        let raw_lens = build_huffman_depths(&scaled);
        let max_len = raw_lens.iter().copied().max().unwrap_or(0);
        if usize::from(max_len) <= MAX_CODE_LEN {
            for ((_, sym), len) in scaled.iter().zip(raw_lens.iter()) {
                lengths[*sym] = *len;
            }
            break;
        }

        // Check if every frequency is already 1; fall back to Kraft balancing.
        if scaled.iter().all(|(f, _)| *f <= 1) {
            for ((_, sym), len) in scaled.iter().zip(raw_lens.iter()) {
                lengths[*sym] = (*len).min(MAX_CODE_LEN as u8);
            }
            balance_kraft(&mut lengths)?;
            break;
        }

        for (f, _) in &mut scaled {
            *f = (*f).div_ceil(2);
        }
    }

    // Double-check Kraft equality invariant.
    let kraft: u32 = lengths
        .iter()
        .filter(|&&l| l > 0)
        .map(|&l| 1u32 << (MAX_CODE_LEN - usize::from(l)))
        .sum();
    if kraft != KRAFT_TOTAL {
        balance_kraft(&mut lengths)?;
    }

    Ok(lengths)
}

fn build_huffman_depths(active: &[(u64, usize)]) -> Vec<u8> {
    struct Node {
        left: Option<usize>,
        right: Option<usize>,
        leaf_idx: Option<usize>,
    }

    let mut nodes = Vec::with_capacity(active.len().saturating_mul(2));
    let mut heap = BinaryHeap::new();

    for (i, &(freq, sym)) in active.iter().enumerate() {
        let id = nodes.len();
        nodes.push(Node {
            left: None,
            right: None,
            leaf_idx: Some(i),
        });
        heap.push(Reverse((freq, sym, id)));
    }

    let mut tie = active.len().saturating_add(NUM_SYMBOLS);
    while heap.len() > 1 {
        let (Some(Reverse((w1, _, id1))), Some(Reverse((w2, _, id2)))) = (heap.pop(), heap.pop())
        else {
            break;
        };
        let parent_w = w1.saturating_add(w2);
        let parent_id = nodes.len();
        nodes.push(Node {
            left: Some(id1),
            right: Some(id2),
            leaf_idx: None,
        });
        heap.push(Reverse((parent_w, tie, parent_id)));
        tie = tie.saturating_add(1);
    }

    let mut depths = vec![0u8; active.len()];
    if let Some(Reverse((_, _, root))) = heap.pop() {
        let mut stack = vec![(root, 0u8)];
        while let Some((node_id, depth)) = stack.pop() {
            if let Some(node) = nodes.get(node_id) {
                if let Some(leaf_idx) = node.leaf_idx {
                    if let Some(slot) = depths.get_mut(leaf_idx) {
                        *slot = depth.max(1);
                    }
                } else {
                    let next_depth = depth.saturating_add(1);
                    if let Some(l) = node.left {
                        stack.push((l, next_depth));
                    }
                    if let Some(r) = node.right {
                        stack.push((r, next_depth));
                    }
                }
            }
        }
    }

    depths
}

fn balance_kraft(lengths: &mut [u8; NUM_SYMBOLS]) -> Result<()> {
    let mut kraft: u32 = lengths
        .iter()
        .filter(|&&l| l > 0)
        .map(|&l| 1u32 << (MAX_CODE_LEN - usize::from(l)))
        .sum();

    while kraft > KRAFT_TOTAL {
        // Lengthen the longest symbol strictly shorter than MAX_CODE_LEN.
        let candidate = lengths
            .iter()
            .enumerate()
            .filter(|(_, &l)| l > 0 && usize::from(l) < MAX_CODE_LEN)
            .max_by_key(|(_, &l)| l)
            .map(|(sym, _)| sym)
            .ok_or_else(|| {
                CrismError::codec_failure(CODEC_NAME, 0, "cannot reduce Kraft sum below limit")
            })?;
        let old = lengths[candidate];
        let new = old + 1;
        kraft -= 1u32 << (MAX_CODE_LEN - usize::from(old));
        kraft += 1u32 << (MAX_CODE_LEN - usize::from(new));
        lengths[candidate] = new;
    }

    while kraft < KRAFT_TOTAL {
        let deficit = KRAFT_TOTAL - kraft;
        // Shorten the shortest eligible symbol whose halving step fits within deficit.
        let candidate = lengths
            .iter()
            .enumerate()
            .filter(|(_, &l)| l > 1 && (1u32 << (MAX_CODE_LEN - usize::from(l))) <= deficit)
            .min_by_key(|(_, &l)| l)
            .map(|(sym, _)| sym)
            .ok_or_else(|| {
                CrismError::codec_failure(CODEC_NAME, 0, "cannot raise Kraft sum to target")
            })?;
        let old = lengths[candidate];
        let gain = 1u32 << (MAX_CODE_LEN - usize::from(old));
        lengths[candidate] = old - 1;
        kraft += gain;
    }

    Ok(())
}

fn read_u8(src: &[u8], pos: &mut usize) -> Result<u8> {
    let b = *src
        .get(*pos)
        .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "unexpected end of input (u8)"))?;
    *pos = pos
        .checked_add(1)
        .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "input position overflow"))?;
    Ok(b)
}

fn read_u16_le(src: &[u8], pos: &mut usize) -> Result<u16> {
    let end = pos
        .checked_add(2)
        .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "input position overflow"))?;
    let bytes = src
        .get(*pos..end)
        .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "unexpected end of input (u16)"))?;
    *pos = end;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32_le(src: &[u8], pos: &mut usize) -> Result<u32> {
    let end = pos
        .checked_add(4)
        .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "input position overflow"))?;
    let bytes = src
        .get(*pos..end)
        .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "unexpected end of input (u32)"))?;
    *pos = end;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}
