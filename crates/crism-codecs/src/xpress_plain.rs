//! Pure-Rust XPRESS Plain (LZ77, format `0x0003`) decoder and encoder.
//!
//! Reference: `specs_26H2/02_compression_codecs.md` §2.

use crism_types::{CrismError, Result};

const CODEC_NAME: &str = "xpress_plain";
const MAX_OFFSET: usize = 8192;
const MIN_MATCH: usize = 3;
const HASH_BITS: usize = 12;
const HASH_SIZE: usize = 1 << HASH_BITS;
const HASH_MASK: usize = HASH_SIZE - 1;
const MAX_CHAIN_STEPS: usize = 32;

/// Decompresses an XPRESS Plain (`0x0003`) buffer into exactly `expected_len` bytes.
///
/// If `src.len() == expected_len`, the block is treated as uncompressed (raw fallback)
/// and returned verbatim.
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
    if src.len() > expected_len {
        return Err(CrismError::codec_failure(
            CODEC_NAME,
            0,
            format!(
                "compressed size {} exceeds expected uncompressed size {expected_len}",
                src.len()
            ),
        ));
    }

    let mut out = Vec::with_capacity(expected_len);
    let mut pos: usize = 0;
    let mut flags: u32 = 0;
    let mut flag_bits_left: u8 = 0;
    let mut nibble_byte_pos: Option<usize> = None;

    while out.len() < expected_len {
        if flag_bits_left == 0 {
            flags = read_u32_le(src, &mut pos)?;
            flag_bits_left = 32;
        }

        let is_match = (flags & 0x8000_0000) != 0;
        flags <<= 1;
        flag_bits_left = flag_bits_left.saturating_sub(1);

        if !is_match {
            let b = read_u8(src, &mut pos)?;
            out.push(b);
            continue;
        }

        let token = read_u16_le(src, &mut pos)?;
        let offset = usize::from(token >> 3)
            .checked_add(1)
            .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "offset overflow"))?;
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

        let len_field = usize::from(token & 0x07);
        let match_len = if len_field < 7 {
            len_field
                .checked_add(MIN_MATCH)
                .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "match length overflow"))?
        } else {
            let ext = read_nibble(src, &mut pos, &mut nibble_byte_pos)?;
            if ext < 15 {
                usize::from(ext).checked_add(10).ok_or_else(|| {
                    CrismError::codec_failure(CODEC_NAME, 0, "match length overflow")
                })?
            } else {
                let b = read_u8(src, &mut pos)?;
                if b < 255 {
                    usize::from(b).checked_add(25).ok_or_else(|| {
                        CrismError::codec_failure(CODEC_NAME, 0, "match length overflow")
                    })?
                } else {
                    let v = read_u16_le(src, &mut pos)?;
                    if v != 0 {
                        usize::from(v).checked_add(3).ok_or_else(|| {
                            CrismError::codec_failure(CODEC_NAME, 0, "match length overflow")
                        })?
                    } else {
                        let w = read_u32_le(src, &mut pos)?;
                        usize::try_from(w)
                            .ok()
                            .and_then(|n| n.checked_add(3))
                            .ok_or_else(|| {
                                CrismError::codec_failure(CODEC_NAME, 0, "match length overflow")
                            })?
                    }
                }
            }
        };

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

        // Byte-by-byte copy handles overlapping (RLE) matches safely.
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

    Ok(out)
}

/// Compresses `src` using XPRESS Plain (`0x0003`).
///
/// Falls back to returning an uncompressed copy if compression does not reduce size.
pub fn compress(src: &[u8]) -> Result<Vec<u8>> {
    if src.len() < MIN_MATCH {
        return Ok(src.to_vec());
    }

    let mut out = Vec::with_capacity(src.len());
    let mut head = vec![u32::MAX; HASH_SIZE];
    let mut prev = vec![u32::MAX; src.len()];

    let mut pos: usize = 0;
    let mut flag_word_pos: usize = 0;
    let mut flags: u32 = 0;
    let mut flag_bit: u8 = 0;
    let mut pending_nibble_pos: Option<usize> = None;

    while pos < src.len() {
        if flag_bit == 0 {
            flag_word_pos = out.len();
            out.extend_from_slice(&0u32.to_le_bytes());
            flags = 0;
        }

        let best = find_best_match(src, pos, &mut head, &mut prev);
        if let Some((offset, match_len)) = best {
            // Flag bit = 1 (match), MSB-first within 32-bit LE word.
            flags |= 1u32 << (31 - flag_bit);
            let encoded_len = if match_len < 10 {
                (match_len - MIN_MATCH) as u16
            } else {
                7u16
            };
            let token = (((offset - 1) as u16) << 3) | encoded_len;
            out.extend_from_slice(&token.to_le_bytes());

            if match_len >= 10 {
                if match_len < 25 {
                    let nib = (match_len - 10) as u8;
                    write_nibble(&mut out, &mut pending_nibble_pos, nib)?;
                } else if match_len < 280 {
                    write_nibble(&mut out, &mut pending_nibble_pos, 15)?;
                    out.push((match_len - 25) as u8);
                } else if match_len <= usize::from(u16::MAX) + 3 {
                    write_nibble(&mut out, &mut pending_nibble_pos, 15)?;
                    out.push(255);
                    let v = (match_len - 3) as u16;
                    out.extend_from_slice(&v.to_le_bytes());
                } else {
                    write_nibble(&mut out, &mut pending_nibble_pos, 15)?;
                    out.push(255);
                    out.extend_from_slice(&0u16.to_le_bytes());
                    let w = u32::try_from(match_len - 3).map_err(|_| {
                        CrismError::codec_failure(CODEC_NAME, 0, "match length exceeds u32")
                    })?;
                    out.extend_from_slice(&w.to_le_bytes());
                }
            }

            // Insert intermediate positions into the hash chain for better ratios.
            let insert_limit = pos.saturating_add(match_len).min(src.len());
            let mut idx = pos.saturating_add(1);
            // For very long RLE runs, avoid spending O(N) time hashing identical bytes.
            if match_len <= 256 {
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
            out.push(b);
            pos = pos.saturating_add(1);
        }

        flag_bit = flag_bit.saturating_add(1);
        if flag_bit == 32 {
            patch_u32_le(&mut out, flag_word_pos, flags)?;
            flag_bit = 0;
        }
    }

    if flag_bit != 0 {
        patch_u32_le(&mut out, flag_word_pos, flags)?;
    }

    if out.len() >= src.len() {
        Ok(src.to_vec())
    } else {
        Ok(out)
    }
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

    if best_len >= MIN_MATCH {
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

fn read_nibble(src: &[u8], pos: &mut usize, pending: &mut Option<usize>) -> Result<u8> {
    if let Some(byte_pos) = pending.take() {
        let b = *src.get(byte_pos).ok_or_else(|| {
            CrismError::codec_failure(CODEC_NAME, 0, "nibble position out of bounds")
        })?;
        Ok(b >> 4)
    } else {
        let byte_pos = *pos;
        let b = read_u8(src, pos)?;
        *pending = Some(byte_pos);
        Ok(b & 0x0F)
    }
}

fn write_nibble(out: &mut Vec<u8>, pending: &mut Option<usize>, nib: u8) -> Result<()> {
    if let Some(byte_pos) = pending.take() {
        let slot = out.get_mut(byte_pos).ok_or_else(|| {
            CrismError::codec_failure(CODEC_NAME, 0, "pending nibble slot out of bounds")
        })?;
        *slot |= (nib & 0x0F) << 4;
    } else {
        *pending = Some(out.len());
        out.push(nib & 0x0F);
    }
    Ok(())
}

fn patch_u32_le(out: &mut [u8], pos: usize, value: u32) -> Result<()> {
    let end = pos
        .checked_add(4)
        .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "flag patch offset overflow"))?;
    let slice = out
        .get_mut(pos..end)
        .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "flag patch out of bounds"))?;
    slice.copy_from_slice(&value.to_le_bytes());
    Ok(())
}
