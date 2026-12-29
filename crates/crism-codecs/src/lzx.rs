//! Pure-Rust LZX (Codec ID `2`) decoder and encoder supporting both CAB and WIM framing.
//!
//! Reference: `specs_26H2/02_compression_codecs.md` §4.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use crism_types::{CrismError, Result};

const CODEC_NAME: &str = "lzx";
const MIN_WINDOW_SIZE: usize = 0x1000; // 4 KiB
const MAX_WINDOW_SIZE: usize = 0x10000; // 64 KiB
/// Standard WIM LZX window size (`32 KiB`).
pub const WIM_WINDOW_SIZE: usize = 0x8000;
/// Fixed E8 translation size used by WIM LZX streams.
pub const WIM_E8_FILE_SIZE: i32 = 12_000_000;

const NUM_CHARS: usize = 256;
const NUM_SECONDARY_LENGTHS: usize = 249;
const NUM_ALIGNED_SYMS: usize = 8;
const NUM_PRETREE_SYMS: usize = 20;
const MAX_CODE_LEN: usize = 16;
const MIN_MATCH: usize = 2;
const MAX_MATCH: usize = 257;

const BLOCK_VERBATIM: u8 = 1;
const BLOCK_ALIGNED: u8 = 2;
const BLOCK_UNCOMPRESSED: u8 = 3;

const HASH_BITS: usize = 12;
const HASH_SIZE: usize = 1 << HASH_BITS;
const HASH_MASK: usize = HASH_SIZE - 1;
const MAX_CHAIN_STEPS: usize = 32;

/// Verified `position_footer_bits` table (51 entries) from `02 §4.1`.
const POSITION_FOOTER_BITS: [u8; 51] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
];

/// Framing mode differentiating CAB LZX streams from WIM LZX streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzxFraming {
    /// CAB framing: 1-bit `has_filesize` (+ optional 32-bit `filesize`),
    /// then 3-bit `block_type` + 24-bit `block_size`.
    Cab,
    /// WIM framing: no `has_filesize` bit (hardcodes `12_000_000`),
    /// then 3-bit `block_type` + 1-bit `is_short_block` (`1` => `0x8000`, `0` => 16-bit size).
    Wim,
}

/// Configuration options for LZX compression/decompression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LzxOptions {
    /// Stream framing variant (`Cab` or `Wim`).
    pub framing: LzxFraming,
    /// Sliding window size (must be a power of 2 in `4 KiB..=64 KiB`).
    pub window_size: usize,
    /// Whether to apply E8 x86 CALL translation in the encoder (`Cab` uses `12_000_000` when enabled).
    pub enable_e8: bool,
}

impl LzxOptions {
    /// Default WIM LZX configuration (`32 KiB` window, WIM framing, E8 enabled).
    #[must_use]
    pub const fn wim() -> Self {
        Self {
            framing: LzxFraming::Wim,
            window_size: WIM_WINDOW_SIZE,
            enable_e8: true,
        }
    }

    /// Default CAB LZX:15 configuration (`32 KiB` window, CAB framing, E8 enabled).
    #[must_use]
    pub const fn cab_32k() -> Self {
        Self {
            framing: LzxFraming::Cab,
            window_size: WIM_WINDOW_SIZE,
            enable_e8: true,
        }
    }
}

/// Decompresses an LZX stream using the specified `framing` and `window_size`.
pub fn decompress(
    src: &[u8],
    expected_len: usize,
    window_size: usize,
    framing: LzxFraming,
) -> Result<Vec<u8>> {
    validate_window_size(window_size)?;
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

    let pos_base = build_position_base();
    let num_pos_slots = compute_num_position_slots(window_size);
    let main_size = NUM_CHARS + 8 * num_pos_slots;

    let mut br = LzxBitReader::new(src)?;
    let e8_file_size: Option<i32> = match framing {
        LzxFraming::Cab => {
            let has_fs = br.read_bits(1)?;
            if has_fs != 0 {
                let fs = br.read_bits(32)?;
                i32::try_from(fs).ok().filter(|&v| v > 0)
            } else {
                None
            }
        }
        LzxFraming::Wim => Some(WIM_E8_FILE_SIZE),
    };

    let mut r0: usize = 1;
    let mut r1: usize = 1;
    let mut r2: usize = 1;
    let mut main_lens = vec![0u8; main_size];
    let mut len_lens = [0u8; NUM_SECONDARY_LENGTHS];
    let mut aligned_lens = [0u8; NUM_ALIGNED_SYMS];

    let mut out = Vec::with_capacity(expected_len);

    while out.len() < expected_len {
        let block_type = br.read_bits(3)? as u8;
        let block_size = match framing {
            LzxFraming::Cab => br.read_bits(24)? as usize,
            LzxFraming::Wim => {
                let is_default_32k = br.read_bits(1)?;
                if is_default_32k != 0 {
                    0x8000usize
                } else {
                    let hi = br.read_bits(8)?;
                    let lo = br.read_bits(8)?;
                    ((hi << 8) | lo) as usize
                }
            }
        };

        if block_size == 0 {
            return Err(CrismError::codec_failure(
                CODEC_NAME,
                0,
                "invalid zero-sized LZX block",
            ));
        }

        let block_end = out
            .len()
            .checked_add(block_size)
            .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "block end overflow"))?;
        if block_end > expected_len {
            return Err(CrismError::codec_failure(
                CODEC_NAME,
                0,
                format!("block overflow: {block_end} > {expected_len}"),
            ));
        }

        match block_type {
            BLOCK_UNCOMPRESSED => {
                br.align_for_uncompressed()?;
                r0 = br.read_raw_u32_le()? as usize;
                r1 = br.read_raw_u32_le()? as usize;
                r2 = br.read_raw_u32_le()? as usize;
                if r0 == 0 || r1 == 0 || r2 == 0 {
                    return Err(CrismError::codec_failure(
                        CODEC_NAME,
                        0,
                        "invalid zero repeat offset in uncompressed block",
                    ));
                }
                let raw = br.read_raw_bytes(block_size)?;
                out.extend_from_slice(raw);
                if (block_size & 1) != 0 {
                    let _pad = br.read_raw_bytes(1)?;
                }
                if out.len() < expected_len {
                    br.refill_after_uncompressed()?;
                }
            }
            BLOCK_VERBATIM | BLOCK_ALIGNED => {
                if block_type == BLOCK_ALIGNED {
                    for slot in &mut aligned_lens {
                        *slot = br.read_bits(3)? as u8;
                    }
                }
                read_delta_tree(&mut br, &mut main_lens[..NUM_CHARS])?;
                read_delta_tree(&mut br, &mut main_lens[NUM_CHARS..main_size])?;
                read_delta_tree(&mut br, &mut len_lens)?;

                let main_tree = HuffTable::build(&main_lens)?;
                let len_tree = HuffTable::build(&len_lens)?;
                let aligned_tree = if block_type == BLOCK_ALIGNED {
                    Some(HuffTable::build(&aligned_lens)?)
                } else {
                    None
                };

                while out.len() < block_end {
                    let sym = main_tree.decode(&mut br)?;
                    if sym < NUM_CHARS {
                        out.push(sym as u8);
                        continue;
                    }

                    let m = sym - NUM_CHARS;
                    let pos_slot = m >> 3;
                    let mut len_hdr = m & 7;
                    if len_hdr == 7 {
                        let extra_len = len_tree.decode(&mut br)?;
                        len_hdr = extra_len.checked_add(7).ok_or_else(|| {
                            CrismError::codec_failure(CODEC_NAME, 0, "length overflow")
                        })?;
                    }
                    let match_len = len_hdr.checked_add(MIN_MATCH).ok_or_else(|| {
                        CrismError::codec_failure(CODEC_NAME, 0, "match length overflow")
                    })?;

                    let offset = match pos_slot {
                        0 => r0,
                        1 => {
                            std::mem::swap(&mut r1, &mut r0);
                            r0
                        }
                        2 => {
                            std::mem::swap(&mut r2, &mut r0);
                            r0
                        }
                        3 => {
                            let off = 1usize;
                            r2 = r1;
                            r1 = r0;
                            r0 = off;
                            off
                        }
                        slot => {
                            if slot >= num_pos_slots {
                                return Err(CrismError::codec_failure(
                                    CODEC_NAME,
                                    0,
                                    format!("position slot {slot} out of range ({num_pos_slots})"),
                                ));
                            }
                            let extra_bits = *POSITION_FOOTER_BITS.get(slot).ok_or_else(|| {
                                CrismError::codec_failure(CODEC_NAME, 0, "slot index overflow")
                            })?;
                            let base = pos_base[slot];
                            let extra = if block_type == BLOCK_ALIGNED && extra_bits >= 3 {
                                let at = aligned_tree.as_ref().ok_or_else(|| {
                                    CrismError::codec_failure(CODEC_NAME, 0, "missing aligned tree")
                                })?;
                                let verbatim_bits = extra_bits - 3;
                                let verb = if verbatim_bits > 0 {
                                    br.read_bits(verbatim_bits)? as usize
                                } else {
                                    0
                                };
                                let aligned = at.decode(&mut br)?;
                                (verb << 3) | aligned
                            } else if extra_bits > 0 {
                                br.read_bits(extra_bits)? as usize
                            } else {
                                0
                            };

                            let off_signed = base.checked_add(extra as i64).ok_or_else(|| {
                                CrismError::codec_failure(CODEC_NAME, 0, "offset overflow")
                            })?;
                            let off = usize::try_from(off_signed).map_err(|_| {
                                CrismError::codec_failure(CODEC_NAME, 0, "negative match offset")
                            })?;
                            r2 = r1;
                            r1 = r0;
                            r0 = off;
                            off
                        }
                    };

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

                    let new_len = out.len().checked_add(match_len).ok_or_else(|| {
                        CrismError::codec_failure(CODEC_NAME, 0, "output length overflow")
                    })?;
                    if new_len > block_end {
                        return Err(CrismError::codec_failure(
                            CODEC_NAME,
                            0,
                            format!("match overflows block boundary: {new_len} > {block_end}"),
                        ));
                    }

                    for _ in 0..match_len {
                        let idx = out.len().checked_sub(offset).ok_or_else(|| {
                            CrismError::codec_failure(CODEC_NAME, 0, "offset underflow")
                        })?;
                        let byte = *out.get(idx).ok_or_else(|| {
                            CrismError::codec_failure(
                                CODEC_NAME,
                                0,
                                "back-reference index out of bounds",
                            )
                        })?;
                        out.push(byte);
                    }
                }
            }
            _ => {
                return Err(CrismError::codec_failure(
                    CODEC_NAME,
                    0,
                    format!("unsupported LZX block type {block_type}"),
                ));
            }
        }
    }

    if let Some(fs) = e8_file_size {
        e8_inverse_transform(&mut out, fs);
    }

    Ok(out)
}

/// Compresses `src` into an LZX stream using the given [`LzxOptions`].
pub fn compress(src: &[u8], opts: LzxOptions) -> Result<Vec<u8>> {
    validate_window_size(opts.window_size)?;
    if src.is_empty() {
        return Ok(Vec::new());
    }

    let mut work = src.to_vec();
    let e8_fs = if opts.enable_e8 && work.len() >= 10 {
        e8_forward_transform(&mut work, WIM_E8_FILE_SIZE);
        Some(WIM_E8_FILE_SIZE)
    } else {
        None
    };

    let pos_base = build_position_base();
    let num_pos_slots = compute_num_position_slots(opts.window_size);
    let main_size = NUM_CHARS + 8 * num_pos_slots;

    let mut bw = LzxBitWriter::new();
    if opts.framing == LzxFraming::Cab {
        if let Some(fs) = e8_fs {
            bw.write_bits(1, 1);
            bw.write_bits(fs as u32, 32);
        } else {
            bw.write_bits(0, 1);
        }
    }

    let mut prev_main_lens = vec![0u8; main_size];
    let mut prev_len_lens = [0u8; NUM_SECONDARY_LENGTHS];
    let mut r0: usize = 1;
    let mut r1: usize = 1;
    let mut r2: usize = 1;

    // Emit blocks up to 32 KiB each (matching WIM LZX chunking).
    let max_block = 0x8000usize.min(opts.window_size);
    let mut pos = 0usize;

    while pos < work.len() {
        let block_len = (work.len() - pos).min(max_block);
        let block_end = pos + block_len;

        // Try LZ77 tokenization across the block using current sliding window.
        let mut try_r0 = r0;
        let mut try_r1 = r1;
        let mut try_r2 = r2;
        let tokens = tokenize_block(
            &work,
            pos,
            block_end,
            opts.window_size,
            &pos_base,
            num_pos_slots,
            &mut try_r0,
            &mut try_r1,
            &mut try_r2,
        )?;

        let mut verbatim_writer = bw.clone();
        emit_block_header(
            &mut verbatim_writer,
            opts.framing,
            BLOCK_VERBATIM,
            block_len,
        );
        let verb_ok = encode_verbatim_block(
            &mut verbatim_writer,
            &tokens,
            main_size,
            &prev_main_lens,
            &prev_len_lens,
        );

        let mut uncomp_writer = bw.clone();
        emit_block_header(
            &mut uncomp_writer,
            opts.framing,
            BLOCK_UNCOMPRESSED,
            block_len,
        );
        uncomp_writer.align_and_write_uncompressed(
            r0 as u32,
            r1 as u32,
            r2 as u32,
            &work[pos..block_end],
        );

        match verb_ok {
            Ok((new_main, new_len)) if verbatim_writer.byte_len() < uncomp_writer.byte_len() => {
                bw = verbatim_writer;
                prev_main_lens = new_main;
                prev_len_lens = new_len;
                r0 = try_r0;
                r1 = try_r1;
                r2 = try_r2;
            }
            _ => {
                bw = uncomp_writer;
            }
        }

        pos = block_end;
    }

    Ok(bw.finish())
}

fn validate_window_size(window_size: usize) -> Result<()> {
    if !window_size.is_power_of_two() || !(MIN_WINDOW_SIZE..=MAX_WINDOW_SIZE).contains(&window_size)
    {
        return Err(CrismError::codec_failure(
            CODEC_NAME,
            0,
            format!(
                "unsupported window size {window_size}; must be power of two in {MIN_WINDOW_SIZE}..={MAX_WINDOW_SIZE}"
            ),
        ));
    }
    Ok(())
}

fn build_position_base() -> [i64; 51] {
    let mut base = [0i64; 51];
    base[0] = -2;
    for i in 1..base.len() {
        base[i] = base[i - 1] + (1i64 << POSITION_FOOTER_BITS[i - 1]);
    }
    base
}

fn compute_num_position_slots(window_size: usize) -> usize {
    let mut pos = 4usize;
    let mut slot = 4usize;
    while pos < window_size && slot < POSITION_FOOTER_BITS.len() {
        pos = pos.saturating_add(1usize << POSITION_FOOTER_BITS[slot]);
        slot += 1;
    }
    slot
}

/// Applies the forward LZX x86 `E8` CALL translation.
pub fn e8_forward_transform(data: &mut [u8], file_size: i32) {
    if data.len() < 10 || file_size <= 0 {
        return;
    }
    let limit = data.len() - 10;
    let mut pos = 0usize;
    while pos < limit {
        if data[pos] == 0xE8 {
            let rel =
                i32::from_le_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]]);
            let cur = pos as i32;
            let abs = rel.wrapping_add(cur);
            if rel >= -cur && rel < file_size {
                let translated = if abs < file_size {
                    abs
                } else {
                    rel.wrapping_sub(file_size)
                };
                data[pos + 1..pos + 5].copy_from_slice(&translated.to_le_bytes());
            }
            pos += 5;
        } else {
            pos += 1;
        }
    }
}

/// Reverses the LZX x86 `E8` CALL translation.
pub fn e8_inverse_transform(data: &mut [u8], file_size: i32) {
    if data.len() < 10 || file_size <= 0 {
        return;
    }
    let limit = data.len() - 10;
    let mut pos = 0usize;
    while pos < limit {
        if data[pos] == 0xE8 {
            let abs =
                i32::from_le_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]]);
            let cur = pos as i32;
            if abs >= -cur && abs < file_size {
                let restored = if abs >= 0 {
                    abs.wrapping_sub(cur)
                } else {
                    abs.wrapping_add(file_size)
                };
                data[pos + 1..pos + 5].copy_from_slice(&restored.to_le_bytes());
            }
            pos += 5;
        } else {
            pos += 1;
        }
    }
}

/// 16-bit LE word → 32-bit MSB-first bit reader matching LZX framing.
struct LzxBitReader<'a> {
    src: &'a [u8],
    pos: usize,
    bitbuf: u32,
    bits_left: i32,
}

impl<'a> LzxBitReader<'a> {
    fn new(src: &'a [u8]) -> Result<Self> {
        let mut reader = Self {
            src,
            pos: 0,
            bitbuf: 0,
            bits_left: 0,
        };
        reader.refill_words();
        Ok(reader)
    }

    fn refill_words(&mut self) {
        while self.bits_left <= 16 && self.pos + 2 <= self.src.len() {
            let w = u16::from_le_bytes([self.src[self.pos], self.src[self.pos + 1]]);
            self.pos += 2;
            let shift = 16 - self.bits_left;
            if shift >= 0 {
                self.bitbuf |= u32::from(w) << (shift as u32);
            }
            self.bits_left += 16;
        }
    }

    fn peek_bits(&mut self, n: u8) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if self.bits_left < i32::from(n) {
            self.refill_words();
        }
        // Zero-pad trailing bits past EOF only for Huffman LUT peek; callers check consumed length.
        Ok(self.bitbuf >> (32 - u32::from(n)))
    }

    fn consume_bits(&mut self, n: u8) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        let ni = i32::from(n);
        if self.bits_left < ni {
            self.refill_words();
        }
        if self.bits_left < ni {
            return Err(CrismError::codec_failure(
                CODEC_NAME,
                0,
                "unexpected end of LZX bitstream",
            ));
        }
        if n == 32 {
            self.bitbuf = 0;
        } else {
            self.bitbuf <<= u32::from(n);
        }
        self.bits_left -= ni;
        if self.bits_left <= 16 {
            self.refill_words();
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if n > 16 {
            let hi_bits = n - 16;
            let hi = self.read_bits(hi_bits)?;
            let lo = self.read_bits(16)?;
            return Ok((hi << 16) | lo);
        }
        let ni = i32::from(n);
        if self.bits_left < ni {
            self.refill_words();
        }
        if self.bits_left < ni {
            return Err(CrismError::codec_failure(
                CODEC_NAME,
                0,
                "unexpected end of LZX bitstream",
            ));
        }
        let val = self.bitbuf >> (32 - u32::from(n));
        self.bitbuf <<= u32::from(n);
        self.bits_left -= ni;
        if self.bits_left <= 16 {
            self.refill_words();
        }
        Ok(val)
    }

    fn align_for_uncompressed(&mut self) -> Result<()> {
        // Align to next 16-bit boundary, then return unused prefetched u16 LE words.
        let rem = self.bits_left % 16;
        if rem > 0 {
            self.consume_bits(rem as u8)?;
        }
        let buffered_words = (self.bits_left / 16) as usize;
        let rewind_bytes = buffered_words.checked_mul(2).ok_or_else(|| {
            CrismError::codec_failure(CODEC_NAME, 0, "uncompressed rewind overflow")
        })?;
        self.pos = self.pos.checked_sub(rewind_bytes).ok_or_else(|| {
            CrismError::codec_failure(CODEC_NAME, 0, "uncompressed rewind underflow")
        })?;
        self.bitbuf = 0;
        self.bits_left = 0;
        Ok(())
    }

    fn refill_after_uncompressed(&mut self) -> Result<()> {
        self.bitbuf = 0;
        self.bits_left = 0;
        self.refill_words();
        Ok(())
    }

    fn read_raw_u32_le(&mut self) -> Result<u32> {
        let b = self.read_raw_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_raw_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "raw read overflow"))?;
        let slice = self.src.get(self.pos..end).ok_or_else(|| {
            CrismError::codec_failure(CODEC_NAME, 0, "unexpected end of uncompressed block")
        })?;
        self.pos = end;
        Ok(slice)
    }
}

/// Canonical Huffman table supporting up to 16-bit codes, empty trees, and single-symbol trees.
struct HuffTable {
    empty: bool,
    single_sym: Option<usize>,
    /// Direct lookup for first 12 bits: `(symbol << 5) | code_len` (`0` = fallback to slow path).
    fast_lut: Vec<u32>,
    /// Canonical decode limits per length `1..=16`.
    first_code: [u32; MAX_CODE_LEN + 1],
    first_sym: [usize; MAX_CODE_LEN + 1],
    counts: [usize; MAX_CODE_LEN + 1],
    symbols: Vec<usize>,
}

const FAST_BITS: u8 = 12;
const FAST_SIZE: usize = 1 << FAST_BITS;

impl HuffTable {
    fn build(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0usize; MAX_CODE_LEN + 1];
        let mut active = 0usize;
        let mut only_sym = 0usize;

        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            if usize::from(len) > MAX_CODE_LEN {
                return Err(CrismError::codec_failure(
                    CODEC_NAME,
                    0,
                    format!("Huffman code length {len} exceeds {MAX_CODE_LEN}"),
                ));
            }
            counts[usize::from(len)] += 1;
            active += 1;
            only_sym = sym;
        }

        if active == 0 {
            return Ok(Self {
                empty: true,
                single_sym: None,
                fast_lut: Vec::new(),
                first_code: [0; MAX_CODE_LEN + 1],
                first_sym: [0; MAX_CODE_LEN + 1],
                counts,
                symbols: Vec::new(),
            });
        }

        if active == 1 && lengths[only_sym] == 1 {
            return Ok(Self {
                empty: false,
                single_sym: Some(only_sym),
                fast_lut: Vec::new(),
                first_code: [0; MAX_CODE_LEN + 1],
                first_sym: [0; MAX_CODE_LEN + 1],
                counts,
                symbols: vec![only_sym],
            });
        }

        // Validate Kraft inequality (allow degenerate single-symbol length == 1 handled above).
        let mut kraft: u32 = 0;
        for (len, &cnt) in counts.iter().enumerate().skip(1) {
            let weight = (cnt as u32) << (MAX_CODE_LEN - len);
            kraft = kraft.checked_add(weight).ok_or_else(|| {
                CrismError::codec_failure(CODEC_NAME, 0, "LZX Huffman Kraft overflow")
            })?;
        }
        let expected_kraft = 1u32 << MAX_CODE_LEN;
        if kraft > expected_kraft {
            return Err(CrismError::codec_failure(
                CODEC_NAME,
                0,
                format!("over-subscribed LZX Huffman tree: {kraft} > {expected_kraft}"),
            ));
        }

        let mut first_code = [0u32; MAX_CODE_LEN + 1];
        let mut first_sym = [0usize; MAX_CODE_LEN + 1];
        let mut code: u32 = 0;
        let mut sym_offset: usize = 0;
        for len in 1..=MAX_CODE_LEN {
            first_code[len] = code;
            first_sym[len] = sym_offset;
            code = code.checked_add(counts[len] as u32).ok_or_else(|| {
                CrismError::codec_failure(CODEC_NAME, 0, "canonical code overflow")
            })?;
            code <<= 1;
            sym_offset += counts[len];
        }

        let mut symbols = vec![0usize; active];
        let mut offsets = first_sym;
        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let li = usize::from(len);
            symbols[offsets[li]] = sym;
            offsets[li] += 1;
        }

        let mut fast_lut = vec![0u32; FAST_SIZE];
        for len in 1..=(FAST_BITS as usize) {
            let shift = (FAST_BITS as usize) - len;
            let base_code = first_code[len] as usize;
            let base_sym = first_sym[len];
            for i in 0..counts[len] {
                let sym = symbols[base_sym + i];
                let entry = ((sym as u32) << 5) | (len as u32);
                let start = (base_code + i) << shift;
                let end = start + (1usize << shift);
                if let Some(slice) = fast_lut.get_mut(start..end) {
                    slice.fill(entry);
                }
            }
        }

        Ok(Self {
            empty: false,
            single_sym: None,
            fast_lut,
            first_code,
            first_sym,
            counts,
            symbols,
        })
    }

    fn decode(&self, br: &mut LzxBitReader<'_>) -> Result<usize> {
        if self.empty {
            return Err(CrismError::codec_failure(
                CODEC_NAME,
                0,
                "attempted to decode symbol from empty LZX Huffman tree",
            ));
        }
        if let Some(sym) = self.single_sym {
            br.consume_bits(1)?;
            return Ok(sym);
        }

        let peek = br.peek_bits(FAST_BITS)? as usize;
        if let Some(&entry) = self.fast_lut.get(peek) {
            if entry != 0 {
                let len = (entry & 0x1F) as u8;
                let sym = (entry >> 5) as usize;
                br.consume_bits(len)?;
                return Ok(sym);
            }
        }

        let peek16 = br.peek_bits(MAX_CODE_LEN as u8)?;
        for len in ((FAST_BITS as usize) + 1)..=MAX_CODE_LEN {
            let code = peek16 >> (MAX_CODE_LEN - len);
            let fc = self.first_code[len];
            if code >= fc {
                let idx = (code - fc) as usize;
                if idx < self.counts[len] {
                    let sym = self.symbols[self.first_sym[len] + idx];
                    br.consume_bits(len as u8)?;
                    return Ok(sym);
                }
            }
        }

        Err(CrismError::codec_failure(
            CODEC_NAME,
            0,
            "invalid LZX Huffman code in bitstream",
        ))
    }
}

fn read_delta_tree(br: &mut LzxBitReader<'_>, target: &mut [u8]) -> Result<()> {
    let mut pre_lens = [0u8; NUM_PRETREE_SYMS];
    for slot in &mut pre_lens {
        *slot = br.read_bits(4)? as u8;
    }
    let pretree = HuffTable::build(&pre_lens)?;

    let mut i = 0usize;
    while i < target.len() {
        let sym = pretree.decode(br)?;
        match sym {
            0..=16 => {
                let prev = i32::from(target[i]);
                let delta = sym as i32;
                target[i] = (prev - delta).rem_euclid(17) as u8;
                i += 1;
            }
            17 => {
                let run = (br.read_bits(4)? as usize) + 4;
                let end = i.checked_add(run).ok_or_else(|| {
                    CrismError::codec_failure(CODEC_NAME, 0, "pretree run overflow")
                })?;
                if end > target.len() {
                    return Err(CrismError::codec_failure(
                        CODEC_NAME,
                        0,
                        "pretree zero-run (17) exceeds tree size",
                    ));
                }
                target[i..end].fill(0);
                i = end;
            }
            18 => {
                let run = (br.read_bits(5)? as usize) + 20;
                let end = i.checked_add(run).ok_or_else(|| {
                    CrismError::codec_failure(CODEC_NAME, 0, "pretree run overflow")
                })?;
                if end > target.len() {
                    return Err(CrismError::codec_failure(
                        CODEC_NAME,
                        0,
                        "pretree zero-run (18) exceeds tree size",
                    ));
                }
                target[i..end].fill(0);
                i = end;
            }
            19 => {
                let run = (br.read_bits(1)? as usize) + 4;
                let end = i.checked_add(run).ok_or_else(|| {
                    CrismError::codec_failure(CODEC_NAME, 0, "pretree run overflow")
                })?;
                if end > target.len() {
                    return Err(CrismError::codec_failure(
                        CODEC_NAME,
                        0,
                        "pretree repeat-run (19) exceeds tree size",
                    ));
                }
                let sym2 = pretree.decode(br)?;
                if sym2 > 16 {
                    return Err(CrismError::codec_failure(
                        CODEC_NAME,
                        0,
                        format!("invalid pretree repeat symbol {sym2}"),
                    ));
                }
                let new_len = (i32::from(target[i]) - sym2 as i32).rem_euclid(17) as u8;
                target[i..end].fill(new_len);
                i = end;
            }
            _ => {
                return Err(CrismError::codec_failure(
                    CODEC_NAME,
                    0,
                    format!("unexpected pretree symbol {sym}"),
                ));
            }
        }
    }

    Ok(())
}

// -----------------------------------------------------------------------------
// Encoder implementation
// -----------------------------------------------------------------------------

#[derive(Clone)]
struct LzxBitWriter {
    out: Vec<u8>,
    bitbuf: u32,
    bits_used: u8,
}

impl LzxBitWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            bitbuf: 0,
            bits_used: 0,
        }
    }

    fn write_bits(&mut self, value: u32, nbits: u8) {
        if nbits == 0 {
            return;
        }
        if nbits > 16 {
            let hi_bits = nbits - 16;
            self.write_bits(value >> 16, hi_bits);
            self.write_bits(value & 0xFFFF, 16);
            return;
        }
        let mask = (1u32 << nbits) - 1;
        let v = value & mask;
        let shift = 32 - u32::from(self.bits_used + nbits);
        self.bitbuf |= v << shift;
        self.bits_used += nbits;

        while self.bits_used >= 16 {
            let word = (self.bitbuf >> 16) as u16;
            self.out.extend_from_slice(&word.to_le_bytes());
            self.bitbuf <<= 16;
            self.bits_used -= 16;
        }
    }

    fn align_and_write_uncompressed(&mut self, r0: u32, r1: u32, r2: u32, data: &[u8]) {
        if self.bits_used > 0 {
            let word = (self.bitbuf >> 16) as u16;
            self.out.extend_from_slice(&word.to_le_bytes());
            self.bitbuf = 0;
            self.bits_used = 0;
        }
        self.out.extend_from_slice(&r0.to_le_bytes());
        self.out.extend_from_slice(&r1.to_le_bytes());
        self.out.extend_from_slice(&r2.to_le_bytes());
        self.out.extend_from_slice(data);
        if (data.len() & 1) != 0 {
            self.out.push(0);
        }
    }

    fn byte_len(&self) -> usize {
        self.out.len() + if self.bits_used > 0 { 2 } else { 0 }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits_used > 0 {
            let word = (self.bitbuf >> 16) as u16;
            self.out.extend_from_slice(&word.to_le_bytes());
        }
        self.out
    }
}

fn emit_block_header(bw: &mut LzxBitWriter, framing: LzxFraming, block_type: u8, block_len: usize) {
    bw.write_bits(u32::from(block_type), 3);
    match framing {
        LzxFraming::Cab => bw.write_bits(block_len as u32, 24),
        LzxFraming::Wim => {
            if block_len == 0x8000 {
                bw.write_bits(1, 1);
            } else {
                bw.write_bits(0, 1);
                bw.write_bits(((block_len >> 8) & 0xFF) as u32, 8);
                bw.write_bits((block_len & 0xFF) as u32, 8);
            }
        }
    }
}

enum LzxToken {
    Literal(u8),
    Match {
        main_sym: usize,
        len_extra: Option<usize>,
        pos_extra_bits: u8,
        pos_extra: u32,
    },
}

#[allow(clippy::too_many_arguments)]
fn tokenize_block(
    data: &[u8],
    start: usize,
    end: usize,
    window_size: usize,
    pos_base: &[i64; 51],
    num_pos_slots: usize,
    r0: &mut usize,
    r1: &mut usize,
    r2: &mut usize,
) -> Result<Vec<LzxToken>> {
    let mut tokens = Vec::with_capacity(end - start);
    let mut head = vec![u32::MAX; HASH_SIZE];
    let mut prev = vec![u32::MAX; end];

    // Pre-populate hash table with any prior window bytes for cross-block matches.
    let pre_start = start.saturating_sub(window_size);
    for idx in pre_start..start {
        if idx + 1 < end {
            insert_hash2(data, idx, &mut head, &mut prev);
        }
    }

    let mut pos = start;
    while pos < end {
        let best = find_best_match(
            data,
            pos,
            end,
            window_size,
            &mut head,
            &mut prev,
            *r0,
            *r1,
            *r2,
        );
        if let Some((offset, match_len)) = best {
            let len_hdr = match_len - MIN_MATCH;
            let (len_field, len_extra) = if len_hdr < 7 {
                (len_hdr, None)
            } else {
                (7, Some(len_hdr - 7))
            };

            let (slot, pos_extra_bits, pos_extra) = if offset == *r0 {
                (0usize, 0u8, 0u32)
            } else if offset == *r1 {
                std::mem::swap(&mut *r1, &mut *r0);
                (1usize, 0u8, 0u32)
            } else if offset == *r2 {
                std::mem::swap(&mut *r2, &mut *r0);
                (2usize, 0u8, 0u32)
            } else if offset == 1 {
                *r2 = *r1;
                *r1 = *r0;
                *r0 = 1;
                (3usize, 0u8, 0u32)
            } else {
                let mut chosen = None;
                for s in 4..num_pos_slots {
                    let base = pos_base[s] as usize;
                    let span = 1usize << POSITION_FOOTER_BITS[s];
                    if offset >= base && offset < base + span {
                        chosen = Some((s, POSITION_FOOTER_BITS[s], (offset - base) as u32));
                        break;
                    }
                }
                let Some(tuple) = chosen else {
                    tokens.push(LzxToken::Literal(data[pos]));
                    pos += 1;
                    continue;
                };
                *r2 = *r1;
                *r1 = *r0;
                *r0 = offset;
                tuple
            };

            tokens.push(LzxToken::Match {
                main_sym: NUM_CHARS + (slot << 3) + len_field,
                len_extra,
                pos_extra_bits,
                pos_extra,
            });

            let limit = pos + match_len;
            for idx in (pos + 1)..limit {
                if idx + 1 < end {
                    insert_hash2(data, idx, &mut head, &mut prev);
                }
            }
            pos = limit;
        } else {
            tokens.push(LzxToken::Literal(data[pos]));
            pos += 1;
        }
    }

    Ok(tokens)
}

#[allow(clippy::too_many_arguments)]
fn find_best_match(
    data: &[u8],
    pos: usize,
    block_end: usize,
    window_size: usize,
    head: &mut [u32],
    prev: &mut [u32],
    r0: usize,
    r1: usize,
    r2: usize,
) -> Option<(usize, usize)> {
    let remaining = block_end.saturating_sub(pos);
    if remaining < MIN_MATCH {
        return None;
    }
    let max_len = remaining.min(MAX_MATCH);
    let min_pos = pos.saturating_sub(window_size.saturating_sub(2));

    let mut best_len = MIN_MATCH - 1;
    let mut best_off = 0usize;

    // Prefer repeat offsets when tied or matching.
    for rep in [r0, r1, r2] {
        if rep > 0 && rep <= pos && pos - rep >= min_pos {
            let cand = pos - rep;
            let mut len = 0usize;
            while len < max_len && data[cand + len] == data[pos + len] {
                len += 1;
            }
            if len >= MIN_MATCH && len > best_len {
                best_len = len;
                best_off = rep;
                if len == max_len {
                    insert_hash2(data, pos, head, prev);
                    return Some((best_off, best_len));
                }
            }
        }
    }

    let hash = hash2(data, pos)?;
    let mut candidate = *head.get(hash)?;
    prev[pos] = candidate;
    head[hash] = pos as u32;

    let mut steps = 0usize;
    while candidate != u32::MAX && steps < MAX_CHAIN_STEPS {
        let cand = candidate as usize;
        if cand < min_pos || cand >= pos {
            break;
        }
        if data[cand] == data[pos] && data[cand + 1] == data[pos + 1] {
            let mut len = 2usize;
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
        candidate = *prev.get(cand)?;
        steps += 1;
    }

    if best_len >= 3
        || (best_len == 2 && (best_off == r0 || best_off == r1 || best_off == r2 || best_off == 1))
    {
        Some((best_off, best_len))
    } else {
        None
    }
}

fn insert_hash2(data: &[u8], pos: usize, head: &mut [u32], prev: &mut [u32]) {
    if let Some(hash) = hash2(data, pos) {
        if let (Some(h), Some(p)) = (head.get_mut(hash), prev.get_mut(pos)) {
            *p = *h;
            *h = pos as u32;
        }
    }
}

fn hash2(data: &[u8], pos: usize) -> Option<usize> {
    let b0 = u32::from(*data.get(pos)?);
    let b1 = u32::from(*data.get(pos.checked_add(1)?)?);
    let key = b0 | (b1 << 8);
    let mixed = key.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS);
    Some((mixed as usize) & HASH_MASK)
}

fn encode_verbatim_block(
    bw: &mut LzxBitWriter,
    tokens: &[LzxToken],
    main_size: usize,
    prev_main: &[u8],
    prev_len: &[u8; NUM_SECONDARY_LENGTHS],
) -> Result<(Vec<u8>, [u8; NUM_SECONDARY_LENGTHS])> {
    let mut main_freqs = vec![0u64; main_size];
    let mut len_freqs = [0u64; NUM_SECONDARY_LENGTHS];

    for tok in tokens {
        match *tok {
            LzxToken::Literal(b) => main_freqs[usize::from(b)] += 1,
            LzxToken::Match {
                main_sym,
                len_extra,
                ..
            } => {
                main_freqs[main_sym] += 1;
                if let Some(extra) = len_extra {
                    len_freqs[extra] += 1;
                }
            }
        }
    }

    let main_lens = build_canonical_lengths(&main_freqs, MAX_CODE_LEN)?;
    let len_lens_vec = build_canonical_lengths(&len_freqs, MAX_CODE_LEN)?;
    let mut len_lens = [0u8; NUM_SECONDARY_LENGTHS];
    len_lens.copy_from_slice(&len_lens_vec);

    write_delta_tree(bw, &prev_main[..NUM_CHARS], &main_lens[..NUM_CHARS])?;
    write_delta_tree(
        bw,
        &prev_main[NUM_CHARS..main_size],
        &main_lens[NUM_CHARS..main_size],
    )?;
    write_delta_tree(bw, prev_len, &len_lens)?;

    let main_codes = build_canonical_codes(&main_lens)?;
    let len_codes = build_canonical_codes(&len_lens)?;

    for tok in tokens {
        match *tok {
            LzxToken::Literal(b) => {
                let (code, clen) = main_codes[usize::from(b)];
                bw.write_bits(u32::from(code), clen);
            }
            LzxToken::Match {
                main_sym,
                len_extra,
                pos_extra_bits,
                pos_extra,
            } => {
                let (code, clen) = main_codes[main_sym];
                bw.write_bits(u32::from(code), clen);
                if let Some(extra) = len_extra {
                    let (lc, ll) = len_codes[extra];
                    bw.write_bits(u32::from(lc), ll);
                }
                if pos_extra_bits > 0 {
                    bw.write_bits(pos_extra, pos_extra_bits);
                }
            }
        }
    }

    Ok((main_lens, len_lens))
}

fn write_delta_tree(bw: &mut LzxBitWriter, prev: &[u8], target: &[u8]) -> Result<()> {
    let mut ops = Vec::with_capacity(target.len());
    let mut freqs = [0u64; NUM_PRETREE_SYMS];

    let mut i = 0usize;
    while i < target.len() {
        if target[i] == 0 {
            let mut run = 1usize;
            while i + run < target.len() && target[i + run] == 0 {
                run += 1;
            }
            if run >= 4 {
                let mut left = run;
                while left >= 20 {
                    let take = left.min(51);
                    ops.push((18u8, (take - 20) as u32, 5u8));
                    freqs[18] += 1;
                    left -= take;
                }
                while left >= 4 {
                    let take = left.min(19);
                    ops.push((17u8, (take - 4) as u32, 4u8));
                    freqs[17] += 1;
                    left -= take;
                }
                i += run - left;
                continue;
            }
        }
        let delta = (i32::from(prev[i]) - i32::from(target[i])).rem_euclid(17) as u8;
        ops.push((delta, 0, 0));
        freqs[usize::from(delta)] += 1;
        i += 1;
    }

    let pre_lens = build_canonical_lengths(&freqs, 16)?;
    let pre_codes = build_canonical_codes(&pre_lens)?;
    for &l in &pre_lens {
        bw.write_bits(u32::from(l), 4);
    }
    for (sym, extra, extra_bits) in ops {
        let (code, clen) = pre_codes[usize::from(sym)];
        bw.write_bits(u32::from(code), clen);
        if extra_bits > 0 {
            bw.write_bits(extra, extra_bits);
        }
    }
    Ok(())
}

fn build_canonical_lengths(freqs: &[u64], max_len: usize) -> Result<Vec<u8>> {
    let mut lengths = vec![0u8; freqs.len()];
    let mut active: Vec<(u64, usize)> = freqs
        .iter()
        .enumerate()
        .filter_map(|(s, &f)| if f > 0 { Some((f, s)) } else { None })
        .collect();

    if active.is_empty() {
        return Ok(lengths);
    }
    if active.len() == 1 {
        lengths[active[0].1] = 1;
        return Ok(lengths);
    }

    loop {
        let depths = huffman_depths(&active);
        let max_d = depths.iter().copied().max().unwrap_or(0);
        if usize::from(max_d) <= max_len {
            for ((_, sym), d) in active.iter().zip(depths.iter()) {
                lengths[*sym] = *d;
            }
            break;
        }
        if active.iter().all(|(f, _)| *f <= 1) {
            for ((_, sym), d) in active.iter().zip(depths.iter()) {
                lengths[*sym] = (*d).min(max_len as u8);
            }
            balance_kraft(&mut lengths, max_len)?;
            break;
        }
        for (f, _) in &mut active {
            *f = (*f).div_ceil(2);
        }
    }

    Ok(lengths)
}

fn huffman_depths(active: &[(u64, usize)]) -> Vec<u8> {
    struct Node {
        left: Option<usize>,
        right: Option<usize>,
        leaf: Option<usize>,
    }

    let mut nodes = Vec::with_capacity(active.len().saturating_mul(2));
    let mut heap = BinaryHeap::new();
    for (i, &(freq, sym)) in active.iter().enumerate() {
        let id = nodes.len();
        nodes.push(Node {
            left: None,
            right: None,
            leaf: Some(i),
        });
        heap.push(Reverse((freq, sym, id)));
    }

    let mut tie = active.len().saturating_add(1024);
    while heap.len() > 1 {
        let (Some(Reverse((w1, _, id1))), Some(Reverse((w2, _, id2)))) = (heap.pop(), heap.pop())
        else {
            break;
        };
        let pid = nodes.len();
        nodes.push(Node {
            left: Some(id1),
            right: Some(id2),
            leaf: None,
        });
        heap.push(Reverse((w1.saturating_add(w2), tie, pid)));
        tie = tie.saturating_add(1);
    }

    let mut depths = vec![0u8; active.len()];
    if let Some(Reverse((_, _, root))) = heap.pop() {
        let mut stack = vec![(root, 0u8)];
        while let Some((id, d)) = stack.pop() {
            if let Some(node) = nodes.get(id) {
                if let Some(leaf) = node.leaf {
                    depths[leaf] = d.max(1);
                } else {
                    if let Some(l) = node.left {
                        stack.push((l, d.saturating_add(1)));
                    }
                    if let Some(r) = node.right {
                        stack.push((r, d.saturating_add(1)));
                    }
                }
            }
        }
    }
    depths
}

fn balance_kraft(lengths: &mut [u8], max_len: usize) -> Result<()> {
    let total = 1u32 << max_len;
    let mut kraft: u32 = lengths
        .iter()
        .filter(|&&l| l > 0)
        .map(|&l| 1u32 << (max_len - usize::from(l)))
        .sum();

    while kraft > total {
        let cand = lengths
            .iter()
            .enumerate()
            .filter(|(_, &l)| l > 0 && usize::from(l) < max_len)
            .max_by_key(|(_, &l)| l)
            .map(|(s, _)| s)
            .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "cannot rebalance Kraft"))?;
        let old = lengths[cand];
        kraft -= 1u32 << (max_len - usize::from(old));
        kraft += 1u32 << (max_len - usize::from(old + 1));
        lengths[cand] = old + 1;
    }

    while kraft < total {
        let deficit = total - kraft;
        let cand = lengths
            .iter()
            .enumerate()
            .filter(|(_, &l)| l > 1 && (1u32 << (max_len - usize::from(l))) <= deficit)
            .min_by_key(|(_, &l)| l)
            .map(|(s, _)| s)
            .ok_or_else(|| CrismError::codec_failure(CODEC_NAME, 0, "cannot fill Kraft sum"))?;
        let old = lengths[cand];
        kraft += 1u32 << (max_len - usize::from(old));
        lengths[cand] = old - 1;
    }
    Ok(())
}

fn build_canonical_codes(lengths: &[u8]) -> Result<Vec<(u16, u8)>> {
    let mut codes = vec![(0u16, 0u8); lengths.len()];
    let mut next_code = 0u32;
    for len in 1..=(MAX_CODE_LEN as u8) {
        for (sym, &sl) in lengths.iter().enumerate() {
            if sl != len {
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
