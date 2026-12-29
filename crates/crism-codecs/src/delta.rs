//! Pure-Rust MSDELTA (`PA30`) and 26H2 `UpdateCompression` (`PA31`) header,
//! bit-stream, `RIFT`, and `compositeFormat` parser (decode-only).
//!
//! Reference: `specs_26H2/02_compression_codecs.md` §6 and `00_26H2_delta_summary.md` §1.
//!
//! **Clean-room boundary:** The undocumented `PatchBuffer` Pseudo-LZX 872-symbol
//! payload decoder and PE reversal transforms are intentionally not guessed;
//! [`apply_delta`] validates the header, `RIFT`, and `compositeFormat` prefix
//! and then returns [`CrismError::unsupported`].

use crism_types::{CrismError, Result};

const CODEC_NAME: &str = "delta";
const MAGIC_PA19: &[u8; 4] = b"PA19";
const MAGIC_PA30: &[u8; 4] = b"PA30";
const MAGIC_PA31: &[u8; 4] = b"PA31";

const MAX_RIFT_ENTRIES: u64 = 0x0FFF_FFFF_FFFF_FFFF;
const PRETREE_SYMS: usize = 39;
const COMPOSITE_CODE_COUNT: usize = 872;
const MAX_CODE_LEN: usize = 15;

/// CryptoAPI `ALG_ID` values recognized by `PA30` / `PA31`.
pub const CALG_NONE: u64 = 0x0000;
/// Legacy MD5 algorithm identifier (`0x8003`).
pub const CALG_MD5: u64 = 0x8003;
/// SHA-1 algorithm identifier (`0x8004`).
pub const CALG_SHA1: u64 = 0x8004;
/// SHA-256 algorithm identifier (`0x800C`, accepted by 26H2 `UpdateCompression`).
pub const CALG_SHA_256: u64 = 0x800C;

/// Delta container magic signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeltaMagic {
    /// Modern MSDELTA (`"PA30"`).
    Pa30,
    /// 26H2 extended delta (`"PA31"`, version `<= 1` validated).
    Pa31,
}

/// Parsed `PA30` header fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pa30Header {
    /// Container magic (`Pa30`).
    pub magic: DeltaMagic,
    /// Target `FILETIME` (may be `0` for deterministic 26H2 `UpdateCompression` streams).
    pub file_time: u64,
    /// Leading 3-bit header prefix observed before `version` in the synthetic `PA30`
    /// golden vectors (`0b000`). Semantics are not specified in `02 §6.2` and are
    /// preserved opaquely without guessing.
    pub raw_prefix_bits: u8,
    /// Format version integer.
    pub version: u64,
    /// File type code (`RAW`, `PE_*`, `CLI4_*`).
    pub file_type: u64,
    /// Preprocessing / RIFT transformation flags bitmask.
    pub flags: u64,
    /// Expected uncompressed target size in bytes (non-negative signed `i64` range).
    pub target_size: u64,
    /// CryptoAPI hash algorithm identifier (`0x0000`, `0x8003`, `0x8004`, `0x800C`).
    pub hash_alg_id: u64,
    /// Expected hash digest bytes for the target file.
    pub target_hash: Vec<u8>,
    /// Preprocessing metadata payload.
    pub preprocess_buffer: Vec<u8>,
    /// Compressed delta payload (`baseRiftTable`, `compositeFormat`, body).
    pub patch_buffer: Vec<u8>,
}

/// Parsed `PA31` skeleton header (fields beyond magic + version are `[DOĞRULANMADI]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pa31Skeleton {
    /// Target `FILETIME`.
    pub file_time: u64,
    /// Format version (`<= 1`).
    pub version: u64,
}

/// Parsed `compositeFormat` block descriptor inside `PatchBuffer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositeFormat {
    /// `true` when the fixed default 872-symbol table is selected.
    pub use_default: bool,
    /// Block starting offsets within the delta stream.
    pub block_offsets: Vec<u64>,
    /// Code-length tables (`872` entries per block).
    pub code_lengths: Vec<Vec<u8>>,
}

/// Parsed prefix of a `PA30` `PatchBuffer` (`RIFT` table + `compositeFormat`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchPrefix {
    /// Declared count of RIFT mapping entries.
    pub rift_entry_count: u64,
    /// Parsed composite Huffman format descriptors.
    pub composite: CompositeFormat,
    /// Exact bit offset where the undocumented Pseudo-LZX payload begins.
    pub payload_bit_offset: usize,
}

/// Result of parsing a delta header (`PA30` full header or `PA31` skeleton).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaHeader {
    /// Fully parsed `PA30` header.
    Pa30(Pa30Header),
    /// Validated `PA31` magic + version skeleton (`version <= 1`).
    Pa31(Pa31Skeleton),
}

/// Parses a `PA30` header or `PA31` skeleton while rejecting `PA19` and unknown magics.
pub fn parse_header(delta: &[u8]) -> Result<DeltaHeader> {
    let magic = delta
        .get(..4)
        .ok_or_else(|| CrismError::bad_format(CODEC_NAME, "delta buffer shorter than 4 bytes"))?;

    if magic == MAGIC_PA19 {
        return Err(CrismError::unsupported_delta_version(
            "PA19 (legacy MSPATCH is not supported)",
        ));
    }

    if magic == MAGIC_PA31 {
        let ft_bytes = delta
            .get(4..12)
            .ok_or_else(|| CrismError::bad_format(CODEC_NAME, "truncated PA31 FileTime"))?;
        let file_time = u64::from_le_bytes([
            ft_bytes[0],
            ft_bytes[1],
            ft_bytes[2],
            ft_bytes[3],
            ft_bytes[4],
            ft_bytes[5],
            ft_bytes[6],
            ft_bytes[7],
        ]);
        let mut br = LsbBitReader::new(&delta[12..]);
        let version = br.read_int()?;
        if version > 1 {
            return Err(CrismError::unsupported_delta_version(format!(
                "PA31 version {version} > 1 (unsupported)"
            )));
        }
        return Ok(DeltaHeader::Pa31(Pa31Skeleton { file_time, version }));
    }

    if magic != MAGIC_PA30 {
        return Err(CrismError::bad_format(
            CODEC_NAME,
            format!("unrecognized delta signature: {:02X?}", magic),
        ));
    }

    let ft_bytes = delta
        .get(4..12)
        .ok_or_else(|| CrismError::bad_format(CODEC_NAME, "truncated PA30 FileTime"))?;
    let file_time = u64::from_le_bytes([
        ft_bytes[0],
        ft_bytes[1],
        ft_bytes[2],
        ft_bytes[3],
        ft_bytes[4],
        ft_bytes[5],
        ft_bytes[6],
        ft_bytes[7],
    ]);

    let mut br = LsbBitReader::new(&delta[12..]);
    let raw_prefix_bits = br.read_bits(3)? as u8;
    let version = br.read_int()?;
    let file_type = br.read_int()?;
    let flags = br.read_int()?;
    let target_size = br.read_int()?;
    if target_size > i64::MAX as u64 {
        return Err(CrismError::invalid_data(
            CODEC_NAME,
            format!("negative/overflowing TargetSize: {target_size}"),
        ));
    }

    let hash_alg_id = br.read_int()?;
    if !matches!(hash_alg_id, CALG_NONE | CALG_MD5 | CALG_SHA1 | CALG_SHA_256) {
        return Err(CrismError::unsupported(format!(
            "unsupported PA30 HashAlgId 0x{hash_alg_id:04X}"
        )));
    }

    let target_hash = br.read_buffer()?;
    let preprocess_buffer = br.read_buffer()?;
    let patch_buffer = br.read_buffer()?;

    Ok(DeltaHeader::Pa30(Pa30Header {
        magic: DeltaMagic::Pa30,
        file_time,
        raw_prefix_bits,
        version,
        file_type,
        flags,
        target_size,
        hash_alg_id,
        target_hash,
        preprocess_buffer,
        patch_buffer,
    }))
}

/// Parses the `RIFT` table header and `compositeFormat` descriptor at the start of a
/// `PA30` `PatchBuffer`.
///
/// For `entry_count > 0`, RIFT Huffman symbol table decoding is gated with an explicit
/// `Unsupported` error rather than guessing undocumented table constants.
pub fn parse_patch_prefix(patch_buffer: &[u8]) -> Result<PatchPrefix> {
    let mut br = LsbBitReader::new(patch_buffer);

    let rift_entry_count = br.read_int()?;
    if rift_entry_count > MAX_RIFT_ENTRIES {
        return Err(CrismError::invalid_data(
            CODEC_NAME,
            format!("RIFT entry count {rift_entry_count} exceeds maximum {MAX_RIFT_ENTRIES}"),
        ));
    }
    if rift_entry_count > 0 {
        return Err(CrismError::unsupported(
            "PA30 RIFT entry decoding (entry_count > 0) requires missing Huffman table specification",
        ));
    }

    let composite = read_composite_format(&mut br)?;
    let payload_bit_offset = br.bits_consumed();

    Ok(PatchPrefix {
        rift_entry_count,
        composite,
        payload_bit_offset,
    })
}

/// Validates a delta stream header (and `PA30` `RIFT`/`compositeFormat` prefix)
/// and returns an explicit `Unsupported` error at the undocumented Pseudo-LZX /
/// PE reversal clean-room boundary.
pub fn apply_delta(_source: &[u8], delta: &[u8]) -> Result<Vec<u8>> {
    match parse_header(delta)? {
        DeltaHeader::Pa30(header) => {
            let _prefix = parse_patch_prefix(&header.patch_buffer)?;
            Err(CrismError::unsupported(
                "PA30 PatchBuffer Pseudo-LZX 872-symbol payload decoding and PE reversal are not yet specified",
            ))
        }
        DeltaHeader::Pa31(skel) => Err(CrismError::unsupported(format!(
            "PA31 (version {}) internal payload layout is not yet specified",
            skel.version
        ))),
    }
}

fn read_composite_format(br: &mut LsbBitReader<'_>) -> Result<CompositeFormat> {
    let use_default = br.read_bits(1)? != 0;
    if use_default {
        let mut table = vec![0u8; COMPOSITE_CODE_COUNT];
        table[0..424].fill(9);
        table[424..600].fill(10);
        table[600..856].fill(8);
        table[856..872].fill(4);
        return Ok(CompositeFormat {
            use_default: true,
            block_offsets: vec![0],
            code_lengths: vec![table],
        });
    }

    let num_blocks = br.read_int()?;
    if num_blocks == 0 || num_blocks > 1_000_000 {
        return Err(CrismError::invalid_data(
            CODEC_NAME,
            format!("invalid compositeFormat block count {num_blocks}"),
        ));
    }

    let mut block_offsets = Vec::with_capacity(num_blocks as usize);
    let mut cur_offset = 0u64;
    for _ in 0..num_blocks {
        let delta_off = br.read_int()?;
        cur_offset = cur_offset.checked_add(delta_off).ok_or_else(|| {
            CrismError::invalid_data(CODEC_NAME, "compositeFormat block offset overflow")
        })?;
        block_offsets.push(cur_offset);
    }

    // Shared 39-symbol pretree (4-bit LSB-first code lengths, max 15).
    let mut pre_lens = [0u8; PRETREE_SYMS];
    for slot in &mut pre_lens {
        *slot = br.read_bits(4)? as u8;
        if usize::from(*slot) > MAX_CODE_LEN {
            return Err(CrismError::invalid_data(
                CODEC_NAME,
                format!(
                    "compositeFormat pretree length {} exceeds {MAX_CODE_LEN}",
                    *slot
                ),
            ));
        }
    }

    let pretree = LsbHuffDecoder::build(&pre_lens)?;
    let mut prev_block = vec![0u8; COMPOSITE_CODE_COUNT];
    let mut code_lengths = Vec::with_capacity(num_blocks as usize);

    for _ in 0..num_blocks {
        let mut block = prev_block.clone();
        let mut i = 0usize;
        while i < COMPOSITE_CODE_COUNT {
            let sym = pretree.decode(br)?;
            match sym {
                0..=15 => {
                    block[i] = ((i32::from(block[i]) + sym as i32) & 0x0F) as u8;
                    i += 1;
                }
                16..=38 => {
                    // Extended RLE / delta symbols in the 39-symbol pretree are not
                    // fully specified in `02 §6.2`; fail cleanly rather than guessing.
                    return Err(CrismError::unsupported(format!(
                        "compositeFormat pretree extended symbol {sym} is not yet specified"
                    )));
                }
                _ => {
                    return Err(CrismError::invalid_data(
                        CODEC_NAME,
                        format!("unexpected pretree symbol {sym}"),
                    ));
                }
            }
        }
        prev_block = block.clone();
        code_lengths.push(block);
    }

    Ok(CompositeFormat {
        use_default: false,
        block_offsets,
        code_lengths,
    })
}

/// LSB-first 32-bit LE word bit reader matching `msdelta.dll` / `UpdateCompression.dll`.
#[derive(Debug, Clone)]
pub struct LsbBitReader<'a> {
    src: &'a [u8],
    pos: usize,
    buf: u64,
    bits_left: u32,
    total_consumed: usize,
}

impl<'a> LsbBitReader<'a> {
    /// Creates a new LSB-first reader over `src`.
    #[must_use]
    pub const fn new(src: &'a [u8]) -> Self {
        Self {
            src,
            pos: 0,
            buf: 0,
            bits_left: 0,
            total_consumed: 0,
        }
    }

    /// Returns total bits consumed from the underlying slice so far.
    #[must_use]
    pub const fn bits_consumed(&self) -> usize {
        self.total_consumed
    }

    fn refill(&mut self) {
        while self.bits_left <= 32 && self.pos < self.src.len() {
            let remaining = self.src.len() - self.pos;
            if remaining >= 4 {
                let w = u32::from_le_bytes([
                    self.src[self.pos],
                    self.src[self.pos + 1],
                    self.src[self.pos + 2],
                    self.src[self.pos + 3],
                ]);
                self.buf |= u64::from(w) << self.bits_left;
                self.bits_left += 32;
                self.pos += 4;
            } else {
                let b = self.src[self.pos];
                self.buf |= u64::from(b) << self.bits_left;
                self.bits_left += 8;
                self.pos += 1;
            }
        }
    }

    /// Reads `n` bits (`0..=32`) in LSB-first order.
    pub fn read_bits(&mut self, n: u8) -> Result<u64> {
        if n == 0 {
            return Ok(0);
        }
        if n > 32 {
            return Err(CrismError::invalid_data(
                CODEC_NAME,
                format!("read_bits width {n} > 32"),
            ));
        }
        let need = u32::from(n);
        if self.bits_left < need {
            self.refill();
        }
        if self.bits_left < need {
            return Err(CrismError::invalid_data(
                CODEC_NAME,
                format!(
                    "unexpected end of delta bitstream (needed {need} bits, have {})",
                    self.bits_left
                ),
            ));
        }
        let mask = if need == 32 {
            u64::from(u32::MAX)
        } else {
            (1u64 << need) - 1
        };
        let val = self.buf & mask;
        self.buf >>= need;
        self.bits_left -= need;
        self.total_consumed = self.total_consumed.saturating_add(need as usize);
        Ok(val)
    }

    /// Implements `BitReadInt` (4-bit nibble unary-prefix variable integer).
    ///
    /// Rejects `u == 16` (invalid stream error `0x043001`).
    pub fn read_int(&mut self) -> Result<u64> {
        let mut zeros = 0u8;
        loop {
            let bit = self.read_bits(1)?;
            if bit != 0 {
                break;
            }
            zeros += 1;
            if zeros == 16 {
                return Err(CrismError::invalid_data(
                    CODEC_NAME,
                    "invalid BitReadInt prefix (u == 16, error 0x043001)",
                ));
            }
        }

        if zeros <= 7 {
            let nbits = (zeros + 1) * 4;
            self.read_bits(nbits)
        } else {
            let low = self.read_bits(32)?;
            let high_bits = (zeros - 7) * 4;
            let high = if high_bits > 32 {
                return Err(CrismError::invalid_data(
                    CODEC_NAME,
                    format!("BitReadInt high width {high_bits} exceeds 32 bits"),
                ));
            } else {
                self.read_bits(high_bits)?
            };
            Ok((high << 32) | low)
        }
    }

    /// Aligns the bit cursor to the next 8-bit byte boundary (not 32-bit word boundary).
    pub fn align_to_byte(&mut self) {
        let discard = self.bits_left & 7;
        if discard > 0 {
            self.buf >>= discard;
            self.bits_left -= discard;
            self.total_consumed = self.total_consumed.saturating_add(discard as usize);
        }
    }

    /// Implements `BitReadBuffer` (length via `BitReadInt`, byte alignment even for `len == 0`,
    /// followed by `len` raw bytes read LSB-first).
    pub fn read_buffer(&mut self) -> Result<Vec<u8>> {
        let len_u64 = self.read_int()?;
        let len = usize::try_from(len_u64).map_err(|_| {
            CrismError::invalid_data(CODEC_NAME, format!("buffer length overflow: {len_u64}"))
        })?;
        self.align_to_byte();

        if len == 0 {
            return Ok(Vec::new());
        }

        // Guard against bogus huge allocations exceeding remaining input bytes.
        let buffered_bytes = (self.bits_left / 8) as usize;
        let remaining_bytes = self
            .src
            .len()
            .saturating_sub(self.pos)
            .saturating_add(buffered_bytes);
        if len > remaining_bytes {
            return Err(CrismError::invalid_data(
                CODEC_NAME,
                format!("BitReadBuffer length {len} exceeds remaining {remaining_bytes} bytes"),
            ));
        }

        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            let b = self.read_bits(8)? as u8;
            out.push(b);
        }
        Ok(out)
    }
}

/// Minimal canonical Huffman decoder for the 39-symbol `compositeFormat` pretree.
struct LsbHuffDecoder {
    counts: [usize; MAX_CODE_LEN + 1],
    first_code: [u32; MAX_CODE_LEN + 1],
    first_sym: [usize; MAX_CODE_LEN + 1],
    symbols: Vec<usize>,
}

impl LsbHuffDecoder {
    fn build(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0usize; MAX_CODE_LEN + 1];
        let mut total = 0usize;
        for &l in lengths {
            if l == 0 {
                continue;
            }
            if usize::from(l) > MAX_CODE_LEN {
                return Err(CrismError::invalid_data(
                    CODEC_NAME,
                    "pretree code length > 15",
                ));
            }
            counts[usize::from(l)] += 1;
            total += 1;
        }
        if total == 0 {
            return Err(CrismError::invalid_data(CODEC_NAME, "empty pretree"));
        }

        let mut first_code = [0u32; MAX_CODE_LEN + 1];
        let mut first_sym = [0usize; MAX_CODE_LEN + 1];
        let mut code = 0u32;
        let mut off = 0usize;
        for len in 1..=MAX_CODE_LEN {
            first_code[len] = code;
            first_sym[len] = off;
            code = code.saturating_add(counts[len] as u32) << 1;
            off += counts[len];
        }

        let mut symbols = vec![0usize; total];
        let mut offsets = first_sym;
        for (sym, &l) in lengths.iter().enumerate() {
            if l == 0 {
                continue;
            }
            let li = usize::from(l);
            symbols[offsets[li]] = sym;
            offsets[li] += 1;
        }

        Ok(Self {
            counts,
            first_code,
            first_sym,
            symbols,
        })
    }

    fn decode(&self, br: &mut LsbBitReader<'_>) -> Result<usize> {
        let mut code = 0u32;
        for len in 1..=MAX_CODE_LEN {
            let bit = br.read_bits(1)? as u32;
            code = (code << 1) | bit;
            let fc = self.first_code[len];
            if code >= fc {
                let idx = (code - fc) as usize;
                if idx < self.counts[len] {
                    return Ok(self.symbols[self.first_sym[len] + idx]);
                }
            }
        }
        Err(CrismError::invalid_data(
            CODEC_NAME,
            "invalid pretree Huffman code",
        ))
    }
}
