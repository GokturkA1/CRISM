# Clean-Room Synthetic Test Vectors

All files under `tests/vectors/` are **synthetic, clean-room test fixtures** containing zero Windows system files and zero copyrighted content. Each directory includes a SHA-256 manifest verified automatically by `cargo test --workspace`.

| Directory | Manifest | Vectors | Files | Coverage |
| :--- | :--- | ---: | ---: | :--- |
| `base/` | `manifest.json` | 20 | 40 | XPRESS Plain, XPRESS Huffman, LZX (CAB), LZMS, PA30 headers, `sample.wim` |
| `addendum/` | `manifest_addendum.json` | 10 | 17 | `lzms_x86_rip_rel`, `pa30_intra`/`inter_*`, `lzx_wim_32k`, `dism_lzx_sample.wim`, `dism_xpress_sample.wim`, `dism_solid_sample.esd`, `regf_unicode_test.hiv`, `xpress_huff_nb16_boundary` |
| `errata_round2/` | `manifest.json` | 3 | 6 | `xpress_huff_tail_pad`, `xpress_huff_meta_eof`, `dism_hl_ads_ref.wim` |
| `errata_round3/` | `manifest.json` | 1 | 2 | `dism_sd_hl_ads_ref.wim` (`SECURITYBLOCK_DISK` & `dwSecurityId` invariants) |
| **Total** | | **34** | **65** | |
