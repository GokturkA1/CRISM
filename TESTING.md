## Verification & Test Results

### Automated Workspace Checks & Synthetic Test Vectors

CI runs `rustfmt`, `clippy -D warnings`, `no-default-features` checks, `cargo-deny`, and `cargo test --workspace` on Linux, macOS, and Windows.

`tests/vectors/` contains **34 synthetic clean-room test vectors (65 files)** with SHA-256 manifests verified automatically by `cargo test --workspace`:

| Directory | Vectors | Files | Coverage |
| :--- | ---: | ---: | :--- |
| `base/` | 20 | 40 | XPRESS Plain, XPRESS Huffman, LZX (CAB), LZMS, PA30 headers, `sample.wim` |
| `addendum/` | 10 | 17 | `lzms_x86_rip_rel`, `pa30_intra`/`inter_*`, `lzx_wim_32k`, `dism_lzx_sample.wim`, `dism_xpress_sample.wim`, `dism_solid_sample.esd`, `regf_unicode_test.hiv`, `xpress_huff_nb16_boundary` |
| `errata_round2/` | 3 | 6 | `xpress_huff_tail_pad`, `xpress_huff_meta_eof`, `dism_hl_ads_ref.wim` |
| `errata_round3/` | 1 | 2 | `dism_sd_hl_ads_ref.wim` (`SECURITYBLOCK_DISK` & `dwSecurityId` invariants) |
| **Total** | **34** | **65** | All SHA-256 digests verified (`0` errors) |

### Windows 11 26H2 (`26300.10251`) Black-Box Oracle Matrix

Verified against stock Windows 11 26H2 `DISM.exe`, `wimgapi.dll`, `ntdll.dll`, and `reg.exe` using isolated temporary directories only (no `/Online`, live registry, or physical disk mutations):

| ID | Scenario | Status | Summary |
| :--- | :--- | :--- | :--- |
| `T01` | `crism capture` (`none`, `fast`, `max`, `recovery`) → `DISM /Apply-Image /CheckIntegrity` | **PASS** | All 4 modes + `dwSecurityId=0xFFFFFFFF` fallback return `rc=0`; `SECURITYBLOCK_DISK`, `rhIntegrity`, `ntdll` `XPRESS_HUFF` (`3/3`), empty dirs, hardlinks (`links=2`), ADS (`:meta`, `:abcde`), `<HARDLINKBYTES>`, and `<TOTALBYTES>` match exactly. |
| `T02` | `DISM` images (`LZX`, `XPRESS_HUFF`, solid `ESD`) → `crism image apply --check-integrity` | **PASS** | `rc=0`; data SHA-256, empty dirs, hardlinks, sidecar `.crism-meta` ADS, and native NTFS ADS preserved. |
| `T03` | Solid `ESD` (`0x0E00`) → `crism image info/list/apply --check-integrity` | **PASS** | `rc=0 / 0 / 0` on `dism_solid_sample.esd`. |
| `T04` | Bidirectional 3-part split `.swm` (`DISM ↔ crism`) | **PASS** | Both directions return `rc=0` with matching SHA-256s, shared `gWIMGuid`, and part 1 flag parity (`0x000200AA`, `rhXmlData.flags=0x02`). |
| `T05`–`T06` | CompactOS / external backing black-box suite | **Not run** | Pending dedicated Windows test run. |
| `T07` | Corrupt `.ffu` negative test | **PASS** | Rejected cleanly with exit code `11` (`BadFormat`). Physical disk apply was intentionally skipped for host safety. |
| `T08` | VHDX `virtdisk.dll` interoperability | **Partial** | Live `Create`/`Attach`/`Detach` succeeded via `virtdisk.dll`; `vhd` CLI subcommand group is not yet exposed. |
| `T09` | Offline `REGF` v1.5 (`Format=1`) & Unicode `lh_hash` | **PASS** | Loaded/queried/saved/unloaded cleanly via `reg.exe`; Turkish dotless `ı` (`U+0131`) invariant upcase rule verified. |
| `T10` | Offline driver/feature servicing vs `DISM` | **Skipped** | Requires a full offline Windows image. |
| `T11` | `pending.xml` / `poqexec.exe` first-boot execution | **VM-only** | Intentionally not executed on the live host OS. |
| `T12` | Offline regional/international servicing vs `DISM` | **Skipped** | Requires a full offline Windows image (`LCID`/BCP-47/`Preload` formats verified). |
| `T13` | CLI validation and exit codes | **PASS** | Verified exit codes `0`, `2`, `11`, `50`, and `87`. |
| `T14`–`T15` | Extended fuzzing & `PA30` CLI black-box suite | **Not run** | Planned for follow-up hardening. |
| `T16` | Full synthetic golden vector checksum audit | **PASS** | 34/34 vectors verified (`0` errors). |
