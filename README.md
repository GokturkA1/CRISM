# crism

**crism** is a cross-platform, clean-room command-line tool for managing offline Windows system and disk images on Windows, Linux, and macOS.

## What It Can Do

- Inspect, list, extract, capture, split, export, and delete WIM, ESD, and split SWM images
- Preserve file permissions, links (hardlinks and reparse points), and alternate data streams during extraction and capture
- Work with FFU, VHD, and VHDX disk images, including raw FFU splitting
- Manage offline Windows registry hives, optional features, drivers, AppX packages, provisioning packages (`.ppkg`), and regional/language settings
- Support modern subcommands alongside optional DISM-compatible flags and text, table, list, or JSON output

## Out of Scope

- Live (online) operating system servicing
- ISO handling and `.cab` / `.msu` package installation
- Embedded key/DRM bypass and digital signature chain verification
- Incomplete or experimental sub-formats (such as delta patch body decoding and remote recovery components)

## Build and Usage

Build from source:

```bash
cargo build --release -p crism-cli
```

Basic examples:

```bash
# Inspect image metadata
crism image info --file image.wim

# List files and directories inside an image
crism image list --file image.wim --index 1

# Extract an image to a directory
crism image apply --file image.wim --index 1 --apply-dir ./out

# Capture a directory into a new WIM image
crism image capture --capture-dir ./src --file out.wim --name "MyImage"
```

## Verification

Automated CI runs on Linux, macOS, and Windows against **34 synthetic test vectors (65 files)**.
See **[TESTING.md](TESTING.md)** for the full Windows 11 26H2 black-box `DISM` compatibility matrix.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
