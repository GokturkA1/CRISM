//! `.ppkg` provisioning package handler.
//!
//! IMPORTANT (`05 §5`): `.ppkg` is **NOT** ZIP/OPC — it is a **WIM container**
//! (`"MSWIM\0\0\0"`). Executable provisioning commands are never run offline;
//! they are staged into `pending.xml`.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use crism_types::{CrismError, Result};
use crism_wim::header::WIM_MAGIC;
use crism_wim::WimReader;
use quick_xml::events::Event;
use quick_xml::Reader;

use crate::pending_xml::{
    atomic_write_bytes, sanitize_rel_path, sanitize_single_segment, PendingXmlWriter, PoqOp,
    ServicingOutcome,
};

/// Relative destination directory for provisioning packages inside an offline image.
pub const RECOVERY_CUSTOMIZATIONS_REL: &str = "Recovery/Customizations";

/// Metadata extracted from a WIM-based `.ppkg` container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PpkgInfo {
    /// Original package file name.
    pub file_name: String,
    /// Number of images inside the WIM container.
    pub image_count: u32,
    /// Relative paths of files contained in image 1.
    pub entries: Vec<String>,
    /// Any executable command lines discovered in XML metadata (deferred offline).
    pub deferred_commands: Vec<String>,
}

/// Opens and stages WIM-based `.ppkg` provisioning packages.
#[derive(Debug, Default, Clone, Copy)]
pub struct PpkgHandler;

impl PpkgHandler {
    /// Inspects a `.ppkg` file, rejecting non-WIM inputs (such as ZIP) with `BadFormat` (`11`).
    pub fn get_provisioning_package_info(ppkg_path: &Path) -> Result<PpkgInfo> {
        if !ppkg_path.exists() {
            return Err(CrismError::file_not_found(ppkg_path.display()));
        }
        let mut magic = [0u8; 8];
        let mut f = File::open(ppkg_path)?;
        let magic_ok = f.read_exact(&mut magic).is_ok() && magic == WIM_MAGIC;
        if !magic_ok {
            return Err(CrismError::bad_format(
                ppkg_path.display(),
                "expected WIM container (\"MSWIM\\0\\0\\0\") for .ppkg (ZIP/OPC is not supported)",
            ));
        }

        let mut reader = WimReader::open(ppkg_path)?;
        let meta = reader.read_image_metadata(1)?;
        let mut entries = Vec::new();
        let mut deferred_commands = Vec::new();

        for (rel_path, entry) in meta.root.walk() {
            if entry.is_dir() {
                continue;
            }
            entries.push(rel_path.clone());
            if rel_path.to_ascii_lowercase().ends_with(".xml") {
                let h = entry.primary_hash();
                if h != [0u8; 20] {
                    let xml_bytes = reader.read_resource_by_hash(&h)?;
                    extract_commands(&xml_bytes, &mut deferred_commands);
                }
            }
        }

        let raw_file_name = ppkg_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("package.ppkg");
        let file_name = sanitize_single_segment(raw_file_name)?;

        Ok(PpkgInfo {
            file_name,
            image_count: reader.header.image_count,
            entries,
            deferred_commands,
        })
    }

    /// Places a `.ppkg` under `\Recovery\Customizations\`, extracts its payload files,
    /// and defers any executable provisioning commands to `pending.xml`.
    pub fn add_provisioning_package(
        ppkg_path: &Path,
        image_root: &Path,
        pending: &mut PendingXmlWriter,
    ) -> Result<(PpkgInfo, PathBuf, ServicingOutcome)> {
        let info = Self::get_provisioning_package_info(ppkg_path)?;
        let cust_dir = image_root.join(RECOVERY_CUSTOMIZATIONS_REL);
        fs::create_dir_all(&cust_dir)?;

        let pkg_bytes = fs::read(ppkg_path)?;
        let placed_path = cust_dir.join(&info.file_name);
        atomic_write_bytes(&placed_path, &pkg_bytes)?;

        // Extract payload files alongside package under a safe subdirectory.
        let raw_stem = ppkg_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("package");
        let stem = sanitize_single_segment(raw_stem)?;
        let extract_dir = cust_dir.join(&stem);
        let mut reader = WimReader::open(ppkg_path)?;
        let meta = reader.read_image_metadata(1)?;
        for (rel_path, entry) in meta.root.walk() {
            if entry.is_dir() {
                continue;
            }
            let safe_rel = sanitize_rel_path(&rel_path)?;
            let h = entry.primary_hash();
            let bytes = if h == [0u8; 20] {
                Vec::new()
            } else {
                reader.read_resource_by_hash(&h)?
            };
            atomic_write_bytes(&extract_dir.join(safe_rel), &bytes)?;
        }

        let mut warnings = Vec::new();
        let outcome = if info.deferred_commands.is_empty() {
            ServicingOutcome::Applied { warnings }
        } else {
            for (i, cmd) in info.deferred_commands.iter().enumerate() {
                pending.push(PoqOp::SetKeyValue {
                    path: r"\Registry\Machine\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
                        .to_string(),
                    name: format!("crism_ppkg_{stem}_{i}"),
                    value_type: "REG_SZ".to_string(),
                    value: cmd.clone(),
                });
                pending.push_note(format!(
                    "ppkg '{}' executable command deferred: {cmd}",
                    info.file_name
                ));
                warnings.push(format!(
                    "ppkg '{}' command deferred to first boot: {cmd}",
                    info.file_name
                ));
            }
            ServicingOutcome::PendingReboot {
                staged_ops: info.deferred_commands.len(),
                warnings,
            }
        };

        Ok((info, placed_path, outcome))
    }
}

fn extract_commands(xml_bytes: &[u8], out: &mut Vec<String>) {
    let text = String::from_utf8_lossy(xml_bytes);
    let mut reader = Reader::from_str(&text);
    reader.config_mut().trim_text(true);
    let mut in_cmd = false;
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_ascii_lowercase();
                if name == "commandline" || name == "command" {
                    in_cmd = true;
                }
            }
            Ok(Event::End(ref e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_ascii_lowercase();
                if name == "commandline" || name == "command" {
                    in_cmd = false;
                }
            }
            Ok(Event::Text(ref t)) if in_cmd => {
                if let Ok(decoded) = t.decode() {
                    if let Ok(s) = quick_xml::escape::unescape(&decoded) {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            out.push(trimmed.to_string());
                        }
                    }
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
}
