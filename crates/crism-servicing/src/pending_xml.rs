//! Hybrid `pending.xml` / `poqexec` deferral queue writer covering all 14
//! verified POQ primitives (`specs_26H2/05_offline_servicing_features_drivers_appx.md` §7).
//!
//! 26H2 compatibility note: `poqexec.exe` retains all 14 POQ primitives while
//! integrating `fstx.dll` transactions and `DeleteCorruptFile` / `DirectoryIsFile` /
//! `SymbolicLink` markers. Final acceptance against live `poqexec.exe` is scheduled
//! for milestone `M9`.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use crism_types::{CrismError, ErrorCategory, HiveHandle, HiveStore, RegValue, Result};
use quick_xml::events::Event;
use quick_xml::Reader;

/// Relative path of the Windows offline pending transaction queue.
pub const PENDING_XML_REL_PATH: &str = "Windows/WinSxS/pending.xml";
/// Registry key holding `SetupExecute` and `PoqexecCmdline` boot triggers.
pub const SESSION_MANAGER_KEY: &str = r"ControlSet001\Control\Session Manager";

/// Outcome returned by hybrid servicing operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServicingOutcome {
    /// Completed fully offline with no deferred first-boot actions.
    Applied {
        /// Informational warnings (e.g., unverified signature hook).
        warnings: Vec<String>,
    },
    /// File/hive edits succeeded; remaining executable steps were staged in `pending.xml`.
    PendingReboot {
        /// Number of POQ operations appended.
        staged_ops: usize,
        /// Structured warnings explaining what was deferred.
        warnings: Vec<String>,
    },
}

impl ServicingOutcome {
    /// Returns the DISM-compatible exit code (`0` or `3010`).
    #[must_use]
    pub const fn dism_exit_code(&self) -> u32 {
        match self {
            Self::Applied { .. } => ErrorCategory::Success.dism_exit_code(),
            Self::PendingReboot { .. } => ErrorCategory::SuccessPendingReboot.dism_exit_code(),
        }
    }

    /// Returns the corresponding [`ErrorCategory`].
    #[must_use]
    pub const fn category(&self) -> ErrorCategory {
        match self {
            Self::Applied { .. } => ErrorCategory::Success,
            Self::PendingReboot { .. } => ErrorCategory::SuccessPendingReboot,
        }
    }
}

/// Verified POQ primitives emitted inside `<POQ postAction="reboot">`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoqOp {
    /// `BeginTransaction`
    BeginTransaction {
        /// Transaction identifier.
        transaction_id: String,
        /// Optional flags attribute.
        flags: Option<u32>,
    },
    /// `CreateFile`
    CreateFile {
        /// Target path.
        path: String,
        /// Optional flags.
        flags: Option<u32>,
        /// Optional disposition.
        disposition: Option<String>,
        /// Optional SDDL security descriptor.
        security_descriptor: Option<String>,
    },
    /// `DeleteFile`
    DeleteFile {
        /// Target path.
        path: String,
        /// Optional flags.
        flags: Option<u32>,
    },
    /// `MoveFile`
    MoveFile {
        /// Source path.
        source: String,
        /// Destination path.
        destination: String,
        /// Optional flags.
        flags: Option<u32>,
    },
    /// `CopyFile`
    CopyFile {
        /// Source path.
        source: String,
        /// Destination path.
        destination: String,
        /// Optional flags.
        flags: Option<u32>,
    },
    /// `HardlinkFile`
    HardlinkFile {
        /// Source path.
        source: String,
        /// Destination path.
        destination: String,
        /// Optional flags.
        flags: Option<u32>,
    },
    /// `SetFileInformation`
    SetFileInformation {
        /// Target path.
        path: String,
        /// Optional flags.
        flags: Option<u32>,
        /// Optional end-of-file byte length.
        end_of_file: Option<u64>,
    },
    /// `FlushFileBuffers`
    FlushFileBuffers {
        /// Target path.
        path: String,
        /// Optional flags.
        flags: Option<u32>,
    },
    /// `SetFileSecurity`
    SetFileSecurity {
        /// Target path.
        path: String,
        /// SDDL security descriptor string.
        security_descriptor: String,
    },
    /// `CreateKey`
    CreateKey {
        /// NT registry path (`\Registry\Machine\...`).
        path: String,
        /// Optional flags.
        flags: Option<u32>,
        /// Optional disposition.
        disposition: Option<String>,
        /// Optional SDDL security descriptor.
        security_descriptor: Option<String>,
    },
    /// `DeleteKey`
    DeleteKey {
        /// NT registry path.
        path: String,
        /// Optional flags.
        flags: Option<u32>,
    },
    /// `SetKeyValue`
    SetKeyValue {
        /// NT registry path.
        path: String,
        /// Value name.
        name: String,
        /// Windows `REG_*` type name.
        value_type: String,
        /// Encoded value text.
        value: String,
    },
    /// `DeleteKeyValue`
    DeleteKeyValue {
        /// NT registry path.
        path: String,
        /// Value name.
        name: String,
    },
    /// `SetKeySecurity`
    SetKeySecurity {
        /// NT registry path.
        path: String,
        /// Optional flags.
        flags: Option<u32>,
        /// SDDL security descriptor string.
        security_descriptor: String,
    },
    /// `<Checkpoint />`
    Checkpoint,
}

/// Versioned builder for `\Windows\WinSxS\pending.xml`.
#[derive(Debug, Clone)]
pub struct PendingXmlWriter {
    /// `<PendingTransaction Version="...">` (default `"3.1"`).
    pub version: String,
    /// `postAction` attribute on `<POQ>` (default `"reboot"`).
    pub post_action: String,
    /// Ordered list of POQ primitives.
    pub ops: Vec<PoqOp>,
    /// Human-readable comments describing deferred actions (e.g. AppX/co-installers).
    pub notes: Vec<String>,
}

impl Default for PendingXmlWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl PendingXmlWriter {
    /// Creates an empty `pending.xml` queue targeting `Version="3.1"`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            version: "3.1".to_string(),
            post_action: "reboot".to_string(),
            ops: Vec::new(),
            notes: Vec::new(),
        }
    }

    /// Appends a [`PoqOp`] primitive.
    pub fn push(&mut self, op: PoqOp) {
        self.ops.push(op);
    }

    /// Appends a structured diagnostic comment note.
    pub fn push_note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }

    /// Returns `true` when no POQ primitives are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// Returns the number of queued POQ primitives.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// Serializes the queue as properly escaped UTF-8 XML.
    #[must_use]
    pub fn to_xml_string(&self) -> String {
        let mut out = String::new();
        out.push_str("<?xml version='1.0' encoding='utf-8'?>\n");
        out.push_str(&format!(
            "<PendingTransaction Version=\"{}\">\n",
            escape_xml(&self.version)
        ));
        for note in &self.notes {
            let safe_note = note.replace("--", "- -");
            out.push_str(&format!("  <!-- {safe_note} -->\n"));
        }
        out.push_str(&format!(
            "  <POQ postAction=\"{}\">\n",
            escape_xml(&self.post_action)
        ));
        for op in &self.ops {
            out.push_str("    ");
            render_op(op, &mut out);
            out.push('\n');
        }
        out.push_str("  </POQ>\n</PendingTransaction>\n");
        out
    }

    /// Atomically writes `pending.xml` to `<image_root>\Windows\WinSxS\pending.xml`.
    ///
    /// If an existing `pending.xml` is already present, validates it as well-formed
    /// `<PendingTransaction>/<POQ>` XML and appends the new notes and operations
    /// instead of overwriting prior deferred entries. A corrupt existing file is
    /// rejected with `BadFormat` (`11`).
    pub fn write_to_image(&self, image_root: &Path) -> Result<PathBuf> {
        let target = image_root.join(PENDING_XML_REL_PATH);
        let xml = if target.exists() {
            let existing = fs::read_to_string(&target).map_err(|err| {
                CrismError::bad_format(
                    target.display(),
                    format!("existing pending.xml is not valid UTF-8: {err}"),
                )
            })?;
            merge_pending_xml(&existing, &self.notes, &self.ops, &target)?
        } else {
            self.to_xml_string()
        };
        atomic_write_bytes(&target, xml.as_bytes())?;
        Ok(target)
    }

    /// Registers `poqexec.exe` in `SYSTEM\ControlSet001\Control\Session Manager\SetupExecute`
    /// (`REG_MULTI_SZ`) without duplicating existing entries.
    pub fn register_setup_execute(
        &self,
        store: &mut dyn HiveStore,
        system_hive: HiveHandle,
    ) -> Result<()> {
        let mut list = match store.get_value(system_hive, SESSION_MANAGER_KEY, "SetupExecute")? {
            Some(RegValue::MultiString(existing)) => existing,
            _ => Vec::new(),
        };
        let entry = "poqexec.exe".to_string();
        if !list.iter().any(|s| s.eq_ignore_ascii_case(&entry)) {
            list.push(entry);
        }
        store.set_value(
            system_hive,
            SESSION_MANAGER_KEY,
            "SetupExecute",
            RegValue::MultiString(list),
        )
    }

    /// Sets `SYSTEM\ControlSet001\Control\Session Manager\PoqexecCmdline` (`REG_SZ`).
    pub fn register_poqexec_cmdline(
        &self,
        store: &mut dyn HiveStore,
        system_hive: HiveHandle,
        cmdline: &str,
    ) -> Result<()> {
        store.set_value(
            system_hive,
            SESSION_MANAGER_KEY,
            "PoqexecCmdline",
            RegValue::String(cmdline.to_string()),
        )
    }
}

fn render_op(op: &PoqOp, out: &mut String) {
    match op {
        PoqOp::BeginTransaction {
            transaction_id,
            flags,
        } => {
            out.push_str(&format!(
                "<BeginTransaction transactionId=\"{}\"",
                escape_xml(transaction_id)
            ));
            push_opt_u32(out, "flags", *flags);
            out.push_str(" />");
        }
        PoqOp::CreateFile {
            path,
            flags,
            disposition,
            security_descriptor,
        } => {
            out.push_str(&format!("<CreateFile path=\"{}\"", escape_xml(path)));
            push_opt_u32(out, "flags", *flags);
            push_opt_str(out, "disposition", disposition.as_deref());
            push_opt_str(out, "securityDescriptor", security_descriptor.as_deref());
            out.push_str(" />");
        }
        PoqOp::DeleteFile { path, flags } => {
            out.push_str(&format!("<DeleteFile path=\"{}\"", escape_xml(path)));
            push_opt_u32(out, "flags", *flags);
            out.push_str(" />");
        }
        PoqOp::MoveFile {
            source,
            destination,
            flags,
        } => {
            out.push_str(&format!(
                "<MoveFile source=\"{}\" destination=\"{}\"",
                escape_xml(source),
                escape_xml(destination)
            ));
            push_opt_u32(out, "flags", *flags);
            out.push_str(" />");
        }
        PoqOp::CopyFile {
            source,
            destination,
            flags,
        } => {
            out.push_str(&format!(
                "<CopyFile source=\"{}\" destination=\"{}\"",
                escape_xml(source),
                escape_xml(destination)
            ));
            push_opt_u32(out, "flags", *flags);
            out.push_str(" />");
        }
        PoqOp::HardlinkFile {
            source,
            destination,
            flags,
        } => {
            out.push_str(&format!(
                "<HardlinkFile source=\"{}\" destination=\"{}\"",
                escape_xml(source),
                escape_xml(destination)
            ));
            push_opt_u32(out, "flags", *flags);
            out.push_str(" />");
        }
        PoqOp::SetFileInformation {
            path,
            flags,
            end_of_file,
        } => {
            out.push_str(&format!(
                "<SetFileInformation path=\"{}\"",
                escape_xml(path)
            ));
            push_opt_u32(out, "flags", *flags);
            if let Some(eof) = end_of_file {
                out.push_str(&format!(" endOfFile=\"{eof}\""));
            }
            out.push_str(" />");
        }
        PoqOp::FlushFileBuffers { path, flags } => {
            out.push_str(&format!("<FlushFileBuffers path=\"{}\"", escape_xml(path)));
            push_opt_u32(out, "flags", *flags);
            out.push_str(" />");
        }
        PoqOp::SetFileSecurity {
            path,
            security_descriptor,
        } => {
            out.push_str(&format!(
                "<SetFileSecurity path=\"{}\" securityDescriptor=\"{}\" />",
                escape_xml(path),
                escape_xml(security_descriptor)
            ));
        }
        PoqOp::CreateKey {
            path,
            flags,
            disposition,
            security_descriptor,
        } => {
            out.push_str(&format!("<CreateKey path=\"{}\"", escape_xml(path)));
            push_opt_u32(out, "flags", *flags);
            push_opt_str(out, "disposition", disposition.as_deref());
            push_opt_str(out, "securityDescriptor", security_descriptor.as_deref());
            out.push_str(" />");
        }
        PoqOp::DeleteKey { path, flags } => {
            out.push_str(&format!("<DeleteKey path=\"{}\"", escape_xml(path)));
            push_opt_u32(out, "flags", *flags);
            out.push_str(" />");
        }
        PoqOp::SetKeyValue {
            path,
            name,
            value_type,
            value,
        } => {
            out.push_str(&format!(
                "<SetKeyValue path=\"{}\" name=\"{}\" type=\"{}\" value=\"{}\" />",
                escape_xml(path),
                escape_xml(name),
                escape_xml(value_type),
                escape_xml(value)
            ));
        }
        PoqOp::DeleteKeyValue { path, name } => {
            out.push_str(&format!(
                "<DeleteKeyValue path=\"{}\" name=\"{}\" />",
                escape_xml(path),
                escape_xml(name)
            ));
        }
        PoqOp::SetKeySecurity {
            path,
            flags,
            security_descriptor,
        } => {
            out.push_str(&format!("<SetKeySecurity path=\"{}\"", escape_xml(path)));
            push_opt_u32(out, "flags", *flags);
            out.push_str(&format!(
                " securityDescriptor=\"{}\" />",
                escape_xml(security_descriptor)
            ));
        }
        PoqOp::Checkpoint => out.push_str("<Checkpoint />"),
    }
}

fn push_opt_u32(out: &mut String, attr: &str, value: Option<u32>) {
    if let Some(v) = value {
        out.push_str(&format!(" {attr}=\"{v}\""));
    }
}

fn push_opt_str(out: &mut String, attr: &str, value: Option<&str>) {
    if let Some(v) = value {
        out.push_str(&format!(" {attr}=\"{}\"", escape_xml(v)));
    }
}

/// Escapes XML special characters (`&`, `<`, `>`, `"`, `'`).
#[must_use]
pub fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Validates a single path segment (rejects empty strings, `.`, `..`, `/`, `\`, `:`, and NUL).
pub(crate) fn sanitize_single_segment(raw: &str) -> Result<String> {
    if raw.is_empty() || raw == "." || raw == ".." || raw.contains(['/', '\\', '\0', ':']) {
        return Err(CrismError::invalid_argument(format!(
            "invalid single-segment name rejected: '{raw}'"
        )));
    }
    Ok(raw.to_string())
}

/// Validates and normalizes an image-relative path, rejecting `..`, drive letters,
/// absolute prefixes, and NUL bytes.
pub(crate) fn sanitize_rel_path(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(CrismError::invalid_argument("path contains NUL byte"));
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(CrismError::invalid_argument(format!(
            "absolute path rejected: '{raw}'"
        )));
    }
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(CrismError::invalid_argument(format!(
            "drive-prefixed path rejected: '{raw}'"
        )));
    }
    let mut parts = Vec::new();
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CrismError::invalid_argument(format!(
                    "path traversal rejected: '{raw}'"
                )));
            }
        }
    }
    Ok(parts.join("/"))
}

/// Validates an existing `pending.xml` and appends new notes and POQ primitives
/// before `</POQ>` without dropping previously queued operations.
fn merge_pending_xml(
    existing: &str,
    new_notes: &[String],
    new_ops: &[PoqOp],
    target: &Path,
) -> Result<String> {
    let mut reader = Reader::from_str(existing);
    let mut buf = Vec::new();
    let mut saw_tx = false;
    let mut saw_poq = false;
    let mut depth = 0usize;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let name = e.name();
                if name.as_ref() == b"PendingTransaction" {
                    saw_tx = true;
                } else if name.as_ref() == b"POQ" {
                    saw_poq = true;
                }
                depth = depth.saturating_add(1);
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return Err(CrismError::bad_format(
                        target.display(),
                        "existing pending.xml has unmatched closing tag",
                    ));
                }
                depth -= 1;
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(CrismError::bad_format(
                    target.display(),
                    format!("existing pending.xml is malformed: {err}"),
                ));
            }
        }
        buf.clear();
    }

    if depth != 0 || !saw_tx || !saw_poq {
        return Err(CrismError::bad_format(
            target.display(),
            "existing pending.xml is missing balanced <PendingTransaction>/<POQ> elements",
        ));
    }

    let poq_start = existing
        .find("<POQ ")
        .or_else(|| existing.find("<POQ>"))
        .ok_or_else(|| {
            CrismError::bad_format(target.display(), "existing pending.xml lacks <POQ> tag")
        })?;
    let poq_close = existing.rfind("</POQ>").ok_or_else(|| {
        CrismError::bad_format(target.display(), "existing pending.xml lacks </POQ> tag")
    })?;
    if poq_start >= poq_close {
        return Err(CrismError::bad_format(
            target.display(),
            "existing pending.xml has invalid <POQ> tag ordering",
        ));
    }

    // Insert new comment notes immediately before the line containing `<POQ`.
    let note_insert = existing[..poq_start]
        .rfind('\n')
        .map_or(poq_start, |i| i + 1);
    let mut notes_block = String::new();
    for note in new_notes {
        let safe_note = note.replace("--", "- -");
        notes_block.push_str(&format!("  <!-- {safe_note} -->\n"));
    }

    let mut ops_block = String::new();
    for op in new_ops {
        ops_block.push_str("    ");
        render_op(op, &mut ops_block);
        ops_block.push('\n');
    }

    // Preserve line indentation preceding `</POQ>`.
    let close_insert = existing[..poq_close]
        .rfind('\n')
        .map_or(poq_close, |i| i + 1);

    let mut merged = String::with_capacity(
        existing
            .len()
            .saturating_add(notes_block.len())
            .saturating_add(ops_block.len()),
    );
    merged.push_str(&existing[..note_insert]);
    merged.push_str(&notes_block);
    merged.push_str(&existing[note_insert..close_insert]);
    merged.push_str(&ops_block);
    merged.push_str(&existing[close_insert..]);
    Ok(merged)
}

/// Atomically writes `bytes` to `path` via a sibling `.crism.tmp` file.
pub(crate) fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.tmp".to_string());
    let tmp = parent.join(format!(".{fname}.crism.tmp"));
    let write_res = (|| -> Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(CrismError::from(err));
    }
    Ok(())
}
