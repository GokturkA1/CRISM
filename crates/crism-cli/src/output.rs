//! Structured output formatters (`text|table|list|json`) and optional log file writer.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

use crism_core::LogLevel;
use crism_types::{CrismError, ErrorCategory};
use serde::Serialize;

/// Supported CLI output formats (`06 §2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    /// Human-readable text summary.
    #[default]
    Text,
    /// Aligned column table.
    Table,
    /// Key-value list blocks.
    List,
    /// Machine-readable JSON report including both `dism_exit_code` and `posix_exit_code`.
    Json,
}

impl OutputFormat {
    /// Parses a case-insensitive format token.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "text" => Some(Self::Text),
            "table" => Some(Self::Table),
            "list" => Some(Self::List),
            "json" => Some(Self::Json),
            _ => None,
        }
    }
}

/// Top-level JSON report emitted when `--output-format json` is active.
#[derive(Debug, Serialize)]
pub struct CliJsonReport<T: Serialize> {
    /// `"ok"` or `"error"`.
    pub status: &'static str,
    /// Canonical `ErrorCategory` identifier.
    pub category: ErrorCategory,
    /// Full Windows/DISM exit code (`u32`).
    pub dism_exit_code: u32,
    /// Collision-free POSIX exit code (`u8`).
    pub posix_exit_code: u8,
    /// Optional sub-HRESULT code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hresult: Option<u32>,
    /// Original `crism` message.
    pub message: String,
    /// Non-fatal warnings emitted during execution.
    pub warnings: Vec<String>,
    /// Command-specific structured payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
}

/// Renders success or error payloads according to the chosen [`OutputFormat`].
#[derive(Debug, Clone, Copy)]
pub struct OutputFormatter {
    /// Selected format.
    pub format: OutputFormat,
    /// Suppress non-essential text output.
    pub quiet: bool,
}

impl OutputFormatter {
    /// Prints a successful structured result.
    pub fn emit_success<T: Serialize>(
        self,
        category: ErrorCategory,
        message: &str,
        warnings: &[String],
        data: Option<T>,
        text_fallback: &str,
    ) {
        if self.format == OutputFormat::Json {
            let report = CliJsonReport {
                status: if category == ErrorCategory::Success {
                    "ok"
                } else {
                    "pending_reboot"
                },
                category,
                dism_exit_code: category.dism_exit_code(),
                posix_exit_code: category.posix_exit_code(),
                hresult: category.default_hresult(),
                message: message.to_string(),
                warnings: warnings.to_vec(),
                data,
            };
            if let Ok(json) = serde_json::to_string_pretty(&report) {
                println!("{json}");
            }
            return;
        }
        if !self.quiet {
            println!("{text_fallback}");
            for w in warnings {
                eprintln!("warning: {w}");
            }
        }
    }

    /// Prints an error report to stdout (JSON mode) or stderr (human modes).
    pub fn emit_error(self, err: &CrismError) {
        if self.format == OutputFormat::Json {
            let report = CliJsonReport::<()> {
                status: "error",
                category: err.category(),
                dism_exit_code: err.dism_exit_code(),
                posix_exit_code: err.posix_exit_code(),
                hresult: err.hresult(),
                message: err.to_string(),
                warnings: Vec::new(),
                data: None,
            };
            if let Ok(json) = serde_json::to_string_pretty(&report) {
                println!("{json}");
            }
            return;
        }
        if let Some(hr) = err.hresult() {
            eprintln!(
                "crism error [exit {} / 0x{hr:08X}]: {err}",
                err.dism_exit_code()
            );
        } else {
            eprintln!("crism error [exit {}]: {err}", err.dism_exit_code());
        }
    }
}

/// Minimal append-only file logger honoring `--log-file` and `--log-level 1..4`.
#[derive(Debug, Clone)]
pub struct FileLogger {
    path: Option<PathBuf>,
    level: LogLevel,
}

impl FileLogger {
    /// Creates a logger writing entries at or below `level` to `path` (if provided).
    #[must_use]
    pub const fn new(path: Option<PathBuf>, level: LogLevel) -> Self {
        Self { path, level }
    }

    /// Logs a message when `msg_level <= configured level`.
    pub fn log(&self, msg_level: LogLevel, line: &str) {
        if (msg_level as u8) > (self.level as u8) {
            return;
        }
        let Some(ref path) = self.path else {
            return;
        };
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "[{msg_level:?}] {line}");
        }
    }
}
