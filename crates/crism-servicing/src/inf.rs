//! UTF-16LE (BOM), UTF-8, and ANSI `.inf` parser supporting `[Version]`,
//! `[Manufacturer]`, `[Models]`, `[SourceDisksNames]`, `[SourceDisksFiles]`,
//! `[DestinationDirs]`, `[DDInstall*]`, `[Strings*]`, architecture selection,
//! boot-critical service detection, and co-installer detection.

use std::collections::BTreeMap;

use crism_types::{CrismError, Result};

/// Parsed kernel/user service entry from a `[DDInstall.Services]` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceEntry {
    /// Service name under `SYSTEM\ControlSet001\Services\<name>`.
    pub name: String,
    /// `ServiceType` (`1` = `SERVICE_KERNEL_DRIVER`).
    pub service_type: u32,
    /// `StartType` (`0` = `SERVICE_BOOT_START`).
    pub start_type: u32,
    /// `ErrorControl`.
    pub error_control: u32,
    /// Service binary filename (e.g. `myboot.sys`).
    pub service_binary: String,
    /// Optional load order group.
    pub load_order_group: Option<String>,
    /// Optional tag integer.
    pub tag: Option<u32>,
}

impl ServiceEntry {
    /// Returns `true` for boot-critical kernel drivers (`ServiceType == 1 && StartType == 0`).
    #[must_use]
    pub const fn is_boot_critical(&self) -> bool {
        self.service_type == 1 && self.start_type == 0
    }
}

/// Parsed `.inf` driver package metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InfPackage {
    /// Raw sections keyed by lowercase section name.
    pub sections: BTreeMap<String, Vec<String>>,
    /// Resolved string lookup table (`[Strings]` + `[Strings.XXXX]`).
    pub strings: BTreeMap<String, String>,
    /// `[Version] Provider`.
    pub provider: String,
    /// `[Version] Class`.
    pub class: String,
    /// `[Version] ClassGuid`.
    pub class_guid: String,
    /// `[Version] DriverVer` date component.
    pub driver_date: String,
    /// `[Version] DriverVer` version component.
    pub driver_version: String,
    /// Optional `[Version] CatalogFile`.
    pub catalog_file: Option<String>,
    /// Matched hardware IDs for target architecture.
    pub hardware_ids: Vec<String>,
    /// Referenced source files from `[SourceDisksFiles]`.
    pub source_files: Vec<String>,
    /// Matched install section name (e.g. `MyDev.NTamd64`).
    pub install_section: Option<String>,
    /// Services declared in `[<install>.Services]`.
    pub services: Vec<ServiceEntry>,
    /// Whether any co-installer (`[*.CoInstallers]`, `CoInstallers32`, `ClassCoInstallers`,
    /// `ClassInstall32`, or `ClassInstaller`) was detected.
    pub has_co_installer: bool,
    /// Co-installer descriptor strings captured for `pending.xml` deferral warnings.
    pub co_installer_entries: Vec<String>,
}

/// Pure-Rust `.inf` parser.
#[derive(Debug, Default, Clone, Copy)]
pub struct InfParser;

impl InfParser {
    /// Decodes UTF-16LE (BOM), UTF-8 (BOM or plain), or ANSI Latin-1 bytes into UTF-8 text.
    #[must_use]
    pub fn decode_text(bytes: &[u8]) -> String {
        if bytes.starts_with(&[0xFF, 0xFE]) {
            let mut u16s = Vec::with_capacity((bytes.len() - 2) / 2);
            for c in bytes[2..].chunks_exact(2) {
                u16s.push(u16::from_le_bytes([c[0], c[1]]));
            }
            String::from_utf16_lossy(&u16s)
        } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            String::from_utf8_lossy(&bytes[3..]).into_owned()
        } else if let Ok(s) = std::str::from_utf8(bytes) {
            s.to_string()
        } else {
            // Fallback single-byte ANSI (ISO-8859-1) mapping.
            bytes.iter().map(|&b| char::from(b)).collect()
        }
    }

    /// Parses an `.inf` file for `target_arch` (e.g. `"amd64"`, `"arm64"`, `"x86"`).
    pub fn parse_bytes(bytes: &[u8], target_arch: &str) -> Result<InfPackage> {
        let text = Self::decode_text(bytes);
        Self::parse_str(&text, target_arch)
    }

    /// Parses `.inf` text for `target_arch`.
    pub fn parse_str(text: &str, target_arch: &str) -> Result<InfPackage> {
        let mut sections: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut current: Option<String> = None;

        for raw_line in text.lines() {
            let stripped = strip_comment(raw_line).trim();
            if stripped.is_empty() {
                continue;
            }
            if let Some(rest) = stripped.strip_prefix('[') {
                if let Some(end) = rest.find(']') {
                    let name = rest[..end].trim().to_ascii_lowercase();
                    current = Some(name.clone());
                    sections.entry(name).or_default();
                    continue;
                }
            }
            if let Some(ref sec) = current {
                sections
                    .entry(sec.clone())
                    .or_default()
                    .push(stripped.to_string());
            }
        }

        if !sections.contains_key("version") {
            return Err(CrismError::bad_format(
                "INF",
                "missing required [Version] section",
            ));
        }

        // Collect [Strings] and [Strings.*] overrides.
        let mut strings: BTreeMap<String, String> = BTreeMap::new();
        for (sec_name, lines) in &sections {
            if sec_name == "strings" || sec_name.starts_with("strings.") {
                for line in lines {
                    if let Some((k, v)) = line.split_once('=') {
                        strings.insert(k.trim().to_ascii_lowercase(), unquote(v.trim()));
                    }
                }
            }
        }

        let ver_lines = sections.get("version").cloned().unwrap_or_default();
        let provider = expand_strings(
            &get_kv(&ver_lines, "Provider").unwrap_or_default(),
            &strings,
        );
        let class = expand_strings(&get_kv(&ver_lines, "Class").unwrap_or_default(), &strings);
        let class_guid = expand_strings(
            &get_kv(&ver_lines, "ClassGuid").unwrap_or_default(),
            &strings,
        );
        let catalog_file = get_kv(&ver_lines, "CatalogFile")
            .or_else(|| get_kv(&ver_lines, &format!("CatalogFile.NT{target_arch}")))
            .map(|s| expand_strings(&s, &strings));

        let driver_ver = get_kv(&ver_lines, "DriverVer").unwrap_or_default();
        let (driver_date, driver_version) = driver_ver
            .split_once(',')
            .map(|(d, v)| (d.trim().to_string(), v.trim().to_string()))
            .unwrap_or_else(|| (driver_ver.trim().to_string(), String::new()));

        // Locate architecture-matched [Models] section from [Manufacturer].
        let arch_tag = format!("nt{}", target_arch.to_ascii_lowercase());
        let mut model_sections = Vec::new();
        if let Some(mfr_lines) = sections.get("manufacturer") {
            for line in mfr_lines {
                if let Some((_, rhs)) = line.split_once('=') {
                    let parts: Vec<&str> = rhs.split(',').map(str::trim).collect();
                    if let Some(base) = parts.first() {
                        let base_l = base.to_ascii_lowercase();
                        // Prefer exact `.nt<arch>` suffix match.
                        let arch_candidate = format!("{base_l}.{arch_tag}");
                        if sections.contains_key(&arch_candidate) {
                            model_sections.push(arch_candidate);
                        } else if parts
                            .iter()
                            .skip(1)
                            .any(|p| p.to_ascii_lowercase().starts_with(&arch_tag))
                        {
                            for p in parts.iter().skip(1) {
                                let cand = format!("{base_l}.{}", p.to_ascii_lowercase());
                                if sections.contains_key(&cand) {
                                    model_sections.push(cand);
                                }
                            }
                        } else if sections.contains_key(&base_l) {
                            model_sections.push(base_l);
                        }
                    }
                }
            }
        }
        if model_sections.is_empty() && sections.contains_key("models") {
            model_sections.push("models".to_string());
        }

        let mut hardware_ids = Vec::new();
        let mut install_section: Option<String> = None;
        for msec in &model_sections {
            if let Some(lines) = sections.get(msec) {
                for line in lines {
                    if let Some((_, rhs)) = line.split_once('=') {
                        let parts: Vec<&str> = rhs.split(',').map(str::trim).collect();
                        if let Some(sec) = parts.first() {
                            if install_section.is_none() && !sec.is_empty() {
                                let lower_sec = sec.to_ascii_lowercase();
                                let arch_sec = format!("{lower_sec}.{arch_tag}");
                                let has_arch = sections.contains_key(&arch_sec)
                                    || sections.contains_key(&format!("{arch_sec}.services"))
                                    || sections.contains_key(&format!("{arch_sec}.hw"))
                                    || sections.contains_key(&format!("{arch_sec}.coinstallers"));
                                install_section = Some(if has_arch { arch_sec } else { lower_sec });
                            }
                        }
                        if let Some(hw) = parts.get(1) {
                            if !hw.is_empty() {
                                hardware_ids.push(expand_strings(hw, &strings));
                            }
                        }
                    }
                }
            }
        }

        // SourceDisksFiles (plain + architecture-specific).
        let mut source_files = Vec::new();
        for key in [
            "sourcedisksfiles",
            &format!("sourcedisksfiles.{target_arch}"),
        ] {
            if let Some(lines) = sections.get(&key.to_ascii_lowercase()) {
                for line in lines {
                    if let Some((fname, _)) = line.split_once('=') {
                        let clean = expand_strings(fname.trim(), &strings);
                        if !clean.is_empty() && !source_files.contains(&clean) {
                            source_files.push(clean);
                        }
                    }
                }
            }
        }

        // Parse services referenced by [install.services].
        let mut services = Vec::new();
        if let Some(ref isec) = install_section {
            let svc_sec_name = format!("{isec}.services");
            if let Some(lines) = sections.get(&svc_sec_name) {
                for line in lines {
                    if let Some((k, rhs)) = line.split_once('=') {
                        if k.trim().eq_ignore_ascii_case("AddService") {
                            let parts: Vec<&str> = rhs.split(',').map(str::trim).collect();
                            if let (Some(svc_name), Some(svc_install_sec)) =
                                (parts.first(), parts.get(2))
                            {
                                if let Some(entry) = parse_service_section(
                                    &expand_strings(svc_name, &strings),
                                    &svc_install_sec.to_ascii_lowercase(),
                                    &sections,
                                    &strings,
                                ) {
                                    services.push(entry);
                                }
                            }
                        }
                    }
                }
            }
        }

        // Co-installer detection across sections and AddReg lines.
        let mut co_installer_entries = Vec::new();
        for (sec_name, lines) in &sections {
            if sec_name.ends_with(".coinstallers")
                || sec_name.starts_with("classinstall32")
                || sec_name == "classinstaller"
            {
                co_installer_entries.push(format!("[{sec_name}]"));
            }
            for line in lines {
                let lower = line.to_ascii_lowercase();
                if lower.contains("coinstallers32")
                    || lower.contains("classcoinstallers")
                    || lower.contains("classinstaller")
                {
                    co_installer_entries.push(line.clone());
                }
            }
        }
        let has_co_installer = !co_installer_entries.is_empty();

        Ok(InfPackage {
            sections,
            strings,
            provider,
            class,
            class_guid,
            driver_date,
            driver_version,
            catalog_file,
            hardware_ids,
            source_files,
            install_section,
            services,
            has_co_installer,
            co_installer_entries,
        })
    }
}

fn parse_service_section(
    name: &str,
    sec_name: &str,
    sections: &BTreeMap<String, Vec<String>>,
    strings: &BTreeMap<String, String>,
) -> Option<ServiceEntry> {
    let lines = sections.get(sec_name)?;
    let service_type = parse_u32_field(get_kv(lines, "ServiceType").as_deref()).unwrap_or(1);
    let start_type = parse_u32_field(get_kv(lines, "StartType").as_deref()).unwrap_or(3);
    let error_control = parse_u32_field(get_kv(lines, "ErrorControl").as_deref()).unwrap_or(1);
    let raw_bin = expand_strings(&get_kv(lines, "ServiceBinary").unwrap_or_default(), strings);
    let service_binary = raw_bin
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(&raw_bin)
        .to_string();
    let load_order_group = get_kv(lines, "LoadOrderGroup").map(|s| expand_strings(&s, strings));
    let tag = get_kv(lines, "Tag").and_then(|v| parse_u32_field(Some(&v)));
    Some(ServiceEntry {
        name: name.to_string(),
        service_type,
        start_type,
        error_control,
        service_binary,
        load_order_group,
        tag,
    })
}

fn parse_u32_field(raw: Option<&str>) -> Option<u32> {
    let s = raw?.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (i, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => return &line[..i],
            _ => {}
        }
    }
    line
}

fn get_kv(lines: &[String], key: &str) -> Option<String> {
    for line in lines {
        if let Some((k, v)) = line.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) {
                return Some(unquote(v.trim()));
            }
        }
    }
    None
}

fn unquote(s: &str) -> String {
    if let Some(inner) = s.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
        inner.to_string()
    } else {
        s.to_string()
    }
}

fn expand_strings(input: &str, strings: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '%' {
            let mut key = String::new();
            let mut closed = false;
            for next in chars.by_ref() {
                if next == '%' {
                    closed = true;
                    break;
                }
                key.push(next);
            }
            if closed {
                if let Some(val) = strings.get(&key.to_ascii_lowercase()) {
                    out.push_str(val);
                } else {
                    out.push('%');
                    out.push_str(&key);
                    out.push('%');
                }
            } else {
                out.push('%');
                out.push_str(&key);
            }
        } else {
            out.push(ch);
        }
    }
    out
}
