//! UTF-16LE BOM XML metadata parser and writer (`<WIM>`, `<IMAGE>`,
//! and 26H2 `<INSTANCE>`), preserving untouched child elements verbatim.

use crism_types::{CrismError, FileTime, Result};
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};

/// UTF-16LE Byte Order Mark (`FF FE`).
pub const UTF16LE_BOM: [u8; 2] = [0xFF, 0xFE];

/// Parsed `<WIM>` root document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WimXml {
    /// `<TOTALBYTES>` value if present.
    pub total_bytes: Option<u64>,
    /// `<IMAGE INDEX="N">` elements.
    pub images: Vec<ImageXml>,
    /// Preserved unrecognized direct children of `<WIM>` (raw UTF-8 XML snippets).
    pub extra_elements: Vec<String>,
}

/// Parsed `<IMAGE INDEX="N">` metadata block.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImageXml {
    /// 1-based `INDEX` attribute.
    pub index: u32,
    /// `<DIRCOUNT>`.
    pub dir_count: Option<u64>,
    /// `<FILECOUNT>`.
    pub file_count: Option<u64>,
    /// `<TOTALBYTES>`.
    pub total_bytes: Option<u64>,
    /// `<HARDLINKBYTES>`.
    pub hardlink_bytes: Option<u64>,
    /// `<CREATIONTIME>`.
    pub creation_time: Option<FileTime>,
    /// `<LASTMODIFICATIONTIME>`.
    pub last_modification_time: Option<FileTime>,
    /// `<NAME>`.
    pub name: Option<String>,
    /// `<DESCRIPTION>`.
    pub description: Option<String>,
    /// `<DISPLAYNAME>`.
    pub display_name: Option<String>,
    /// `<DISPLAYDESCRIPTION>`.
    pub display_description: Option<String>,
    /// `<FLAGS>`.
    pub flags: Option<String>,
    /// `<WIMBOOT>` (`0` or `1`).
    pub wimboot: Option<bool>,
    /// 26H2 multi-instance `<INSTANCE INDEX="K">` elements.
    pub instances: Vec<InstanceXml>,
    /// Preserved raw XML snippets for `<WINDOWS>` or any unknown child elements.
    pub extra_elements: Vec<String>,
}

/// 26H2 multi-instance `<INSTANCE INDEX="K">` metadata block.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InstanceXml {
    /// 1-based `INDEX` attribute.
    pub index: u32,
    /// `<DIRCOUNT>`.
    pub dir_count: Option<u64>,
    /// `<FILECOUNT>`.
    pub file_count: Option<u64>,
    /// `<TOTALBYTES>`.
    pub total_bytes: Option<u64>,
    /// `<HARDLINKBYTES>`.
    pub hardlink_bytes: Option<u64>,
    /// `<CREATIONTIME>`.
    pub creation_time: Option<FileTime>,
    /// `<LASTMODIFICATIONTIME>`.
    pub last_modification_time: Option<FileTime>,
    /// Preserved unknown child XML snippets.
    pub extra_elements: Vec<String>,
}

/// Decodes UTF-16LE bytes (with or without leading `FF FE` BOM) into a UTF-8 `String`.
pub fn decode_utf16le_xml(bytes: &[u8]) -> Result<String> {
    let body = bytes.strip_prefix(&UTF16LE_BOM).unwrap_or(bytes);
    if (body.len() & 1) != 0 {
        return Err(CrismError::invalid_data(
            "rhXmlData",
            format!("UTF-16LE XML byte length {} is odd", body.len()),
        ));
    }
    let units: Vec<u16> = body
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&units)
        .map_err(|err| CrismError::invalid_data("rhXmlData", format!("invalid UTF-16LE: {err}")))
}

/// Encodes a UTF-8 XML string as UTF-16LE with a leading `FF FE` BOM.
#[must_use]
pub fn encode_utf16le_xml(xml: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + xml.len() * 2);
    out.extend_from_slice(&UTF16LE_BOM);
    for cu in xml.encode_utf16() {
        out.extend_from_slice(&cu.to_le_bytes());
    }
    out
}

impl WimXml {
    /// Parses a UTF-16LE XML buffer (with or without BOM).
    pub fn parse_utf16le(bytes: &[u8]) -> Result<Self> {
        let utf8 = decode_utf16le_xml(bytes)?;
        Self::parse_utf8(&utf8)
    }

    /// Parses a UTF-8 `<WIM>` XML document while preserving unknown elements verbatim.
    pub fn parse_utf8(xml: &str) -> Result<Self> {
        let mut reader = Reader::from_str(xml);
        reader.config_mut().trim_text(true);

        let mut doc = Self::default();
        let mut buf = Vec::new();
        let mut in_wim = false;

        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Start(ref e)) => {
                    let name = local_name_upper(e.name().as_ref());
                    if !in_wim {
                        if name == "WIM" {
                            in_wim = true;
                        }
                    } else {
                        match name.as_str() {
                            "TOTALBYTES" => {
                                let txt = read_element_text(&mut reader, e.name().as_ref())?;
                                doc.total_bytes = txt.parse::<u64>().ok();
                            }
                            "IMAGE" => {
                                let idx = read_index_attr(e).unwrap_or(1);
                                let img = parse_image(&mut reader, idx)?;
                                doc.images.push(img);
                            }
                            _ => {
                                let raw = capture_raw_element(&mut reader, e)?;
                                doc.extra_elements.push(raw);
                            }
                        }
                    }
                }
                Ok(Event::Empty(ref e)) if in_wim => {
                    doc.extra_elements.push(render_empty_element(e));
                }
                Ok(Event::End(ref e)) if local_name_upper(e.name().as_ref()) == "WIM" => {
                    break;
                }
                Ok(Event::Eof) => break,
                Err(err) => {
                    return Err(CrismError::invalid_data(
                        "rhXmlData",
                        format!("XML parse error: {err}"),
                    ));
                }
                _ => {}
            }
            buf.clear();
        }

        Ok(doc)
    }

    /// Serializes this document to UTF-8 XML (`<WIM>...</WIM>`).
    pub fn to_utf8(&self) -> Result<String> {
        let mut writer = Writer::new(Vec::new());
        // Keep formatting compact and canonical.
        let root_start = BytesStart::new("WIM");
        writer
            .write_event(Event::Start(root_start))
            .map_err(xml_err)?;

        if let Some(total) = self.total_bytes {
            write_text_tag(&mut writer, "TOTALBYTES", &total.to_string())?;
        }

        for img in &self.images {
            let mut img_tag = BytesStart::new("IMAGE");
            img_tag.push_attribute(("INDEX", img.index.to_string().as_str()));
            writer.write_event(Event::Start(img_tag)).map_err(xml_err)?;

            if let Some(v) = img.dir_count {
                write_text_tag(&mut writer, "DIRCOUNT", &v.to_string())?;
            }
            if let Some(v) = img.file_count {
                write_text_tag(&mut writer, "FILECOUNT", &v.to_string())?;
            }
            if let Some(v) = img.total_bytes {
                write_text_tag(&mut writer, "TOTALBYTES", &v.to_string())?;
            }
            if let Some(v) = img.hardlink_bytes {
                write_text_tag(&mut writer, "HARDLINKBYTES", &v.to_string())?;
            }
            if let Some(ft) = img.creation_time {
                write_filetime_tag(&mut writer, "CREATIONTIME", ft)?;
            }
            if let Some(ft) = img.last_modification_time {
                write_filetime_tag(&mut writer, "LASTMODIFICATIONTIME", ft)?;
            }
            if let Some(wb) = img.wimboot {
                write_text_tag(&mut writer, "WIMBOOT", if wb { "1" } else { "0" })?;
            }
            if let Some(ref v) = img.name {
                write_text_tag(&mut writer, "NAME", v)?;
            }
            if let Some(ref v) = img.description {
                write_text_tag(&mut writer, "DESCRIPTION", v)?;
            }
            if let Some(ref v) = img.display_name {
                write_text_tag(&mut writer, "DISPLAYNAME", v)?;
            }
            if let Some(ref v) = img.display_description {
                write_text_tag(&mut writer, "DISPLAYDESCRIPTION", v)?;
            }
            if let Some(ref v) = img.flags {
                write_text_tag(&mut writer, "FLAGS", v)?;
            }

            for raw in &img.extra_elements {
                writer.get_mut().extend_from_slice(raw.as_bytes());
            }

            for inst in &img.instances {
                let mut itag = BytesStart::new("INSTANCE");
                itag.push_attribute(("INDEX", inst.index.to_string().as_str()));
                writer.write_event(Event::Start(itag)).map_err(xml_err)?;
                if let Some(v) = inst.dir_count {
                    write_text_tag(&mut writer, "DIRCOUNT", &v.to_string())?;
                }
                if let Some(v) = inst.file_count {
                    write_text_tag(&mut writer, "FILECOUNT", &v.to_string())?;
                }
                if let Some(v) = inst.total_bytes {
                    write_text_tag(&mut writer, "TOTALBYTES", &v.to_string())?;
                }
                if let Some(v) = inst.hardlink_bytes {
                    write_text_tag(&mut writer, "HARDLINKBYTES", &v.to_string())?;
                }
                if let Some(ft) = inst.creation_time {
                    write_filetime_tag(&mut writer, "CREATIONTIME", ft)?;
                }
                if let Some(ft) = inst.last_modification_time {
                    write_filetime_tag(&mut writer, "LASTMODIFICATIONTIME", ft)?;
                }
                for raw in &inst.extra_elements {
                    writer.get_mut().extend_from_slice(raw.as_bytes());
                }
                writer
                    .write_event(Event::End(BytesEnd::new("INSTANCE")))
                    .map_err(xml_err)?;
            }

            writer
                .write_event(Event::End(BytesEnd::new("IMAGE")))
                .map_err(xml_err)?;
        }

        for raw in &self.extra_elements {
            writer.get_mut().extend_from_slice(raw.as_bytes());
        }

        writer
            .write_event(Event::End(BytesEnd::new("WIM")))
            .map_err(xml_err)?;

        let bytes = writer.into_inner();
        let _unused_decl = BytesDecl::new("1.0", Some("utf-16"), None);
        String::from_utf8(bytes)
            .map_err(|err| CrismError::invalid_data("rhXmlData", format!("UTF-8 error: {err}")))
    }

    /// Serializes this document to UTF-16LE bytes with a leading `FF FE` BOM.
    pub fn to_utf16le_bytes(&self) -> Result<Vec<u8>> {
        let utf8 = self.to_utf8()?;
        Ok(encode_utf16le_xml(&utf8))
    }
}

fn parse_image(reader: &mut Reader<&[u8]>, index: u32) -> Result<ImageXml> {
    let mut img = ImageXml {
        index,
        ..ImageXml::default()
    };
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let name = local_name_upper(e.name().as_ref());
                match name.as_str() {
                    "DIRCOUNT" => {
                        img.dir_count = read_element_text(reader, e.name().as_ref())?.parse().ok()
                    }
                    "FILECOUNT" => {
                        img.file_count = read_element_text(reader, e.name().as_ref())?.parse().ok()
                    }
                    "TOTALBYTES" => {
                        img.total_bytes = read_element_text(reader, e.name().as_ref())?.parse().ok()
                    }
                    "HARDLINKBYTES" => {
                        img.hardlink_bytes =
                            read_element_text(reader, e.name().as_ref())?.parse().ok()
                    }
                    "CREATIONTIME" => img.creation_time = Some(parse_filetime(reader)?),
                    "LASTMODIFICATIONTIME" => {
                        img.last_modification_time = Some(parse_filetime(reader)?)
                    }
                    "WIMBOOT" => {
                        let t = read_element_text(reader, e.name().as_ref())?;
                        img.wimboot = Some(t.trim() == "1");
                    }
                    "NAME" => img.name = Some(read_element_text(reader, e.name().as_ref())?),
                    "DESCRIPTION" => {
                        img.description = Some(read_element_text(reader, e.name().as_ref())?)
                    }
                    "DISPLAYNAME" => {
                        img.display_name = Some(read_element_text(reader, e.name().as_ref())?)
                    }
                    "DISPLAYDESCRIPTION" => {
                        img.display_description =
                            Some(read_element_text(reader, e.name().as_ref())?)
                    }
                    "FLAGS" => img.flags = Some(read_element_text(reader, e.name().as_ref())?),
                    "INSTANCE" => {
                        let idx = read_index_attr(e).unwrap_or(1);
                        img.instances.push(parse_instance(reader, idx)?);
                    }
                    _ => {
                        img.extra_elements.push(capture_raw_element(reader, e)?);
                    }
                }
            }
            Ok(Event::Empty(ref e)) => {
                img.extra_elements.push(render_empty_element(e));
            }
            Ok(Event::End(ref e)) if local_name_upper(e.name().as_ref()) == "IMAGE" => break,
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(CrismError::invalid_data(
                    "rhXmlData",
                    format!("XML parse error inside IMAGE: {err}"),
                ));
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(img)
}

fn parse_instance(reader: &mut Reader<&[u8]>, index: u32) -> Result<InstanceXml> {
    let mut inst = InstanceXml {
        index,
        ..InstanceXml::default()
    };
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let name = local_name_upper(e.name().as_ref());
                match name.as_str() {
                    "DIRCOUNT" => {
                        inst.dir_count = read_element_text(reader, e.name().as_ref())?.parse().ok()
                    }
                    "FILECOUNT" => {
                        inst.file_count = read_element_text(reader, e.name().as_ref())?.parse().ok()
                    }
                    "TOTALBYTES" => {
                        inst.total_bytes =
                            read_element_text(reader, e.name().as_ref())?.parse().ok()
                    }
                    "HARDLINKBYTES" => {
                        inst.hardlink_bytes =
                            read_element_text(reader, e.name().as_ref())?.parse().ok()
                    }
                    "CREATIONTIME" => inst.creation_time = Some(parse_filetime(reader)?),
                    "LASTMODIFICATIONTIME" => {
                        inst.last_modification_time = Some(parse_filetime(reader)?)
                    }
                    _ => {
                        inst.extra_elements.push(capture_raw_element(reader, e)?);
                    }
                }
            }
            Ok(Event::Empty(ref e)) => {
                inst.extra_elements.push(render_empty_element(e));
            }
            Ok(Event::End(ref e)) if local_name_upper(e.name().as_ref()) == "INSTANCE" => break,
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(CrismError::invalid_data(
                    "rhXmlData",
                    format!("XML parse error inside INSTANCE: {err}"),
                ));
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(inst)
}

fn parse_filetime(reader: &mut Reader<&[u8]>) -> Result<FileTime> {
    let mut high = 0u32;
    let mut low = 0u32;
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let name = local_name_upper(e.name().as_ref());
                let txt = read_element_text(reader, e.name().as_ref())?;
                if name == "HIGHPART" {
                    high = parse_hex_u32(&txt)?;
                } else if name == "LOWPART" {
                    low = parse_hex_u32(&txt)?;
                }
            }
            Ok(Event::End(_)) | Ok(Event::Eof) => break,
            Err(err) => {
                return Err(CrismError::invalid_data(
                    "rhXmlData",
                    format!("XML FILETIME parse error: {err}"),
                ));
            }
            _ => {}
        }
        buf.clear();
    }
    Ok(FileTime::from_parts(high, low))
}

fn parse_hex_u32(s: &str) -> Result<u32> {
    let trimmed = s.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CrismError::invalid_data(
            "rhXmlData",
            format!("invalid hex FILETIME part '{s}'"),
        ));
    }
    u32::from_str_radix(hex, 16)
        .map_err(|_| CrismError::invalid_data("rhXmlData", format!("FILETIME overflow '{s}'")))
}

fn read_element_text(reader: &mut Reader<&[u8]>, tag: &[u8]) -> Result<String> {
    let mut text = String::new();
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Text(e)) => {
                let decoded = e.decode().map_err(|err| {
                    CrismError::invalid_data("rhXmlData", format!("XML decode error: {err}"))
                })?;
                let unescaped = quick_xml::escape::unescape(&decoded).map_err(|err| {
                    CrismError::invalid_data("rhXmlData", format!("XML unescape error: {err}"))
                })?;
                text.push_str(&unescaped);
            }
            Ok(Event::End(e)) if e.name().as_ref() == tag => break,
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(CrismError::invalid_data(
                    "rhXmlData",
                    format!("XML text read error: {err}"),
                ));
            }
            _ => {}
        }
        buf.clear();
    }
    Ok(text)
}

fn capture_raw_element(reader: &mut Reader<&[u8]>, start: &BytesStart<'_>) -> Result<String> {
    let mut out = String::new();
    out.push('<');
    out.push_str(&String::from_utf8_lossy(start.as_ref()));
    out.push('>');

    let mut depth = 1usize;
    let mut buf = Vec::new();
    while depth > 0 {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                out.push('<');
                out.push_str(&String::from_utf8_lossy(e.as_ref()));
                out.push('>');
                depth += 1;
            }
            Ok(Event::Empty(e)) => {
                out.push_str(&render_empty_element(&e));
            }
            Ok(Event::End(e)) => {
                out.push_str("</");
                out.push_str(&String::from_utf8_lossy(e.as_ref()));
                out.push('>');
                depth -= 1;
            }
            Ok(Event::Text(e)) => {
                out.push_str(&String::from_utf8_lossy(e.as_ref()));
            }
            Ok(Event::CData(e)) => {
                out.push_str("<![CDATA[");
                out.push_str(&String::from_utf8_lossy(e.as_ref()));
                out.push_str("]]>");
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(CrismError::invalid_data(
                    "rhXmlData",
                    format!("XML capture error: {err}"),
                ));
            }
            _ => {}
        }
        buf.clear();
    }
    Ok(out)
}

fn render_empty_element(e: &BytesStart<'_>) -> String {
    format!("<{}/>", String::from_utf8_lossy(e.as_ref()))
}

fn read_index_attr(e: &BytesStart<'_>) -> Option<u32> {
    for attr in e.attributes().flatten() {
        if attr.key.as_ref().eq_ignore_ascii_case(b"INDEX") {
            let val = String::from_utf8_lossy(&attr.value);
            return val.trim().parse::<u32>().ok();
        }
    }
    None
}

fn local_name_upper(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).to_ascii_uppercase()
}

fn write_text_tag(writer: &mut Writer<Vec<u8>>, tag: &str, text: &str) -> Result<()> {
    writer
        .write_event(Event::Start(BytesStart::new(tag)))
        .map_err(xml_err)?;
    writer
        .write_event(Event::Text(BytesText::new(text)))
        .map_err(xml_err)?;
    writer
        .write_event(Event::End(BytesEnd::new(tag)))
        .map_err(xml_err)?;
    Ok(())
}

fn write_filetime_tag(writer: &mut Writer<Vec<u8>>, tag: &str, ft: FileTime) -> Result<()> {
    let (high, low) = ft.to_xml_parts();
    writer
        .write_event(Event::Start(BytesStart::new(tag)))
        .map_err(xml_err)?;
    write_text_tag(writer, "HIGHPART", &high)?;
    write_text_tag(writer, "LOWPART", &low)?;
    writer
        .write_event(Event::End(BytesEnd::new(tag)))
        .map_err(xml_err)?;
    Ok(())
}

fn xml_err(err: std::io::Error) -> CrismError {
    CrismError::invalid_data("rhXmlData", format!("XML write error: {err}"))
}
