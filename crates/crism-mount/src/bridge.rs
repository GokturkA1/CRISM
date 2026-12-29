//! Lossless bidirectional bridge between `crism_wim::MetadataStream` and
//! `crism_ntfs::VirtualTree`, preserving raw security descriptors,
//! `LinkOrReparse`, ADS, timestamps, DOS 8.3 short names, and tagged items
//! `1–4` (including raw passthrough for `dwTag == 3` and unknown tags).

use std::collections::BTreeMap;

use crism_ntfs::{VirtualTree, FILE_ATTR_DIRECTORY, FILE_ATTR_REPARSE_POINT};
use crism_types::{AltStream, EntryMeta, ReparseData, Result};
use crism_wim::{
    DirEntry, LinkOrReparse, MetadataStream, SecurityBlock, StreamEntry, SwmReader, TaggedItem,
    WimReader, WimWriter, NO_SECURITY_ID,
};

/// Bundle pairing a [`VirtualTree`] with preserved opaque WIM metadata items
/// (`dwTag == 3`, unknown tags, and raw reparse union metadata) so edits never
/// drop untouched bytes.
#[derive(Debug, Clone)]
pub struct BridgedTree {
    /// Virtual NTFS tree used by mount/CoW operations.
    pub tree: VirtualTree,
    /// Raw tagged items (`RawTag3` and `Unknown`) keyed by normalized path.
    pub raw_tags: BTreeMap<String, Vec<TaggedItem>>,
    /// Preserved raw `DIRENTRY.link_or_reparse` values keyed by normalized path.
    pub raw_links: BTreeMap<String, LinkOrReparse>,
    /// Preserved per-entry `DIRENTRY.reserved1` / `reserved2` fields.
    pub raw_reserved: BTreeMap<String, (u64, u64)>,
}

impl BridgedTree {
    /// Converts a WIM image's [`MetadataStream`] (and resource blobs via `reader`)
    /// into a lossless [`BridgedTree`].
    pub fn from_wim(reader: &mut WimReader, meta: &MetadataStream) -> Result<Self> {
        Self::from_resolver(meta, &mut |h| reader.read_resource_by_hash(h))
    }

    /// Converts a split WIM (`.swm`) image's [`MetadataStream`] (resolving resources
    /// across all parts via [`SwmReader`]) into a lossless [`BridgedTree`].
    pub fn from_swm(reader: &SwmReader, meta: &MetadataStream) -> Result<Self> {
        Self::from_resolver(meta, &mut |h| reader.read_resource_by_hash(h))
    }

    fn from_resolver<F>(meta: &MetadataStream, read_hash: &mut F) -> Result<Self>
    where
        F: FnMut(&[u8; 20]) -> Result<Vec<u8>>,
    {
        let mut tree = VirtualTree::new();
        tree.security_descriptors = meta.security_block.descriptors.clone();

        let mut raw_tags = BTreeMap::new();
        let mut raw_links = BTreeMap::new();
        let mut raw_reserved = BTreeMap::new();

        // Populate root metadata.
        {
            let root_key = String::new();
            let root_meta =
                direntry_to_entry_meta("", &meta.root, read_hash, &mut BTreeMap::new())?;
            if let Some(root_node) = tree.get_mut("") {
                root_node.meta = root_meta;
            }
            let (kept_tags, _) = split_tags(&meta.root.tagged_items);
            if !kept_tags.is_empty() {
                raw_tags.insert(root_key.clone(), kept_tags);
            }
            raw_links.insert(root_key.clone(), meta.root.link_or_reparse);
            raw_reserved.insert(root_key, (meta.root.reserved1, meta.root.reserved2));
        }

        for (rel_path, entry) in meta.root.walk() {
            let key = VirtualTree::normalize_key(&rel_path);
            let mut stream_contents = BTreeMap::new();
            let em = direntry_to_entry_meta(&rel_path, entry, read_hash, &mut stream_contents)?;

            let content = if entry.is_dir() {
                None
            } else {
                let h = entry.primary_hash();
                if h == [0u8; 20] {
                    Some(Vec::new())
                } else {
                    Some(read_hash(&h)?)
                }
            };

            tree.insert(em, content)?;
            if let Some(node) = tree.get_mut(&rel_path) {
                node.stream_contents = stream_contents;
            }

            let (kept_tags, _) = split_tags(&entry.tagged_items);
            if !kept_tags.is_empty() {
                raw_tags.insert(key.clone(), kept_tags);
            }
            raw_links.insert(key.clone(), entry.link_or_reparse);
            raw_reserved.insert(key, (entry.reserved1, entry.reserved2));
        }

        Ok(Self {
            tree,
            raw_tags,
            raw_links,
            raw_reserved,
        })
    }

    /// Converts this [`BridgedTree`] back into a [`MetadataStream`], registering all
    /// file and alternate stream payloads in `writer` (with SHA-1 single-instancing).
    pub fn to_wim(&self, writer: &mut WimWriter) -> Result<MetadataStream> {
        let security_block = SecurityBlock {
            descriptors: self.tree.security_descriptors.clone(),
        };

        let mut dir_map: BTreeMap<String, DirEntry> = BTreeMap::new();
        let mut child_links: BTreeMap<String, Vec<String>> = BTreeMap::new();

        for node in self.tree.iter() {
            let key = VirtualTree::normalize_key(&node.meta.rel_path);
            let file_name = node
                .meta
                .rel_path
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string();

            let primary_hash = if node.is_dir() {
                [0u8; 20]
            } else if let Some(ref bytes) = node.content {
                writer.add_resource(bytes.clone())
            } else {
                node.primary_sha1
            };

            let mut streams = Vec::new();
            for s in &node.meta.streams {
                if s.name.is_empty() {
                    continue;
                }
                let s_hash = if let Some(bytes) = node.stream_contents.get(&s.name) {
                    writer.add_resource(bytes.clone())
                } else {
                    s.sha1
                };
                streams.push(StreamEntry {
                    reserved: 0,
                    hash: s_hash,
                    name: s.name.clone(),
                });
            }

            let mut tagged_items = Vec::new();
            if let Some(obj_id) = node.meta.object_id {
                tagged_items.push(TaggedItem::ObjectId(obj_id));
            }
            if !node.meta.eas.is_empty() {
                tagged_items.push(TaggedItem::ExtendedAttrs(node.meta.eas.clone()));
            }
            if let Some(cs) = node.meta.case_sensitive_dir {
                tagged_items.push(TaggedItem::CaseSensitive([u8::from(cs), 0, 0, 0]));
            }
            if let Some(extra) = self.raw_tags.get(&key) {
                tagged_items.extend(extra.iter().cloned());
            }

            let link_or_reparse = if (node.meta.file_attributes & FILE_ATTR_REPARSE_POINT) != 0 {
                if let Some(ref rp) = node.meta.reparse {
                    LinkOrReparse::Reparse {
                        tag: rp.tag,
                        reserved: rp.reserved,
                    }
                } else {
                    self.raw_links.get(&key).copied().unwrap_or_default()
                }
            } else if let Some(hl) = node.meta.hardlink_group {
                LinkOrReparse::HardLink(hl)
            } else {
                // Do not resurrect a stale HardLink(id) from raw_links if VirtualTree
                // cleared hardlink_group (e.g. after pruning a singleton link group).
                LinkOrReparse::HardLink(0)
            };

            let (reserved1, reserved2) = self.raw_reserved.get(&key).copied().unwrap_or((0, 0));

            let de = DirEntry {
                attributes: node.meta.file_attributes,
                security_id: node.meta.security_id.unwrap_or(NO_SECURITY_ID),
                reserved1,
                reserved2,
                creation_time: node.meta.creation_time,
                last_access_time: node.meta.last_access_time,
                last_write_time: node.meta.last_write_time,
                hash: primary_hash,
                link_or_reparse,
                file_name: if key.is_empty() {
                    String::new()
                } else {
                    file_name
                },
                short_name: node.meta.short_name.clone().unwrap_or_default(),
                tagged_items,
                streams,
                children: Vec::new(),
            };

            dir_map.insert(key.clone(), de);
            if !key.is_empty() {
                let parent = match key.rsplit_once('/') {
                    Some((p, _)) => p.to_string(),
                    None => String::new(),
                };
                child_links.entry(parent).or_default().push(key);
            }
        }

        let root = assemble_dir("", &mut dir_map, &child_links);
        Ok(MetadataStream {
            security_block,
            root,
        })
    }

    /// Ensures the root entry carries `FILE_ATTR_DIRECTORY`.
    pub fn ensure_root_dir(&mut self) {
        if let Some(root) = self.tree.get_mut("") {
            root.meta.file_attributes |= FILE_ATTR_DIRECTORY;
        }
    }
}

fn assemble_dir(
    key: &str,
    map: &mut BTreeMap<String, DirEntry>,
    child_links: &BTreeMap<String, Vec<String>>,
) -> DirEntry {
    let mut node = map.remove(key).unwrap_or_default();
    if let Some(children) = child_links.get(key) {
        for child_key in children {
            node.children
                .push(assemble_dir(child_key, map, child_links));
        }
    }
    node
}

fn direntry_to_entry_meta<F>(
    rel_path: &str,
    entry: &DirEntry,
    read_hash: &mut F,
    stream_contents: &mut BTreeMap<String, Vec<u8>>,
) -> Result<EntryMeta>
where
    F: FnMut(&[u8; 20]) -> Result<Vec<u8>>,
{
    let mut object_id = None;
    let mut eas = Vec::new();
    let mut case_sensitive_dir = None;

    for item in &entry.tagged_items {
        match item {
            TaggedItem::ObjectId(id) => object_id = Some(*id),
            TaggedItem::ExtendedAttrs(list) => eas = list.clone(),
            TaggedItem::CaseSensitive(bytes) => case_sensitive_dir = Some(bytes[0] != 0),
            TaggedItem::RawTag3(_) | TaggedItem::Unknown { .. } => {}
        }
    }

    let mut streams = Vec::new();
    for s in &entry.streams {
        if s.name.is_empty() {
            continue;
        }
        let sbytes = if s.hash == [0u8; 20] {
            Vec::new()
        } else {
            read_hash(&s.hash)?
        };
        let size = sbytes.len() as u64;
        stream_contents.insert(s.name.clone(), sbytes);
        streams.push(AltStream {
            name: s.name.clone(),
            sha1: s.hash,
            size,
        });
    }

    let reparse = match entry.link_or_reparse {
        LinkOrReparse::Reparse { tag, reserved } if entry.is_reparse() => Some(ReparseData {
            tag,
            reserved,
            payload: Vec::new(),
        }),
        _ => None,
    };

    Ok(EntryMeta {
        rel_path: rel_path.to_string(),
        case_sensitive_dir,
        file_attributes: entry.attributes,
        creation_time: entry.creation_time,
        last_access_time: entry.last_access_time,
        last_write_time: entry.last_write_time,
        short_name: if entry.short_name.is_empty() {
            None
        } else {
            Some(entry.short_name.clone())
        },
        security_id: if entry.security_id == NO_SECURITY_ID {
            None
        } else {
            Some(entry.security_id)
        },
        hardlink_group: entry.hardlink_id(),
        object_id,
        reparse,
        streams,
        eas,
        wof_hint: None,
    })
}

fn split_tags(items: &[TaggedItem]) -> (Vec<TaggedItem>, usize) {
    let mut kept = Vec::new();
    for item in items {
        if matches!(item, TaggedItem::RawTag3(_) | TaggedItem::Unknown { .. }) {
            kept.push(item.clone());
        }
    }
    let count = kept.len();
    (kept, count)
}
