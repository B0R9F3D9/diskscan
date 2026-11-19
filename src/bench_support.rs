//! Deterministic fixtures for the Criterion benchmarks.
//!
//! This module is `#[doc(hidden)]` and is not part of the stable API. It
//! builds synthetic `getattrlistbulk(2)` records so the parser and the tree
//! post-processing can be measured without touching the filesystem.

use std::path::PathBuf;
use std::time::Duration;

use crate::scan::{ScanResult, StatsSnapshot};
use crate::sys::{self, ATTR_CMN_ERROR, VDIR, VREG};
use crate::tree::{Arena, DirTree, NO_PARENT, NodeFlags};

/// Kind of a synthetic directory entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
}

/// One synthetic `getattrlistbulk(2)` record.
#[derive(Clone, Copy, Debug)]
pub struct EntrySpec<'a> {
    /// Raw file name bytes, without the terminating NUL.
    pub name: &'a [u8],
    /// Record kind.
    pub kind: EntryKind,
    /// `ATTR_CMN_ERROR` value.
    pub error: u32,
    /// `ATTR_CMN_DEVID`.
    pub dev: i32,
    /// `ATTR_CMN_FLAGS`.
    pub flags: u32,
    /// `ATTR_CMN_FILEID`.
    pub file_id: u64,
    /// `ATTR_DIR_MOUNTSTATUS`.
    pub mount_status: u32,
    /// `ATTR_FILE_LINKCOUNT`.
    pub link_count: u32,
    /// `ATTR_FILE_ALLOCSIZE`.
    pub alloc: u64,
    /// `ATTR_FILE_DATALENGTH`.
    pub logical: u64,
    /// `ATTR_CMNEXT_PRIVATESIZE`.
    pub private: u64,
}

impl<'a> EntrySpec<'a> {
    /// A regular-file record with no error or special flags.
    #[must_use]
    pub fn file(name: &'a [u8], file_id: u64, alloc: u64, logical: u64) -> Self {
        Self {
            name,
            kind: EntryKind::File,
            error: 0,
            dev: 0,
            flags: 0,
            file_id,
            mount_status: 0,
            link_count: 1,
            alloc,
            logical,
            private: alloc,
        }
    }

    /// A directory record with no error or mount status.
    #[must_use]
    pub fn dir(name: &'a [u8], file_id: u64) -> Self {
        Self {
            name,
            kind: EntryKind::Dir,
            error: 0,
            dev: 0,
            flags: 0,
            file_id,
            mount_status: 0,
            link_count: 1,
            alloc: 0,
            logical: 0,
            private: 0,
        }
    }
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_i32(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Encodes one record in the layout produced by `getattrlistbulk(2)` for the
/// attribute set requested by [`crate::sys`].
#[must_use]
pub fn encode_record(spec: &EntrySpec<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + spec.name.len());
    let common = libc::ATTR_CMN_RETURNED_ATTRS
        | ATTR_CMN_ERROR
        | libc::ATTR_CMN_NAME
        | libc::ATTR_CMN_DEVID
        | libc::ATTR_CMN_OBJTYPE
        | libc::ATTR_CMN_FLAGS
        | libc::ATTR_CMN_FILEID;
    let dirattr = if spec.kind == EntryKind::Dir {
        libc::ATTR_DIR_MOUNTSTATUS
    } else {
        0
    };
    let fileattr = if spec.kind == EntryKind::File {
        libc::ATTR_FILE_LINKCOUNT | libc::ATTR_FILE_ALLOCSIZE | libc::ATTR_FILE_DATALENGTH
    } else {
        0
    };
    let forkattr = if spec.kind == EntryKind::File {
        libc::ATTR_CMNEXT_PRIVATESIZE
    } else {
        0
    };

    // entry_len placeholder
    out.extend_from_slice(&[0_u8; 4]);
    // attribute_set_t
    push_u32(&mut out, common);
    push_u32(&mut out, 0);
    push_u32(&mut out, dirattr);
    push_u32(&mut out, fileattr);
    push_u32(&mut out, forkattr);
    // ATTR_CMN_ERROR
    push_u32(&mut out, spec.error);
    // ATTR_CMN_NAME placeholder (attrreference_t)
    let name_ref_pos = out.len();
    out.extend_from_slice(&[0_u8; 8]);
    // ATTR_CMN_DEVID, OBJTYPE, FLAGS, FILEID
    push_i32(&mut out, spec.dev);
    push_u32(
        &mut out,
        match spec.kind {
            EntryKind::File => VREG,
            EntryKind::Dir => VDIR,
        },
    );
    push_u32(&mut out, spec.flags);
    push_u64(&mut out, spec.file_id);
    // dirattr
    if spec.kind == EntryKind::Dir {
        push_u32(&mut out, spec.mount_status);
    }
    // fileattr
    if spec.kind == EntryKind::File {
        push_u32(&mut out, spec.link_count);
        push_i64(&mut out, spec.alloc as i64);
        push_i64(&mut out, spec.logical as i64);
    }
    // forkattr (CMNEXT)
    if spec.kind == EntryKind::File {
        push_i64(&mut out, spec.private as i64);
    }

    let name_pos = out.len();
    out.extend_from_slice(spec.name);
    out.push(0);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }

    let entry_len = out.len() as u32;
    out[0..4].copy_from_slice(&entry_len.to_le_bytes());
    let name_offset = (name_pos - name_ref_pos) as i32;
    out[name_ref_pos..name_ref_pos + 4].copy_from_slice(&name_offset.to_le_bytes());
    let name_len = (spec.name.len() + 1) as u32;
    out[name_ref_pos + 4..name_ref_pos + 8].copy_from_slice(&name_len.to_le_bytes());

    out
}

/// Converts encoded records into the `u64` buffer used by the bulk parser.
#[must_use]
pub fn to_words(bytes: &[u8]) -> Vec<u64> {
    let mut words = Vec::with_capacity(bytes.len().div_ceil(8));
    for chunk in bytes.chunks(8) {
        let mut word = [0_u8; 8];
        word[..chunk.len()].copy_from_slice(chunk);
        words.push(u64::from_ne_bytes(word));
    }
    words
}

/// A packed synthetic buffer plus its record count.
#[derive(Debug)]
pub struct BulkFixture {
    /// Buffer in the exact layout expected by the parser.
    pub words: Vec<u64>,
    /// Number of records in the buffer.
    pub count: usize,
    /// Size of the encoded records in bytes, without the final padding.
    pub bytes: usize,
}

/// Builds a deterministic mix of file and directory records.
///
/// One in eight records is a directory; names are 4–32 bytes long.
#[must_use]
pub fn bulk_fixture(count: usize) -> BulkFixture {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789._-";
    const MAX_NAME: usize = 32;

    let mut bytes = Vec::with_capacity(count.saturating_mul(64));
    let mut name = [0_u8; MAX_NAME];

    for index in 0..count {
        let name_len = 4 + index.wrapping_mul(13) % (MAX_NAME - 3);
        let mut state = (index as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        for slot in &mut name[..name_len] {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *slot = ALPHABET[(state % ALPHABET.len() as u64) as usize];
        }

        let file_id = u64::try_from(index).unwrap_or(u64::MAX).wrapping_add(1);
        let spec = if index % 8 == 0 {
            EntrySpec::dir(&name[..name_len], file_id)
        } else {
            let alloc = (index as u64).wrapping_mul(4096) % (8 << 20);
            EntrySpec::file(&name[..name_len], file_id, alloc, alloc / 2 + 1)
        };
        bytes.extend_from_slice(&encode_record(&spec));
    }

    BulkFixture {
        count,
        bytes: bytes.len(),
        words: to_words(&bytes),
    }
}

/// Aggregate produced while parsing a fixture.
///
/// The checksum keeps the optimizer from removing the parse loop.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ParseSummary {
    /// Number of decoded records.
    pub entries: u64,
    /// Sum of allocated bytes.
    pub alloc: u64,
    /// Sum of logical bytes.
    pub logical: u64,
    /// Sum of private bytes.
    pub private: u64,
    /// Sum of name lengths.
    pub name_bytes: u64,
    /// XOR of file ids.
    pub file_ids: u64,
}

/// Parses `count` synthetic records through the production parser.
#[must_use]
pub fn parse_bulk(words: &[u64], count: usize) -> ParseSummary {
    let mut summary = ParseSummary::default();
    sys::parse_entries(words, count, &mut |entry| {
        summary.entries = summary.entries.wrapping_add(1);
        summary.alloc = summary.alloc.wrapping_add(entry.alloc);
        summary.logical = summary.logical.wrapping_add(entry.logical);
        summary.private = summary.private.wrapping_add(entry.private);
        summary.name_bytes = summary
            .name_bytes
            .wrapping_add(entry.name.to_bytes().len() as u64);
        summary.file_ids ^= entry.file_id;
    });
    summary
}

const TREE_FANOUT: usize = 16;

fn build_tree(dirs: usize) -> DirTree {
    assert!(dirs > 0, "tree fixture needs at least a root");

    let mut arena = Arena::new();
    let root = arena.reserve(NO_PARENT, b"", 0, 0, 0, 0, NodeFlags::empty());
    let mut ids = Vec::with_capacity(dirs);
    ids.push(root);

    for index in 1..dirs {
        let parent = ids[(index - 1) / TREE_FANOUT];
        let name = format!("dir-{index:06}");
        let alloc = 4096 * (1 + (index % 97) as u64);
        let logical = alloc / 2;
        let private = alloc / 3;
        let files = u32::try_from(index % 31).unwrap_or(0);
        let id = arena.reserve(
            parent,
            name.as_bytes(),
            alloc,
            logical,
            private,
            files,
            NodeFlags::empty(),
        );
        ids.push(id);
    }

    DirTree::new(PathBuf::from("/bench"), root, arena)
}

/// Builds a finished tree with `dirs` directories, including the root.
#[must_use]
pub fn tree_fixture(dirs: usize) -> DirTree {
    let mut tree = build_tree(dirs);
    tree.finish();
    tree
}

/// Builds a tree without running the post-scan rollup and CSR pass.
#[must_use]
pub fn unfinished_tree(dirs: usize) -> DirTree {
    build_tree(dirs)
}

/// Runs the production post-scan pass on an unfinished tree.
pub fn finish_tree(tree: &mut DirTree) {
    tree.finish();
}

/// Builds a finished tree wrapped in a [`ScanResult`] for report benchmarks.
#[must_use]
pub fn scan_result_fixture(dirs: usize) -> ScanResult {
    let tree = tree_fixture(dirs);
    let stats = StatsSnapshot {
        dirs: u64::try_from(dirs).unwrap_or(u64::MAX),
        files: u64::from(tree.total_files()),
        alloc: tree.total_alloc(),
        logical: tree.total_logical(),
        private: tree.total_private(),
        ..StatsSnapshot::default()
    };
    ScanResult {
        tree,
        stats,
        clone_aware: true,
        top_files: Vec::new(),
        elapsed: Duration::ZERO,
    }
}
