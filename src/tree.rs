//! Flat directory tree optimized for low memory use.
//!
//! Only directories are stored. A node is exactly 32 bytes; names live in a
//! contiguous byte slab. Children are materialized as a CSR index after the
//! scan, which makes the tree cheap to render and to serialize.

use std::ffi::{CStr, OsStr};
use std::fmt;
use std::mem::size_of;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use bitflags::bitflags;

/// Index of a directory in [`DirTree`].
pub type DirId = u32;

/// Parent marker for the scan root.
pub const NO_PARENT: DirId = u32::MAX;

bitflags! {
    /// Per-directory status bits. These are display/diagnostics metadata, not
    /// part of the size calculation.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct NodeFlags: u16 {
        const PERM_DENIED = 1 << 0;
        const IO_ERROR = 1 << 1;
        const MOUNT_SKIPPED = 1 << 2;
        const TRIGGER_SKIPPED = 1 << 3;
        const FIRMLINK = 1 << 4;
        const DEPTH_LIMIT = 1 << 5;
        const CANCELED = 1 << 6;
    }
}

/// A directory node. With clone accounting a node is 40 bytes; the
/// directory-only tree keeps memory bounded even for millions of entries.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DirNode {
    /// Allocated bytes in this directory's subtree after rollup.
    pub alloc: u64,
    /// Logical bytes in this directory's subtree after rollup.
    pub logical: u64,
    /// Bytes in this subtree freed immediately on deletion, excluding blocks
    /// shared through APFS clones or snapshots.
    pub private: u64,
    pub(crate) parent: DirId,
    pub(crate) name_off: u32,
    /// Number of non-directory entries in this directory's subtree.
    pub files: u32,
    pub(crate) name_len: u16,
    pub(crate) flags: u16,
}

const _: () = assert!(size_of::<DirNode>() == 40);

impl DirNode {
    /// Status flags recorded while scanning this directory.
    #[must_use]
    pub fn flags(&self) -> NodeFlags {
        NodeFlags::from_bits_retain(self.flags)
    }
}

pub(crate) struct Arena {
    nodes: Vec<DirNode>,
    names: Vec<u8>,
}

impl Arena {
    pub(crate) fn new() -> Self {
        Self {
            nodes: Vec::new(),
            names: Vec::new(),
        }
    }

    /// Appends a node and returns its id. The parent must already exist; this
    /// is what guarantees `parent_index < child_index` and makes the
    /// bottom-up rollup a single reverse pass.
    pub(crate) fn reserve(
        &mut self,
        parent: DirId,
        name: &[u8],
        alloc: u64,
        logical: u64,
        private: u64,
        files: u32,
        flags: NodeFlags,
    ) -> DirId {
        debug_assert!(parent == NO_PARENT || (parent as usize) < self.nodes.len());
        debug_assert!(name.len() <= usize::from(u16::MAX));

        let name_off = u32::try_from(self.names.len()).expect("name slab exceeds u32");
        let name_len = u16::try_from(name.len()).expect("directory name too long");
        self.names.extend_from_slice(name);
        self.names.push(0);

        let id = u32::try_from(self.nodes.len()).expect("too many directories");
        self.nodes.push(DirNode {
            alloc,
            logical,
            private,
            parent,
            name_off,
            files,
            name_len,
            flags: flags.bits(),
        });
        id
    }

    pub(crate) fn update(
        &mut self,
        id: DirId,
        alloc: u64,
        logical: u64,
        private: u64,
        files: u32,
        flags: NodeFlags,
    ) {
        let node = &mut self.nodes[id as usize];
        node.alloc = alloc;
        node.logical = logical;
        node.private = private;
        node.files = files;
        node.flags = flags.bits();
    }

    fn into_parts(self) -> (Vec<DirNode>, Vec<u8>) {
        (self.nodes, self.names)
    }
}

/// An immutable scanned tree.
pub struct DirTree {
    pub(crate) nodes: Vec<DirNode>,
    pub(crate) names: Vec<u8>,
    pub(crate) children: Vec<DirId>,
    pub(crate) child_offsets: Vec<u32>,
    pub(crate) root: DirId,
    pub(crate) root_path: PathBuf,
}

impl fmt::Debug for DirTree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirTree")
            .field("root", &self.root_path)
            .field("dirs", &self.nodes.len())
            .field("alloc", &self.total_alloc())
            .field("logical", &self.total_logical())
            .field("files", &self.total_files())
            .finish()
    }
}

impl DirTree {
    pub(crate) fn new(root_path: PathBuf, root: DirId, arena: Arena) -> Self {
        let (nodes, names) = arena.into_parts();
        assert!((root as usize) < nodes.len(), "root id out of range");
        Self {
            nodes,
            names,
            children: Vec::new(),
            child_offsets: Vec::new(),
            root,
            root_path,
        }
    }

    /// Finalizes the tree after the scan: rolls sizes up, builds the child
    /// index, and sorts children by allocated size.
    pub(crate) fn finish(&mut self) {
        self.rollup();
        self.build_csr();
        self.sort_children();
    }

    fn rollup(&mut self) {
        for index in (0..self.nodes.len()).rev() {
            let parent = self.nodes[index].parent;
            if parent == NO_PARENT {
                continue;
            }
            assert!(
                (parent as usize) < index,
                "parent index must precede child index"
            );
            let child = self.nodes[index];
            let parent_node = &mut self.nodes[parent as usize];
            parent_node.alloc = parent_node.alloc.saturating_add(child.alloc);
            parent_node.logical = parent_node.logical.saturating_add(child.logical);
            parent_node.private = parent_node.private.saturating_add(child.private);
            parent_node.files = parent_node.files.saturating_add(child.files);
        }
    }

    fn build_csr(&mut self) {
        let count = self.nodes.len();
        let mut child_counts = vec![0_u32; count];
        for node in &self.nodes {
            if node.parent != NO_PARENT {
                child_counts[node.parent as usize] += 1;
            }
        }

        let mut offsets = vec![0_u32; count + 1];
        let mut total = 0_u32;
        for (index, count) in child_counts.iter().enumerate() {
            offsets[index] = total;
            total += count;
        }
        offsets[count] = total;

        let mut children = vec![0_u32; total as usize];
        let mut cursor = offsets.clone();
        for (index, node) in self.nodes.iter().enumerate() {
            if node.parent == NO_PARENT {
                continue;
            }
            let parent = node.parent as usize;
            children[cursor[parent] as usize] = index as u32;
            cursor[parent] += 1;
        }

        self.children = children;
        self.child_offsets = offsets;
    }

    /// Rebuilds the CSR child index and sort order without rolling sizes up
    /// again. Incremental updates maintain subtree totals themselves.
    pub(crate) fn rebuild_index(&mut self) {
        self.build_csr();
        self.sort_children();
    }

    fn sort_children(&mut self) {
        let nodes = &self.nodes;
        let names = &self.names;
        let offsets = &self.child_offsets;
        let children = &mut self.children;

        for parent in 0..self.nodes.len() {
            let start = offsets[parent] as usize;
            let end = offsets[parent + 1] as usize;
            children[start..end].sort_unstable_by(|&left, &right| {
                nodes[right as usize]
                    .alloc
                    .cmp(&nodes[left as usize].alloc)
                    .then_with(|| {
                        name_slice(names, nodes, left).cmp(name_slice(names, nodes, right))
                    })
            });
        }
    }

    /// Root directory id.
    #[must_use]
    pub fn root(&self) -> DirId {
        self.root
    }

    /// Absolute path that was scanned.
    #[must_use]
    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    /// Number of stored directories, including the root.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `false`; a scanned tree always contains at least the root.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Node metadata for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` is not in this tree.
    #[must_use]
    pub fn node(&self, id: DirId) -> &DirNode {
        &self.nodes[id as usize]
    }

    /// Raw file name bytes (without the NUL terminator).
    ///
    /// # Panics
    ///
    /// Panics if `id` is not in this tree.
    #[must_use]
    pub fn name(&self, id: DirId) -> &[u8] {
        let node = &self.nodes[id as usize];
        let start = node.name_off as usize;
        &self.names[start..start + usize::from(node.name_len)]
    }

    /// NUL-terminated name, suitable for `openat(2)`.
    ///
    /// # Panics
    ///
    /// Panics if `id` is not in this tree.
    #[must_use]
    pub fn name_cstr(&self, id: DirId) -> &CStr {
        let node = &self.nodes[id as usize];
        let start = node.name_off as usize;
        let end = start + usize::from(node.name_len) + 1;
        CStr::from_bytes_with_nul(&self.names[start..end]).expect("name slab invariant")
    }

    /// Direct children, sorted by allocated size (descending) and name.
    ///
    /// # Panics
    ///
    /// Panics if `id` is not in this tree.
    #[must_use]
    pub fn children(&self, id: DirId) -> &[DirId] {
        let start = self.child_offsets[id as usize] as usize;
        let end = self.child_offsets[id as usize + 1] as usize;
        &self.children[start..end]
    }

    /// Allocated bytes in the whole scanned tree.
    #[must_use]
    pub fn total_alloc(&self) -> u64 {
        self.nodes[self.root as usize].alloc
    }

    /// Logical bytes in the whole scanned tree.
    #[must_use]
    pub fn total_logical(&self) -> u64 {
        self.nodes[self.root as usize].logical
    }

    /// Bytes freed immediately if the whole tree were deleted, excluding
    /// blocks shared through APFS clones or snapshots.
    #[must_use]
    pub fn total_private(&self) -> u64 {
        self.nodes[self.root as usize].private
    }

    /// Number of non-directory entries in the whole scanned tree.
    #[must_use]
    pub fn total_files(&self) -> u32 {
        self.nodes[self.root as usize].files
    }

    /// Names from the scan root to `id`, excluding the root itself.
    ///
    /// # Panics
    ///
    /// Panics if `id` is not in this tree.
    #[must_use]
    pub fn components(&self, id: DirId) -> Vec<&[u8]> {
        let mut parts = Vec::new();
        let mut current = id;
        while current != self.root {
            parts.push(self.name(current));
            current = self.nodes[current as usize].parent;
            if current == NO_PARENT {
                break;
            }
        }
        parts.reverse();
        parts
    }

    /// Reconstructs an absolute path from the root path and parent links.
    ///
    /// # Panics
    ///
    /// Panics if `id` is not in this tree.
    #[must_use]
    pub fn path(&self, id: DirId) -> PathBuf {
        let mut path = self.root_path.clone();
        for part in self.components(id) {
            path.push(OsStr::from_bytes(part));
        }
        path
    }

    /// Visits every directory in depth-first preorder.
    pub fn for_each_preorder<F: FnMut(DirId)>(&self, mut visit: F) {
        let mut stack = vec![self.root];
        while let Some(id) = stack.pop() {
            visit(id);
            for &child in self.children(id).iter().rev() {
                stack.push(child);
            }
        }
    }
}

fn name_slice<'a>(names: &'a [u8], nodes: &[DirNode], id: DirId) -> &'a [u8] {
    let node = &nodes[id as usize];
    let start = node.name_off as usize;
    &names[start..start + usize::from(node.name_len)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollup_and_csr_are_consistent() {
        let mut arena = Arena::new();
        let root = arena.reserve(NO_PARENT, b"", 10, 20, 11, 1, NodeFlags::empty());
        let a = arena.reserve(root, b"a", 5, 6, 7, 2, NodeFlags::empty());
        let b = arena.reserve(root, b"b", 100, 200, 201, 3, NodeFlags::empty());
        let c = arena.reserve(a, b"c", 7, 8, 9, 4, NodeFlags::empty());

        let mut tree = DirTree::new(PathBuf::from("/root"), root, arena);
        tree.finish();

        assert_eq!(tree.total_alloc(), 10 + 5 + 100 + 7);
        assert_eq!(tree.total_logical(), 20 + 6 + 200 + 8);
        assert_eq!(tree.total_private(), 11 + 7 + 201 + 9);
        assert_eq!(tree.total_files(), 1 + 2 + 3 + 4);
        assert_eq!(tree.children(root), &[b, a]);
        assert_eq!(tree.children(a), &[c]);
        assert!(tree.children(b).is_empty());
        assert_eq!(tree.path(c), PathBuf::from("/root/a/c"));
        assert_eq!(tree.path(root), PathBuf::from("/root"));
        assert_eq!(tree.components(c), vec![b"a".as_slice(), b"c".as_slice()]);
        assert!(tree.components(root).is_empty());
    }

    #[test]
    fn node_is_40_bytes() {
        assert_eq!(std::mem::size_of::<DirNode>(), 40);
    }
}
