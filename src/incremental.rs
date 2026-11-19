//! Incremental cache updates driven by FSEvents paths.
//!
//! The cached tree is updated in place: every event selects the deepest cached
//! directory it touches, that directory's immediate entries are re-read, and
//! unchanged child subtrees are kept as-is. Parent totals are recomputed from
//! per-directory totals captured before the update.
//!
//! Hard links make partial accounting ambiguous: a link inside a rescanned
//! subtree may share its inode with an unchanged subtree. The updater is only
//! used when the cached scan found no duplicate links, and it aborts (falls
//! back to a full scan) as soon as a rescanned directory contains a file with
//! `link_count > 1`.

use std::collections::{HashMap, HashSet};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use crate::scan::{ScanOptions, StatsSnapshot};
use crate::sys::{self, DIR_MNTSTATUS_MNTPOINT, DIR_MNTSTATUS_TRIGGER, DirEntryInfo};
use crate::tree::{DirId, DirNode, DirTree, NO_PARENT, NodeFlags};

/// Upper bound for a single incremental replay. Larger changes fall back to a
/// full scan, which is cheaper than applying tens of thousands of patches.
pub(crate) const MAX_EVENTS: usize = 8192;

/// Why an incremental update was abandoned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fallback {
    /// A rescanned directory contained a file with `link_count > 1`, so
    /// cross-subtree inode accounting is ambiguous.
    Hardlinks,
    /// The update could not be applied safely (for example, the root
    /// disappeared).
    Unavailable,
}

/// Result of a successful incremental update.
pub(crate) struct Applied {
    /// Updated counters.
    pub(crate) stats: StatsSnapshot,
    /// Directories whose immediate entries were re-read.
    pub(crate) updated_dirs: usize,
}

/// Applies FSEvents paths to a cached tree.
///
/// Returns [`Fallback`] when the update cannot be performed safely and the
/// caller must run a full scan. The tree may have been partially modified in
/// that case; callers discard it.
pub(crate) fn apply(
    tree: &mut DirTree,
    stats: &StatsSnapshot,
    canonical_root: &Path,
    events: &[PathBuf],
    options: &ScanOptions,
) -> Result<Applied, Fallback> {
    if stats.hardlink_dups != 0 {
        return Err(Fallback::Hardlinks);
    }

    let mut update = Update {
        dead: vec![false; tree.nodes.len()],
        tree,
        options,
        extra: HashMap::new(),
        locals: HashMap::new(),
        affected: HashMap::new(),
        refreshed: HashSet::new(),
        fallback: false,
    };
    let mut queued = HashSet::new();
    let mut queue = Vec::new();

    for event in events {
        let Some(resolved) = resolve_event(update.tree, canonical_root, event) else {
            continue;
        };
        if resolved.dir != update.tree.root()
            && is_skippable(update.tree.node(resolved.dir).flags())
        {
            // Changes below a mount point or depth limit are not part of the
            // cached tree.
            continue;
        }

        if resolved.complete {
            update.enqueue(resolved.dir, resolved.depth, &mut queue, &mut queued);
            if resolved.dir != update.tree.root() {
                // Also re-read the parent: this drops deleted or type-changed
                // children instead of leaving a stale subtree behind.
                let parent = update.tree.node(resolved.dir).parent;
                if parent != NO_PARENT {
                    update.enqueue(
                        parent,
                        resolved.depth.saturating_sub(1),
                        &mut queue,
                        &mut queued,
                    );
                }
            }
        } else {
            update.enqueue(resolved.dir, resolved.depth, &mut queue, &mut queued);
        }
    }

    while let Some(id) = queue.pop() {
        if update.dead.get(id as usize).copied().unwrap_or(true) || update.refreshed.contains(&id) {
            continue;
        }
        let depth = update.affected.get(&id).copied().unwrap_or(0);
        if update.refresh(id, depth) == Refresh::Vanished {
            if id == update.tree.root() {
                return Err(Fallback::Unavailable);
            }
            update.mark_dead(id);
            let parent = update.tree.node(id).parent;
            if parent == NO_PARENT {
                return Err(Fallback::Unavailable);
            }
            update.add_affected(parent, depth.saturating_sub(1));
            update.refreshed.remove(&parent);
            // Push even when the parent was already queued: it has to be
            // re-read now that a child was found missing.
            queue.push(parent);
        }
    }

    if update.fallback {
        return Err(Fallback::Hardlinks);
    }

    if update.refreshed.is_empty() {
        return Ok(Applied {
            stats: *stats,
            updated_dirs: 0,
        });
    }

    update.recompute();
    update.compact();
    let stats = update.snapshot(*stats);
    Ok(Applied {
        stats,
        updated_dirs: update.refreshed.len(),
    })
}

#[derive(Debug, Clone, Copy, Default)]
struct Local {
    alloc: u64,
    logical: u64,
    private: u64,
    files: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refresh {
    Ok,
    Vanished,
}

struct Update<'a> {
    tree: &'a mut DirTree,
    options: &'a ScanOptions,
    /// Replacement child lists for refreshed directories.
    extra: HashMap<DirId, Vec<DirId>>,
    /// Nodes inside removed subtrees.
    dead: Vec<bool>,
    /// Direct, non-directory totals for refreshed directories, and for
    /// ancestors captured before mutation.
    locals: HashMap<DirId, Local>,
    /// Node id to directory depth.
    affected: HashMap<DirId, u32>,
    refreshed: HashSet<DirId>,
    fallback: bool,
}

impl Update<'_> {
    fn enqueue(
        &mut self,
        id: DirId,
        depth: u32,
        queue: &mut Vec<DirId>,
        queued: &mut HashSet<DirId>,
    ) {
        self.add_affected(id, depth);
        if queued.insert(id) {
            queue.push(id);
        }
    }

    fn add_affected(&mut self, id: DirId, depth: u32) {
        if self.affected.contains_key(&id) {
            return;
        }
        self.affected.insert(id, depth);
        self.capture_local(id);
        let parent = self.tree.node(id).parent;
        if parent != NO_PARENT {
            self.add_affected(parent, depth.saturating_sub(1));
        }
    }

    /// Records the node's own (non-directory) totals from its old subtree
    /// totals. Refreshed directories overwrite this with freshly read values.
    fn capture_local(&mut self, id: DirId) {
        if self.locals.contains_key(&id) || self.refreshed.contains(&id) {
            return;
        }
        let node = *self.tree.node(id);
        let mut alloc = 0_u64;
        let mut logical = 0_u64;
        let mut private = 0_u64;
        let mut files = 0_u32;
        for &child in self.tree.children(id) {
            let child = self.tree.node(child);
            alloc = alloc.saturating_add(child.alloc);
            logical = logical.saturating_add(child.logical);
            private = private.saturating_add(child.private);
            files = files.saturating_add(child.files);
        }
        self.locals.insert(
            id,
            Local {
                alloc: node.alloc.saturating_sub(alloc),
                logical: node.logical.saturating_sub(logical),
                private: node.private.saturating_sub(private),
                files: node.files.saturating_sub(files),
            },
        );
    }

    fn children_of(&self, id: DirId) -> &[DirId] {
        if let Some(children) = self.extra.get(&id) {
            children
        } else {
            self.tree.children(id)
        }
    }

    fn refresh(&mut self, id: DirId, depth: u32) -> Refresh {
        let path = self.tree.path(id);
        let entries = match sys::read_dir_nofollow(&path, self.options.clone_aware) {
            Ok(entries) => entries,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Refresh::Vanished;
            }
            Err(error) => {
                self.record_read_error(id, &error);
                return Refresh::Ok;
            }
        };

        let old_children = self.children_of(id).to_vec();
        let mut by_name: HashMap<Vec<u8>, DirId> = old_children
            .iter()
            .copied()
            .filter(|&child| !self.dead.get(child as usize).copied().unwrap_or(true))
            .map(|child| (self.tree.name(child).to_vec(), child))
            .collect();
        let mut new_children = Vec::new();
        let mut local = Local::default();
        let limited = depth >= self.options.max_depth;

        for entry in entries {
            if is_dot(&entry.name) {
                continue;
            }
            if entry.is_dir() {
                if limited {
                    continue;
                }
                let kind = classify(&entry, self.options.cross_mounts);
                match kind {
                    Kind::Open => {
                        if let Some(existing) = by_name.remove(&entry.name) {
                            if self.tree.node(existing).flags().intersects(skipped_flags()) {
                                // A skipped leaf now has to be scanned.
                                self.mark_dead(existing);
                                let Some(child) = self.scan_new_dir(
                                    id,
                                    &entry,
                                    path.join(entry.name_os()),
                                    depth + 1,
                                ) else {
                                    return Refresh::Ok;
                                };
                                new_children.push(child);
                            } else {
                                set_firmlink(self.tree, existing, entry.is_firmlink());
                                new_children.push(existing);
                            }
                        } else {
                            let Some(child) = self.scan_new_dir(
                                id,
                                &entry,
                                path.join(entry.name_os()),
                                depth + 1,
                            ) else {
                                return Refresh::Ok;
                            };
                            new_children.push(child);
                        }
                    }
                    Kind::Mount | Kind::Trigger => {
                        let flag = match kind {
                            Kind::Trigger => NodeFlags::TRIGGER_SKIPPED,
                            Kind::Mount => NodeFlags::MOUNT_SKIPPED,
                            Kind::Open => unreachable!(),
                        };
                        if let Some(existing) = by_name.remove(&entry.name) {
                            if self.tree.node(existing).flags().contains(flag) {
                                set_firmlink(self.tree, existing, entry.is_firmlink());
                                new_children.push(existing);
                            } else {
                                self.mark_dead(existing);
                                new_children.push(self.append_leaf(id, &entry.name, &entry, flag));
                            }
                        } else {
                            new_children.push(self.append_leaf(id, &entry.name, &entry, flag));
                        }
                    }
                }
            } else {
                local.files = local.files.saturating_add(1);
                if entry.link_count > 1 {
                    self.fallback = true;
                    return Refresh::Ok;
                }
                local.alloc = local.alloc.saturating_add(entry.alloc);
                local.logical = local.logical.saturating_add(entry.logical);
                if self.options.clone_aware {
                    local.private = local.private.saturating_add(entry.private);
                }
            }
        }

        for (_, removed) in by_name {
            self.mark_dead(removed);
        }

        let mut flags = self.tree.node(id).flags();
        flags.remove(NodeFlags::PERM_DENIED | NodeFlags::IO_ERROR | NodeFlags::DEPTH_LIMIT);
        if limited {
            flags |= NodeFlags::DEPTH_LIMIT;
        }
        let node = &mut self.tree.nodes[id as usize];
        node.flags = flags.bits();

        self.extra.insert(id, new_children);
        self.locals.insert(id, local);
        self.refreshed.insert(id);
        Refresh::Ok
    }

    fn record_read_error(&mut self, id: DirId, error: &io::Error) {
        let mut flags = self.tree.node(id).flags();
        flags.remove(NodeFlags::PERM_DENIED | NodeFlags::IO_ERROR);
        flags.insert(error_flag(error));

        let children = self.children_of(id).to_vec();
        for child in children {
            self.mark_dead(child);
        }
        self.extra.insert(id, Vec::new());
        self.locals.insert(id, Local::default());
        self.refreshed.insert(id);
        self.tree.nodes[id as usize].flags = flags.bits();
    }

    /// Scans a directory that is not present in the cache, appending its
    /// subtree to the tree.
    fn scan_new_dir(
        &mut self,
        parent: DirId,
        entry: &DirEntryInfo,
        path: PathBuf,
        depth: u32,
    ) -> Option<DirId> {
        let kind = classify(entry, self.options.cross_mounts);
        let mut flags = NodeFlags::empty();
        if entry.is_firmlink() {
            flags |= NodeFlags::FIRMLINK;
        }
        match kind {
            Kind::Mount => {
                flags |= NodeFlags::MOUNT_SKIPPED;
                return Some(self.append_node(parent, &entry.name, flags));
            }
            Kind::Trigger => {
                flags |= NodeFlags::TRIGGER_SKIPPED;
                return Some(self.append_node(parent, &entry.name, flags));
            }
            Kind::Open => {}
        }

        let id = self.append_node(parent, &entry.name, flags);
        let entries = match sys::read_dir_nofollow(&path, self.options.clone_aware) {
            Ok(entries) => entries,
            Err(error) => {
                let mut node_flags = self.tree.node(id).flags();
                node_flags.insert(error_flag(&error));
                self.tree.nodes[id as usize].flags = node_flags.bits();
                return Some(id);
            }
        };

        let limited = depth >= self.options.max_depth;
        if limited {
            flags |= NodeFlags::DEPTH_LIMIT;
        }
        let mut local = Local::default();
        let mut new_children = Vec::new();

        for entry in entries {
            if is_dot(&entry.name) {
                continue;
            }
            if entry.is_dir() {
                if limited {
                    continue;
                }
                let child = self.scan_new_dir(
                    id,
                    &entry,
                    path.join(entry.name_os()),
                    depth.saturating_add(1),
                )?;
                new_children.push(child);
                let child = *self.tree.node(child);
                local.alloc = local.alloc.saturating_add(child.alloc);
                local.logical = local.logical.saturating_add(child.logical);
                local.private = local.private.saturating_add(child.private);
                local.files = local.files.saturating_add(child.files);
            } else {
                local.files = local.files.saturating_add(1);
                if entry.link_count > 1 {
                    self.fallback = true;
                    return None;
                }
                local.alloc = local.alloc.saturating_add(entry.alloc);
                local.logical = local.logical.saturating_add(entry.logical);
                if self.options.clone_aware {
                    local.private = local.private.saturating_add(entry.private);
                }
            }
        }

        self.extra.insert(id, new_children);
        let node = &mut self.tree.nodes[id as usize];
        node.alloc = local.alloc;
        node.logical = local.logical;
        node.private = local.private;
        node.files = local.files;
        node.flags = flags.bits();
        Some(id)
    }

    fn append_leaf(
        &mut self,
        parent: DirId,
        name: &[u8],
        entry: &DirEntryInfo,
        flag: NodeFlags,
    ) -> DirId {
        let mut flags = flag;
        if entry.is_firmlink() {
            flags |= NodeFlags::FIRMLINK;
        }
        self.append_node(parent, name, flags)
    }

    fn append_node(&mut self, parent: DirId, name: &[u8], flags: NodeFlags) -> DirId {
        let name_off = u32::try_from(self.tree.names.len()).expect("name slab exceeds u32");
        let name_len = u16::try_from(name.len()).expect("directory name too long");
        self.tree.names.extend_from_slice(name);
        self.tree.names.push(0);

        let id = u32::try_from(self.tree.nodes.len()).expect("too many directories");
        self.tree.nodes.push(DirNode {
            alloc: 0,
            logical: 0,
            private: 0,
            parent,
            name_off,
            files: 0,
            name_len,
            flags: flags.bits(),
        });
        self.dead.push(false);
        // Appended nodes are not in the loaded CSR; keep an explicit child
        // list so traversal works before the index is rebuilt.
        self.extra.insert(id, Vec::new());
        id
    }

    fn mark_dead(&mut self, id: DirId) {
        let mut stack = vec![id];
        while let Some(id) = stack.pop() {
            let index = id as usize;
            if self.dead.get(index).copied().unwrap_or(true) {
                continue;
            }
            self.dead[index] = true;
            let children = self.children_of(id).to_vec();
            stack.extend(children);
            self.extra.remove(&id);
            self.locals.remove(&id);
            self.refreshed.remove(&id);
        }
    }

    /// Recomputes subtree totals for all affected directories, deepest first.
    fn recompute(&mut self) {
        let mut affected: Vec<(u32, DirId)> = self
            .affected
            .iter()
            .map(|(&id, &depth)| (depth, id))
            .collect();
        affected.sort_unstable_by_key(|&(depth, _)| std::cmp::Reverse(depth));

        for (_, id) in affected {
            if self.dead.get(id as usize).copied().unwrap_or(true) {
                continue;
            }
            let Some(local) = self.locals.get(&id).copied() else {
                continue;
            };
            let children = self.children_of(id).to_vec();
            let mut alloc = local.alloc;
            let mut logical = local.logical;
            let mut private = local.private;
            let mut files = local.files;
            for child in children {
                if self.dead.get(child as usize).copied().unwrap_or(true) {
                    continue;
                }
                let node = self.tree.node(child);
                alloc = alloc.saturating_add(node.alloc);
                logical = logical.saturating_add(node.logical);
                private = private.saturating_add(node.private);
                files = files.saturating_add(node.files);
            }
            let node = &mut self.tree.nodes[id as usize];
            node.alloc = alloc;
            node.logical = logical;
            node.private = private;
            node.files = files;
        }
    }

    /// Rebuilds the tree from the root, dropping removed subtrees and
    /// renumbering nodes in preorder.
    fn compact(&mut self) {
        let old_root = self.tree.root;
        let mut new_nodes = Vec::with_capacity(self.tree.nodes.len());
        let mut new_names = Vec::with_capacity(self.tree.names.len());
        let mut map = vec![NO_PARENT; self.tree.nodes.len()];
        let mut stack = vec![old_root];

        while let Some(old) = stack.pop() {
            let index = old as usize;
            if self.dead.get(index).copied().unwrap_or(true) {
                continue;
            }
            let node = self.tree.nodes[index];
            let start = node.name_off as usize;
            let name = &self.tree.names[start..start + usize::from(node.name_len)];

            let new_id = u32::try_from(new_nodes.len()).expect("too many directories");
            map[index] = new_id;
            let name_off = u32::try_from(new_names.len()).expect("name slab exceeds u32");
            new_names.extend_from_slice(name);
            new_names.push(0);
            let parent = if node.parent == NO_PARENT {
                NO_PARENT
            } else {
                map[node.parent as usize]
            };
            debug_assert!(parent == NO_PARENT || parent < new_id);

            new_nodes.push(DirNode {
                alloc: node.alloc,
                logical: node.logical,
                private: node.private,
                parent,
                name_off,
                files: node.files,
                name_len: node.name_len,
                flags: node.flags,
            });

            let children = if let Some(children) = self.extra.get(&old) {
                children
            } else {
                self.tree.children(old)
            };
            for &child in children.iter().rev() {
                stack.push(child);
            }
        }

        self.tree.nodes = new_nodes;
        self.tree.names = new_names;
        self.tree.root = map[old_root as usize];
        self.tree.children.clear();
        self.tree.child_offsets.clear();
        self.tree.rebuild_index();
    }

    fn snapshot(&self, base: StatsSnapshot) -> StatsSnapshot {
        let mut stats = base;
        stats.dirs = u64::try_from(self.tree.len()).unwrap_or(u64::MAX);
        stats.files = u64::from(self.tree.total_files());
        stats.alloc = self.tree.total_alloc();
        stats.logical = self.tree.total_logical();
        stats.private = self.tree.total_private();

        let mut errors = 0_u64;
        let mut perm_denied = 0_u64;
        let mut skipped_mounts = 0_u64;
        for node in &self.tree.nodes {
            let flags = node.flags();
            if flags.contains(NodeFlags::PERM_DENIED) {
                perm_denied = perm_denied.saturating_add(1);
            }
            if flags.intersects(NodeFlags::PERM_DENIED | NodeFlags::IO_ERROR) {
                errors = errors.saturating_add(1);
            }
            if flags.intersects(NodeFlags::MOUNT_SKIPPED | NodeFlags::TRIGGER_SKIPPED) {
                skipped_mounts = skipped_mounts.saturating_add(1);
            }
        }
        stats.errors = errors;
        stats.perm_denied = perm_denied;
        stats.skipped_mounts = skipped_mounts;
        stats
    }
}

#[derive(Debug, Clone, Copy)]
struct Resolved {
    dir: DirId,
    depth: u32,
    /// The whole event path resolved to a cached directory.
    complete: bool,
}

/// Maps an event path to the deepest cached directory it names.
///
/// File paths stop at their parent directory; directory paths resolve fully.
/// Missing components (a newly created subtree) stop at the nearest cached
/// ancestor.
fn resolve_event(tree: &DirTree, root: &Path, event: &Path) -> Option<Resolved> {
    let relative = event.strip_prefix(root).ok()?;
    let mut current = tree.root();
    let mut depth = 0_u32;
    let mut complete = true;

    for component in relative.components() {
        match component {
            Component::Normal(name) => {
                if let Some(child) = find_child(tree, current, name.as_bytes()) {
                    current = child;
                    depth = depth.saturating_add(1);
                } else {
                    complete = false;
                    break;
                }
            }
            Component::CurDir => {}
            _ => return None,
        }
    }

    Some(Resolved {
        dir: current,
        depth,
        complete,
    })
}

fn find_child(tree: &DirTree, parent: DirId, name: &[u8]) -> Option<DirId> {
    tree.children(parent)
        .iter()
        .copied()
        .find(|&child| tree.name(child) == name)
}

fn is_dot(name: &[u8]) -> bool {
    name == b"." || name == b".."
}

fn is_skippable(flags: NodeFlags) -> bool {
    flags.intersects(
        NodeFlags::MOUNT_SKIPPED
            | NodeFlags::TRIGGER_SKIPPED
            | NodeFlags::DEPTH_LIMIT
            | NodeFlags::CANCELED,
    )
}

fn skipped_flags() -> NodeFlags {
    NodeFlags::MOUNT_SKIPPED | NodeFlags::TRIGGER_SKIPPED
}

fn error_flag(error: &io::Error) -> NodeFlags {
    if error.kind() == io::ErrorKind::PermissionDenied {
        NodeFlags::PERM_DENIED
    } else {
        NodeFlags::IO_ERROR
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Open,
    Mount,
    Trigger,
}

fn classify(entry: &DirEntryInfo, cross_mounts: bool) -> Kind {
    if entry.mount_status & DIR_MNTSTATUS_TRIGGER != 0 {
        Kind::Trigger
    } else if entry.mount_status & DIR_MNTSTATUS_MNTPOINT != 0 && !cross_mounts {
        Kind::Mount
    } else {
        Kind::Open
    }
}

fn set_firmlink(tree: &mut DirTree, id: DirId, enabled: bool) {
    let node = &mut tree.nodes[id as usize];
    let mut flags = NodeFlags::from_bits_retain(node.flags);
    flags.set(NodeFlags::FIRMLINK, enabled);
    node.flags = flags.bits();
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;

    use super::*;
    use crate::scan::{ScanOptions, scan};

    fn build(root: &Path) -> (DirTree, StatsSnapshot) {
        let result = scan(&ScanOptions::new(root)).expect("scan fixture");
        (result.tree, result.stats)
    }

    fn layout(tree: &DirTree) -> HashMap<PathBuf, (u64, u64, u64, u32)> {
        let mut map = HashMap::new();
        tree.for_each_preorder(|id| {
            let node = tree.node(id);
            map.insert(
                tree.path(id),
                (node.alloc, node.logical, node.private, node.files),
            );
        });
        map
    }

    fn assert_consistent(tree: &DirTree) {
        assert_eq!(tree.child_offsets.len(), tree.nodes.len() + 1);
        assert_eq!(tree.child_offsets[0], 0);
        assert_eq!(
            tree.child_offsets[tree.nodes.len()] as usize,
            tree.children.len()
        );
        for id in 0..tree.nodes.len() as DirId {
            for &child in tree.children(id) {
                assert!(child > id, "child must follow its parent");
                assert_eq!(tree.node(child).parent, id);
            }
        }
    }

    fn write(root: &Path, relative: &str, bytes: usize) {
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create fixture parent");
        }
        fs::write(path, vec![b'x'; bytes]).expect("write fixture file");
    }

    #[test]
    fn update_preserves_untouched_subtrees() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(dir.path()).expect("canonicalize");
        write(&root, "a/b/deep.bin", 1_000);
        write(&root, "a/sibling.bin", 2_000);
        write(&root, "other/file.bin", 3_000);

        let (mut tree, stats) = build(&root);
        assert_eq!(stats.hardlink_dups, 0);
        let before = layout(&tree);

        write(&root, "a/b/deep.bin", 50_000);
        let options = ScanOptions::new(&root);
        let applied = apply(
            &mut tree,
            &stats,
            &root,
            &[root.join("a/b/deep.bin")],
            &options,
        )
        .expect("incremental update");

        assert_eq!(applied.updated_dirs, 1);
        assert_consistent(&tree);
        let after = layout(&tree);
        assert_eq!(
            after.get(&root.join("a/sibling.bin")),
            before.get(&root.join("a/sibling.bin"))
        );
        assert_eq!(
            after.get(&root.join("other")),
            before.get(&root.join("other"))
        );

        let (fresh, _) = build(&root);
        assert_eq!(after, layout(&fresh));
        assert_eq!(applied.stats.alloc, fresh.total_alloc());
        assert_eq!(applied.stats.private, fresh.total_private());
        assert_eq!(applied.stats.files, u64::from(fresh.total_files()));
    }

    #[test]
    fn new_and_removed_directories_match_a_full_scan() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(dir.path()).expect("canonicalize");
        write(&root, "a/sub/old.bin", 4_000);
        write(&root, "keep.bin", 1_000);

        let (mut tree, stats) = build(&root);
        fs::remove_dir_all(root.join("a/sub")).expect("remove fixture dir");
        write(&root, "b/new/deep.bin", 5_000);

        let options = ScanOptions::new(&root);
        let applied = apply(
            &mut tree,
            &stats,
            &root,
            &[root.join("a/sub"), root.join("b/new/deep.bin")],
            &options,
        )
        .expect("incremental update");

        assert_consistent(&tree);
        let (fresh, _) = build(&root);
        assert_eq!(layout(&tree), layout(&fresh));
        assert_eq!(applied.stats.dirs, u64::try_from(fresh.len()).unwrap());
        assert_eq!(applied.stats.alloc, fresh.total_alloc());
    }

    #[test]
    fn renamed_directory_replaces_the_old_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(dir.path()).expect("canonicalize");
        write(&root, "a/old/one.bin", 7_000);
        write(&root, "a/old/two.bin", 9_000);

        let (mut tree, stats) = build(&root);
        fs::rename(root.join("a/old"), root.join("a/new")).expect("rename fixture dir");

        let options = ScanOptions::new(&root);
        apply(
            &mut tree,
            &stats,
            &root,
            &[root.join("a/old"), root.join("a/new")],
            &options,
        )
        .expect("incremental update");

        assert_consistent(&tree);
        let (fresh, _) = build(&root);
        assert_eq!(layout(&tree), layout(&fresh));
        assert!(!layout(&tree).contains_key(&root.join("a/old")));
        assert!(layout(&tree).contains_key(&root.join("a/new")));
    }

    #[test]
    fn directory_replaced_by_a_file_is_dropped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(dir.path()).expect("canonicalize");
        write(&root, "switch/inside.bin", 6_000);

        let (mut tree, stats) = build(&root);
        fs::remove_dir_all(root.join("switch")).expect("remove fixture dir");
        fs::write(root.join("switch"), vec![b'z'; 12_000]).expect("write fixture file");

        let options = ScanOptions::new(&root);
        apply(&mut tree, &stats, &root, &[root.join("switch")], &options)
            .expect("incremental update");

        assert_consistent(&tree);
        let (fresh, _) = build(&root);
        assert_eq!(layout(&tree), layout(&fresh));
    }

    #[test]
    fn duplicate_hardlinks_force_a_full_scan() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(dir.path()).expect("canonicalize");
        write(&root, "a/link.bin", 8_000);
        fs::hard_link(root.join("a/link.bin"), root.join("a/link-2.bin"))
            .expect("create hard link");
        write(&root, "b/plain.bin", 1_000);

        let (mut tree, stats) = build(&root);
        assert!(stats.hardlink_dups > 0);

        write(&root, "b/plain.bin", 2_000);
        let options = ScanOptions::new(&root);
        let result = apply(
            &mut tree,
            &stats,
            &root,
            &[root.join("b/plain.bin")],
            &options,
        );
        assert_eq!(result.err(), Some(Fallback::Hardlinks));
    }

    #[test]
    fn a_hardlink_inside_the_rescanned_directory_forces_a_fallback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::tempdir().expect("outside dir");
        let root = fs::canonicalize(dir.path()).expect("canonicalize");
        let outside = fs::canonicalize(outside.path()).expect("canonicalize outside");
        write(&root, "a/link.bin", 8_000);
        fs::hard_link(root.join("a/link.bin"), outside.join("link.bin"))
            .expect("create external hard link");
        write(&root, "b/plain.bin", 1_000);

        let (mut tree, stats) = build(&root);
        assert_eq!(stats.hardlink_dups, 0);
        assert!(stats.hardlink_entries > 0);

        let options = ScanOptions::new(&root);
        write(&root, "b/plain.bin", 2_000);
        apply(
            &mut tree,
            &stats,
            &root,
            &[root.join("b/plain.bin")],
            &options,
        )
        .expect("unrelated update");

        write(&root, "a/link.bin", 9_000);
        let (mut tree, stats) = build(&root);
        let result = apply(
            &mut tree,
            &stats,
            &root,
            &[root.join("a/link.bin")],
            &options,
        );
        assert_eq!(result.err(), Some(Fallback::Hardlinks));
    }

    #[test]
    fn clone_aware_update_tracks_private_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(dir.path()).expect("canonicalize");
        write(&root, "a/file.bin", 1_000);
        write(&root, "b/file.bin", 2_000);

        let mut options = ScanOptions::new(&root);
        options.clone_aware = true;
        let result = scan(&options).expect("scan fixture");
        let mut tree = result.tree;
        let stats = result.stats;
        assert_eq!(tree.total_private(), tree.total_alloc());

        write(&root, "a/file.bin", 40_000);
        let applied = apply(
            &mut tree,
            &stats,
            &root,
            &[root.join("a/file.bin")],
            &options,
        )
        .expect("incremental update");
        assert_eq!(applied.stats.private, applied.stats.alloc);

        let fresh = scan(&options).expect("fresh scan");
        assert_eq!(layout(&tree), layout(&fresh.tree));
        assert_eq!(applied.stats.private, fresh.tree.total_private());
    }

    #[test]
    fn updates_deeper_than_the_depth_limit_are_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(dir.path()).expect("canonicalize");
        write(&root, "a/b/c/file.bin", 5_000);

        let mut options = ScanOptions::new(&root);
        options.max_depth = 1;
        let result = scan(&options).expect("scan fixture");
        let mut tree = result.tree;
        let stats = result.stats;

        write(&root, "a/b/c/file.bin", 20_000);
        let applied = apply(
            &mut tree,
            &stats,
            &root,
            &[root.join("a/b/c/file.bin")],
            &options,
        )
        .expect("incremental update");
        assert_eq!(applied.updated_dirs, 0);
        assert_eq!(applied.stats.alloc, stats.alloc);
    }
}
