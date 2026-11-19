//! Parallel directory traversal.

use std::cell::RefCell;
use std::ffi::{CStr, OsStr};
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::Serialize;

use crate::hardlinks::HardlinkTable;
use crate::sys::{
    self, DIR_MNTSTATUS_MNTPOINT, DIR_MNTSTATUS_TRIGGER, SF_DATALESS, SF_FIRMLINK, VDIR, VREG,
};
use crate::tree::{Arena, DirId, DirTree, NO_PARENT, NodeFlags};

thread_local! {
    static BULK_BUF: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

/// Which size metric to rank files by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FileMetric {
    /// Allocated bytes.
    #[default]
    Alloc,
    /// Logical bytes.
    Logical,
    /// Private bytes (requires [`ScanOptions::clone_aware`]).
    Private,
}

impl FileMetric {
    fn value(self, alloc: u64, logical: u64, private: u64) -> u64 {
        match self {
            Self::Alloc => alloc,
            Self::Logical => logical,
            Self::Private => private,
        }
    }
}

/// One of the largest files found during a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopFile {
    /// Absolute path.
    pub path: PathBuf,
    /// Allocated bytes.
    pub alloc: u64,
    /// Logical bytes.
    pub logical: u64,
    /// Private bytes (zero unless clone accounting was enabled).
    pub private: u64,
}

impl TopFile {
    /// Value used for ranking and display.
    #[must_use]
    pub fn value(&self, metric: FileMetric) -> u64 {
        metric.value(self.alloc, self.logical, self.private)
    }
}

/// Options controlling a scan.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Directory to scan.
    pub root: PathBuf,
    /// Worker threads; `0` selects `min(available_parallelism, 8)`.
    pub threads: usize,
    /// Descend into mount points. Autofs triggers are never entered.
    pub cross_mounts: bool,
    /// Request `ATTR_CMNEXT_PRIVATESIZE` and compute the clone-aware private
    /// metric. This is opt-in because the attribute makes the kernel's bulk
    /// scan noticeably slower on large trees.
    pub clone_aware: bool,
    /// Maximum directory depth. Deeper subtrees are marked and not entered.
    pub max_depth: u32,
    /// Collect the largest `top_files` files; `0` disables collection.
    pub top_files: usize,
    /// Metric used to rank [`ScanOptions::top_files`].
    pub top_metric: FileMetric,
    /// Cooperative cancellation flag, useful for a TUI.
    pub cancel: Arc<AtomicBool>,
}

impl ScanOptions {
    /// Creates default options for `root` (auto threads, no mount crossing).
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            threads: 0,
            cross_mounts: false,
            clone_aware: false,
            max_depth: 2048,
            top_files: 0,
            top_metric: FileMetric::Alloc,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self::new(".")
    }
}

/// Final counters for a completed scan. `alloc` and `logical` are the tree
/// totals after rollup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct StatsSnapshot {
    /// Stored directories, including the root.
    pub dirs: u64,
    /// Non-directory entries, including hard-link aliases.
    pub files: u64,
    /// Directory read/open errors.
    pub errors: u64,
    /// Subset of `errors` caused by `EPERM`/`EACCES`.
    pub perm_denied: u64,
    /// Mount points and autofs triggers that were not entered.
    pub skipped_mounts: u64,
    /// Entries with `link_count > 1` that were inspected.
    pub hardlink_entries: u64,
    /// Hard-link aliases skipped by deduplication.
    pub hardlink_dups: u64,
    /// Dataless iCloud entries seen.
    pub dataless: u64,
    /// Allocated bytes in the scanned tree.
    pub alloc: u64,
    /// Logical bytes in the scanned tree.
    pub logical: u64,
    /// Bytes freed immediately on deletion, excluding blocks shared through
    /// APFS clones or snapshots.
    pub private: u64,
}

/// Live counters shared with a progress consumer.
#[derive(Debug, Default)]
pub struct ScanStats {
    dirs: AtomicU64,
    files: AtomicU64,
    errors: AtomicU64,
    perm_denied: AtomicU64,
    skipped_mounts: AtomicU64,
    hardlink_entries: AtomicU64,
    hardlink_dups: AtomicU64,
    dataless: AtomicU64,
    alloc: AtomicU64,
    logical: AtomicU64,
    private: AtomicU64,
}

impl ScanStats {
    /// Reads a consistent-enough progress snapshot using relaxed atomics.
    #[must_use]
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            dirs: self.dirs.load(Ordering::Relaxed),
            files: self.files.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            perm_denied: self.perm_denied.load(Ordering::Relaxed),
            skipped_mounts: self.skipped_mounts.load(Ordering::Relaxed),
            hardlink_entries: self.hardlink_entries.load(Ordering::Relaxed),
            hardlink_dups: self.hardlink_dups.load(Ordering::Relaxed),
            dataless: self.dataless.load(Ordering::Relaxed),
            alloc: self.alloc.load(Ordering::Relaxed),
            logical: self.logical.load(Ordering::Relaxed),
            private: self.private.load(Ordering::Relaxed),
        }
    }
}

/// Result of a completed scan.
#[derive(Debug)]
pub struct ScanResult {
    /// Directory-only tree with rolled-up sizes.
    pub tree: DirTree,
    /// Final counters, including errors and hard-link statistics.
    pub stats: StatsSnapshot,
    /// Whether the private metric was computed.
    pub clone_aware: bool,
    /// Largest files, sorted by [`ScanOptions::top_metric`]. Empty when
    /// top-file collection was not requested.
    pub top_files: Vec<TopFile>,
    /// Wall-clock duration of the scan.
    pub elapsed: Duration,
}

/// Runs a scan with fresh progress counters.
///
/// # Errors
///
/// Returns an error when the root cannot be opened or the worker pool cannot
/// be created. Per-directory failures are recorded as flags and counters.
pub fn scan(options: &ScanOptions) -> Result<ScanResult> {
    scan_with_stats(options, Arc::new(ScanStats::default()))
}

/// Runs a scan while publishing progress through `stats`.
///
/// # Errors
///
/// See [`scan`].
pub fn scan_with_stats(options: &ScanOptions, stats: Arc<ScanStats>) -> Result<ScanResult> {
    let started = Instant::now();
    let root_path = absolute_path(&options.root)?;
    let threads = resolve_threads(options.threads);

    let mut arena = Arena::new();
    let root = arena.reserve(NO_PARENT, b"", 0, 0, 0, 0, NodeFlags::empty());
    let root_fd = sys::open_dir(&root_path)
        .with_context(|| format!("cannot open directory {}", root_path.display()))?;

    let soft_limit = sys::raise_nofile_limit();
    let ctx = ScanCtx {
        arena: Mutex::new(arena),
        links: HardlinkTable::new(),
        stats: Arc::clone(&stats),
        cross_mounts: options.cross_mounts,
        clone_aware: options.clone_aware,
        max_depth: options.max_depth,
        top: Mutex::new(TopFiles::new(options.top_files, options.top_metric)),
        top_limit: options.top_files,
        top_metric: options.top_metric,
        cancel: Arc::clone(&options.cancel),
        open_fds: AtomicUsize::new(0),
        fd_budget: sys::fd_budget(soft_limit),
    };

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .stack_size(8 * 1024 * 1024)
        .build()
        .context("cannot build rayon worker pool")?;

    pool.install(|| {
        scan_dir(
            &ctx,
            root_fd,
            NO_PARENT,
            b"",
            NodeFlags::empty(),
            Some(root),
            0,
        );
    });

    assert_eq!(
        ctx.open_fds.load(Ordering::Relaxed),
        0,
        "directory descriptor leak"
    );

    let mut tree = DirTree::new(
        root_path,
        root,
        ctx.arena.into_inner().expect("arena lock poisoned"),
    );
    tree.finish();
    let top_files = ctx
        .top
        .into_inner()
        .expect("top-files lock poisoned")
        .into_top_files(&tree);

    let mut snapshot = stats.snapshot();
    snapshot.dirs = u64::try_from(tree.len()).unwrap_or(u64::MAX);
    snapshot.files = u64::from(tree.total_files());
    snapshot.alloc = tree.total_alloc();
    snapshot.logical = tree.total_logical();
    snapshot.private = tree.total_private();

    Ok(ScanResult {
        tree,
        stats: snapshot,
        clone_aware: options.clone_aware,
        top_files,
        elapsed: started.elapsed(),
    })
}

struct ScanCtx {
    arena: Mutex<Arena>,
    links: HardlinkTable,
    stats: Arc<ScanStats>,
    cross_mounts: bool,
    clone_aware: bool,
    max_depth: u32,
    top: Mutex<TopFiles>,
    top_limit: usize,
    top_metric: FileMetric,
    cancel: Arc<AtomicBool>,
    open_fds: AtomicUsize,
    fd_budget: usize,
}

#[derive(Debug, Clone, Copy)]
struct SubDir {
    offset: u32,
    /// Length including the terminating NUL.
    len_with_nul: u32,
    flags: NodeFlags,
    kind: ChildKind,
}

#[derive(Debug, Clone, Copy)]
struct NodeValues {
    alloc: u64,
    logical: u64,
    private: u64,
    files: u32,
    flags: NodeFlags,
}

#[derive(Debug)]
struct FileCandidate {
    name: Vec<u8>,
    alloc: u64,
    logical: u64,
    private: u64,
}

impl FileCandidate {
    fn value(&self, metric: FileMetric) -> u64 {
        metric.value(self.alloc, self.logical, self.private)
    }
}

/// Bounded top-N collector. Entries stay sorted by the selected metric so a
/// new candidate is compared against the current minimum only.
struct TopFiles {
    limit: usize,
    metric: FileMetric,
    entries: Vec<(DirId, FileCandidate)>,
}

impl TopFiles {
    fn new(limit: usize, metric: FileMetric) -> Self {
        Self {
            limit,
            metric,
            entries: Vec::with_capacity(limit),
        }
    }

    fn offer(&mut self, parent: DirId, candidate: FileCandidate) {
        if self.limit == 0 {
            return;
        }
        let value = candidate.value(self.metric);
        if self.entries.len() >= self.limit
            && self
                .entries
                .last()
                .is_some_and(|(_, current)| value <= current.value(self.metric))
        {
            return;
        }
        let position = self
            .entries
            .partition_point(|(_, current)| current.value(self.metric) > value);
        self.entries.insert(position, (parent, candidate));
        if self.entries.len() > self.limit {
            self.entries.pop();
        }
    }

    fn into_top_files(self, tree: &DirTree) -> Vec<TopFile> {
        let metric = self.metric;
        let mut files: Vec<TopFile> = self
            .entries
            .into_iter()
            .map(|(parent, candidate)| TopFile {
                path: tree.path(parent).join(OsStr::from_bytes(&candidate.name)),
                alloc: candidate.alloc,
                logical: candidate.logical,
                private: candidate.private,
            })
            .collect();
        files.sort_unstable_by(|left, right| {
            right
                .value(metric)
                .cmp(&left.value(metric))
                .then_with(|| left.path.cmp(&right.path))
        });
        files
    }
}

fn offer_candidate(
    local: &mut Vec<FileCandidate>,
    limit: usize,
    metric: FileMetric,
    name: &[u8],
    alloc: u64,
    logical: u64,
    private: u64,
) {
    if limit == 0 {
        return;
    }
    let value = metric.value(alloc, logical, private);
    if local.len() >= limit
        && local
            .last()
            .is_some_and(|candidate| value <= candidate.value(metric))
    {
        return;
    }
    let position = local.partition_point(|candidate| candidate.value(metric) > value);
    local.insert(
        position,
        FileCandidate {
            name: name.to_vec(),
            alloc,
            logical,
            private,
        },
    );
    if local.len() > limit {
        local.pop();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChildKind {
    Open,
    MountSkipped,
    TriggerSkipped,
}

fn scan_dir(
    ctx: &ScanCtx,
    fd: OwnedFd,
    parent: DirId,
    name: &[u8],
    base_flags: NodeFlags,
    reserved: Option<DirId>,
    depth: u32,
) {
    let fd_guard = FdGuard::new(ctx);

    if ctx.cancel.load(Ordering::Relaxed) {
        let _ = reserve_or_update(
            ctx,
            reserved,
            parent,
            name,
            NodeValues {
                alloc: 0,
                logical: 0,
                private: 0,
                files: 0,
                flags: base_flags | NodeFlags::CANCELED,
            },
        );
        ctx.stats.dirs.fetch_add(1, Ordering::Relaxed);
        return;
    }

    let mut flags = base_flags;
    let mut self_alloc = 0_u64;
    let mut self_logical = 0_u64;
    let mut self_private = 0_u64;
    let mut self_files = 0_u32;
    let mut top_local: Vec<FileCandidate> = Vec::new();
    let mut sub_names: Vec<u8> = Vec::new();
    let mut subs: Vec<SubDir> = Vec::new();
    let mut read_error: Option<io::Error> = None;

    BULK_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        if buf.len() < sys::BULK_BUFFER_U64 {
            buf.resize(sys::BULK_BUFFER_U64, 0);
        }

        let result = sys::scan_fd(fd.as_raw_fd(), &mut buf, ctx.clone_aware, |entry| {
            let entry_name = entry.name.to_bytes();
            match entry.obj_type {
                VREG => {
                    self_files = self_files.saturating_add(1);
                    ctx.stats.files.fetch_add(1, Ordering::Relaxed);
                    if entry.link_count > 1 {
                        ctx.stats.hardlink_entries.fetch_add(1, Ordering::Relaxed);
                        if !ctx.links.first_seen(entry.dev, entry.file_id) {
                            ctx.stats.hardlink_dups.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                    }
                    if entry.flags & SF_DATALESS != 0 {
                        ctx.stats.dataless.fetch_add(1, Ordering::Relaxed);
                    }
                    self_alloc = self_alloc.saturating_add(entry.alloc);
                    self_logical = self_logical.saturating_add(entry.logical);
                    if ctx.clone_aware {
                        self_private = self_private.saturating_add(entry.private);
                    }
                    if ctx.top_limit > 0 {
                        offer_candidate(
                            &mut top_local,
                            ctx.top_limit,
                            ctx.top_metric,
                            entry_name,
                            entry.alloc,
                            entry.logical,
                            if ctx.clone_aware { entry.private } else { 0 },
                        );
                    }
                }
                VDIR => {
                    if entry_name == b".".as_slice() || entry_name == b"..".as_slice() {
                        return;
                    }
                    if entry.mount_status & DIR_MNTSTATUS_TRIGGER != 0 {
                        add_sub(
                            &mut sub_names,
                            &mut subs,
                            entry.name,
                            NodeFlags::TRIGGER_SKIPPED,
                            ChildKind::TriggerSkipped,
                        );
                    } else if entry.mount_status & DIR_MNTSTATUS_MNTPOINT != 0 && !ctx.cross_mounts
                    {
                        add_sub(
                            &mut sub_names,
                            &mut subs,
                            entry.name,
                            NodeFlags::MOUNT_SKIPPED,
                            ChildKind::MountSkipped,
                        );
                    } else {
                        let mut sub_flags = NodeFlags::empty();
                        if entry.flags & SF_FIRMLINK != 0 {
                            sub_flags |= NodeFlags::FIRMLINK;
                        }
                        add_sub(
                            &mut sub_names,
                            &mut subs,
                            entry.name,
                            sub_flags,
                            ChildKind::Open,
                        );
                    }
                }
                _ => {
                    self_files = self_files.saturating_add(1);
                    ctx.stats.files.fetch_add(1, Ordering::Relaxed);
                    self_alloc = self_alloc.saturating_add(entry.alloc);
                    self_logical = self_logical.saturating_add(entry.logical);
                    if ctx.clone_aware {
                        self_private = self_private.saturating_add(entry.private);
                    }
                    if ctx.top_limit > 0 {
                        offer_candidate(
                            &mut top_local,
                            ctx.top_limit,
                            ctx.top_metric,
                            entry_name,
                            entry.alloc,
                            entry.logical,
                            if ctx.clone_aware { entry.private } else { 0 },
                        );
                    }
                }
            }
        });

        if let Err(error) = result {
            read_error = Some(error);
        }
    });

    if let Some(error) = read_error {
        ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
        if error.kind() == io::ErrorKind::PermissionDenied {
            flags |= NodeFlags::PERM_DENIED;
            ctx.stats.perm_denied.fetch_add(1, Ordering::Relaxed);
        } else {
            flags |= NodeFlags::IO_ERROR;
        }
    }

    if depth >= ctx.max_depth {
        flags |= NodeFlags::DEPTH_LIMIT;
    }

    let me = reserve_or_update(
        ctx,
        reserved,
        parent,
        name,
        NodeValues {
            alloc: self_alloc,
            logical: self_logical,
            private: self_private,
            files: self_files,
            flags,
        },
    );
    ctx.stats.dirs.fetch_add(1, Ordering::Relaxed);
    ctx.stats.alloc.fetch_add(self_alloc, Ordering::Relaxed);
    ctx.stats.logical.fetch_add(self_logical, Ordering::Relaxed);
    ctx.stats.private.fetch_add(self_private, Ordering::Relaxed);

    if !top_local.is_empty() {
        let mut top = ctx.top.lock().expect("top-files lock poisoned");
        for candidate in top_local {
            top.offer(me, candidate);
        }
    }

    if depth >= ctx.max_depth {
        return;
    }

    for sub in &subs {
        if sub.kind == ChildKind::Open {
            continue;
        }
        let child_name = sub_name(&sub_names, sub);
        let child_flags = sub.flags
            | match sub.kind {
                ChildKind::MountSkipped => NodeFlags::MOUNT_SKIPPED,
                ChildKind::TriggerSkipped => NodeFlags::TRIGGER_SKIPPED,
                ChildKind::Open => unreachable!("open children are handled below"),
            };
        let _ = reserve_or_update(
            ctx,
            None,
            me,
            child_name,
            NodeValues {
                alloc: 0,
                logical: 0,
                private: 0,
                files: 0,
                flags: child_flags,
            },
        );
        ctx.stats.dirs.fetch_add(1, Ordering::Relaxed);
        ctx.stats.skipped_mounts.fetch_add(1, Ordering::Relaxed);
    }

    let mut open_children = subs.iter().filter(|sub| sub.kind == ChildKind::Open);
    let first = open_children.next();
    let second = open_children.next();

    match (first, second) {
        (None, _) => {}
        (Some(sub), None) => {
            let raw = sub_name_with_nul(&sub_names, sub);
            let child_name = sub_name(&sub_names, sub);
            let Ok(c_name) = CStr::from_bytes_with_nul(raw) else {
                return;
            };
            match sys::open_dir_at(fd.as_fd(), c_name) {
                Ok(child) => {
                    drop(fd);
                    drop(fd_guard);
                    scan_dir(ctx, child, me, child_name, sub.flags, None, depth + 1);
                }
                Err(error) => {
                    record_open_error(ctx, me, child_name, sub.flags, error);
                }
            }
        }
        (Some(_), Some(_)) => {
            if ctx.open_fds.load(Ordering::Relaxed) >= ctx.fd_budget {
                for sub in subs.iter().filter(|sub| sub.kind == ChildKind::Open) {
                    open_and_scan(ctx, fd.as_fd(), me, sub, &sub_names, depth);
                }
            } else {
                subs.par_iter()
                    .filter(|sub| sub.kind == ChildKind::Open)
                    .for_each(|sub| {
                        open_and_scan(ctx, fd.as_fd(), me, sub, &sub_names, depth);
                    });
            }
        }
    }
}

fn open_and_scan(
    ctx: &ScanCtx,
    parent_fd: std::os::fd::BorrowedFd<'_>,
    parent: DirId,
    sub: &SubDir,
    names: &[u8],
    depth: u32,
) {
    let raw = sub_name_with_nul(names, sub);
    let Ok(c_name) = CStr::from_bytes_with_nul(raw) else {
        return;
    };
    let child_name = sub_name(names, sub);

    match sys::open_dir_at(parent_fd, c_name) {
        Ok(child) => {
            scan_dir(ctx, child, parent, child_name, sub.flags, None, depth + 1);
        }
        Err(error) => record_open_error(ctx, parent, child_name, sub.flags, error),
    }
}

fn record_open_error(
    ctx: &ScanCtx,
    parent: DirId,
    name: &[u8],
    mut flags: NodeFlags,
    error: io::Error,
) {
    ctx.stats.errors.fetch_add(1, Ordering::Relaxed);
    if error.kind() == io::ErrorKind::PermissionDenied {
        flags |= NodeFlags::PERM_DENIED;
        ctx.stats.perm_denied.fetch_add(1, Ordering::Relaxed);
    } else {
        flags |= NodeFlags::IO_ERROR;
    }

    let _ = reserve_or_update(
        ctx,
        None,
        parent,
        name,
        NodeValues {
            alloc: 0,
            logical: 0,
            private: 0,
            files: 0,
            flags,
        },
    );
    ctx.stats.dirs.fetch_add(1, Ordering::Relaxed);
}

fn add_sub(
    names: &mut Vec<u8>,
    subs: &mut Vec<SubDir>,
    name: &CStr,
    flags: NodeFlags,
    kind: ChildKind,
) {
    let offset = u32::try_from(names.len()).expect("subdir name slab exceeds u32");
    names.extend_from_slice(name.to_bytes_with_nul());
    let len_with_nul = u32::try_from(names.len()).expect("subdir name slab exceeds u32") - offset;
    subs.push(SubDir {
        offset,
        len_with_nul,
        flags,
        kind,
    });
}

fn sub_name_with_nul<'a>(names: &'a [u8], sub: &SubDir) -> &'a [u8] {
    let start = sub.offset as usize;
    &names[start..start + sub.len_with_nul as usize]
}

fn sub_name<'a>(names: &'a [u8], sub: &SubDir) -> &'a [u8] {
    let raw = sub_name_with_nul(names, sub);
    &raw[..raw.len() - 1]
}

fn reserve_or_update(
    ctx: &ScanCtx,
    reserved: Option<DirId>,
    parent: DirId,
    name: &[u8],
    values: NodeValues,
) -> DirId {
    let mut arena = ctx.arena.lock().expect("arena lock poisoned");
    match reserved {
        Some(id) => {
            arena.update(
                id,
                values.alloc,
                values.logical,
                values.private,
                values.files,
                values.flags,
            );
            id
        }
        None => arena.reserve(
            parent,
            name,
            values.alloc,
            values.logical,
            values.private,
            values.files,
            values.flags,
        ),
    }
}

struct FdGuard<'a> {
    ctx: &'a ScanCtx,
}

impl<'a> FdGuard<'a> {
    fn new(ctx: &'a ScanCtx) -> Self {
        ctx.open_fds.fetch_add(1, Ordering::Relaxed);
        Self { ctx }
    }
}

impl Drop for FdGuard<'_> {
    fn drop(&mut self) {
        self.ctx.open_fds.fetch_sub(1, Ordering::Relaxed);
    }
}

fn resolve_threads(requested: usize) -> usize {
    if requested > 0 {
        requested
    } else {
        std::thread::available_parallelism()
            .map_or(4, std::num::NonZeroUsize::get)
            .min(8)
    }
}

pub(crate) fn absolute_path(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("cannot determine current directory")?
            .join(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_context_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ScanCtx>();
    }
}
