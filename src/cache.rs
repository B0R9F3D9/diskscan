//! Persistent scan cache validated with FSEvents.
//!
//! The cache stores the finished directory tree, counters, the volume UUID,
//! the per-device FSEvents UUID, and the event ID captured *before* the scan.
//! On the next run the event ID is replayed: a clean replay serves the cached
//! tree instantly, and relevant paths are applied incrementally. Events that
//! cannot be applied safely trigger a full rescan.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;

use crate::fsevents::{self, Replay, ReplayMode};
use crate::incremental::{self, Fallback};
use crate::scan::{self, ScanOptions, ScanResult, ScanStats, StatsSnapshot, absolute_path};
use crate::tree::{DirId, DirNode, DirTree, NO_PARENT};

const MAGIC: [u8; 8] = *b"DSCANC01";
const FORMAT_VERSION: u32 = 3;
const CHECKSUM_BYTES: usize = 8;
const REPLAY_TIMEOUT: Duration = Duration::from_millis(500);

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Cache configuration.
#[derive(Debug, Clone, Default)]
pub struct CacheOptions {
    /// Read and write the persistent cache.
    pub enabled: bool,
    /// Ignore an existing cache and perform a full scan.
    pub refresh: bool,
    /// Override the cache directory (defaults to `~/Library/Caches/diskscan`).
    pub dir: Option<PathBuf>,
}

/// Why a full scan was performed instead of serving the cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheRefreshReason {
    /// No cache file exists for this root and option set.
    NoCache,
    /// The caller passed `refresh`.
    RefreshRequested,
    /// The stored root path did not match the requested root.
    RootChanged,
    /// Traversal options such as `cross_mounts` or `max_depth` changed.
    OptionsChanged,
    /// Cross-mount scans can span devices that a single FSEvents stream misses.
    CrossMountsUnsupported,
    /// The volume UUID changed (volume erased, replaced, or remounted).
    VolumeChanged,
    /// The volume UUID could not be read.
    VolumeUnavailable,
    /// The per-device FSEvents UUID changed; history is no longer valid.
    EventStreamChanged,
    /// The cached tree contains duplicate hard links, so a partial rescan
    /// cannot account for inodes that cross subtree boundaries.
    HardlinksRequireFullScan,
    /// More events were recorded than a single incremental update can apply.
    TooManyEvents,
    /// The event paths could not be applied to the cached tree safely.
    IncrementalUnavailable,
    /// Top-file collection needs a fresh walk because the cache stores only
    /// directories.
    TopFilesRequireFullScan,
    /// FSEvents could not be initialized or replayed.
    FseventsUnavailable,
    /// FSEvents reported dropped or coalesced events that require a rescan.
    FseventsMustRescan,
    /// FSEvents replay did not finish before the timeout.
    FseventsTimedOut,
    /// The cache file was written by a different scanner or format version.
    CacheVersionChanged,
    /// The cache file failed its integrity checks.
    CorruptCache,
    /// The cache directory could not be read.
    CacheUnavailable,
    /// FSEvents returned an unusable event ID.
    NoEventId,
}

impl CacheRefreshReason {
    /// Human-readable explanation for diagnostics.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::NoCache => "no cached scan",
            Self::RefreshRequested => "full scan requested",
            Self::RootChanged => "scan root changed",
            Self::OptionsChanged => "scan options changed",
            Self::CrossMountsUnsupported => "cache disabled for --cross-mounts",
            Self::VolumeChanged => "volume UUID changed",
            Self::VolumeUnavailable => "volume UUID unavailable",
            Self::EventStreamChanged => "FSEvents history changed",
            Self::HardlinksRequireFullScan => "hardlinks require a full scan",
            Self::TooManyEvents => "too many filesystem events",
            Self::IncrementalUnavailable => "incremental update unavailable",
            Self::TopFilesRequireFullScan => "top files require a full scan",
            Self::FseventsUnavailable => "FSEvents unavailable",
            Self::FseventsMustRescan => "FSEvents requested a full rescan",
            Self::FseventsTimedOut => "FSEvents replay timed out",
            Self::CacheVersionChanged => "cache version changed",
            Self::CorruptCache => "cache file is invalid",
            Self::CacheUnavailable => "cache directory is unavailable",
            Self::NoEventId => "FSEvents event id unavailable",
        }
    }
}

/// Outcome of a cached scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheState {
    /// Caching was not requested.
    Disabled,
    /// The tree was served from the cache and FSEvents reported no changes.
    Hit,
    /// Only directories touched by FSEvents were re-read.
    Updated {
        /// Directories whose immediate entries were re-read.
        dirs: usize,
        /// Events consumed by the update.
        events: usize,
    },
    /// A full scan was performed (and the cache was refreshed when possible).
    Refreshed(CacheRefreshReason),
}

impl CacheState {
    /// Short label suitable for a status line.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Hit => "hit",
            Self::Updated { .. } => "incremental update",
            Self::Refreshed(reason) => reason.label(),
        }
    }
}

/// A scan result plus cache diagnostics.
#[derive(Debug)]
pub struct CachedScan {
    /// The tree, counters, and elapsed time for this invocation.
    pub result: ScanResult,
    /// Whether the cache was used or refreshed.
    pub state: CacheState,
    /// Non-fatal cache or FSEvents problem, if any.
    pub warning: Option<String>,
}

#[derive(Debug, Clone)]
struct CacheMeta {
    root: PathBuf,
    volume_uuid: [u8; 16],
    event_uuid: [u8; 16],
    event_id: u64,
    cross_mounts: bool,
    clone_aware: bool,
    max_depth: u32,
    stats: StatsSnapshot,
}

#[derive(Debug)]
struct CachedTree {
    meta: CacheMeta,
    tree: DirTree,
}

enum Probe {
    Hit(ScanResult),
    Updated {
        result: ScanResult,
        dirs: usize,
        events: usize,
        warning: Option<String>,
    },
    Refresh {
        reason: CacheRefreshReason,
        warning: Option<String>,
    },
}

/// Runs a cached scan.
///
/// A cache hit returns the stored tree with an elapsed time covering only the
/// cache load and FSEvents replay. Relevant event paths are applied to the
/// cached tree; updates that cannot be applied safely fall back to [`scan`]
/// and rewrite the cache.
///
/// # Errors
///
/// Returns an error only when the full scan itself fails. Cache and FSEvents
/// failures are reported through [`CachedScan::warning`] and trigger a full
/// scan.
pub fn scan_cached(options: &ScanOptions, cache: &CacheOptions) -> Result<CachedScan> {
    scan_cached_inner(options, cache, None)
}

/// Like [`scan_cached`], but publishes progress through `stats` while a full
/// scan is running.
///
/// # Errors
///
/// See [`scan_cached`].
pub fn scan_cached_with_stats(
    options: &ScanOptions,
    cache: &CacheOptions,
    stats: Arc<ScanStats>,
) -> Result<CachedScan> {
    scan_cached_inner(options, cache, Some(stats))
}

fn scan_cached_inner(
    options: &ScanOptions,
    cache: &CacheOptions,
    stats: Option<Arc<ScanStats>>,
) -> Result<CachedScan> {
    if !cache.enabled {
        let result = match stats {
            Some(stats) => scan::scan_with_stats(options, stats)?,
            None => scan::scan(options)?,
        };
        return Ok(CachedScan {
            result,
            state: CacheState::Disabled,
            warning: None,
        });
    }

    // A stream watching one path cannot see changes on other FSEvents devices.
    // Entered mounts are included only with `cross_mounts`, so do not serve
    // them from a single-device cache.
    if options.cross_mounts {
        let result = match stats {
            Some(stats) => scan::scan_with_stats(options, stats)?,
            None => scan::scan(options)?,
        };
        return Ok(CachedScan {
            result,
            state: CacheState::Refreshed(CacheRefreshReason::CrossMountsUnsupported),
            warning: Some(
                "cache disabled: --cross-mounts can span multiple FSEvents devices".to_owned(),
            ),
        });
    }

    let started = Instant::now();
    let display_root = absolute_path(&options.root)?;
    let canonical_root = fs::canonicalize(&display_root).unwrap_or_else(|_| display_root.clone());
    let cache_dir = canonicalize_dir(&resolve_cache_dir(cache));
    let cache_path = cache_file_path(&cache_dir, &canonical_root, options);

    let probe = if cache.refresh {
        Probe::Refresh {
            reason: CacheRefreshReason::RefreshRequested,
            warning: None,
        }
    } else if options.top_files > 0 {
        // The cache stores directories only, so ranking files requires a walk.
        Probe::Refresh {
            reason: CacheRefreshReason::TopFilesRequireFullScan,
            warning: None,
        }
    } else {
        try_cache(
            &cache_path,
            &canonical_root,
            &display_root,
            &cache_dir,
            options,
            started,
        )
    };

    let (reason, mut warning) = match probe {
        Probe::Hit(result) => {
            return Ok(CachedScan {
                result,
                state: CacheState::Hit,
                warning: None,
            });
        }
        Probe::Updated {
            result,
            dirs,
            events,
            warning,
        } => {
            return Ok(CachedScan {
                result,
                state: CacheState::Updated { dirs, events },
                warning,
            });
        }
        Probe::Refresh { reason, warning } => (reason, warning),
    };

    // Capture the event ID before the scan. Changes during the scan are then
    // replayed next time and force a conservative rescan.
    let event_id = fsevents::current_event_id();
    let volume_uuid = crate::sys::volume_uuid(&canonical_root).ok();
    let event_uuid = fs::metadata(&canonical_root)
        .ok()
        .and_then(|metadata| fsevents::device_uuid(metadata.dev()));

    let result = match stats {
        Some(stats) => scan::scan_with_stats(options, stats)?,
        None => scan::scan(options)?,
    };

    if !options.cancel.load(Ordering::Relaxed) {
        let root_stable = fs::canonicalize(&display_root).is_ok_and(|root| root == canonical_root);
        let volume_after = crate::sys::volume_uuid(&canonical_root).ok();
        let event_after = fs::metadata(&canonical_root)
            .ok()
            .and_then(|metadata| fsevents::device_uuid(metadata.dev()));
        if !root_stable || volume_after != volume_uuid || event_after != event_uuid {
            push_warning(
                &mut warning,
                "cache not written: the scan root or volume changed during the scan".to_owned(),
            );
        } else {
            match (volume_uuid, event_uuid) {
                (Some(volume_uuid), Some(event_uuid)) if event_id != 0 => {
                    let meta = CacheMeta {
                        root: canonical_root,
                        volume_uuid,
                        event_uuid,
                        event_id,
                        cross_mounts: options.cross_mounts,
                        clone_aware: options.clone_aware,
                        max_depth: options.max_depth,
                        stats: result.stats,
                    };
                    if let Err(error) = save_cache(&cache_path, &meta, &result.tree) {
                        push_warning(&mut warning, format!("cannot write cache: {error}"));
                    }
                }
                _ => push_warning(
                    &mut warning,
                    "cache not written: volume or FSEvents history is unavailable".to_owned(),
                ),
            }
        }
    }

    Ok(CachedScan {
        result,
        state: CacheState::Refreshed(reason),
        warning,
    })
}

fn try_cache(
    cache_path: &Path,
    canonical_root: &Path,
    display_root: &Path,
    cache_dir: &Path,
    options: &ScanOptions,
    started: Instant,
) -> Probe {
    let cached = match load_cache(cache_path) {
        Ok(LoadOutcome::Hit(cached)) => *cached,
        Ok(LoadOutcome::Missing) => {
            return refresh(CacheRefreshReason::NoCache, None);
        }
        Ok(LoadOutcome::Stale) => {
            return refresh(CacheRefreshReason::CacheVersionChanged, None);
        }
        Ok(LoadOutcome::Corrupt) => {
            return refresh(CacheRefreshReason::CorruptCache, None);
        }
        Err(error) => {
            return refresh(
                CacheRefreshReason::CacheUnavailable,
                Some(format!("cannot read cache: {error}")),
            );
        }
    };

    if cached.meta.root != canonical_root {
        return refresh(CacheRefreshReason::RootChanged, None);
    }
    if cached.meta.cross_mounts != options.cross_mounts
        || cached.meta.clone_aware != options.clone_aware
        || cached.meta.max_depth != options.max_depth
    {
        return refresh(CacheRefreshReason::OptionsChanged, None);
    }

    let volume_uuid = match crate::sys::volume_uuid(canonical_root) {
        Ok(uuid) => uuid,
        Err(error) => {
            return refresh(
                CacheRefreshReason::VolumeUnavailable,
                Some(format!("cannot read volume UUID: {error}")),
            );
        }
    };
    if volume_uuid != cached.meta.volume_uuid {
        return refresh(CacheRefreshReason::VolumeChanged, None);
    }

    let Some(event_uuid) = fs::metadata(canonical_root)
        .ok()
        .and_then(|metadata| fsevents::device_uuid(metadata.dev()))
    else {
        return refresh(CacheRefreshReason::FseventsUnavailable, None);
    };
    if event_uuid != cached.meta.event_uuid {
        return refresh(CacheRefreshReason::EventStreamChanged, None);
    }

    let next_event_id = fsevents::current_event_id();
    if next_event_id == 0 || cached.meta.event_id == 0 {
        return refresh(CacheRefreshReason::NoEventId, None);
    }
    if next_event_id < cached.meta.event_id {
        return refresh(CacheRefreshReason::EventStreamChanged, None);
    }

    // Always replay, even when `current_id == cached.event_id`: the system
    // event ID can lag behind an event that was already recorded, and a
    // short-circuit here would miss that change.
    let ignore = [cache_dir.to_path_buf()];
    let incremental_possible = cached.meta.stats.hardlink_dups == 0;
    let mode = if incremental_possible {
        ReplayMode::Collect {
            max_events: incremental::MAX_EVENTS,
        }
    } else {
        // Any event forces a full scan, so do not wait for the whole history.
        ReplayMode::First
    };

    match fsevents::replay(
        canonical_root,
        cached.meta.event_id,
        &ignore,
        REPLAY_TIMEOUT,
        mode,
    ) {
        Ok(Replay::Clean) => {
            let CachedTree { meta, mut tree } = cached;
            tree.root_path = display_root.to_path_buf();
            Probe::Hit(ScanResult {
                tree,
                stats: meta.stats,
                clone_aware: meta.clone_aware,
                top_files: Vec::new(),
                elapsed: started.elapsed(),
            })
        }
        Ok(Replay::Events(events)) => {
            if !incremental_possible {
                return refresh(CacheRefreshReason::HardlinksRequireFullScan, None);
            }
            incremental_update(
                cached,
                canonical_root,
                display_root,
                cache_path,
                options,
                started,
                next_event_id,
                &events,
            )
        }
        Ok(Replay::TooManyEvents) => refresh(CacheRefreshReason::TooManyEvents, None),
        Ok(Replay::MustRescan) => refresh(CacheRefreshReason::FseventsMustRescan, None),
        Ok(Replay::TimedOut) => refresh(CacheRefreshReason::FseventsTimedOut, None),
        Err(error) => refresh(
            CacheRefreshReason::FseventsUnavailable,
            Some(format!("FSEvents replay failed: {error}")),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn incremental_update(
    cached: CachedTree,
    canonical_root: &Path,
    display_root: &Path,
    cache_path: &Path,
    options: &ScanOptions,
    started: Instant,
    next_event_id: u64,
    events: &[PathBuf],
) -> Probe {
    let CachedTree { meta, mut tree } = cached;
    let applied = match incremental::apply(&mut tree, &meta.stats, canonical_root, events, options)
    {
        Ok(applied) => applied,
        Err(Fallback::Hardlinks) => {
            return refresh(CacheRefreshReason::HardlinksRequireFullScan, None);
        }
        Err(Fallback::Unavailable) => {
            return refresh(CacheRefreshReason::IncrementalUnavailable, None);
        }
    };

    // Do not persist a tree that spans a root or volume change.
    if !fs::canonicalize(display_root).is_ok_and(|root| root == canonical_root) {
        return refresh(CacheRefreshReason::RootChanged, None);
    }
    let volume_after = crate::sys::volume_uuid(canonical_root).ok();
    if volume_after != Some(meta.volume_uuid) {
        return refresh(CacheRefreshReason::VolumeChanged, None);
    }
    let event_after = fs::metadata(canonical_root)
        .ok()
        .and_then(|metadata| fsevents::device_uuid(metadata.dev()));
    if event_after != Some(meta.event_uuid) {
        return refresh(CacheRefreshReason::EventStreamChanged, None);
    }

    let mut warning = None;
    if !options.cancel.load(Ordering::Relaxed) {
        let new_meta = CacheMeta {
            root: canonical_root.to_path_buf(),
            volume_uuid: meta.volume_uuid,
            event_uuid: meta.event_uuid,
            event_id: next_event_id,
            cross_mounts: meta.cross_mounts,
            clone_aware: meta.clone_aware,
            max_depth: meta.max_depth,
            stats: applied.stats,
        };
        if let Err(error) = save_cache(cache_path, &new_meta, &tree) {
            warning = Some(format!("cannot write cache: {error}"));
        }
    }

    tree.root_path = display_root.to_path_buf();
    Probe::Updated {
        result: ScanResult {
            tree,
            stats: applied.stats,
            clone_aware: meta.clone_aware,
            top_files: Vec::new(),
            elapsed: started.elapsed(),
        },
        dirs: applied.updated_dirs,
        events: events.len(),
        warning,
    }
}

fn refresh(reason: CacheRefreshReason, warning: Option<String>) -> Probe {
    Probe::Refresh { reason, warning }
}

fn push_warning(slot: &mut Option<String>, message: String) {
    match slot {
        Some(existing) => {
            existing.push_str("; ");
            existing.push_str(&message);
        }
        None => *slot = Some(message),
    }
}

fn resolve_cache_dir(cache: &CacheOptions) -> PathBuf {
    let dir = cache.dir.clone().unwrap_or_else(default_cache_dir);
    if dir.is_absolute() {
        dir
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(&dir))
            .unwrap_or(dir)
    }
}

fn canonicalize_dir(dir: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(dir) {
        return canonical;
    }

    // The cache directory may not exist yet. Canonicalize the nearest existing
    // ancestor and append the missing components so FSEvents path filtering
    // still matches paths reported through symlinked prefixes such as /var.
    let mut missing = Vec::new();
    let mut current = dir;
    while let Some(parent) = current.parent() {
        if let Some(name) = current.file_name() {
            missing.push(name.to_os_string());
        }
        if let Ok(canonical) = fs::canonicalize(parent) {
            let mut result = canonical;
            for component in missing.iter().rev() {
                result.push(component);
            }
            return result;
        }
        current = parent;
    }
    dir.to_path_buf()
}

fn default_cache_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        PathBuf::from(home).join("Library/Caches/diskscan")
    } else {
        std::env::temp_dir().join("diskscan-cache")
    }
}

fn cache_file_path(dir: &Path, root: &Path, options: &ScanOptions) -> PathBuf {
    let mut hash = FNV_OFFSET;
    hash = fnv_update(hash, root.as_os_str().as_bytes());
    hash = fnv_update(hash, b"\0");
    hash = fnv_update(hash, &[u8::from(options.cross_mounts)]);
    hash = fnv_update(hash, &[u8::from(options.clone_aware)]);
    hash = fnv_update(hash, &options.max_depth.to_le_bytes());
    dir.join(format!("{hash:016x}.cache"))
}

fn fnv_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn fnv1a(bytes: &[u8]) -> u64 {
    fnv_update(FNV_OFFSET, bytes)
}

enum LoadOutcome {
    Hit(Box<CachedTree>),
    Missing,
    Stale,
    Corrupt,
}

fn load_cache(path: &Path) -> io::Result<LoadOutcome> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(LoadOutcome::Missing),
        Err(error) => return Err(error),
    };
    if bytes.len() < CHECKSUM_BYTES + 8 {
        return Ok(LoadOutcome::Corrupt);
    }

    let (payload, checksum_bytes) = bytes.split_at(bytes.len() - CHECKSUM_BYTES);
    let expected = u64::from_le_bytes(
        checksum_bytes
            .try_into()
            .map_err(|_| invalid_data("cache checksum"))?,
    );
    if fnv1a(payload) != expected {
        return Ok(LoadOutcome::Corrupt);
    }

    let mut reader = Reader::new(payload);
    if reader.take(8)? != MAGIC {
        return Ok(LoadOutcome::Stale);
    }
    if reader.u32()? != FORMAT_VERSION {
        return Ok(LoadOutcome::Stale);
    }

    let package_len = usize::from(reader.u16()?);
    let package = reader.take(package_len)?;
    if package != env!("CARGO_PKG_VERSION").as_bytes() {
        return Ok(LoadOutcome::Stale);
    }

    let root_len = usize::try_from(reader.u32()?).map_err(|_| invalid_data("root length"))?;
    let root_bytes = reader.take(root_len)?;
    let root_path = PathBuf::from(OsString::from_vec(root_bytes.to_vec()));

    let volume_uuid = read_uuid(&mut reader)?;
    let event_uuid = read_uuid(&mut reader)?;
    let event_id = reader.u64()?;
    let cross_mounts = reader.u8()? != 0;
    let clone_aware = reader.u8()? != 0;
    let max_depth = reader.u32()?;
    let stats = read_stats(&mut reader)?;

    let node_count = usize::try_from(reader.u64()?).map_err(|_| invalid_data("node count"))?;
    let names_len = usize::try_from(reader.u64()?).map_err(|_| invalid_data("name bytes"))?;
    let children_len = usize::try_from(reader.u64()?).map_err(|_| invalid_data("child count"))?;
    let offsets_len = usize::try_from(reader.u64()?).map_err(|_| invalid_data("offset count"))?;
    let root = reader.u32()?;

    let payload_len = payload.len();
    if node_count == 0
        || node_count > payload_len / 32
        || node_count > u32::MAX as usize
        || names_len > payload_len
        || children_len > payload_len / 4
        || offsets_len > payload_len / 4
        || offsets_len != node_count.saturating_add(1)
    {
        return Ok(LoadOutcome::Corrupt);
    }

    let mut nodes = Vec::with_capacity(node_count);
    for _ in 0..node_count {
        nodes.push(DirNode {
            alloc: reader.u64()?,
            logical: reader.u64()?,
            private: reader.u64()?,
            parent: reader.u32()?,
            name_off: reader.u32()?,
            files: reader.u32()?,
            name_len: reader.u16()?,
            flags: reader.u16()?,
        });
    }

    let names = reader.take(names_len)?.to_vec();

    let mut children = Vec::with_capacity(children_len);
    for _ in 0..children_len {
        children.push(reader.u32()?);
    }

    let mut child_offsets = Vec::with_capacity(offsets_len);
    for _ in 0..offsets_len {
        child_offsets.push(reader.u32()?);
    }

    if reader.remaining() != 0 {
        return Ok(LoadOutcome::Corrupt);
    }

    if !validate_tree(root, &nodes, &names, &children, &child_offsets) {
        return Ok(LoadOutcome::Corrupt);
    }
    if stats.dirs != node_count as u64
        || stats.files != u64::from(nodes[root as usize].files)
        || stats.alloc != nodes[root as usize].alloc
        || stats.logical != nodes[root as usize].logical
        || stats.private != nodes[root as usize].private
    {
        return Ok(LoadOutcome::Corrupt);
    }

    Ok(LoadOutcome::Hit(Box::new(CachedTree {
        meta: CacheMeta {
            root: root_path.clone(),
            volume_uuid,
            event_uuid,
            event_id,
            cross_mounts,
            clone_aware,
            max_depth,
            stats,
        },
        tree: DirTree {
            nodes,
            names,
            children,
            child_offsets,
            root,
            root_path,
        },
    })))
}

fn read_uuid(reader: &mut Reader<'_>) -> io::Result<[u8; 16]> {
    let bytes = reader.take(16)?;
    let mut uuid = [0_u8; 16];
    uuid.copy_from_slice(bytes);
    Ok(uuid)
}

fn read_stats(reader: &mut Reader<'_>) -> io::Result<StatsSnapshot> {
    Ok(StatsSnapshot {
        dirs: reader.u64()?,
        files: reader.u64()?,
        errors: reader.u64()?,
        perm_denied: reader.u64()?,
        skipped_mounts: reader.u64()?,
        hardlink_entries: reader.u64()?,
        hardlink_dups: reader.u64()?,
        dataless: reader.u64()?,
        alloc: reader.u64()?,
        logical: reader.u64()?,
        private: reader.u64()?,
    })
}

fn save_cache(path: &Path, meta: &CacheMeta, tree: &DirTree) -> io::Result<()> {
    if tree.child_offsets.len() != tree.nodes.len().saturating_add(1) {
        return Err(invalid_data("tree has no complete child index"));
    }
    if tree.root as usize >= tree.nodes.len() {
        return Err(invalid_data("tree root is out of range"));
    }
    if meta.stats.dirs != tree.nodes.len() as u64
        || meta.stats.files != u64::from(tree.total_files())
        || meta.stats.alloc != tree.total_alloc()
        || meta.stats.logical != tree.total_logical()
        || meta.stats.private != tree.total_private()
    {
        return Err(invalid_data("cache stats do not match the tree"));
    }

    let package = env!("CARGO_PKG_VERSION").as_bytes();
    let package_len =
        u16::try_from(package.len()).map_err(|_| invalid_data("package version too long"))?;

    let mut writer = Writer::default();
    writer.buf.extend_from_slice(&MAGIC);
    writer.u32(FORMAT_VERSION);
    writer.u16(package_len);
    writer.buf.extend_from_slice(package);
    writer.bytes(meta.root.as_os_str().as_bytes())?;
    writer.buf.extend_from_slice(&meta.volume_uuid);
    writer.buf.extend_from_slice(&meta.event_uuid);
    writer.u64(meta.event_id);
    writer.u8(u8::from(meta.cross_mounts));
    writer.u8(u8::from(meta.clone_aware));
    writer.u32(meta.max_depth);
    write_stats(&mut writer, &meta.stats);

    writer.u64(u64::try_from(tree.nodes.len()).unwrap_or(u64::MAX));
    writer.u64(u64::try_from(tree.names.len()).unwrap_or(u64::MAX));
    writer.u64(u64::try_from(tree.children.len()).unwrap_or(u64::MAX));
    writer.u64(u64::try_from(tree.child_offsets.len()).unwrap_or(u64::MAX));
    writer.u32(tree.root);

    for node in &tree.nodes {
        writer.u64(node.alloc);
        writer.u64(node.logical);
        writer.u64(node.private);
        writer.u32(node.parent);
        writer.u32(node.name_off);
        writer.u32(node.files);
        writer.u16(node.name_len);
        writer.u16(node.flags);
    }
    writer.buf.extend_from_slice(&tree.names);
    for child in &tree.children {
        writer.u32(*child);
    }
    for offset in &tree.child_offsets {
        writer.u32(*offset);
    }

    let checksum = fnv1a(&writer.buf);
    writer.u64(checksum);

    let parent = path
        .parent()
        .ok_or_else(|| invalid_data("cache path has no parent"))?;
    create_cache_dir(parent)?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let temp = path.with_extension(format!("tmp.{}.{nonce}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp)?;
    file.write_all(&writer.buf)?;
    file.sync_all()?;
    drop(file);
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(error);
    }
    Ok(())
}

fn write_stats(writer: &mut Writer, stats: &StatsSnapshot) {
    writer.u64(stats.dirs);
    writer.u64(stats.files);
    writer.u64(stats.errors);
    writer.u64(stats.perm_denied);
    writer.u64(stats.skipped_mounts);
    writer.u64(stats.hardlink_entries);
    writer.u64(stats.hardlink_dups);
    writer.u64(stats.dataless);
    writer.u64(stats.alloc);
    writer.u64(stats.logical);
    writer.u64(stats.private);
}

fn create_cache_dir(dir: &Path) -> io::Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)?;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn validate_tree(
    root: DirId,
    nodes: &[DirNode],
    names: &[u8],
    children: &[DirId],
    child_offsets: &[u32],
) -> bool {
    if nodes.is_empty() || root as usize >= nodes.len() {
        return false;
    }
    if child_offsets.len() != nodes.len().saturating_add(1) {
        return false;
    }
    if child_offsets.first().copied() != Some(0) {
        return false;
    }
    let mut previous = 0_u32;
    for &offset in child_offsets {
        if offset < previous || offset as usize > children.len() {
            return false;
        }
        previous = offset;
    }
    if child_offsets[nodes.len()] as usize != children.len() {
        return false;
    }
    if children.len() != nodes.len().saturating_sub(1) {
        return false;
    }

    let mut seen = vec![false; nodes.len()];
    for parent in 0..nodes.len() {
        let start = child_offsets[parent] as usize;
        let end = child_offsets[parent + 1] as usize;
        for &child in &children[start..end] {
            let index = child as usize;
            if index >= nodes.len() || nodes[index].parent != parent as u32 || seen[index] {
                return false;
            }
            seen[index] = true;
        }
    }
    if seen.iter().filter(|&&value| value).count() != nodes.len().saturating_sub(1) {
        return false;
    }

    for (index, node) in nodes.iter().enumerate() {
        if index == root as usize {
            if node.parent != NO_PARENT {
                return false;
            }
        } else if node.parent == NO_PARENT || node.parent as usize >= index {
            return false;
        }

        let name_end = (node.name_off as usize).saturating_add(node.name_len as usize);
        if name_end >= names.len() || names[name_end] != 0 {
            return false;
        }
    }
    true
}

#[derive(Default)]
struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    fn u16(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    fn u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    fn bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        let len =
            u32::try_from(bytes.len()).map_err(|_| invalid_data("cache field is too long"))?;
        self.u32(len);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, len: usize) -> io::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or_else(|| invalid_data("truncated cache"))?;
        let bytes = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(bytes)
    }

    fn u8(&mut self) -> io::Result<u8> {
        let bytes = self.take(1)?;
        Ok(bytes[0])
    }

    fn u16(&mut self) -> io::Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes(
            bytes.try_into().map_err(|_| invalid_data("u16"))?,
        ))
    }

    fn u32(&mut self) -> io::Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes(
            bytes.try_into().map_err(|_| invalid_data("u32"))?,
        ))
    }

    fn u64(&mut self) -> io::Result<u64> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes(
            bytes.try_into().map_err(|_| invalid_data("u64"))?,
        ))
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }
}

fn invalid_data(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::bench_support::scan_result_fixture;

    fn meta(root: &str) -> CacheMeta {
        CacheMeta {
            root: PathBuf::from(root),
            volume_uuid: [1; 16],
            event_uuid: [2; 16],
            event_id: 42,
            cross_mounts: false,
            clone_aware: false,
            max_depth: 2048,
            stats: StatsSnapshot::default(),
        }
    }

    #[test]
    fn cache_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("nested/cache.bin");
        let result = scan_result_fixture(500);
        let mut meta = meta("/bench");
        meta.stats = result.stats;

        save_cache(&path, &meta, &result.tree).expect("write cache");
        let LoadOutcome::Hit(cached) = load_cache(&path).expect("read cache") else {
            panic!("cache was not loaded");
        };

        assert_eq!(cached.meta.root, meta.root);
        assert_eq!(cached.meta.volume_uuid, meta.volume_uuid);
        assert_eq!(cached.meta.event_uuid, meta.event_uuid);
        assert_eq!(cached.meta.event_id, meta.event_id);
        assert_eq!(cached.meta.cross_mounts, meta.cross_mounts);
        assert_eq!(cached.meta.clone_aware, meta.clone_aware);
        assert_eq!(cached.meta.max_depth, meta.max_depth);
        assert_eq!(cached.meta.stats, meta.stats);

        assert_eq!(cached.tree.len(), result.tree.len());
        assert_eq!(cached.tree.root(), result.tree.root());
        assert_eq!(cached.tree.root_path(), result.tree.root_path());
        assert_eq!(cached.tree.total_alloc(), result.tree.total_alloc());
        assert_eq!(cached.tree.total_logical(), result.tree.total_logical());
        assert_eq!(cached.tree.total_private(), result.tree.total_private());
        assert_eq!(cached.tree.total_files(), result.tree.total_files());
        assert_eq!(cached.tree.names, result.tree.names);
        assert_eq!(cached.tree.children, result.tree.children);
        assert_eq!(cached.tree.child_offsets, result.tree.child_offsets);
        for (cached_node, original) in cached.tree.nodes.iter().zip(&result.tree.nodes) {
            assert_eq!(cached_node.alloc, original.alloc);
            assert_eq!(cached_node.logical, original.logical);
            assert_eq!(cached_node.private, original.private);
            assert_eq!(cached_node.parent, original.parent);
            assert_eq!(cached_node.name_off, original.name_off);
            assert_eq!(cached_node.files, original.files);
            assert_eq!(cached_node.name_len, original.name_len);
            assert_eq!(cached_node.flags, original.flags);
        }
    }

    #[test]
    fn corrupt_cache_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("cache.bin");
        let result = scan_result_fixture(100);
        let mut meta = meta("/bench");
        meta.stats = result.stats;
        save_cache(&path, &meta, &result.tree).expect("write cache");

        let mut bytes = fs::read(&path).expect("read cache");
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xff;
        fs::write(&path, &bytes).expect("write corrupted cache");
        assert!(matches!(load_cache(&path), Ok(LoadOutcome::Corrupt)));

        fs::write(&path, &bytes[..bytes.len() / 2]).expect("write truncated cache");
        assert!(matches!(load_cache(&path), Ok(LoadOutcome::Corrupt)));
    }

    #[test]
    fn cache_key_depends_on_root_and_options() {
        let a = cache_file_path(
            Path::new("/cache"),
            Path::new("/a"),
            &ScanOptions::new("/a"),
        );
        let b = cache_file_path(
            Path::new("/cache"),
            Path::new("/b"),
            &ScanOptions::new("/b"),
        );
        assert_ne!(a, b);

        let mut options = ScanOptions::new("/a");
        options.max_depth = 7;
        let c = cache_file_path(Path::new("/cache"), Path::new("/a"), &options);
        assert_ne!(a, c);

        let mut options = ScanOptions::new("/a");
        options.clone_aware = true;
        let d = cache_file_path(Path::new("/cache"), Path::new("/a"), &options);
        assert_ne!(a, d);
    }
}
