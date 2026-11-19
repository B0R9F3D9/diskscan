//! Fast APFS disk usage scanner for macOS.
//!
//! The scanner walks a directory tree with [`getattrlistbulk(2)`] and a
//! `rayon` work-stealing pool. It stores only directories in memory; file
//! lists for the UI are read on demand.
//!
//! [`getattrlistbulk(2)`]: https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getattrlist.2.html

#[cfg(not(target_os = "macos"))]
compile_error!("diskscan currently supports macOS only");

#[doc(hidden)]
pub mod bench_support;
pub mod cache;
mod fsevents;
mod hardlinks;
mod incremental;

pub mod report;
pub mod scan;
pub mod sys;
pub mod tree;

pub use cache::{
    CacheOptions, CacheRefreshReason, CacheState, CachedScan, scan_cached, scan_cached_with_stats,
};
pub use scan::{
    FileMetric, ScanOptions, ScanResult, ScanStats, StatsSnapshot, TopFile, scan, scan_with_stats,
};
pub use tree::{DirId, DirNode, DirTree, NO_PARENT, NodeFlags};
