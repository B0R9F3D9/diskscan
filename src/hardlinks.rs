//! Hard-link deduplication.
//!
//! Only files with `link_count > 1` ever touch this table, so contention is
//! negligible even at eight worker threads. Sharding by low file-id bits keeps
//! the common single-link path entirely lock-free.

use std::sync::Mutex;

use rustc_hash::FxHashSet;

const SHARDS: usize = 64;

type Shard = Mutex<FxHashSet<(i32, u64)>>;

pub(crate) struct HardlinkTable {
    shards: Box<[Shard]>,
}

impl HardlinkTable {
    pub(crate) fn new() -> Self {
        let shards = (0..SHARDS)
            .map(|_| Mutex::new(FxHashSet::default()))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self { shards }
    }

    /// Returns `true` when this `(dev, file_id)` pair was not seen before.
    /// The caller counts the file's bytes only on the first occurrence.
    pub(crate) fn first_seen(&self, dev: i32, file_id: u64) -> bool {
        let index = (file_id as usize) & (SHARDS - 1);
        self.shards[index]
            .lock()
            .expect("hardlink shard poisoned")
            .insert((dev, file_id))
    }
}
