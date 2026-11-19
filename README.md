# diskscan

A read-only, fast APFS disk-usage scanner for macOS.

`diskscan` walks a directory tree with `getattrlistbulk(2)` and a `rayon`
work-stealing pool. Only directories are kept in memory: a directory node is
40 bytes (including the clone-aware private size), and file lists are read on
demand when you open a folder in the TUI.

## Build

```bash
cargo build --release
./target/release/diskscan scan ~
./target/release/diskscan tui ~
```

Requires macOS. Tested on macOS 27.2.1 / arm64; the code is macOS-only.

## Packaging

`make package` builds a universal `arm64` + `x86_64` binary with the `dist`
profile, stages it with the README and license, creates
`dist/diskscan-<version>-universal.tar.gz`, prints its SHA-256, and generates
a Homebrew formula at `dist/diskscan.rb`.

For a real release, point the formula at your repository first:

```bash
DISKSCAN_HOMEPAGE=https://github.com/you/diskscan \
DISKSCAN_DOWNLOAD_BASE=https://github.com/you/diskscan/releases/download/v0.1.0 \
make package
```

To sign the binary with a Developer ID certificate:

```bash
CODESIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" make package
```

Notarization is a separate release step (`xcrun notarytool submit`); the
script signs with the hardened runtime but does not store credentials. Upload
the archive to the release URL used by the formula, then run
`brew install --build-from-source ./dist/diskscan.rb` or place the formula in
a tap.

## Make targets

`make` prints the available targets. The most useful:

```bash
make verify           # fmt-check + clippy + tests
make bench            # all Criterion benchmarks
make bench-quick      # smoke run with fewer samples
make run-scan         # cargo run -- scan .
make run-scan-release # optimized scan of .
make run-scan-cache   # scan with the persistent cache
make run-tui          # open the TUI on .
make run-tui-no-cache # open the TUI without the cache
make doc              # build API documentation
make package          # universal archive + Homebrew formula
```

To benchmark a real tree:

```bash
DISKSCAN_BENCH_ROOT=/System/Volumes/Data make bench-real
```

`ROOT` selects the scan/TUI path:

```bash
make run-scan ROOT="$HOME/Downloads"
```

## Why it is fast

- `getattrlistbulk(2)` returns names, types, sizes, inode numbers, link counts,
  and mount status for whole batches of directory entries in one syscall.
- One `openat(2)` per directory, no per-file `stat(2)`.
- `rayon` parallelizes sibling directories; linear chains stay on one thread
  and close the parent descriptor before descending.
- A 128 KiB per-thread buffer; all parsing is zero-copy and 4-byte aligned.
- Hard links are deduplicated by `(dev, file_id)` only when `link_count > 1`.

## Usage

```text
diskscan scan [OPTIONS] [PATH]
diskscan tui [PATH]
```

Useful scan options:

```text
--json            versioned NDJSON (one metadata record + one record per dir)
--threads N       worker count; default min(available_parallelism, 8)
--cross-mounts    descend into mount points (autofs triggers are never entered)
--depth N         text output depth (default 2)
--top N           children shown per directory (default 20)
--top-files N     largest files shown after the directory tree
--apparent        rank/show logical bytes instead of allocated bytes
--private         rank/show private bytes (freed on delete) instead
--quiet           one tab-separated summary line
--max-depth N     traversal depth limit (default 2048)
--cache           persistent, FSEvents-validated cache
--refresh         ignore the cache and rescan (implies --cache)
--cache-dir DIR   override the cache directory
```

Examples:

```bash
# du-compatible allocated bytes
target/release/diskscan scan ~/Downloads

# logical sizes, top 30 per directory
target/release/diskscan scan ~/Library --apparent --top 30

# clone-aware space that deleting entries would free
target/release/diskscan scan ~/Downloads --private

# largest files after the directory tree
target/release/diskscan scan ~/Downloads --top-files 20

# machine-readable stream
target/release/diskscan scan /System/Volumes/Data --json > data.ndjson
```

The `--quiet` line is:

```text
alloc_bytes  logical_bytes  dirs  files  errors  elapsed_ms
```

With `--private` it gains a third size column:

```text
alloc_bytes  logical_bytes  private_bytes  dirs  files  errors  elapsed_ms
```

Text and NDJSON output contain directories only. Files are shown in the TUI
on demand and are included in the per-directory totals and file counts.
`--top-files N` adds a ranked file list to the text report and appends
`"type":"file"` records to NDJSON.
NDJSON metadata always includes `clone_aware`; when `--private` is enabled,
metadata and directory records also include `private` (format version 2).

## TUI keys

```text
↑/↓, j/k        move
PgUp/PgDn       page
Home/End, g/G   first/last
Enter, l, →     open directory
Backspace, h, ← parent
s               cycle allocated / logical (and private with --private)
r               re-read the current directory's files
R               rescan the whole tree and refresh the cache
q, Esc          quit
```

The TUI is read-only. It never opens files; only directories are opened, and
mount points/autofs triggers are blocked from navigation. It uses the
persistent cache by default; pass `--no-cache`, `--refresh`, or `--cache-dir`
to change that behaviour. Pass `--private` to enable clone-aware accounting
and the third `s` metric; the scan is slower because it requests
`ATTR_CMNEXT_PRIVATESIZE`.

## Persistent cache

`scan` can reuse a previous tree; the TUI uses the cache by default:

```bash
# enable for a CLI scan
diskscan scan ~/Downloads --cache

# later runs replay FSEvents and print "Cache: hit"
diskscan scan ~/Downloads --cache

# force a full rebuild
diskscan scan ~/Downloads --cache --refresh

# choose another cache directory
diskscan scan / --cache --cache-dir /Volumes/Cache/diskscan

# TUI cache controls
diskscan tui ~ --no-cache
diskscan tui ~ --refresh
```

The cache lives in `~/Library/Caches/diskscan` by default. It stores the
finished directory tree, counters, the volume UUID, the per-device FSEvents
UUID, and the system event ID captured before the scan. On the next run
`diskscan` replays FSEvents since that ID:

- no event under the root and `HistoryDone` received → serve the cached tree;
- relevant paths → re-read only the directories that contain them, keeping
  unchanged child subtrees (see below);
- dropped/coalesced events, a root change, a replay timeout, or more than
  8192 events → full rescan;
- a changed volume/device UUID or a corrupt/old cache → full rescan.

### Incremental updates

Each event path is mapped to the deepest cached directory it names. The
immediate entries of that directory are re-read, new directories are scanned
once, deleted or renamed entries are dropped, and unchanged subtrees keep
their cached totals. Ancestor totals are recomputed from per-directory values
captured before the update. A run that applied events prints:

```text
Cache: updated incrementally (1 dirs, 1 events)
```

Updates fall back to a full scan when:

- the cached scan found duplicate hard links (`Hardlinks: ... duplicates
  counted once`) or a re-read directory contains a file with
  `link_count > 1` — inode ownership across subtree boundaries would be
  ambiguous;
- FSEvents drops or coalesces history, the replay times out, more than 8192
  events arrive, or the root/volume changes during the update.

Diagnostic counters (`errors`, `permission denied`, `skipped mounts`) are
recomputed from node flags after an incremental update, so they count affected
directories rather than individual failed operations. The `dataless` and
`hardlink` counters are carried over from the last full scan.

Cache files are written atomically (`temp` + `rename`) with mode `0600`,
a versioned header, and an FNV-1a checksum. A cache hit of the repository tree
(5.4k directories) took ~11 ms in a quiet run; the FSEvents replay overhead is
typically 10–35 ms. A full scan takes ~70–80 ms. Incremental updates of
`~/Downloads` (125 directories) took ~13–25 ms when one file changed.

Notes:

- `--cross-mounts` disables the cache: one FSEvents stream cannot observe all
  devices that such a scan enters.
- `--private` uses a separate cache entry: clone-aware and ordinary trees have
  different counters.
- `--top-files` always performs a fresh walk because the cache stores only
  directories; the resulting tree still refreshes the cache.
- Incremental updates need a tree without duplicate hard links. `/` and Cargo
  `target` trees often contain duplicates, so they fall back to a full scan
  when something changes.
- If the cache directory is inside the scanned tree, the cache file's own size
  may be slightly stale; use `--cache-dir` outside the tree for exact totals.
- The first repeat after a scan can refresh once if FSEvents has not finished
  assigning event IDs for changes that predate the scan; later runs stabilise.
- The cache is conservative: if FSEvents history is unavailable, the scan
  proceeds without using it.

## Full Disk Access

macOS protects many paths with TCC (`~/Library/Mail`, `~/Library/Safari`,
parts of `/Library`, etc.). Without Full Disk Access, those directories return
`EPERM` and are counted as errors. The scanner continues and reports:

```text
Errors: 926   Permission denied: 926
Hint: grant Full Disk Access to the terminal to include protected directories.
```

Grant access in **System Settings → Privacy & Security → Full Disk Access** to
the terminal you run `diskscan` from, then restart the terminal.

## Metrics and correctness notes

These were verified on macOS with APFS:

- **`st_dev` is not a volume boundary.** On current macOS, `/` and
  `/System/Volumes/Data` can report the same `st_dev` even though they are
  different APFS volumes in one volume group. `--one-file-system` implemented
  as `dev_id != root_dev` would silently skip `/Users` or count Data twice.
  `diskscan` uses `ATTR_DIR_MOUNTSTATUS` instead.
- **Do not use `du -x /` as a reference.** It can cross into
  `/System/Volumes/Data` because of the shared `st_dev`. Use
  `du -skx /System/Volumes/Data` or per-subtree references.
- Firmlinks (`/Users`, `/Applications`, `/Library`, `/private`, `/opt`,
  `/Volumes`) are ordinary directories with `SF_FIRMLINK`; they are walked
  from `/`, while the `/System/Volumes/Data` mount point is recorded as a
  zero-byte "not scanned" node. No double counting.
- **Allocated bytes** come from `ATTR_FILE_ALLOCSIZE` (`st_blocks * 512`).
  They match `du -sk` exactly on ordinary trees.
- **Directory metadata blocks are not counted.** On APFS, directory
  `st_blocks` is 0, so `du` parity is preserved. On other filesystems this can
  undercount directory blocks.
- **Hard links** are counted once. The tree total matches `du`; per-directory
  attribution uses the first thread that sees the link, so it can vary between
  runs on trees with hard links. Use the root total for comparisons.
- **APFS clones** are not deduplicated in the allocated metric: `diskscan`
  reports `du`-compatible bytes, so two clones each report their full
  allocated size. The clone-aware **private** metric uses
  `ATTR_CMNEXT_PRIVATESIZE`: it reports bytes that would be freed immediately
  if a file were deleted, excluding blocks trapped in clones or snapshots.
  For two pure clones, neither reports the shared blocks until the other is
  deleted. Consequently, the private total of a directory containing both
  clones is a conservative lower bound for deleting the whole directory.
  Volumes without clone support fall back to private = allocated.
- **Dataless iCloud files** are counted from metadata and never opened.
- **Autofs triggers** (`/home`, `/net`, …) are never entered, even with
  `--cross-mounts`; opening them can block for a long time.

## Measured on an 8 GB M3 (macOS 27.2.1)

| Tree | Entries | Dirs | Wall | Peak RSS |
|---|---:|---:|---:|---:|
| `/System/Volumes/Data` (no FDA) | 1.43M files | 250k | ~5.7 s | 22.1 MB |
| `/System/Volumes/Data` with `--private` | 1.43M files | 250k | ~8.9 s | 23.0 MB |
| `/` (no FDA) | 1.76M files | 437k | ~7.4 s | 36.6 MB |
| `/` with `--private` | 1.76M files | 437k | ~11.0 s | 37.2 MB |

Threads=1 on the Data volume took ~35 s; threads=8 ~5–6 s (about 6×).
A fresh `du -skx /System/Volumes/Data` comparison was within 0.03%.
These are warm-cache numbers; cold-cache runs depend on the APFS metadata
cache and FileVault state. Grant Full Disk Access for complete totals.

## Benchmarks

Criterion benchmarks cover the parser, end-to-end scanning, tree
post-processing, report writing, and on-demand directory listing:

```bash
cargo bench                 # all groups
cargo bench --bench parse
cargo bench --bench scan
cargo bench --bench tree
cargo bench -- --quick      # smoke run with fewer samples

# Compare before/after an optimization
cargo bench -- --save-baseline before
cargo bench -- --baseline before
```

The scan benchmark builds a temporary fixture once: 64 directories × 256 files
(16k entries) plus a 128-level linear chain. To benchmark a real tree:

```bash
DISKSCAN_BENCH_ROOT=/System/Volumes/Data cargo bench --bench scan
```

This adds a `scan_real` group with 10 samples; a full Data scan takes minutes.

Median results on the same 8 GB M3 (warm cache, bench profile):

| Benchmark | Median | Rate |
|---|---:|---:|
| `parser/8192` | 82 µs | ~100M records/s |
| `parser_bytes/8k_records` | 82 µs | 8.8 GiB/s |
| `scan/wide/1_thread` | 10.9 ms | 1.51M entries/s |
| `scan/wide/auto_threads` | 5.5 ms | 2.99M entries/s |
| `scan/deep/auto_threads` | 4.1 ms | 155k entries/s |
| `dir_reader/256_files` | 129 µs | 1.98M entries/s |
| `tree_finish/100000` | 1.18 ms | 85M dirs/s |
| `tree_paths/all` (100k dirs) | 15.5 ms | 6.4M paths/s |
| `report/json` (20k dirs) | 3.8 ms | 5.3M dirs/s |
| `report/text` (20k dirs, depth 4) | 2.9 ms | 7.0M dirs/s |

The synthetic wide fixture has only 64 sibling directories, so the auto-thread
speedup is ~2×; the real Data volume scales to ~6× on 8 threads. Parser fixtures
are built by the same record encoder used by the parser unit tests.

## JSON format

The first line is metadata:

```json
{"type":"meta","version":1,"root":"/Users/me","alloc":123,"logical":120,"dirs":10,"files":42,"errors":0,"perm_denied":0,"skipped_mounts":0,"hardlink_entries":0,"hardlink_dups":0,"dataless":0,"elapsed_ms":12}
```

Each following line is one directory in preorder:

```json
{"type":"dir","path":"/Users/me/Downloads","alloc":4096,"logical":3000,"files":3,"flags":0}
```

`flags` is a bitmask: `1` permission denied, `2` I/O error, `4` mount point
skipped, `8` autofs trigger skipped, `16` firmlink, `32` depth limit,
`64` canceled.

## Tests

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo bench --no-run
cargo doc --no-deps
```

The integration tests build a temporary tree with a sparse file, a hard link,
a symlink, and nested directories, then compare `read_dir` with `lstat` and
the scanner total with `du -sk`. Cache tests cover binary roundtrips,
corruption rejection, FSEvents replay, and a clean cache hit. Incremental
update tests compare every directory's totals with a fresh scan after file
changes, new/removed/renamed directories, type changes, depth limits, and
hard-link fallbacks. A clone test verifies that shared extents are not
reported as private space until the other clone is deleted. Top-file tests
cover ranking by allocated and logical bytes, sparse files, and hard-link
deduplication.

## Roadmap

Completed: FFI/parser, parallel scanner, compact directory tree, text/NDJSON
CLI, TUI, Criterion benchmarks, the persistent cache with FSEvents replay,
incremental subtree updates with hardlink-safe fallback, clone-aware
private-size accounting, and top-N file reporting.

Remaining:

- Packaging: universal binary/Homebrew, signing/notarization.

## Limitations

- Incremental updates fall back to a full scan on trees with duplicate hard
  links, dropped/coalesced FSEvents history, replay timeouts, or more than
  8192 events.
- `--cross-mounts` bypasses the cache.
- Changing Full Disk Access or TCC permissions may not generate an FSEvents
  event; run with `--refresh` after changing permissions.
- The `dataless` and `hardlink` counters are not recomputed by incremental
  updates.
- The private metric attributes shared clone blocks to no single file; a
  directory's private total is a conservative lower bound when clones exist
  inside it.
- `--private` is opt-in because `ATTR_CMNEXT_PRIVATESIZE` makes full scans
  roughly 50% slower; ordinary scans do not request it.
- No deletion from the TUI (deliberately read-only).
- macOS only.
