use std::fs::{self, File};
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::time::Duration;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};

use diskscan::scan::{ScanOptions, scan};
use diskscan::sys::DirReader;

const WIDE_DIRS: usize = 64;
const WIDE_FILES: usize = 256;
const DEEP_LEVELS: usize = 128;
const DEEP_FILES: usize = 4;

struct Fixture {
    _temp: tempfile::TempDir,
    wide: PathBuf,
    deep: PathBuf,
    wide_entries: u64,
    deep_entries: u64,
}

fn build_fixture() -> Fixture {
    let temp = tempfile::tempdir().expect("create benchmark tempdir");

    let wide = temp.path().join("wide");
    fs::create_dir(&wide).expect("create wide fixture");
    for dir in 0..WIDE_DIRS {
        let path = wide.join(format!("dir-{dir:03}"));
        fs::create_dir(&path).expect("create wide subdir");
        for file in 0..WIDE_FILES {
            File::create(path.join(format!("file-{file:03}.dat"))).expect("create wide file");
        }
    }

    let deep = temp.path().join("deep");
    let mut current = deep.clone();
    fs::create_dir(&current).expect("create deep root");
    for level in 0..DEEP_LEVELS {
        current = current.join(format!("d{level:03}"));
        fs::create_dir(&current).expect("create deep directory");
        for file in 0..DEEP_FILES {
            File::create(current.join(format!("f{file}.dat"))).expect("create deep file");
        }
    }

    Fixture {
        _temp: temp,
        wide,
        deep,
        wide_entries: u64::try_from(WIDE_DIRS * (WIDE_FILES + 1)).unwrap_or(0),
        deep_entries: u64::try_from(DEEP_LEVELS * (DEEP_FILES + 1) + 1).unwrap_or(0),
    }
}

fn options(root: &Path, threads: usize) -> ScanOptions {
    let mut options = ScanOptions::new(root);
    options.threads = threads;
    options.max_depth = 4096;
    options
}

fn run(options: &ScanOptions) -> (u64, u32, u64) {
    let result = scan(options).expect("scan failed");
    (
        result.tree.total_alloc(),
        result.tree.total_files(),
        result.stats.errors,
    )
}

fn bench_scan(c: &mut Criterion) {
    let fixture = build_fixture();

    let mut group = c.benchmark_group("scan");
    group.sample_size(30);
    for (label, threads) in [("1_thread", 1_usize), ("auto_threads", 0)] {
        let options = options(&fixture.wide, threads);
        group.throughput(Throughput::Elements(fixture.wide_entries));
        group.bench_with_input(BenchmarkId::new("wide", label), &options, |b, options| {
            b.iter(|| run(black_box(options)));
        });
    }

    group.throughput(Throughput::Elements(fixture.deep_entries));
    let deep_options = options(&fixture.deep, 0);
    group.bench_function("deep/auto_threads", |b| {
        b.iter(|| run(black_box(&deep_options)));
    });
    group.finish();

    // On-demand directory listing used by the TUI when a folder is opened.
    let reader = DirReader::open(&fixture.wide).expect("open wide fixture");
    let mut group = c.benchmark_group("dir_reader");
    group.sample_size(50);
    group.bench_function("256_files", |b| {
        b.iter(|| {
            let entries = reader
                .read_at(black_box(&[b"dir-000".as_slice()]))
                .expect("read fixture directory");
            black_box((
                entries.len(),
                entries.iter().map(|entry| entry.alloc).sum::<u64>(),
            ))
        });
    });
    group.finish();

    // Opt-in real-tree benchmark:
    //   DISKSCAN_BENCH_ROOT=/System/Volumes/Data cargo bench --bench scan
    if let Ok(root) = std::env::var("DISKSCAN_BENCH_ROOT") {
        let options = options(Path::new(&root), 0);
        let mut group = c.benchmark_group("scan_real");
        group.sample_size(10);
        group.warm_up_time(Duration::from_secs(2));
        group.measurement_time(Duration::from_secs(60));
        group.bench_function("auto_threads", |b| {
            b.iter(|| run(black_box(&options)));
        });
        group.finish();
    }
}

criterion_group!(benches, bench_scan);
criterion_main!(benches);
