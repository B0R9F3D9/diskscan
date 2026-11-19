use std::hint::black_box;
use std::io;
use std::time::Duration;

use criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};

use diskscan::bench_support::{finish_tree, scan_result_fixture, tree_fixture, unfinished_tree};
use diskscan::report::{ReportOptions, write_json, write_text};

fn bench_finish(c: &mut Criterion) {
    let mut group = c.benchmark_group("tree_finish");
    group.sample_size(30);
    for dirs in [10_000_usize, 100_000] {
        group.throughput(Throughput::Elements(
            u64::try_from(dirs).unwrap_or(u64::MAX),
        ));
        group.bench_with_input(BenchmarkId::from_parameter(dirs), &dirs, |b, &dirs| {
            b.iter_batched(
                || unfinished_tree(dirs),
                |mut tree| {
                    finish_tree(&mut tree);
                    black_box(tree.total_alloc())
                },
                BatchSize::LargeInput,
            );
        });
    }
    group.finish();
}

fn bench_paths(c: &mut Criterion) {
    let dirs = 100_000_usize;
    let tree = tree_fixture(dirs);
    let mut ids = Vec::with_capacity(tree.len());
    tree.for_each_preorder(|id| ids.push(id));

    let mut group = c.benchmark_group("tree_paths");
    group.sample_size(30);
    group.measurement_time(Duration::from_secs(8));
    group.throughput(Throughput::Elements(
        u64::try_from(ids.len()).unwrap_or(u64::MAX),
    ));
    group.bench_function("all", |b| {
        b.iter(|| {
            let mut bytes = 0_usize;
            for &id in &ids {
                bytes += tree.path(black_box(id)).as_os_str().len();
            }
            black_box(bytes)
        });
    });
    group.finish();
}

fn bench_reports(c: &mut Criterion) {
    let result = scan_result_fixture(20_000);
    let dirs = u64::try_from(result.tree.len()).unwrap_or(u64::MAX);

    let mut group = c.benchmark_group("report");
    group.sample_size(30);
    group.throughput(Throughput::Elements(dirs));
    group.bench_function("json", |b| {
        b.iter(|| {
            let mut sink = io::sink();
            write_json(&mut sink, black_box(&result)).expect("write_json");
        });
    });

    let options = ReportOptions {
        depth: 4,
        top: 20,
        apparent: false,
        private: false,
        quiet: false,
    };
    group.bench_function("text", |b| {
        b.iter(|| {
            let mut sink = io::sink();
            write_text(&mut sink, black_box(&result), &options).expect("write_text");
        });
    });
    group.finish();
}

criterion_group!(benches, bench_finish, bench_paths, bench_reports);
criterion_main!(benches);
