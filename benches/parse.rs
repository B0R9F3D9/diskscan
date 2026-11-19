use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};

use diskscan::bench_support::{bulk_fixture, parse_bulk};

fn bench_parser(c: &mut Criterion) {
    let mut group = c.benchmark_group("parser");
    group.sample_size(50);
    for count in [512_usize, 8_192] {
        let fixture = bulk_fixture(count);
        group.throughput(Throughput::Elements(
            u64::try_from(fixture.count).unwrap_or(u64::MAX),
        ));
        group.bench_with_input(
            BenchmarkId::from_parameter(fixture.count),
            &fixture,
            |b, fixture| {
                b.iter(|| {
                    black_box(parse_bulk(black_box(&fixture.words), fixture.count));
                });
            },
        );
    }
    group.finish();

    let fixture = bulk_fixture(8_192);
    let mut group = c.benchmark_group("parser_bytes");
    group.sample_size(50);
    group.throughput(Throughput::Bytes(
        u64::try_from(fixture.bytes).unwrap_or(u64::MAX),
    ));
    group.bench_function("8k_records", |b| {
        b.iter(|| black_box(parse_bulk(black_box(&fixture.words), fixture.count)));
    });
    group.finish();
}

criterion_group!(benches, bench_parser);
criterion_main!(benches);
