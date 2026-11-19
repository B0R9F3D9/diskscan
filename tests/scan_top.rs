//! Top-N file collection.

use std::fs;
use std::os::unix::fs::FileExt;

use diskscan::scan::{FileMetric, ScanOptions, scan};

#[test]
fn collects_the_largest_files_without_hardlink_duplicates() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    fs::write(root.path().join("big.bin"), vec![b'a'; 9_000])?;
    fs::write(root.path().join("small.bin"), vec![b'b'; 1_000])?;
    fs::create_dir(root.path().join("sub"))?;
    fs::write(root.path().join("sub/mid.bin"), vec![b'c'; 5_000])?;
    fs::hard_link(
        root.path().join("big.bin"),
        root.path().join("big-link.bin"),
    )?;

    let mut options = ScanOptions::new(root.path());
    options.top_files = 2;
    let result = scan(&options)?;

    let names: Vec<_> = result
        .top_files
        .iter()
        .map(|file| {
            file.path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(names, ["big.bin", "mid.bin"]);
    assert!(result.top_files[0].alloc > result.top_files[1].alloc);
    assert!(result.top_files[0].path.is_absolute());
    assert!(
        result
            .top_files
            .iter()
            .all(|file| !file.path.to_string_lossy().contains("big-link"))
    );
    Ok(())
}

#[test]
fn logical_ranking_includes_sparse_files() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    fs::write(root.path().join("data.bin"), vec![b'd'; 4_000])?;
    let sparse = fs::File::create(root.path().join("sparse.bin"))?;
    sparse.set_len(1_000_000)?;
    sparse.write_all_at(b"x", 0)?;

    let mut options = ScanOptions::new(root.path());
    options.top_files = 1;
    options.top_metric = FileMetric::Logical;
    let result = scan(&options)?;

    assert_eq!(result.top_files.len(), 1);
    assert_eq!(
        result.top_files[0].path.file_name().unwrap(),
        std::ffi::OsStr::new("sparse.bin")
    );
    assert!(result.top_files[0].logical >= 1_000_000);
    Ok(())
}
