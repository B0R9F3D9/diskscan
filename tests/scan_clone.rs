//! Clone-aware accounting on APFS.
//!
//! `ATTR_CMNEXT_PRIVATESIZE` reports the bytes that would be freed if a file
//! were deleted. Pure clones share their blocks, so neither reports the shared
//! extent as private until the other clone is gone.

use std::fs;
use std::process::Command;

use diskscan::scan::{ScanOptions, scan};

const FILE_SIZE: usize = 1 << 20;

fn clone_file(source: &std::path::Path, target: &std::path::Path) -> bool {
    Command::new("cp")
        .arg("-c")
        .arg(source)
        .arg(target)
        .status()
        .is_ok_and(|status| status.success())
}

#[test]
fn clones_are_not_counted_as_private_space() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let source = root.path().join("original.bin");
    let clone = root.path().join("clone.bin");
    let data = (0..FILE_SIZE).map(|index| index as u8).collect::<Vec<_>>();
    fs::write(&source, &data)?;

    let mut options = ScanOptions::new(root.path());
    options.clone_aware = true;
    let before = scan(&options)?;
    assert_eq!(
        before.tree.total_private(),
        before.tree.total_alloc(),
        "an ordinary file frees all of its blocks on delete"
    );

    if !clone_file(&source, &clone) {
        eprintln!("skipping clone assertion: cp -c is unavailable on this volume");
        return Ok(());
    }

    let shared = scan(&options)?;
    assert_eq!(
        shared.tree.total_alloc(),
        before.tree.total_alloc() * 2,
        "both clone paths report the full allocated size"
    );
    assert_eq!(
        shared.tree.total_private(),
        0,
        "deleting either pure clone frees nothing while the other exists"
    );

    fs::remove_file(&clone)?;
    let after = scan(&options)?;
    assert_eq!(
        after.tree.total_private(),
        after.tree.total_alloc(),
        "the surviving clone owns the extents again"
    );
    Ok(())
}
