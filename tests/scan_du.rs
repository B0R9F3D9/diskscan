use std::fs::{self, File};
use std::os::unix::fs::symlink;
use std::process::Command;

use diskscan::scan::{ScanOptions, scan};

#[test]
fn scan_matches_du_and_is_thread_count_independent() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();

    fs::write(root.join("small.txt"), b"hello")?;
    fs::create_dir(root.join("sub"))?;
    fs::write(root.join("sub/medium.bin"), vec![3_u8; 5000])?;
    fs::write(root.join("sub/empty"), b"")?;
    File::create(root.join("sparse.bin"))?.set_len(16 * 1024 * 1024)?;
    symlink("small.txt", root.join("link"))?;
    fs::hard_link(root.join("small.txt"), root.join("hard"))?;

    let du_kib = du_kib(root)?;
    let mut totals = Vec::new();

    for threads in [1_usize, 4] {
        let mut options = ScanOptions::new(root);
        options.threads = threads;
        options.max_depth = 64;
        let result = scan(&options)?;

        assert_eq!(result.stats.errors, 0, "threads={threads}");
        assert_eq!(result.stats.perm_denied, 0, "threads={threads}");
        assert_eq!(result.stats.skipped_mounts, 0, "threads={threads}");
        assert!(!result.tree.is_empty());
        assert!(result.tree.total_files() >= 5);

        let scan_kib = result.tree.total_alloc().div_ceil(1024);
        assert!(
            scan_kib.abs_diff(du_kib) <= 1,
            "threads={threads}: scan={scan_kib} KiB, du={du_kib} KiB"
        );
        totals.push(result.tree.total_alloc());
    }

    assert_eq!(totals[0], totals[1], "thread count changed the total");
    Ok(())
}

fn du_kib(path: &std::path::Path) -> anyhow::Result<u64> {
    let output = Command::new("du").arg("-sk").arg(path).output()?;
    assert!(
        output.status.success(),
        "du failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout)?;
    let value = stdout
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow::anyhow!("empty du output"))?;
    Ok(value.parse()?)
}
