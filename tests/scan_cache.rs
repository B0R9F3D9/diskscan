use std::fs;
use std::time::Duration;

use diskscan::cache::{CacheOptions, CacheRefreshReason, CacheState, scan_cached};
use diskscan::scan::ScanOptions;

#[test]
fn cached_scan_eventually_hits() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let cache_dir = tempfile::tempdir()?;
    fs::create_dir(root.path().join("sub"))?;
    for index in 0..50 {
        fs::write(root.path().join(format!("sub/file-{index}")), b"x")?;
    }

    // FSEvents assigns IDs asynchronously; give the fixture a moment so the
    // first scan does not race with its own creation events.
    std::thread::sleep(Duration::from_millis(200));

    let options = ScanOptions::new(root.path());
    let cache = CacheOptions {
        enabled: true,
        refresh: false,
        dir: Some(cache_dir.path().to_path_buf()),
    };

    let first = scan_cached(&options, &cache)?;
    assert!(matches!(first.state, CacheState::Refreshed(_)));
    let total = first.result.tree.total_alloc();

    let mut hit = false;
    for _ in 0..3 {
        let next = scan_cached(&options, &cache)?;
        assert_eq!(next.result.tree.total_alloc(), total);
        if next.state == CacheState::Hit {
            hit = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(hit, "cache never became clean");
    Ok(())
}

#[test]
fn refresh_forces_a_full_scan() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let cache_dir = tempfile::tempdir()?;
    fs::write(root.path().join("file"), b"hello")?;

    let options = ScanOptions::new(root.path());
    let mut cache = CacheOptions {
        enabled: true,
        refresh: false,
        dir: Some(cache_dir.path().to_path_buf()),
    };
    let first = scan_cached(&options, &cache)?;

    cache.refresh = true;
    let refreshed = scan_cached(&options, &cache)?;
    assert_eq!(
        refreshed.state,
        CacheState::Refreshed(CacheRefreshReason::RefreshRequested)
    );
    assert_eq!(
        refreshed.result.tree.total_alloc(),
        first.result.tree.total_alloc()
    );
    Ok(())
}

#[test]
fn cross_mounts_disables_the_cache() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let cache_dir = tempfile::tempdir()?;
    fs::write(root.path().join("file"), b"hello")?;

    let mut options = ScanOptions::new(root.path());
    options.cross_mounts = true;
    let cache = CacheOptions {
        enabled: true,
        refresh: false,
        dir: Some(cache_dir.path().to_path_buf()),
    };

    let scan = scan_cached(&options, &cache)?;
    assert_eq!(
        scan.state,
        CacheState::Refreshed(CacheRefreshReason::CrossMountsUnsupported)
    );
    assert!(scan.warning.is_some());
    Ok(())
}
