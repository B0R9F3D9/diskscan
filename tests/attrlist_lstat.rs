use std::collections::HashSet;
use std::fs::{self, File};
use std::os::macos::fs::MetadataExt;
use std::os::unix::fs::symlink;
use std::path::Path;

use diskscan::sys::{DirReader, read_dir};

const VREG: u32 = 1;
const VDIR: u32 = 2;
const VLNK: u32 = 5;

#[test]
fn read_dir_matches_lstat() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();

    fs::write(root.join("a.txt"), b"hello")?;
    fs::create_dir(root.join("sub"))?;
    fs::write(root.join("sub/b.bin"), vec![7_u8; 5000])?;
    File::create(root.join("sparse.bin"))?.set_len(16 * 1024 * 1024)?;
    symlink("a.txt", root.join("link"))?;
    fs::hard_link(root.join("a.txt"), root.join("hard"))?;
    fs::create_dir(root.join("empty"))?;

    let entries = read_dir(root)?;
    let names: HashSet<Vec<u8>> = entries.iter().map(|entry| entry.name.clone()).collect();
    assert_eq!(entries.len(), 6, "unexpected entries: {names:?}");
    assert!(!names.contains(b".".as_slice()));
    assert!(!names.contains(b"..".as_slice()));

    check_entries(root, &entries)?;
    check_entries(&root.join("sub"), &read_dir(&root.join("sub"))?)?;
    check_entries(&root.join("empty"), &read_dir(&root.join("empty"))?)?;

    let reader = DirReader::open(root)?;
    let sub_entries = reader.read_at(&[b"sub"])?;
    assert_eq!(sub_entries.len(), 1);
    assert_eq!(sub_entries[0].name, b"b.bin");
    assert_eq!(reader.read_at(&[])?.len(), 6);

    Ok(())
}

fn check_entries(dir: &Path, entries: &[diskscan::sys::DirEntryInfo]) -> anyhow::Result<()> {
    for entry in entries {
        let path = dir.join(entry.name_os());
        let meta = fs::symlink_metadata(&path)?;

        let expected_type = if meta.is_dir() {
            VDIR
        } else if meta.file_type().is_symlink() {
            VLNK
        } else {
            VREG
        };

        assert_eq!(entry.obj_type, expected_type, "type: {}", path.display());
        assert_eq!(entry.dev as u64, meta.st_dev(), "dev: {}", path.display());
        assert_eq!(entry.file_id, meta.st_ino(), "ino: {}", path.display());
        assert_eq!(entry.flags, meta.st_flags(), "flags: {}", path.display());

        if !meta.is_dir() {
            assert_eq!(
                u64::from(entry.link_count),
                meta.st_nlink(),
                "nlink: {}",
                path.display()
            );
            assert_eq!(
                entry.alloc,
                meta.st_blocks() * 512,
                "alloc: {}",
                path.display()
            );
            assert_eq!(entry.logical, meta.st_size(), "logical: {}", path.display());
        }
    }

    Ok(())
}
