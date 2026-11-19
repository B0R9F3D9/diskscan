use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use diskscan::sys::DirReader;
use diskscan::tree::{DirId, DirTree, NodeFlags};

use super::Metric;

pub(crate) struct Row {
    pub(crate) id: Option<DirId>,
    pub(crate) name: Vec<u8>,
    pub(crate) alloc: u64,
    pub(crate) logical: u64,
    pub(crate) private: u64,
    pub(crate) is_dir: bool,
    pub(crate) node_flags: NodeFlags,
    pub(crate) dataless: bool,
}

impl Row {
    pub(crate) fn value(&self, metric: Metric) -> u64 {
        metric.value(self.alloc, self.logical, self.private)
    }

    pub(crate) fn name_os(&self) -> &OsStr {
        OsStr::from_bytes(&self.name)
    }

    pub(crate) fn path(&self, parent: &Path) -> std::path::PathBuf {
        parent.join(self.name_os())
    }
}

/// Builds the merged list of scanned subdirectories and on-demand file
/// entries for `current`. Subdirectories always come from the tree; files are
/// re-read from the filesystem.
pub(crate) fn build_rows(
    tree: &DirTree,
    current: DirId,
    metric: Metric,
    reader: &DirReader,
) -> (Vec<Row>, Option<String>) {
    let mut rows = Vec::with_capacity(tree.children(current).len() + 64);

    for &child in tree.children(current) {
        let node = tree.node(child);
        rows.push(Row {
            id: Some(child),
            name: tree.name(child).to_vec(),
            alloc: node.alloc,
            logical: node.logical,
            private: node.private,
            is_dir: true,
            node_flags: node.flags(),
            dataless: false,
        });
    }

    let components = tree.components(current);
    let status = match reader.read_at(&components) {
        Ok(entries) => {
            for entry in entries {
                if entry.is_dir() {
                    continue;
                }
                let dataless = entry.is_dataless();
                rows.push(Row {
                    id: None,
                    name: entry.name,
                    alloc: entry.alloc,
                    logical: entry.logical,
                    private: entry.private,
                    is_dir: false,
                    node_flags: NodeFlags::empty(),
                    dataless,
                });
            }
            None
        }
        Err(error) => Some(format!(
            "cannot list {}: {error}",
            tree.path(current).display()
        )),
    };

    sort_rows(&mut rows, metric);
    (rows, status)
}

pub(crate) fn sort_rows(rows: &mut [Row], metric: Metric) {
    rows.sort_unstable_by(|left, right| {
        right
            .value(metric)
            .cmp(&left.value(metric))
            .then_with(|| left.name.cmp(&right.name))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_by_selected_metric() {
        let mut rows = vec![
            Row {
                id: None,
                name: b"file".to_vec(),
                alloc: 1,
                logical: 100,
                private: 200,
                is_dir: false,
                node_flags: NodeFlags::empty(),
                dataless: false,
            },
            Row {
                id: Some(1),
                name: b"dir".to_vec(),
                alloc: 50,
                logical: 2,
                private: 5,
                is_dir: true,
                node_flags: NodeFlags::empty(),
                dataless: false,
            },
        ];

        sort_rows(&mut rows, Metric::Alloc);
        assert_eq!(rows[0].name, b"dir");

        sort_rows(&mut rows, Metric::Logical);
        assert_eq!(rows[0].name, b"file");

        sort_rows(&mut rows, Metric::Private);
        assert_eq!(rows[0].name, b"file");
    }

    #[test]
    fn files_survive_metric_toggles() {
        use diskscan::scan::{ScanOptions, scan};

        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("file"), b"x").expect("write fixture file");
        let result = scan(&ScanOptions::new(dir.path())).expect("scan fixture");
        let reader = DirReader::open(result.tree.root_path()).expect("open reader");

        for metric in [
            Metric::Alloc,
            Metric::Logical,
            Metric::Private,
            Metric::Alloc,
        ] {
            let (rows, status) = build_rows(&result.tree, result.tree.root(), metric, &reader);
            assert!(
                status.is_none(),
                "listing failed under {metric:?}: {status:?}"
            );
            assert!(
                rows.iter().any(|row| !row.is_dir && row.name == b"file"),
                "file disappeared under {metric:?}"
            );
        }
    }
}
