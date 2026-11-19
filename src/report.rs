//! Human-readable and NDJSON output.

use std::io::{self, Write};

use serde::Serialize;

use crate::scan::ScanResult;
use crate::tree::{DirId, NodeFlags};

/// Controls textual output.
#[derive(Debug, Clone, Copy)]
pub struct ReportOptions {
    /// Maximum directory depth to print. The root is depth 0.
    pub depth: u32,
    /// Maximum children shown per directory.
    pub top: usize,
    /// Rank and show logical bytes instead of allocated bytes.
    pub apparent: bool,
    /// Rank and show private bytes (freed on delete) instead of allocated.
    pub private: bool,
    /// Print one machine-friendly summary line.
    pub quiet: bool,
}

impl Default for ReportOptions {
    fn default() -> Self {
        Self {
            depth: 2,
            top: 20,
            apparent: false,
            private: false,
            quiet: false,
        }
    }
}

/// Writes the text report.
///
/// # Errors
///
/// Propagates any error from `out`.
pub fn write_text<W: Write>(
    out: &mut W,
    result: &ScanResult,
    options: &ReportOptions,
) -> io::Result<()> {
    let tree = &result.tree;
    let root = tree.root();
    let mut options = *options;
    options.private &= result.clone_aware;

    if options.quiet {
        if result.clone_aware {
            writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                tree.total_alloc(),
                tree.total_logical(),
                tree.total_private(),
                result.stats.dirs,
                result.stats.files,
                result.stats.errors,
                result.elapsed.as_millis()
            )?;
        } else {
            writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}",
                tree.total_alloc(),
                tree.total_logical(),
                result.stats.dirs,
                result.stats.files,
                result.stats.errors,
                result.elapsed.as_millis()
            )?;
        }
        return Ok(());
    }

    writeln!(out, "{}", tree.root_path().display())?;
    if result.clone_aware {
        writeln!(
            out,
            "Allocated: {}   Logical: {}   Private: {}",
            format_bytes(tree.total_alloc()),
            format_bytes(tree.total_logical()),
            format_bytes(tree.total_private())
        )?;
    } else {
        writeln!(
            out,
            "Allocated: {}   Logical: {}",
            format_bytes(tree.total_alloc()),
            format_bytes(tree.total_logical())
        )?;
    }
    writeln!(
        out,
        "Dirs: {}   Files: {}   Errors: {}   Permission denied: {}   Skipped mounts: {}   Elapsed: {:.2?}",
        result.stats.dirs,
        result.stats.files,
        result.stats.errors,
        result.stats.perm_denied,
        result.stats.skipped_mounts,
        result.elapsed
    )?;

    if result.stats.perm_denied > 0 {
        writeln!(
            out,
            "Hint: grant Full Disk Access to the terminal to include protected directories."
        )?;
    }
    if result.stats.hardlink_entries > 0 {
        writeln!(
            out,
            "Hardlinks: {} entries, {} duplicates counted once.",
            result.stats.hardlink_entries, result.stats.hardlink_dups
        )?;
    }

    if !result.top_files.is_empty() {
        writeln!(out)?;
        writeln!(out, "Largest files:")?;
        let total = metric(
            tree.total_alloc(),
            tree.total_logical(),
            tree.total_private(),
            &options,
        );
        for file in &result.top_files {
            let value = metric(file.alloc, file.logical, file.private, &options);
            let percent = if total == 0 {
                0.0
            } else {
                value as f64 / total as f64 * 100.0
            };
            writeln!(
                out,
                "{:>10} {:>5.1}%  {}",
                format_bytes(value),
                percent,
                file.path.display()
            )?;
        }
    }

    writeln!(out)?;

    if options.depth == 0 {
        return Ok(());
    }

    enum Frame {
        Dir {
            id: DirId,
            depth: u32,
            parent_alloc: u64,
            parent_logical: u64,
            parent_private: u64,
        },
        More {
            depth: u32,
            count: usize,
        },
    }

    let mut stack = vec![Frame::Dir {
        id: root,
        depth: 0,
        parent_alloc: tree.total_alloc(),
        parent_logical: tree.total_logical(),
        parent_private: tree.total_private(),
    }];

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::More { depth, count } => {
                let indent = " ".repeat(depth as usize * 2);
                writeln!(out, "{indent}... {count} more")?;
            }
            Frame::Dir {
                id,
                depth,
                parent_alloc,
                parent_logical,
                parent_private,
            } => {
                if depth > 0 {
                    let node = tree.node(id);
                    let value = metric(node.alloc, node.logical, node.private, &options);
                    let parent_value = if options.private {
                        parent_private
                    } else if options.apparent {
                        parent_logical
                    } else {
                        parent_alloc
                    };
                    let percent = if parent_value == 0 {
                        0.0
                    } else {
                        value as f64 / parent_value as f64 * 100.0
                    };
                    let name = String::from_utf8_lossy(tree.name(id));
                    let indent = " ".repeat(depth as usize * 2);
                    writeln!(
                        out,
                        "{indent}{:>10} {:>5.1}%  {name}/{}",
                        format_bytes(value),
                        percent,
                        flag_suffix(node.flags())
                    )?;
                }

                if depth >= options.depth {
                    continue;
                }

                let mut children = tree.children(id).to_vec();
                if options.private {
                    children.sort_unstable_by(|&left, &right| {
                        tree.node(right)
                            .private
                            .cmp(&tree.node(left).private)
                            .then_with(|| tree.name(left).cmp(tree.name(right)))
                    });
                } else if options.apparent {
                    children.sort_unstable_by(|&left, &right| {
                        tree.node(right)
                            .logical
                            .cmp(&tree.node(left).logical)
                            .then_with(|| tree.name(left).cmp(tree.name(right)))
                    });
                }

                let shown = children.len().min(options.top);
                if children.len() > shown {
                    stack.push(Frame::More {
                        depth: depth + 1,
                        count: children.len() - shown,
                    });
                }

                let node = tree.node(id);
                for &child in children[..shown].iter().rev() {
                    stack.push(Frame::Dir {
                        id: child,
                        depth: depth + 1,
                        parent_alloc: node.alloc,
                        parent_logical: node.logical,
                        parent_private: node.private,
                    });
                }
            }
        }
    }

    Ok(())
}

fn metric(alloc: u64, logical: u64, private: u64, options: &ReportOptions) -> u64 {
    if options.private {
        private
    } else if options.apparent {
        logical
    } else {
        alloc
    }
}

fn flag_suffix(flags: NodeFlags) -> &'static str {
    if flags.contains(NodeFlags::PERM_DENIED) {
        "  [permission denied]"
    } else if flags.contains(NodeFlags::TRIGGER_SKIPPED) {
        "  [autofs trigger]"
    } else if flags.contains(NodeFlags::MOUNT_SKIPPED) {
        "  [mount point]"
    } else if flags.contains(NodeFlags::DEPTH_LIMIT) {
        "  [depth limit]"
    } else if flags.contains(NodeFlags::IO_ERROR) {
        "  [io error]"
    } else {
        ""
    }
}

/// Formats bytes with IEC units.
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0_usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[derive(Serialize)]
struct Meta {
    #[serde(rename = "type")]
    kind: &'static str,
    version: u32,
    root: String,
    alloc: u64,
    logical: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    private: Option<u64>,
    clone_aware: bool,
    dirs: u64,
    files: u64,
    errors: u64,
    perm_denied: u64,
    skipped_mounts: u64,
    hardlink_entries: u64,
    hardlink_dups: u64,
    dataless: u64,
    elapsed_ms: u128,
}

#[derive(Serialize)]
struct DirRecord<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    path: &'a str,
    alloc: u64,
    logical: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    private: Option<u64>,
    files: u32,
    flags: u16,
}

#[derive(Serialize)]
struct FileRecord<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    path: &'a str,
    alloc: u64,
    logical: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    private: Option<u64>,
}

/// Writes a versioned NDJSON stream: one metadata record, one record per
/// directory in preorder, then the requested top files when
/// `--top-files` was used.
///
/// # Errors
///
/// Propagates write and serialization errors.
pub fn write_json<W: Write>(out: &mut W, result: &ScanResult) -> io::Result<()> {
    let tree = &result.tree;
    let meta = Meta {
        kind: "meta",
        version: 2,
        root: tree.root_path().display().to_string(),
        alloc: tree.total_alloc(),
        logical: tree.total_logical(),
        private: result.clone_aware.then(|| tree.total_private()),
        clone_aware: result.clone_aware,
        dirs: result.stats.dirs,
        files: result.stats.files,
        errors: result.stats.errors,
        perm_denied: result.stats.perm_denied,
        skipped_mounts: result.stats.skipped_mounts,
        hardlink_entries: result.stats.hardlink_entries,
        hardlink_dups: result.stats.hardlink_dups,
        dataless: result.stats.dataless,
        elapsed_ms: result.elapsed.as_millis(),
    };

    serde_json::to_writer(&mut *out, &meta).map_err(io::Error::other)?;
    out.write_all(b"\n")?;

    let mut error: Option<io::Error> = None;
    tree.for_each_preorder(|id: DirId| {
        if error.is_some() {
            return;
        }
        let path = tree.path(id);
        let path = path.to_string_lossy();
        let record = DirRecord {
            kind: "dir",
            path: path.as_ref(),
            alloc: tree.node(id).alloc,
            logical: tree.node(id).logical,
            private: result.clone_aware.then(|| tree.node(id).private),
            files: tree.node(id).files,
            flags: tree.node(id).flags().bits(),
        };
        let result = serde_json::to_writer(&mut *out, &record)
            .map_err(io::Error::other)
            .and_then(|()| out.write_all(b"\n"));
        if let Err(write_error) = result {
            error = Some(write_error);
        }
    });

    if error.is_none() {
        for file in &result.top_files {
            let path = file.path.to_string_lossy();
            let record = FileRecord {
                kind: "file",
                path: path.as_ref(),
                alloc: file.alloc,
                logical: file.logical,
                private: result.clone_aware.then_some(file.private),
            };
            let written = serde_json::to_writer(&mut *out, &record)
                .map_err(io::Error::other)
                .and_then(|()| out.write_all(b"\n"));
            if let Err(write_error) = written {
                error = Some(write_error);
                break;
            }
        }
    }

    match error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}
