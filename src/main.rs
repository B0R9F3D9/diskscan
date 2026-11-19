mod tui;

use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::Result;
use clap::{Args, Parser, Subcommand};

use diskscan::cache::{CacheOptions, CacheState, scan_cached};
use diskscan::report::{self, ReportOptions};
use diskscan::scan::{FileMetric, ScanOptions};

#[derive(Debug, Parser)]
#[command(
    name = "diskscan",
    version,
    about = "Fast APFS disk usage scanner for macOS"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Scan a directory and print a size report.
    Scan(ScanArgs),
    /// Open the interactive viewer.
    Tui(TuiArgs),
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Directory to scan.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Emit versioned NDJSON instead of text.
    #[arg(long, short = 'j')]
    json: bool,
    /// Worker threads; defaults to min(available_parallelism, 8).
    #[arg(long)]
    threads: Option<usize>,
    /// Descend into mount points (autofs triggers are never entered).
    #[arg(long)]
    cross_mounts: bool,
    /// Maximum depth in text output.
    #[arg(long, default_value_t = 2)]
    depth: u32,
    /// Maximum children shown per directory.
    #[arg(long, default_value_t = 20)]
    top: usize,
    /// Maximum traversal depth.
    #[arg(long, default_value_t = 2048)]
    max_depth: u32,
    /// Rank/show logical bytes in text output.
    #[arg(long)]
    apparent: bool,
    /// Rank/show private bytes (freed on delete) in text output.
    #[arg(long, conflicts_with = "apparent")]
    private: bool,
    /// Show the largest N files after the directory tree.
    #[arg(long, default_value_t = 0, value_name = "N")]
    top_files: usize,
    /// Print one machine-friendly summary line.
    #[arg(long, conflicts_with = "json")]
    quiet: bool,
    /// Use the persistent, FSEvents-validated scan cache.
    #[arg(long)]
    cache: bool,
    /// Ignore the cache and rescan; implies --cache.
    #[arg(long)]
    refresh: bool,
    /// Override the cache directory.
    #[arg(long, value_name = "DIR")]
    cache_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct TuiArgs {
    /// Directory to open.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Rebuild the cache even if it is fresh.
    #[arg(long, conflicts_with = "no_cache")]
    refresh: bool,
    /// Disable the persistent cache.
    #[arg(long)]
    no_cache: bool,
    /// Override the cache directory.
    #[arg(long, value_name = "DIR")]
    cache_dir: Option<PathBuf>,
    /// Enable clone-aware private-size accounting (slower) and the third
    /// metric in the viewer.
    #[arg(long)]
    private: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan(args) => run_scan(args),
        Command::Tui(args) => run_tui(args),
    }
}

fn run_scan(args: ScanArgs) -> Result<()> {
    let mut options = ScanOptions::new(args.path);
    options.threads = args.threads.unwrap_or(0);
    options.cross_mounts = args.cross_mounts;
    options.clone_aware = args.private;
    options.max_depth = args.max_depth;
    options.top_files = args.top_files;
    options.top_metric = if args.private {
        FileMetric::Private
    } else if args.apparent {
        FileMetric::Logical
    } else {
        FileMetric::Alloc
    };
    options.cancel = Arc::new(AtomicBool::new(false));

    let cache = CacheOptions {
        enabled: args.cache || args.refresh || args.cache_dir.is_some(),
        refresh: args.refresh,
        dir: args.cache_dir,
    };
    let cached = scan_cached(&options, &cache)?;

    if !args.quiet {
        if let Some(warning) = &cached.warning {
            eprintln!("diskscan: warning: {warning}");
        }
        match cached.state {
            CacheState::Disabled => {}
            CacheState::Hit => eprintln!("Cache: hit"),
            CacheState::Updated { dirs, events } => {
                eprintln!("Cache: updated incrementally ({dirs} dirs, {events} events)");
            }
            CacheState::Refreshed(reason) => {
                eprintln!("Cache: refreshed ({})", reason.label());
            }
        }
    }

    let result = &cached.result;
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());

    if args.json {
        report::write_json(&mut out, result)?;
    } else {
        let report_options = ReportOptions {
            depth: args.depth,
            top: args.top,
            apparent: args.apparent,
            private: args.private,
            quiet: args.quiet,
        };
        report::write_text(&mut out, result, &report_options)?;
    }

    out.flush()?;
    Ok(())
}

fn run_tui(args: TuiArgs) -> Result<()> {
    let cache = CacheOptions {
        enabled: !args.no_cache,
        refresh: args.refresh,
        dir: args.cache_dir,
    };
    tui::run(args.path, cache, args.private)
}
