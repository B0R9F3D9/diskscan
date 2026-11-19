mod tui;

use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::Result;
use clap::{Args, Parser, Subcommand};

use diskscan::report::{self, ReportOptions};
use diskscan::scan::{ScanOptions, scan};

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
    /// Print one machine-friendly summary line.
    #[arg(long, conflicts_with = "json")]
    quiet: bool,
}

#[derive(Debug, Args)]
struct TuiArgs {
    /// Directory to open.
    #[arg(default_value = ".")]
    path: PathBuf,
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
    options.max_depth = args.max_depth;
    options.cancel = Arc::new(AtomicBool::new(false));

    let result = scan(&options)?;
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());

    if args.json {
        report::write_json(&mut out, &result)?;
    } else {
        let report_options = ReportOptions {
            depth: args.depth,
            top: args.top,
            apparent: args.apparent,
            quiet: args.quiet,
        };
        report::write_text(&mut out, &result, &report_options)?;
    }

    out.flush()?;
    Ok(())
}

fn run_tui(args: TuiArgs) -> Result<()> {
    tui::run(args.path)
}
