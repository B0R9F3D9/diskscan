mod files;
mod ui;

use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use crossterm::cursor::Show;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use diskscan::cache::{CacheOptions, CacheState, CachedScan, scan_cached_with_stats};
use diskscan::report::format_bytes;
use diskscan::scan::{ScanOptions, ScanResult, ScanStats, StatsSnapshot};
use diskscan::sys::DirReader;
use diskscan::tree::{DirId, DirTree, NodeFlags};

use files::{Row, build_rows};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Metric {
    Alloc,
    Logical,
    Private,
}

impl Metric {
    pub(crate) fn value(self, alloc: u64, logical: u64, private: u64) -> u64 {
        match self {
            Self::Alloc => alloc,
            Self::Logical => logical,
            Self::Private => private,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Alloc => "allocated",
            Self::Logical => "logical",
            Self::Private => "private",
        }
    }

    fn toggled(self, clone_aware: bool) -> Self {
        match self {
            Self::Alloc => Self::Logical,
            Self::Logical if clone_aware => Self::Private,
            Self::Logical => Self::Alloc,
            Self::Private => Self::Alloc,
        }
    }
}

pub fn run(path: PathBuf, cache: CacheOptions, clone_aware: bool) -> Result<()> {
    install_panic_hook();
    enable_raw_mode().context("cannot enable raw mode")?;
    let _session = Session;
    execute!(io::stdout(), EnterAlternateScreen).context("cannot enter alternate screen")?;

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend).context("cannot initialize terminal")?;
    terminal.clear().context("cannot clear terminal")?;

    let result = run_app(&mut terminal, path, cache, clone_aware);
    drop(terminal);
    result
}

struct Session;

impl Drop for Session {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);
    }
}

fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);
        previous(info);
    }));
}

pub(crate) struct ScanJob {
    rx: Receiver<Result<CachedScan>>,
    stats: Arc<ScanStats>,
    cancel: Arc<AtomicBool>,
    started: Instant,
    pub(crate) root: PathBuf,
}

impl ScanJob {
    fn start(root: PathBuf, cache: CacheOptions, refresh: bool, clone_aware: bool) -> Self {
        let stats = Arc::new(ScanStats::default());
        let cancel = Arc::new(AtomicBool::new(false));
        let options = ScanOptions {
            root: root.clone(),
            threads: 0,
            cross_mounts: false,
            clone_aware,
            max_depth: 2048,
            top_files: 0,
            top_metric: diskscan::scan::FileMetric::Alloc,
            cancel: Arc::clone(&cancel),
        };
        let cache = CacheOptions { refresh, ..cache };
        let stats_for_thread = Arc::clone(&stats);
        let (tx, rx) = mpsc::channel();

        std::thread::spawn(move || {
            let result = scan_cached_with_stats(&options, &cache, stats_for_thread);
            let _ = tx.send(result);
        });

        Self {
            rx,
            stats,
            cancel,
            started: Instant::now(),
            root,
        }
    }

    fn poll(&self) -> Option<Result<CachedScan>> {
        match self.rx.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => {
                Some(Err(anyhow::anyhow!("scan worker disappeared")))
            }
        }
    }

    pub(crate) fn snapshot(&self) -> StatsSnapshot {
        self.stats.snapshot()
    }

    pub(crate) fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }
}

pub(crate) struct App {
    pub(crate) tree: DirTree,
    pub(crate) current: DirId,
    stack: Vec<DirId>,
    reader: DirReader,
    pub(crate) rows: Vec<Row>,
    pub(crate) selected: usize,
    pub(crate) offset: usize,
    pub(crate) metric: Metric,
    pub(crate) clone_aware: bool,
    pub(crate) status: Option<String>,
    pub(crate) stats: StatsSnapshot,
    pub(crate) elapsed: Duration,
    pub(crate) viewport_height: usize,
}

impl App {
    fn new(cached: CachedScan, metric: Metric) -> Result<Self> {
        let CachedScan {
            result,
            state,
            warning,
        } = cached;
        let ScanResult {
            tree,
            stats,
            clone_aware,
            top_files: _,
            elapsed,
        } = result;
        let current = tree.root();
        let reader = DirReader::open_with(tree.root_path(), clone_aware)
            .context("cannot open the scan root for file listing")?;
        let mut app = Self {
            tree,
            current,
            stack: Vec::new(),
            reader,
            rows: Vec::new(),
            selected: 0,
            offset: 0,
            metric,
            clone_aware,
            status: None,
            stats,
            elapsed,
            viewport_height: 10,
        };
        app.reload();
        if app.stats.perm_denied > 0 {
            app.status = Some(format!(
                "{} directories were not readable; grant Full Disk Access for a complete scan",
                app.stats.perm_denied
            ));
        } else if let Some(warning) = warning {
            app.status = Some(warning);
        } else {
            app.status = match state {
                CacheState::Disabled => None,
                CacheState::Hit => Some("loaded from cache (FSEvents clean)".to_owned()),
                CacheState::Updated { dirs, events } => Some(format!(
                    "cache updated incrementally ({dirs} dirs from {events} events)"
                )),
                CacheState::Refreshed(reason) => {
                    Some(format!("cache refreshed: {}", reason.label()))
                }
            };
        }
        Ok(app)
    }

    fn reload(&mut self) {
        let (rows, status) = build_rows(&self.tree, self.current, self.metric, &self.reader);
        self.rows = rows;
        self.status = status;
        if self.rows.is_empty() {
            self.selected = 0;
        } else if self.selected >= self.rows.len() {
            self.selected = self.rows.len() - 1;
        }
        self.ensure_visible();
    }

    fn enter_selected(&mut self) {
        let Some(row) = self.rows.get(self.selected) else {
            return;
        };
        let name = String::from_utf8_lossy(&row.name).into_owned();

        let Some(id) = row.id else {
            let path = row.path(&self.tree.path(self.current));
            self.status = Some(format!(
                "file: {} ({})",
                path.display(),
                format_bytes(row.value(self.metric))
            ));
            return;
        };

        if row
            .node_flags
            .intersects(NodeFlags::MOUNT_SKIPPED | NodeFlags::TRIGGER_SKIPPED)
        {
            self.status = Some(format!("{name} was not scanned (mount point or trigger)"));
            return;
        }
        if row.node_flags.contains(NodeFlags::DEPTH_LIMIT) {
            self.status = Some(format!("{name} was not scanned (depth limit)"));
            return;
        }

        self.stack.push(self.current);
        self.current = id;
        self.selected = 0;
        self.offset = 0;
        self.reload();
    }

    fn go_up(&mut self) {
        let Some(parent) = self.stack.pop() else {
            self.status = Some("already at the scan root".to_owned());
            return;
        };
        self.current = parent;
        self.selected = 0;
        self.offset = 0;
        self.reload();
    }

    fn move_selection(&mut self, delta: isize) {
        if self.rows.is_empty() {
            return;
        }
        let last = self.rows.len() - 1;
        if delta < 0 {
            self.selected = self.selected.saturating_sub(delta.unsigned_abs());
        } else {
            self.selected = (self.selected + delta as usize).min(last);
        }
        self.ensure_visible();
    }

    fn select_first(&mut self) {
        self.selected = 0;
        self.ensure_visible();
    }

    fn select_last(&mut self) {
        self.selected = self.rows.len().saturating_sub(1);
        self.ensure_visible();
    }

    fn toggle_metric(&mut self) {
        let selected = self
            .rows
            .get(self.selected)
            .map(|row| (row.id, row.name.clone()));
        self.metric = self.metric.toggled(self.clone_aware);
        self.reload();
        let Some(position) = selected.and_then(|(id, name)| {
            self.rows
                .iter()
                .position(|row| row.id == id && row.name == name)
        }) else {
            return;
        };
        self.selected = position;
        self.ensure_visible();
    }

    pub(crate) fn set_viewport_height(&mut self, height: usize) {
        self.viewport_height = height.max(1);
        self.ensure_visible();
    }

    fn ensure_visible(&mut self) {
        let height = self.viewport_height.max(1);
        if self.offset > self.selected {
            self.offset = self.selected;
        }
        if self.selected >= self.offset + height {
            self.offset = self.selected + 1 - height;
        }
    }
}

fn run_app(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    path: PathBuf,
    cache: CacheOptions,
    clone_aware: bool,
) -> Result<()> {
    let mut job = Some(ScanJob::start(
        path,
        cache.clone(),
        cache.refresh,
        clone_aware,
    ));
    let mut app: Option<App> = None;

    loop {
        if let Some(result) = job.as_ref().and_then(ScanJob::poll) {
            app = Some(App::new(result?, Metric::Alloc)?);
            job = None;
        }

        if let Some(current_job) = job.as_ref() {
            terminal.draw(|frame| ui::draw_scanning(frame, current_job))?;
        } else if let Some(app) = app.as_mut() {
            terminal.draw(|frame| ui::draw_app(frame, app))?;
        }

        if !event::poll(Duration::from_millis(100))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }

        if job.is_some() {
            if key.code == KeyCode::Char('q') || key.code == KeyCode::Esc || is_ctrl_c(&key) {
                if let Some(current_job) = job.as_ref() {
                    current_job.cancel.store(true, Ordering::Relaxed);
                }
                break;
            }
            continue;
        }

        let Some(current_app) = app.as_mut() else {
            break;
        };
        if is_ctrl_c(&key) {
            break;
        }

        let mut rescan: Option<PathBuf> = None;
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => break,
            KeyCode::Char('j') | KeyCode::Down => current_app.move_selection(1),
            KeyCode::Char('k') | KeyCode::Up => current_app.move_selection(-1),
            KeyCode::PageDown => {
                let page = current_app.viewport_height as isize;
                current_app.move_selection(page);
            }
            KeyCode::PageUp => {
                let page = current_app.viewport_height as isize;
                current_app.move_selection(-page);
            }
            KeyCode::Home | KeyCode::Char('g') => current_app.select_first(),
            KeyCode::End | KeyCode::Char('G') => current_app.select_last(),
            KeyCode::Enter | KeyCode::Char('l') | KeyCode::Right => current_app.enter_selected(),
            KeyCode::Backspace | KeyCode::Char('h') | KeyCode::Left => current_app.go_up(),
            KeyCode::Char('s') => current_app.toggle_metric(),
            KeyCode::Char('r') => current_app.reload(),
            KeyCode::Char('R') => {
                rescan = Some(current_app.tree.root_path().to_path_buf());
            }
            _ => {}
        }

        if let Some(root) = rescan {
            job = Some(ScanJob::start(root, cache.clone(), true, clone_aware));
            app = None;
        }
    }

    Ok(())
}

fn is_ctrl_c(key: &KeyEvent) -> bool {
    key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL)
}
