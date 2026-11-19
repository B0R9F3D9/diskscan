use ratatui::Frame;
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Paragraph};

use diskscan::report::format_bytes;
use diskscan::tree::{DirId, DirTree, NodeFlags};

use super::files::Row;
use super::{App, ScanJob};

pub(crate) fn draw_scanning(frame: &mut Frame, job: &ScanJob) {
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(0),
        Constraint::Length(2),
    ])
    .split(area);
    let stats = job.snapshot();
    let elapsed = job.elapsed();

    let header = Paragraph::new(Text::from(vec![
        Line::from(vec![
            Span::styled(
                "diskscan",
                Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            ),
            Span::raw("  scanning "),
            Span::raw(job.root.display().to_string()),
        ]),
        Line::from(format!(
            "Dirs: {}   Files: {}   Allocated so far: {}   Errors: {}   Elapsed: {:.1}s",
            stats.dirs,
            stats.files,
            format_bytes(stats.alloc),
            stats.errors,
            elapsed.as_secs_f64()
        )),
    ]));
    frame.render_widget(header, chunks[0]);

    let spinner = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let index = (elapsed.as_millis() / 100) as usize % spinner.len();
    let body = Paragraph::new(Text::from(vec![
        Line::from(""),
        Line::from(vec![
            Span::styled(spinner[index], Style::new().fg(Color::Yellow)),
            Span::raw("  walking directories with getattrlistbulk…"),
        ]),
        Line::from(""),
        Line::from("The tree is stored compactly; file lists are read on demand."),
    ]))
    .block(Block::bordered().title(" progress "));
    frame.render_widget(body, chunks[1]);

    let footer = Paragraph::new(Line::from("q / Esc  cancel"));
    frame.render_widget(footer, chunks[2]);
}

pub(crate) fn draw_app(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(0),
        Constraint::Length(2),
    ])
    .split(area);

    let total = app.metric.value(
        app.tree.total_alloc(),
        app.tree.total_logical(),
        app.tree.total_private(),
    );
    let current_node = app.tree.node(app.current);
    let current_value = app.metric.value(
        current_node.alloc,
        current_node.logical,
        current_node.private,
    );
    let path = app.tree.path(app.current).display().to_string();
    let header = Paragraph::new(Text::from(vec![
        Line::from(vec![
            Span::styled(
                "diskscan",
                Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            ),
            Span::raw("  "),
            Span::raw(truncate_left(&path, area.width.saturating_sub(12) as usize)),
        ]),
        Line::from(format!(
            "Total: {}   Here: {}   Dirs: {}   Files: {}   Errors: {}   Metric: {}   Elapsed: {:.1}s",
            format_bytes(total),
            format_bytes(current_value),
            app.stats.dirs,
            app.stats.files,
            app.stats.errors,
            app.metric.label(),
            app.elapsed.as_secs_f64()
        )),
    ]));
    frame.render_widget(header, chunks[0]);

    let main = chunks[1];
    let inner_height = main.height.saturating_sub(2) as usize;
    app.set_viewport_height(inner_height);

    let title = format!(
        " {}  {} ",
        display_name(&app.tree, app.current),
        format_bytes(current_value)
    );
    let block = Block::bordered().title(title);
    let inner = block.inner(main);
    frame.render_widget(block, main);

    let width = inner.width as usize;
    let mut lines: Vec<Line<'static>> = Vec::with_capacity(inner_height);

    if app.rows.is_empty() {
        lines.push(Line::from("empty"));
    } else {
        let end = (app.offset + inner_height).min(app.rows.len());
        for index in app.offset..end {
            let row = &app.rows[index];
            let value = row.value(app.metric);
            let percent = if current_value == 0 {
                0.0
            } else {
                value as f64 / current_value as f64 * 100.0
            };
            let marker = if index == app.selected { ">" } else { " " };
            let name = String::from_utf8_lossy(&row.name);
            let text = format!(
                "{marker} {:>10} {:>5.1}%  {}{}",
                format_bytes(value),
                percent,
                name,
                row_suffix(row)
            );
            let text = truncate_right(&text, width);

            let mut style = if row.is_dir {
                Style::new().fg(Color::Cyan)
            } else {
                Style::new()
            };
            if row.dataless {
                style = style.fg(Color::DarkGray);
            }
            if index == app.selected {
                style = style
                    .bg(Color::Blue)
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD);
            }

            lines.push(Line::from(Span::styled(text, style)));
        }
    }

    frame.render_widget(Paragraph::new(Text::from(lines)), inner);

    let footer = app
        .status
        .as_deref()
        .unwrap_or("q quit   ↑/↓ move   Enter open   Backspace up   s size   r reload   R rescan");
    frame.render_widget(Paragraph::new(Line::from(footer)), chunks[2]);
}

fn display_name(tree: &DirTree, id: DirId) -> String {
    if id == tree.root() {
        tree.root_path().display().to_string()
    } else {
        String::from_utf8_lossy(tree.name(id)).into_owned()
    }
}

fn row_suffix(row: &Row) -> String {
    let mut suffix = String::new();
    if row.is_dir {
        suffix.push('/');
    }
    if row.dataless {
        suffix.push_str(" [dataless]");
    }

    let flags = row.node_flags;
    if flags.contains(NodeFlags::PERM_DENIED) {
        suffix.push_str(" [permission denied]");
    } else if flags.contains(NodeFlags::TRIGGER_SKIPPED) {
        suffix.push_str(" [autofs trigger]");
    } else if flags.contains(NodeFlags::MOUNT_SKIPPED) {
        suffix.push_str(" [mount point]");
    } else if flags.contains(NodeFlags::DEPTH_LIMIT) {
        suffix.push_str(" [depth limit]");
    } else if flags.contains(NodeFlags::IO_ERROR) {
        suffix.push_str(" [io error]");
    } else if flags.contains(NodeFlags::FIRMLINK) {
        suffix.push_str(" [firmlink]");
    }

    suffix
}

fn truncate_left(text: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let length = text.chars().count();
    if length <= width {
        return text.to_owned();
    }
    let tail: String = text.chars().skip(length - width + 1).collect();
    format!("…{tail}")
}

fn truncate_right(text: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let length = text.chars().count();
    if length <= width {
        return text.to_owned();
    }
    let mut output: String = text.chars().take(width - 1).collect();
    output.push('…');
    output
}
