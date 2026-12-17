use anstyle::{AnsiColor, Color, Effects, Style};
use std::{
    env,
    io::{self, IsTerminal, Write},
    path::Path,
};

pub fn stdout_color() -> bool {
    color_enabled(io::stdout().is_terminal())
}

pub fn stderr_color() -> bool {
    color_enabled(io::stderr().is_terminal())
}

pub fn stdout_is_pretty() -> bool {
    stdout_color() || io::stdout().is_terminal()
}

fn color_enabled(is_tty: bool) -> bool {
    if env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if env::var_os("CLICOLOR").is_some_and(|v| v == "0") {
        return false;
    }
    if env::var_os("CLICOLOR_FORCE").is_some_and(|v| !v.is_empty() && v != "0")
        || env::var_os("AP_FORCE_COLOR").is_some_and(|v| !v.is_empty() && v != "0")
    {
        return true;
    }
    is_tty
}

pub fn style_bold() -> Style {
    Style::new().bold()
}

pub fn style_dim() -> Style {
    Style::new().dimmed()
}

pub fn style_cyan() -> Style {
    Style::new().fg_color(Some(Color::Ansi(AnsiColor::Cyan)))
}

pub fn style_cyan_bold() -> Style {
    style_cyan().bold()
}

pub fn style_green() -> Style {
    Style::new().fg_color(Some(Color::Ansi(AnsiColor::Green)))
}

pub fn style_green_bold() -> Style {
    style_green().bold()
}

pub fn style_yellow() -> Style {
    Style::new().fg_color(Some(Color::Ansi(AnsiColor::Yellow)))
}

pub fn style_red() -> Style {
    Style::new().fg_color(Some(Color::Ansi(AnsiColor::Red)))
}

pub fn style_red_bold() -> Style {
    style_red().bold()
}

pub fn paint(text: &str, style: Style, color: bool) -> String {
    if color {
        format!("{style}{text}{style:#}")
    } else {
        text.to_owned()
    }
}

pub fn clap_styles() -> clap::builder::Styles {
    clap::builder::Styles::styled()
        .header(Style::new().bold().fg_color(Some(Color::Ansi(AnsiColor::Cyan))))
        .usage(Style::new().bold().fg_color(Some(Color::Ansi(AnsiColor::Cyan))))
        .literal(Style::new().bold())
        .placeholder(Style::new().fg_color(Some(Color::Ansi(AnsiColor::Yellow))))
        .valid(Style::new().bold().fg_color(Some(Color::Ansi(AnsiColor::Green))))
        .invalid(Style::new().bold().fg_color(Some(Color::Ansi(AnsiColor::Red))))
        .error(Style::new().bold().fg_color(Some(Color::Ansi(AnsiColor::Red))))
}

pub fn sanitize(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch != '\n'
            && (ch.is_control()
                || matches!(
                    ch,
                    '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                ))
        {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(ch)));
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn write_styled(text: &str) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(text.as_bytes())?;
    stdout.flush()
}

pub struct Cell {
    pub text: String,
    pub style: Option<Style>,
}

impl Cell {
    pub fn plain(text: impl Into<String>) -> Self {
        Self {
            text: sanitize(&text.into()),
            style: None,
        }
    }

    pub fn styled(text: impl Into<String>, style: Style) -> Self {
        Self {
            text: sanitize(&text.into()),
            style: Some(style),
        }
    }

    pub fn dim(text: impl Into<String>) -> Self {
        Self::styled(text, style_dim())
    }

    pub fn status(status: &str) -> Self {
        let (dot, style) = match status {
            "running" | "active" | "applied" | "ok" | "ready" => ("●", style_green()),
            "starting" | "suspended" | "pending" | "deferred" | "stopping" => ("◌", style_yellow()),
            "exited" | "ended" | "archived" | "stopped" => ("○", style_dim()),
            "failed" | "expired" | "rejected" | "error" => ("✖", style_red()),
            _ => ("•", Style::new()),
        };
        Self::styled(format!("{dot} {status}"), style)
    }

    fn width(&self) -> usize {
        self.text.chars().count()
    }
}

pub struct Table {
    headers: Vec<String>,
    rows: Vec<Vec<Cell>>,
}

impl Table {
    pub fn new(headers: &[&str]) -> Self {
        Self {
            headers: headers.iter().map(|h| (*h).to_owned()).collect(),
            rows: Vec::new(),
        }
    }

    pub fn push(&mut self, row: Vec<Cell>) {
        self.rows.push(row);
    }

    pub fn render(&self, color: bool) -> String {
        let cols = self.headers.len();
        let mut widths: Vec<usize> = self.headers.iter().map(|h| h.chars().count()).collect();
        for row in &self.rows {
            for (i, cell) in row.iter().enumerate().take(cols) {
                widths[i] = widths[i].max(cell.width());
            }
        }

        let mut out = String::new();
        let header_style = Style::new().effects(Effects::BOLD | Effects::DIMMED);
        for (i, header) in self.headers.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            let padded = if i + 1 < cols {
                format!("{header:<width$}", width = widths[i])
            } else {
                header.clone()
            };
            out.push_str(&paint(&padded, header_style, color));
        }
        out.push('\n');

        for row in &self.rows {
            for (i, cell) in row.iter().enumerate().take(cols) {
                if i > 0 {
                    out.push_str("  ");
                }
                let text = match cell.style {
                    Some(style) => paint(&cell.text, style, color),
                    None => cell.text.clone(),
                };
                out.push_str(&text);
                if i + 1 < cols {
                    let pad = widths[i].saturating_sub(cell.width());
                    for _ in 0..pad {
                        out.push(' ');
                    }
                }
            }
            out.push('\n');
        }
        out
    }
}

pub fn render_top_level_help(home: Option<&Path>, color: bool) -> String {
    let mut out = String::new();
    let title = paint("ap", style_cyan_bold(), color);
    let version = paint(concat!("v", env!("CARGO_PKG_VERSION")), style_dim(), color);
    out.push_str(&format!("{title} {version} — Agent Plane CLI\n"));

    if let Some(home) = home {
        let configured = home.join("client.json").exists() || home.join("cluster").exists();
        if configured {
            let badge = paint("●", style_green(), color);
            let path = paint(&home.display().to_string(), style_dim(), color);
            out.push_str(&format!("  {badge} Home: {path}\n"));
        } else {
            let hint_label = paint("tip:", style_yellow(), color);
            out.push_str(&format!(
                "  {hint_label} No local plane configured yet. Run {} to get started.\n",
                paint("ap init", style_bold(), color)
            ));
        }
    }

    let section = |buf: &mut String, heading: &str| {
        buf.push('\n');
        buf.push_str(&paint(heading, style_cyan_bold(), color));
        buf.push('\n');
    };
    let entry = |buf: &mut String, cmd: &str, desc: &str| {
        let cmd_str = paint(cmd, style_bold(), color);
        let pad = 28usize.saturating_sub(cmd.chars().count());
        buf.push_str("  ");
        buf.push_str(&cmd_str);
        for _ in 0..pad {
            buf.push(' ');
        }
        buf.push_str(desc);
        buf.push('\n');
    };

    section(&mut out, "Launch a session");
    entry(
        &mut out,
        "ap <claude|pi|codex|agy>",
        "Start a hosted harness in the current repo (or scratch)",
    );
    entry(
        &mut out,
        "ap",
        "Launch using a trusted .agent-plane in this directory",
    );

    section(&mut out, "Sessions");
    entry(&mut out, "sessions", "List sessions (--json)");
    entry(&mut out, "resume [SESSION_ID]", "Attach to or resume a session");
    entry(&mut out, "inspect <SESSION_ID>", "Show session metadata and status");
    entry(&mut out, "transcript <SESSION_ID>", "Read or export session transcript");
    entry(&mut out, "share <SESSION_ID>", "Share session transcript via viewer URL");
    entry(&mut out, "prompt <SESSION_ID>", "Send a prompt to a running session");
    entry(&mut out, "end <SESSION_ID>", "End a session");
    entry(&mut out, "suspend | discard <ID>", "Suspend an active or discard a deferred session");
    entry(&mut out, "new", "Start a session with explicit flags");

    section(&mut out, "Workspaces & Previews");
    entry(&mut out, "workspace", "Manage sandboxes (list, start, wake, suspend, archive)");
    entry(&mut out, "preview", "Manage preview URLs (start, list, revoke)");
    entry(&mut out, "run", "Run a one-off shell command in a sandbox");
    entry(&mut out, "snapshot <PROJECT>", "Build a project snapshot from its default branch");
    entry(&mut out, "sandbox <ID>", "Check status and output of a sandbox");
    entry(&mut out, "cancel <SANDBOX_ID>", "Cancel a standalone `ap run` sandbox");
    entry(&mut out, "trust [PATH]", "Trust a .agent-plane file for bare `ap` launches");

    section(&mut out, "Admin & Catalog");
    entry(&mut out, "route", "Manage inference routes (add, list)");
    entry(&mut out, "credential", "Manage credentials (add, login, plan, list)");
    entry(&mut out, "catalog", "Validate and check template catalogs");
    entry(&mut out, "models", "Preview resolved models for a template");
    entry(&mut out, "proposals", "Review and approve/reject catalog proposals");
    entry(&mut out, "doctor", "Check local catalog, credentials, and MCP health");

    section(&mut out, "Appliance & Host");
    entry(&mut out, "init", "Initialize a local single-machine Agent Plane");
    entry(&mut out, "install | deploy | upgrade", "Install, deploy, or upgrade an appliance");
    entry(&mut out, "start | status | stop", "Control local appliance or daemon services");
    entry(&mut out, "completions <SHELL>", "Generate shell completions (bash, zsh, fish)");

    out.push('\n');
    out.push_str(&format!(
        "{}  {} for global options, or {} for command details.\n",
        paint("Usage:", style_cyan_bold(), color),
        paint("ap --home <PATH> <COMMAND>", style_dim(), color),
        paint("ap <command> --help", style_bold(), color),
    ));

    out
}

pub fn render_error(err: &anyhow::Error, home: Option<&Path>, verbose: bool) {
    let color = stderr_color();
    let debug = verbose || env::var_os("AP_DEBUG").is_some_and(|v| !v.is_empty() && v != "0");

    let top = err.to_string();
    let label = paint("error:", style_red_bold(), color);
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "{label} {top}");

    if debug {
        for cause in err.chain().skip(1) {
            let cause_label = paint("  caused by:", style_dim(), color);
            let _ = writeln!(stderr, "{cause_label} {cause}");
        }
    } else {
        for cause in err.chain().skip(1) {
            let msg = cause.to_string();
            if is_noisy_os_error(&top, &msg) {
                continue;
            }
            let cause_label = paint("  caused by:", style_dim(), color);
            let _ = writeln!(stderr, "{cause_label} {msg}");
        }
    }

    if let Some(hint) = hint_for_error(err, home) {
        let hint_label = paint("hint:", style_cyan_bold(), color);
        let _ = writeln!(stderr, "{hint_label} {hint}");
    }
}

fn is_noisy_os_error(top: &str, cause: &str) -> bool {
    if cause.contains("os error 2")
        && (top.contains("opening client home") || top.contains("opening appliance home"))
    {
        return true;
    }
    false
}

fn hint_for_error(err: &anyhow::Error, home: Option<&Path>) -> Option<String> {
    let full = format!("{err:#}");
    let home_display = home
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "~/.agent-plane-appliance".to_owned());

    if full.contains("opening client home") {
        return Some(format!(
            "No client configured in {home_display}. Run `ap init` or pass `--home <PATH>`."
        ));
    }
    if full.contains("opening appliance home") {
        return Some(format!(
            "No appliance found in {home_display}. Run `ap init` (local) or `ap install` (Nomad), or pass `--home <PATH>`."
        ));
    }
    if full.contains("untrusted") || full.contains("modified .agent-plane") {
        return Some(
            "Run `ap trust` in this directory to trust its `.agent-plane` file.".to_owned(),
        );
    }
    if full.contains("Connection refused") || full.contains("error sending request") {
        return Some(
            "Check that your plane is running with `ap status` or `ap doctor`.".to_owned(),
        );
    }
    None
}
