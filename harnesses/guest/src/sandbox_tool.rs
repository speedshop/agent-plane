use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        process::ExitStatusExt,
    },
    path::{Component, Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    sync::mpsc,
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

const DEFAULT_MAX_LINES: usize = 2000;
const DEFAULT_MAX_BYTES: usize = 50 * 1024;
const MAX_EDIT_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_SYMLINK_HOPS: usize = 40;
const DIFF_CONTEXT_LINES: usize = 4;
const DIFF_WINDOW_MARGIN_LINES: usize = 32;

#[derive(Deserialize)]
struct ToolRequest {
    tool: String,
    arguments: Value,
}

#[derive(Serialize)]
struct WorkerResponse {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TruncatedBy {
    Lines,
    Bytes,
}

struct TruncationResult {
    content: String,
    truncated: bool,
    truncated_by: Option<TruncatedBy>,
    output_lines: usize,
    output_bytes: usize,
    last_line_partial: bool,
    first_line_exceeds_limit: bool,
}

#[allow(unsafe_code)]
fn sync_filesystem() {
    // SAFETY: `sync` takes no arguments and flushes kernel filesystem buffers.
    unsafe {
        libc::sync();
    }
}

fn format_size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1}MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn split_lines_for_counting(content: &str) -> Vec<&str> {
    if content.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&str> = content.split('\n').collect();
    if content.ends_with('\n') {
        lines.pop();
    }
    lines
}

fn truncate_str_from_end(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len() - max_bytes;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

fn truncate_head(content: &str, max_lines: usize, max_bytes: usize) -> TruncationResult {
    let total_bytes = content.len();
    let lines = split_lines_for_counting(content);
    let total_lines = lines.len();

    if total_lines <= max_lines && total_bytes <= max_bytes {
        return TruncationResult {
            content: content.to_string(),
            truncated: false,
            truncated_by: None,
            output_lines: total_lines,
            output_bytes: total_bytes,
            last_line_partial: false,
            first_line_exceeds_limit: false,
        };
    }

    if let Some(first) = lines.first()
        && first.len() > max_bytes
    {
        return TruncationResult {
            content: String::new(),
            truncated: true,
            truncated_by: Some(TruncatedBy::Bytes),
            output_lines: 0,
            output_bytes: 0,
            last_line_partial: false,
            first_line_exceeds_limit: true,
        };
    }

    let mut out_lines: Vec<&str> = Vec::new();
    let mut out_bytes = 0usize;
    let mut truncated_by = TruncatedBy::Lines;

    for (i, line) in lines.iter().enumerate().take(max_lines) {
        let line_bytes = line.len() + usize::from(i > 0);
        if out_bytes + line_bytes > max_bytes {
            truncated_by = TruncatedBy::Bytes;
            break;
        }
        out_lines.push(line);
        out_bytes += line_bytes;
    }

    if out_lines.len() >= max_lines && out_bytes <= max_bytes {
        truncated_by = TruncatedBy::Lines;
    }

    let out_content = out_lines.join("\n");
    let final_bytes = out_content.len();
    TruncationResult {
        content: out_content,
        truncated: true,
        truncated_by: Some(truncated_by),
        output_lines: out_lines.len(),
        output_bytes: final_bytes,
        last_line_partial: false,
        first_line_exceeds_limit: false,
    }
}

fn truncate_tail(content: &str, max_lines: usize, max_bytes: usize) -> TruncationResult {
    let total_bytes = content.len();
    let lines = split_lines_for_counting(content);
    let total_lines = lines.len();

    if total_lines <= max_lines && total_bytes <= max_bytes {
        return TruncationResult {
            content: content.to_string(),
            truncated: false,
            truncated_by: None,
            output_lines: total_lines,
            output_bytes: total_bytes,
            last_line_partial: false,
            first_line_exceeds_limit: false,
        };
    }

    let mut out_lines: Vec<&str> = Vec::new();
    let mut out_bytes = 0usize;
    let mut truncated_by = TruncatedBy::Lines;
    let mut last_line_partial = false;

    for line in lines.iter().rev() {
        if out_lines.len() >= max_lines {
            break;
        }
        let sep = usize::from(!out_lines.is_empty());
        let line_bytes = line.len() + sep;
        if out_bytes + line_bytes > max_bytes {
            truncated_by = TruncatedBy::Bytes;
            let remaining = max_bytes.saturating_sub(out_bytes + sep);
            let only_blank_after =
                !line.trim().is_empty() && out_lines.iter().all(|l| l.trim().is_empty());
            if (out_lines.is_empty() || only_blank_after) && remaining > 0 {
                let partial = truncate_str_from_end(line, remaining);
                out_lines.push(partial);
                out_bytes += partial.len() + sep;
                last_line_partial = true;
            }
            break;
        }
        out_lines.push(line);
        out_bytes += line_bytes;
    }

    if out_lines.len() >= max_lines && out_bytes <= max_bytes {
        truncated_by = TruncatedBy::Lines;
    }

    out_lines.reverse();
    let out_content = out_lines.join("\n");
    let final_bytes = out_content.len();
    TruncationResult {
        content: out_content,
        truncated: true,
        truncated_by: Some(truncated_by),
        output_lines: out_lines.len(),
        output_bytes: final_bytes,
        last_line_partial,
        first_line_exceeds_limit: false,
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    normalized
}

fn resolve_path(base: &Path, raw: &str) -> Result<PathBuf> {
    let mut current = lexical_normalize(&base.join(raw));
    for _ in 0..MAX_SYMLINK_HOPS {
        let mut existing = current.as_path();
        let mut tail = Vec::new();

        loop {
            match fs::symlink_metadata(existing) {
                Ok(meta) => {
                    if let Ok(canon) = fs::canonicalize(existing) {
                        let mut result = canon;
                        for part in tail.into_iter().rev() {
                            result.push(part);
                        }
                        return Ok(result);
                    }
                    if meta.file_type().is_symlink() {
                        let target = fs::read_link(existing)?;
                        let next_base = existing.parent().unwrap_or_else(|| Path::new("/"));
                        let mut rebuilt = lexical_normalize(&next_base.join(target));
                        for part in tail.into_iter().rev() {
                            rebuilt.push(part);
                        }
                        current = lexical_normalize(&rebuilt);
                        break;
                    }
                    bail!("path outside workspace");
                }
                Err(_) => match (existing.parent(), existing.file_name()) {
                    (Some(parent), Some(name)) => {
                        tail.push(name.to_os_string());
                        existing = parent;
                    }
                    _ => return Ok(current),
                },
            }
        }
    }
    bail!("too many symlink levels");
}

fn workspace_path(root: &Path, raw: &str) -> Result<PathBuf> {
    let resolved = resolve_path(root, raw)?;
    ensure!(
        resolved.starts_with(root) && resolved != root,
        "path outside workspace"
    );
    Ok(resolved)
}

fn read_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take((max_bytes + 1) as u64).read_to_end(&mut buf)?;
    ensure!(
        buf.len() <= max_bytes,
        "file exceeds {}",
        format_size(max_bytes)
    );
    Ok(buf)
}

fn parse_optional_positive_usize(args: &Value, key: &str) -> Result<Option<usize>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|&n| n >= 1)
                .with_context(|| format!("invalid {key}"))?;
            Ok(Some(n))
        }
    }
}

fn read_file_pi(
    path: &Path,
    raw_path: &str,
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);

    let start_line = offset.map_or(0, |o| o.saturating_sub(1));
    let start_line_display = start_line + 1;
    let end_line = limit.map_or(usize::MAX, |l| start_line.saturating_add(l));

    let mut stored_lines: Vec<String> = Vec::new();
    let mut stored_bytes = 0usize;
    let mut stored_past_caps = false;
    let mut first_line_bytes = 0usize;
    let mut selected_lines = 0usize;
    let mut line_idx = 0usize;
    let mut ended_with_newline = false;
    let mut saw_any_bytes = false;
    let mut raw_line = Vec::new();

    loop {
        raw_line.clear();
        let n = reader.read_until(b'\n', &mut raw_line)?;
        if n == 0 {
            break;
        }
        saw_any_bytes = true;
        let has_nl = raw_line.last() == Some(&b'\n');
        ended_with_newline = has_nl;
        let slice = if has_nl {
            &raw_line[..raw_line.len() - 1]
        } else {
            &raw_line[..]
        };

        let selected = line_idx >= start_line && line_idx < end_line;
        if selected {
            let line_str = std::str::from_utf8(slice).context("file is not valid UTF-8")?;
            if selected_lines == 0 {
                first_line_bytes = line_str.len();
            }
            if !stored_past_caps {
                if stored_lines.len() > DEFAULT_MAX_LINES || stored_bytes > DEFAULT_MAX_BYTES {
                    stored_past_caps = true;
                } else {
                    let stored_text = if line_str.len() > DEFAULT_MAX_BYTES {
                        String::new()
                    } else {
                        line_str.to_string()
                    };
                    stored_bytes += stored_text.len() + usize::from(!stored_lines.is_empty());
                    stored_lines.push(stored_text);
                }
            }
            selected_lines += 1;
        } else {
            let _ = std::str::from_utf8(slice).context("file is not valid UTF-8")?;
        }
        line_idx += 1;
    }

    let total_file_lines = if !saw_any_bytes {
        1
    } else if ended_with_newline {
        if line_idx >= start_line && line_idx < end_line && !stored_past_caps {
            stored_lines.push(String::new());
        }
        line_idx + 1
    } else {
        line_idx
    };

    if start_line >= total_file_lines {
        bail!(
            "Offset {} is beyond end of file ({total_file_lines} lines total)",
            offset.unwrap_or(start_line_display)
        );
    }

    if first_line_bytes > DEFAULT_MAX_BYTES {
        return Ok(format!(
            "[Line {start_line_display} is {}, exceeds {} limit. Use bash: sed -n '{start_line_display}p' {raw_path} | head -c {DEFAULT_MAX_BYTES}]",
            format_size(first_line_bytes),
            format_size(DEFAULT_MAX_BYTES)
        ));
    }

    let joined = stored_lines.join("\n");
    let truncation = truncate_head(&joined, DEFAULT_MAX_LINES, DEFAULT_MAX_BYTES);
    let user_limited_lines =
        limit.map(|l| start_line.saturating_add(l).min(total_file_lines) - start_line);

    if truncation.first_line_exceeds_limit {
        return Ok(format!(
            "[Line {start_line_display} is {}, exceeds {} limit. Use bash: sed -n '{start_line_display}p' {raw_path} | head -c {DEFAULT_MAX_BYTES}]",
            format_size(first_line_bytes),
            format_size(DEFAULT_MAX_BYTES)
        ));
    }

    if truncation.truncated {
        let end_line_display = start_line_display + truncation.output_lines.saturating_sub(1);
        let next_offset = end_line_display + 1;
        let suffix = match truncation.truncated_by {
            Some(TruncatedBy::Lines) => format!(
                "\n\n[Showing lines {start_line_display}-{end_line_display} of {total_file_lines}. Use offset={next_offset} to continue.]"
            ),
            _ => format!(
                "\n\n[Showing lines {start_line_display}-{end_line_display} of {total_file_lines} ({} limit). Use offset={next_offset} to continue.]",
                format_size(DEFAULT_MAX_BYTES)
            ),
        };
        return Ok(format!("{}{suffix}", truncation.content));
    }

    if let Some(limited) = user_limited_lines
        && start_line + limited < total_file_lines
    {
        let remaining = total_file_lines - (start_line + limited);
        let next_offset = start_line + limited + 1;
        return Ok(format!(
            "{}\n\n[{remaining} more lines in file. Use offset={next_offset} to continue.]",
            truncation.content
        ));
    }

    Ok(truncation.content)
}

fn split_bom(raw: &str) -> (&str, &str) {
    if let Some(rest) = raw.strip_prefix('\u{feff}') {
        ("\u{feff}", rest)
    } else {
        ("", raw)
    }
}

fn normalize_to_lf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

fn normalize_for_fuzzy_match(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (idx, line) in text.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        for ch in line.trim_end().chars() {
            match ch {
                '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' => out.push('\''),
                '\u{201C}' | '\u{201D}' | '\u{201E}' | '\u{201F}' => out.push('"'),
                '\u{2010}'..='\u{2015}' | '\u{2212}' => out.push('-'),
                '\u{00A0}' | '\u{2002}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}' => {
                    out.push(' ');
                }
                other => out.push(other),
            }
        }
    }
    out
}

fn get_line_spans(content: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut start = 0usize;
    for (idx, b) in content.bytes().enumerate() {
        if b == b'\n' {
            spans.push((start, idx + 1));
            start = idx + 1;
        }
    }
    if start < content.len() {
        spans.push((start, content.len()));
    }
    spans
}

fn widen_replacement_to_lines(
    original_lf: &str,
    fuzzy_lf: &str,
    match_index: usize,
    match_len: usize,
    new_text: &str,
) -> Result<(usize, usize, String)> {
    let orig_spans = get_line_spans(original_lf);
    let fuzzy_spans = get_line_spans(fuzzy_lf);
    ensure!(
        orig_spans.len() == fuzzy_spans.len(),
        "Cannot preserve unchanged lines because the base content has a different line count."
    );
    let match_end = match_index + match_len;
    let start_line = fuzzy_spans
        .iter()
        .position(|&(s, e)| match_index >= s && match_index < e)
        .context("Replacement range is outside the base content.")?;
    let mut end_line = start_line;
    while end_line < fuzzy_spans.len() && fuzzy_spans[end_line].1 < match_end {
        end_line += 1;
    }
    ensure!(
        end_line < fuzzy_spans.len(),
        "Replacement range is outside the base content."
    );

    let group_start = fuzzy_spans[start_line].0;
    let group_end = fuzzy_spans[end_line].1;
    let rel_start = match_index - group_start;
    let rel_end = rel_start + match_len;
    let mut replaced_group = String::with_capacity(group_end - group_start + new_text.len());
    replaced_group.push_str(&fuzzy_lf[group_start..group_start + rel_start]);
    replaced_group.push_str(new_text);
    replaced_group.push_str(&fuzzy_lf[group_start + rel_end..group_end]);

    let orig_start = orig_spans[start_line].0;
    let orig_end = orig_spans[end_line].1;
    Ok((orig_start, orig_end - orig_start, replaced_group))
}

fn get_line_ending_at(content: &str, offset: usize) -> &'static str {
    let bytes = content.as_bytes();
    let lf = bytes[offset..]
        .iter()
        .position(|&b| b == b'\n')
        .map(|p| offset + p)
        .or_else(|| bytes[..offset].iter().rposition(|&b| b == b'\n'));
    match lf {
        None => {
            if bytes.contains(&b'\r') {
                "\r"
            } else {
                "\n"
            }
        }
        Some(pos) => {
            if pos > 0 && bytes[pos - 1] == b'\r' {
                "\r\n"
            } else {
                "\n"
            }
        }
    }
}

fn apply_replacement_to_original(
    original: &str,
    match_index: usize,
    match_len: usize,
    new_text: &str,
) -> String {
    let bytes = original.as_bytes();
    let mut crlf_positions = Vec::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\r' && bytes[i + 1] == b'\n' {
            crlf_positions.push(i);
            i += 2;
        } else {
            i += 1;
        }
    }

    let to_original = |norm_offset: usize| -> usize {
        let mut crlf_before = 0usize;
        for &pos in &crlf_positions {
            if pos - crlf_before < norm_offset {
                crlf_before += 1;
            } else {
                break;
            }
        }
        norm_offset + crlf_before
    };

    let start = to_original(match_index);
    let end = to_original(match_index + match_len);
    let ending = get_line_ending_at(original, start);
    let adjusted_new = if ending == "\n" {
        new_text.to_string()
    } else {
        new_text.replace('\n', ending)
    };

    let mut out = String::with_capacity(original.len() + adjusted_new.len());
    let mut ends_with_cr = false;
    let mut push_part = |part: &str| {
        if part.is_empty() {
            return;
        }
        if ends_with_cr && part.starts_with('\n') {
            out.push('\n');
        }
        out.push_str(part);
        ends_with_cr = part.ends_with('\r');
    };
    push_part(&original[..start]);
    push_part(&adjusted_new);
    push_part(&original[end..]);
    out
}

fn line_start_before(text: &str, offset: usize) -> usize {
    if offset == 0 {
        return 0;
    }
    text[..offset].rfind('\n').map_or(0, |p| p + 1)
}

#[derive(Clone, Copy)]
enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

fn diff_lines_lcs<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<DiffOp<'a>> {
    let mut prefix = 0usize;
    while prefix < old.len() && prefix < new.len() && old[prefix] == new[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix + prefix < old.len()
        && suffix + prefix < new.len()
        && old[old.len() - 1 - suffix] == new[new.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_mid = &old[prefix..old.len() - suffix];
    let new_mid = &new[prefix..new.len() - suffix];

    let mut ops = Vec::with_capacity(old.len() + new.len());
    for &line in &old[..prefix] {
        ops.push(DiffOp::Equal(line));
    }

    if old_mid.len().saturating_mul(new_mid.len()) <= 4_000_000 {
        let m = old_mid.len();
        let n = new_mid.len();
        let cols = n + 1;
        let mut dp = vec![0u32; (m + 1) * cols];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i * cols + j] = if old_mid[i] == new_mid[j] {
                    dp[(i + 1) * cols + (j + 1)] + 1
                } else {
                    dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
                };
            }
        }
        let mut i = 0;
        let mut j = 0;
        while i < m && j < n {
            if old_mid[i] == new_mid[j] {
                ops.push(DiffOp::Equal(old_mid[i]));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
                ops.push(DiffOp::Delete(old_mid[i]));
                i += 1;
            } else {
                ops.push(DiffOp::Insert(new_mid[j]));
                j += 1;
            }
        }
        while i < m {
            ops.push(DiffOp::Delete(old_mid[i]));
            i += 1;
        }
        while j < n {
            ops.push(DiffOp::Insert(new_mid[j]));
            j += 1;
        }
    } else {
        for &line in old_mid {
            ops.push(DiffOp::Delete(line));
        }
        for &line in new_mid {
            ops.push(DiffOp::Insert(line));
        }
    }

    for &line in &old[old.len() - suffix..] {
        ops.push(DiffOp::Equal(line));
    }
    ops
}

fn generate_unified_diff(
    raw_path: &str,
    base_content: &str,
    new_content: &str,
    match_index: usize,
    match_len: usize,
    new_text_len: usize,
) -> String {
    let match_end = match_index + match_len;
    let mut win_start = line_start_before(base_content, match_index);
    for _ in 0..DIFF_WINDOW_MARGIN_LINES {
        if win_start == 0 {
            break;
        }
        win_start = line_start_before(base_content, win_start - 1);
    }

    let mut win_end = match_end;
    for i in 0..=DIFF_WINDOW_MARGIN_LINES {
        if win_end >= base_content.len() {
            break;
        }
        let search_from = if i == 0 {
            match_end.saturating_sub(1).max(match_index)
        } else {
            win_end
        };
        win_end = base_content[search_from..]
            .find('\n')
            .map_or(base_content.len(), |p| search_from + p + 1);
    }

    let old_line_offset = base_content[..win_start]
        .bytes()
        .filter(|&b| b == b'\n')
        .count();
    let new_win_end = win_end + new_text_len - match_len;

    let old_slice = &base_content[win_start..win_end];
    let new_slice = &new_content[win_start..new_win_end];
    let old_lines = split_lines_for_counting(old_slice);
    let new_lines = split_lines_for_counting(new_slice);
    let ops = diff_lines_lcs(&old_lines, &new_lines);

    let mut change_indices = Vec::new();
    for (idx, op) in ops.iter().enumerate() {
        if !matches!(op, DiffOp::Equal(_)) {
            change_indices.push(idx);
        }
    }
    if change_indices.is_empty() {
        return format!("--- {raw_path}\n+++ {raw_path}\n");
    }

    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for &idx in &change_indices {
        let h_start = idx.saturating_sub(DIFF_CONTEXT_LINES);
        let h_end = (idx + DIFF_CONTEXT_LINES + 1).min(ops.len());
        if let Some(last) = hunks.last_mut()
            && h_start <= last.1
        {
            last.1 = last.1.max(h_end);
        } else {
            hunks.push((h_start, h_end));
        }
    }

    let mut out = format!("--- {raw_path}\n+++ {raw_path}\n");
    for (h_start, h_end) in hunks {
        let mut old_before = 0usize;
        let mut new_before = 0usize;
        for op in &ops[..h_start] {
            match op {
                DiffOp::Equal(_) => {
                    old_before += 1;
                    new_before += 1;
                }
                DiffOp::Delete(_) => old_before += 1,
                DiffOp::Insert(_) => new_before += 1,
            }
        }
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        for op in &ops[h_start..h_end] {
            match op {
                DiffOp::Equal(_) => {
                    old_count += 1;
                    new_count += 1;
                }
                DiffOp::Delete(_) => old_count += 1,
                DiffOp::Insert(_) => new_count += 1,
            }
        }
        let old_start = old_line_offset + old_before + 1;
        let new_start = old_line_offset + new_before + 1;
        out.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        ));
        for op in &ops[h_start..h_end] {
            match op {
                DiffOp::Equal(l) => {
                    out.push(' ');
                    out.push_str(l);
                    out.push('\n');
                }
                DiffOp::Delete(l) => {
                    out.push('-');
                    out.push_str(l);
                    out.push('\n');
                }
                DiffOp::Insert(l) => {
                    out.push('+');
                    out.push_str(l);
                    out.push('\n');
                }
            }
        }
    }

    let capped = truncate_head(&out, DEFAULT_MAX_LINES, DEFAULT_MAX_BYTES);
    capped.content
}

fn edit_file_pi(
    path: &Path,
    raw_path: &str,
    old_text: &str,
    new_text: &str,
    fsync_file: bool,
) -> Result<String> {
    let data = read_bounded(path, MAX_EDIT_FILE_BYTES)?;
    let raw_content = String::from_utf8(data).context("file is not valid UTF-8")?;
    let (bom, content) = split_bom(&raw_content);
    let normalized_content = normalize_to_lf(content);
    let old_lf = normalize_to_lf(old_text);
    let new_lf = normalize_to_lf(new_text);

    ensure!(!old_lf.is_empty(), "oldText must not be empty in {raw_path}.");

    let (used_fuzzy, match_index, match_len, base_for_match) =
        if let Some(exact_idx) = normalized_content.find(&old_lf) {
            (false, exact_idx, old_lf.len(), normalized_content.clone())
        } else {
            let fuzzy_content = normalize_for_fuzzy_match(&normalized_content);
            let fuzzy_old = normalize_for_fuzzy_match(&old_lf);
            let Some(fuzzy_idx) = fuzzy_content.find(&fuzzy_old) else {
                bail!(
                    "Could not find the exact text in {raw_path}. The old text must match exactly including all whitespace and newlines."
                );
            };
            (true, fuzzy_idx, fuzzy_old.len(), fuzzy_content)
        };

    let fuzzy_base = if used_fuzzy {
        base_for_match.clone()
    } else {
        normalize_for_fuzzy_match(&normalized_content)
    };
    let fuzzy_old = normalize_for_fuzzy_match(&old_lf);
    let occurrences = if fuzzy_old.is_empty() {
        0
    } else {
        fuzzy_base.matches(&fuzzy_old).count()
    };
    if occurrences > 1 {
        bail!(
            "Found {occurrences} occurrences of the text in {raw_path}. The text must be unique. Please provide more context to make it unique."
        );
    }

    let (rep_index, rep_len, rep_new) = if used_fuzzy {
        widen_replacement_to_lines(
            &normalized_content,
            &base_for_match,
            match_index,
            match_len,
            &new_lf,
        )?
    } else {
        (match_index, match_len, new_lf)
    };

    let mut new_content =
        String::with_capacity(normalized_content.len() - rep_len + rep_new.len());
    new_content.push_str(&normalized_content[..rep_index]);
    new_content.push_str(&rep_new);
    new_content.push_str(&normalized_content[rep_index + rep_len..]);

    if new_content == normalized_content {
        bail!(
            "No changes made to {raw_path}. The replacement produced identical content. This might indicate an issue with special characters or the text not existing as expected."
        );
    }

    let diff = generate_unified_diff(
        raw_path,
        &normalized_content,
        &new_content,
        rep_index,
        rep_len,
        rep_new.len(),
    );

    let body = if content == normalized_content {
        new_content
    } else {
        apply_replacement_to_original(content, rep_index, rep_len, &rep_new)
    };
    let mut final_content = String::with_capacity(bom.len() + body.len());
    final_content.push_str(bom);
    final_content.push_str(&body);
    write_synced(path, final_content.as_bytes(), fsync_file)?;

    Ok(diff)
}

fn write_synced(path: &Path, data: &[u8], fsync_file: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = File::create(path)?;
    file.write_all(data)?;
    file.flush()?;
    if fsync_file {
        file.sync_all()?;
    }
    Ok(())
}

fn run_file_op(root: &Path, req: &ToolRequest, fsync_file: bool) -> Result<String> {
    let raw_path = req
        .arguments
        .get("path")
        .and_then(Value::as_str)
        .context("missing path")?;
    let path = workspace_path(root, raw_path)?;
    match req.tool.as_str() {
        "write" => {
            let content = req
                .arguments
                .get("content")
                .and_then(Value::as_str)
                .context("missing content")?;
            write_synced(&path, content.as_bytes(), fsync_file)?;
            Ok(String::new())
        }
        "read" => {
            let offset = parse_optional_positive_usize(&req.arguments, "offset")?;
            let limit = parse_optional_positive_usize(&req.arguments, "limit")?;
            read_file_pi(&path, raw_path, offset, limit)
        }
        "edit" => {
            let old_text = req
                .arguments
                .get("oldText")
                .and_then(Value::as_str)
                .context("missing oldText")?;
            let new_text = req
                .arguments
                .get("newText")
                .and_then(Value::as_str)
                .context("missing newText")?;
            edit_file_pi(&path, raw_path, old_text, new_text, fsync_file)
        }
        _ => bail!("unknown file operation"),
    }
}

fn random_hex_16() -> String {
    let mut buf = [0u8; 8];
    if let Ok(mut f) = File::open("/dev/urandom")
        && f.read_exact(&mut buf).is_ok()
    {
        return buf.iter().map(|b| format!("{b:02x}")).collect();
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mixed = (nanos as u64) ^ ((std::process::id() as u64) << 32);
    format!("{mixed:016x}")
}

fn create_spill_file() -> io::Result<(PathBuf, File)> {
    for _ in 0..8 {
        let path = PathBuf::from(format!("/tmp/pi-bash-{}.log", random_hex_16()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate unique temp file",
    ))
}

#[derive(Clone, Copy)]
enum StreamKind {
    Stdout,
    Stderr,
}

enum SpillState {
    None,
    Open { path: PathBuf, file: File },
    Failed(String),
}

struct BashOutputAccumulator {
    max_lines: usize,
    max_bytes: usize,
    max_rolling_bytes: usize,
    stdout_small: Vec<u8>,
    stderr_small: Vec<u8>,
    raw_chunks: Vec<Vec<u8>>,
    tail_buf: Vec<u8>,
    tail_starts_at_line_boundary: bool,
    total_raw_bytes: usize,
    completed_lines: usize,
    total_lines: usize,
    current_line_bytes: usize,
    has_open_line: bool,
    spill: SpillState,
}

impl BashOutputAccumulator {
    fn new() -> Self {
        Self {
            max_lines: DEFAULT_MAX_LINES,
            max_bytes: DEFAULT_MAX_BYTES,
            max_rolling_bytes: DEFAULT_MAX_BYTES * 2,
            stdout_small: Vec::new(),
            stderr_small: Vec::new(),
            raw_chunks: Vec::new(),
            tail_buf: Vec::new(),
            tail_starts_at_line_boundary: true,
            total_raw_bytes: 0,
            completed_lines: 0,
            total_lines: 0,
            current_line_bytes: 0,
            has_open_line: false,
            spill: SpillState::None,
        }
    }

    fn append(&mut self, stream: StreamKind, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.total_raw_bytes += data.len();
        self.tail_buf.extend_from_slice(data);
        if self.tail_buf.len() > self.max_rolling_bytes * 2 {
            self.trim_tail();
        }

        let mut newlines = 0usize;
        let mut last_nl: Option<usize> = None;
        for (i, &b) in data.iter().enumerate() {
            if b == b'\n' {
                newlines += 1;
                last_nl = Some(i);
            }
        }
        if newlines == 0 {
            self.current_line_bytes += data.len();
            self.has_open_line = true;
        } else {
            self.completed_lines += newlines;
            let tail_len = data.len() - (last_nl.unwrap_or(0) + 1);
            self.current_line_bytes = tail_len;
            self.has_open_line = tail_len > 0;
        }
        self.total_lines = self.completed_lines + usize::from(self.has_open_line);

        if self.is_spilled() || self.exceeds_limits() {
            self.ensure_spill();
            self.write_spill(data);
        } else {
            match stream {
                StreamKind::Stdout => self.stdout_small.extend_from_slice(data),
                StreamKind::Stderr => self.stderr_small.extend_from_slice(data),
            }
            self.raw_chunks.push(data.to_vec());
        }
    }

    fn exceeds_limits(&self) -> bool {
        self.total_raw_bytes > self.max_bytes || self.total_lines > self.max_lines
    }

    fn is_spilled(&self) -> bool {
        !matches!(self.spill, SpillState::None)
    }

    fn trim_tail(&mut self) {
        if self.tail_buf.len() <= self.max_rolling_bytes {
            return;
        }
        let mut start = self.tail_buf.len() - self.max_rolling_bytes;
        while start < self.tail_buf.len() && (self.tail_buf[start] & 0xc0) == 0x80 {
            start += 1;
        }
        self.tail_starts_at_line_boundary = if start == 0 {
            self.tail_starts_at_line_boundary
        } else {
            self.tail_buf[start - 1] == b'\n'
        };
        self.tail_buf.drain(..start);
    }

    fn ensure_spill(&mut self) {
        if self.is_spilled() {
            return;
        }
        match create_spill_file() {
            Ok((path, mut file)) => {
                let mut write_err = None;
                for chunk in self.raw_chunks.drain(..) {
                    if let Err(e) = file.write_all(&chunk) {
                        write_err = Some(e);
                        break;
                    }
                }
                self.stdout_small.clear();
                self.stderr_small.clear();
                if let Some(e) = write_err {
                    let _ = fs::remove_file(&path);
                    self.spill = SpillState::Failed(e.to_string());
                } else {
                    self.spill = SpillState::Open { path, file };
                }
            }
            Err(e) => {
                self.raw_chunks.clear();
                self.stdout_small.clear();
                self.stderr_small.clear();
                self.spill = SpillState::Failed(e.to_string());
            }
        }
    }

    fn write_spill(&mut self, data: &[u8]) {
        if let SpillState::Open { path, file } = &mut self.spill
            && let Err(e) = file.write_all(data)
        {
            let failed_path = path.clone();
            let err_msg = e.to_string();
            self.spill = SpillState::Failed(err_msg);
            let _ = fs::remove_file(failed_path);
        }
    }

    fn finish_and_emit(mut self) -> Result<()> {
        if !self.is_spilled() && !self.exceeds_limits() {
            if !self.stdout_small.is_empty() {
                let mut out = io::stdout().lock();
                out.write_all(&self.stdout_small)?;
                out.flush()?;
            }
            if !self.stderr_small.is_empty() {
                let mut err = io::stderr().lock();
                err.write_all(&self.stderr_small)?;
                err.flush()?;
            }
            return Ok(());
        }

        self.ensure_spill();
        let spill_notice = match self.spill {
            SpillState::Open { path, mut file } => match file.flush() {
                Ok(()) => format!("Full output: {}", path.display()),
                Err(e) => {
                    let _ = fs::remove_file(&path);
                    format!("Could not save the full output: {e}")
                }
            },
            SpillState::Failed(err) => format!("Could not save the full output: {err}"),
            SpillState::None => "Could not save the full output: unavailable".to_string(),
        };

        let tail_str = String::from_utf8_lossy(&self.tail_buf);
        let retained = if self.tail_starts_at_line_boundary {
            tail_str.as_ref()
        } else if let Some(nl) = tail_str.find('\n') {
            let after = &tail_str[nl + 1..];
            if after.trim().is_empty() {
                tail_str.as_ref()
            } else {
                after
            }
        } else {
            tail_str.as_ref()
        };

        let truncation = truncate_tail(retained, self.max_lines, self.max_bytes);
        let truncated_by = truncation.truncated_by.unwrap_or(
            if self.total_raw_bytes > self.max_bytes {
                TruncatedBy::Bytes
            } else {
                TruncatedBy::Lines
            },
        );

        let start_line = self.total_lines.saturating_sub(truncation.output_lines) + 1;
        let end_line = self.total_lines;
        let notice = if truncation.last_line_partial {
            format!(
                "\n\n[Showing last {} of line {start_line} (line is {}). {spill_notice}]",
                format_size(truncation.output_bytes),
                format_size(self.current_line_bytes)
            )
        } else if truncated_by == TruncatedBy::Lines {
            format!(
                "\n\n[Showing lines {start_line}-{end_line} of {}. {spill_notice}]",
                self.total_lines
            )
        } else {
            format!(
                "\n\n[Showing lines {start_line}-{end_line} of {} ({} limit). {spill_notice}]",
                self.total_lines,
                format_size(self.max_bytes)
            )
        };

        let mut out = io::stdout().lock();
        out.write_all(truncation.content.as_bytes())?;
        out.write_all(notice.as_bytes())?;
        out.flush()?;
        Ok(())
    }
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    mut reader: R,
    kind: StreamKind,
    tx: mpsc::SyncSender<(StreamKind, Vec<u8>)>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send((kind, buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
            }
        }
    })
}

fn preferred_shell() -> &'static str {
    let bash = Path::new("/bin/bash");
    if fs::metadata(bash)
        .map(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
    {
        "/bin/bash"
    } else {
        "/bin/sh"
    }
}

fn run_bash(req: &ToolRequest) -> Result<ExitCode> {
    let command = req
        .arguments
        .get("command")
        .and_then(Value::as_str)
        .context("missing command")?;
    let shell = preferred_shell();
    let mut cmd = Command::new(shell);
    cmd.args(["-c", command])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if shell == "/bin/bash" {
        cmd.env("SHELL", shell);
    }
    if let Some(env_map) = req.arguments.get("env").and_then(Value::as_object) {
        for (key, value) in env_map {
            if !key.is_empty()
                && !key.contains('=')
                && !key.contains('\0')
                && let Some(val) = value.as_str()
                && !val.contains('\0')
            {
                cmd.env(key, val);
            }
        }
    }

    let mut child = cmd.spawn()?;
    let (tx, rx) = mpsc::sync_channel::<(StreamKind, Vec<u8>)>(64);
    let stdout_handle = child
        .stdout
        .take()
        .map(|s| spawn_pipe_reader(s, StreamKind::Stdout, tx.clone()));
    let stderr_handle = child
        .stderr
        .take()
        .map(|s| spawn_pipe_reader(s, StreamKind::Stderr, tx.clone()));
    drop(tx);

    let mut acc = BashOutputAccumulator::new();
    for (kind, chunk) in rx {
        acc.append(kind, &chunk);
    }

    if let Some(h) = stdout_handle {
        let _ = h.join();
    }
    if let Some(h) = stderr_handle {
        let _ = h.join();
    }

    let status = child.wait()?;
    acc.finish_and_emit()?;
    sync_filesystem();

    let code = match status.code() {
        Some(c) => c,
        None => 128 + status.signal().unwrap_or(1),
    };
    Ok(ExitCode::from(u8::try_from(code).unwrap_or(1)))
}

pub fn run_once() -> Result<ExitCode> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let req: ToolRequest = serde_json::from_str(&input)?;
    if req.tool == "bash" {
        return run_bash(&req);
    }

    let root = fs::canonicalize(env::current_dir()?)?;
    match run_file_op(&root, &req, false) {
        Ok(stdout) => {
            if matches!(req.tool.as_str(), "write" | "edit") {
                sync_filesystem();
            }
            if !stdout.is_empty() {
                let mut out = io::stdout().lock();
                out.write_all(stdout.as_bytes())?;
                out.flush()?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => {
            eprintln!("{err}");
            Ok(ExitCode::from(1))
        }
    }
}

pub fn run_worker() -> Result<ExitCode> {
    let root = fs::canonicalize(env::current_dir()?)?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{{\"ready\":true}}")?;
    stdout.flush()?;

    let stdin = io::stdin().lock();
    for line in stdin.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<ToolRequest>(trimmed)
            .map_err(anyhow::Error::from)
            .and_then(|req| run_file_op(&root, &req, true))
        {
            Ok(text) => WorkerResponse {
                exit_code: 0,
                stdout: text,
                stderr: String::new(),
            },
            Err(err) => WorkerResponse {
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("{err}\n"),
            },
        };
        writeln!(stdout, "{}", serde_json::to_string(&resp)?)?;
        stdout.flush()?;
    }
    Ok(ExitCode::SUCCESS)
}
