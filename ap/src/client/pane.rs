use super::{Dispatcher, DispatcherError, MAX_POLL_RETRIES, POLL_INTERVAL, read_json};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, IsTerminal, Write},
    mem::MaybeUninit,
    ptr,
    sync::{
        atomic::{AtomicI32, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

const INPUT_BYTES: usize = 8192;
const RPC_INPUT_RECORD_BYTES: usize = 32768;
const FRAME_BYTES: u64 = 64 * 1024;
const OUTPUT_BYTES: usize = 32768;
const MAX_RECORD_BYTES: usize = 1024 * 1024;
const REQUEST_LIMIT: Duration = Duration::from_secs(10);
const DETACH: u8 = 0x1d;
const STDIN: libc::c_int = libc::STDIN_FILENO;
static INTERRUPTED: AtomicI32 = AtomicI32::new(0);

pub(super) fn require_terminal() -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "tui requires terminal stdin and stdout; use --interface rpc for pi or --interface stream-json for claude with redirection"
    );
    Ok(())
}

extern "C" fn interrupt(signal: libc::c_int) {
    INTERRUPTED.store(signal, Ordering::Relaxed);
}

struct RawTerminal {
    original: libc::termios,
    handlers: Vec<(libc::c_int, libc::sigaction)>,
    raw: bool,
}

impl RawTerminal {
    #[allow(unsafe_code)]
    fn open() -> Result<Self> {
        require_terminal()?;
        let mut original = MaybeUninit::uninit();
        // SAFETY: `STDIN` is a valid terminal fd (checked by `require_terminal`) and `original` points to valid writable storage for `termios`.
        cvt(unsafe { libc::tcgetattr(STDIN, original.as_mut_ptr()) })
            .context("reading terminal mode")?;
        // SAFETY: `tcgetattr` succeeded and initialized `original`.
        let original = unsafe { original.assume_init() };
        let mut terminal = Self {
            original,
            handlers: Vec::with_capacity(4),
            raw: false,
        };
        // SAFETY: `libc::sigaction` is a C POD struct where all-zero is a valid initial representation before setting fields.
        let mut handler: libc::sigaction = unsafe { std::mem::zeroed() };
        handler.sa_sigaction = interrupt as *const () as libc::sighandler_t;
        // SAFETY: `handler.sa_mask` is a valid mutable `sigset_t`.
        unsafe { libc::sigemptyset(&mut handler.sa_mask) };
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
            let mut previous = MaybeUninit::uninit();
            // SAFETY: `interrupt` is an async-signal-safe `extern "C"` handler; `handler` is initialized and `previous` points to writable `sigaction` storage.
            cvt(unsafe { libc::sigaction(signal, &handler, previous.as_mut_ptr()) })
                .context("setting terminal signal handler")?;
            // SAFETY: `sigaction` succeeded and initialized `previous`.
            let previous = unsafe { previous.assume_init() };
            terminal.handlers.push((signal, previous));
        }
        let mut raw = original;
        // SAFETY: `raw` is a valid initialized `libc::termios`.
        unsafe { libc::cfmakeraw(&mut raw) };
        // SAFETY: `STDIN` is a valid terminal fd and `raw` is a valid `libc::termios`.
        cvt(unsafe { libc::tcsetattr(STDIN, libc::TCSANOW, &raw) })
            .context("setting raw terminal mode")?;
        terminal.raw = true;
        Ok(terminal)
    }
}

impl Drop for RawTerminal {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if self.raw {
            // SAFETY: `STDIN` is a valid terminal fd and `self.original` was saved by `tcgetattr`.
            while unsafe { libc::tcsetattr(STDIN, libc::TCSAFLUSH, &self.original) } == -1
                && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
            {}
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(b"\x1b[?1049l\x1b[?25h\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b[0m");
            let _ = stdout.flush();
        }
        for (signal, handler) in self.handlers.iter().rev() {
            // SAFETY: `handler` is a valid `sigaction` previously returned by `libc::sigaction` for `*signal`.
            unsafe { libc::sigaction(*signal, handler, ptr::null_mut()) };
        }
    }
}

fn cvt(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

#[allow(unsafe_code)]
fn read_input(buffer: &mut [u8], stdin_open: bool) -> io::Result<Option<usize>> {
    let mut descriptor = libc::pollfd {
        fd: if stdin_open { STDIN } else { -1 },
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `descriptor` is a valid single-element `pollfd` struct matching `nfds = 1`.
    match cvt(unsafe { libc::poll(&mut descriptor, 1, 20) }) {
        Ok(0) => return Ok(None),
        Ok(_) => (),
        Err(error) if error.kind() == io::ErrorKind::Interrupted => return Ok(None),
        Err(error) => return Err(error),
    }
    // SAFETY: `buffer` provides a valid writable byte slice of length `buffer.len()`.
    let count = unsafe { libc::read(STDIN, buffer.as_mut_ptr().cast(), buffer.len()) };
    if count >= 0 {
        Ok(Some(count as usize))
    } else {
        let error = io::Error::last_os_error();
        match error.kind() {
            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => Ok(None),
            _ => Err(error),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireFrame {
    offset: u64,
    data: String,
    closed: bool,
}

struct Frame {
    start: u64,
    end: u64,
    data: Vec<u8>,
    closed: bool,
}

type Exchange = std::result::Result<Frame, DispatcherError>;

#[derive(Clone)]
struct Pane {
    dispatcher: Dispatcher,
    path: String,
    harness: String,
}

impl Pane {
    fn exchange(&self, offset: Option<u64>, input: &[u8], eof: bool) -> Exchange {
        let body = json!({ "harness_id": self.harness, "offset": offset, "input": URL_SAFE_NO_PAD.encode(input), "eof": eof });
        let response = self
            .dispatcher
            .post_with_timeout(&self.path, body.to_string(), REQUEST_LIMIT)
            .map_err(DispatcherError::Request)?;
        if !response.status().is_success() {
            return Err(super::status_error(response));
        }
        let wire: WireFrame = read_json(response, FRAME_BYTES)?;
        let data = URL_SAFE_NO_PAD
            .decode(wire.data)
            .map_err(|_| DispatcherError::InvalidJson)?;
        let start = wire
            .offset
            .checked_sub(data.len() as u64)
            .ok_or(DispatcherError::InvalidJson)?;
        if data.len() > OUTPUT_BYTES || offset.is_some_and(|offset| offset != start) {
            return Err(DispatcherError::InvalidJson);
        }
        Ok(Frame {
            start,
            end: wire.offset,
            data,
            closed: wire.closed,
        })
    }

    fn send_input(&self, offset: Option<u64>, input: &[u8], eof: bool) -> Result<Frame> {
        self.exchange(offset, input, eof)
            .map_err(|error| error.for_operation("pane input"))
            .context(
                "pane input could not be confirmed and was not retried; reconnect with ap resume",
            )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    Tui,
    Structured,
    RpcTail,
}

struct Output {
    offset: Option<u64>,
    record: Option<Vec<u8>>,
    discarded_prefix: Option<usize>,
}

impl Output {
    fn new(mode: Mode) -> Self {
        Self {
            offset: None,
            record: (mode != Mode::Tui).then(Vec::new),
            discarded_prefix: (mode == Mode::RpcTail).then_some(0),
        }
    }

    fn render(&mut self, out: &mut impl Write, frame: Frame) -> Result<bool> {
        let seen = self.offset.unwrap_or(
            if self.record.is_none() || self.discarded_prefix.is_some() {
                frame.start
            } else {
                0
            },
        );
        if frame.end < seen {
            return Ok(false);
        }
        ensure!(
            seen >= frame.start,
            "pane output history was lost (expected offset {seen}, first available {})",
            frame.start
        );
        let mut data = &frame.data[(seen - frame.start) as usize..];
        if self.offset.is_none() && frame.start == 0 {
            self.discarded_prefix = None;
        }
        if let Some(discarded) = &mut self.discarded_prefix {
            let newline = data.iter().position(|&byte| byte == b'\n');
            let skip = newline.map_or(data.len(), |index| index + 1);
            *discarded += skip;
            ensure!(
                *discarded < MAX_RECORD_BYTES
                    || (*discarded == MAX_RECORD_BYTES && newline.is_some()),
                "structured pane output prefix has no record boundary within {MAX_RECORD_BYTES} bytes"
            );
            data = &data[skip..];
            if newline.is_some() {
                self.discarded_prefix = None;
            } else {
                ensure!(
                    !frame.closed,
                    "structured pane output closed before the initial record boundary"
                );
            }
        }
        if let Some(record) = &mut self.record {
            for part in data.split_inclusive(|&byte| byte == b'\n') {
                ensure!(
                    record.len() + part.len() <= MAX_RECORD_BYTES,
                    "structured pane output record exceeds {MAX_RECORD_BYTES} bytes"
                );
                record.extend_from_slice(part);
                if part.ends_with(b"\n") {
                    ensure!(
                        serde_json::from_slice::<Value>(record).is_ok(),
                        "invalid JSON record in structured pane output"
                    );
                    out.write_all(record)?;
                    record.clear();
                }
            }
            ensure!(
                !frame.closed || record.is_empty(),
                "structured pane output closed with an incomplete JSON record"
            );
        } else {
            out.write_all(data)?;
        }
        out.flush()?;
        self.offset = Some(frame.end);
        Ok(frame.closed)
    }
}

pub(super) fn attach(
    dispatcher: Dispatcher,
    path: String,
    harness: String,
    mode: Mode,
    allow_empty_eof: bool,
) -> Result<()> {
    let tui = mode == Mode::Tui;
    let rpc_tail = mode == Mode::RpcTail;
    let _terminal = if tui {
        Some(RawTerminal::open()?)
    } else {
        None
    };
    let pane = Pane {
        dispatcher,
        path,
        harness,
    };
    let poller = pane.clone();
    let (requests, offsets) = mpsc::channel();
    let (results, frames) = mpsc::channel();
    thread::Builder::new()
        .name("ap-pane-poll".into())
        .spawn(move || {
            for offset in offsets {
                if results.send(poller.exchange(offset, b"", false)).is_err() {
                    break;
                }
            }
        })?;
    let mut output = Output::new(mode);
    let mut retries = 0;
    let mut retry_at = None;
    let mut buffer = [0; INPUT_BYTES];
    let mut rpc_record = Vec::new();
    let mut stdin_open = true;
    let mut sent_input = false;
    let mut stdout = io::stdout().lock();
    requests.send(output.offset).context("starting pane poll")?;
    loop {
        let signal = INTERRUPTED.load(Ordering::Relaxed);
        ensure!(signal == 0, "pane detached after signal {signal}");
        if retry_at.is_some_and(|at| Instant::now() >= at) {
            requests.send(output.offset).context("retrying pane poll")?;
            retry_at = None;
        }
        match frames.try_recv() {
            Ok(Ok(frame)) => {
                if output.render(&mut stdout, frame)? {
                    return Ok(());
                }
                retries = 0;
                requests.send(output.offset).context("starting pane poll")?;
            }
            Ok(Err(error)) if error.is_retryable() && retries < MAX_POLL_RETRIES => {
                retries += 1;
                retry_at = Some(Instant::now() + POLL_INTERVAL);
            }
            Ok(Err(error @ DispatcherError::Status(StatusCode::CONFLICT, _)))
                if !tui && output.offset.is_some() =>
            {
                return Err(error.for_operation("pane poll")).context("structured pane output continuity could not be confirmed: history may have been lost or the harness changed");
            }
            Ok(Err(error)) => return Err(error.for_operation("pane poll")),
            Err(mpsc::TryRecvError::Empty) => (),
            Err(mpsc::TryRecvError::Disconnected) => bail!("pane poll stopped unexpectedly"),
        }

        let read_stdin = stdin_open
            && (!rpc_tail || (output.offset.is_some() && output.discarded_prefix.is_none()));
        let Some(count) = read_input(&mut buffer, read_stdin).context("reading pane input")? else {
            continue;
        };
        if rpc_tail {
            if count == 0 {
                ensure!(
                    rpc_record.is_empty(),
                    "RPC pane input ended with an incomplete JSON record"
                );
                return Ok(());
            }
            for part in buffer[..count].split_inclusive(|&byte| byte == b'\n') {
                ensure!(
                    rpc_record.len() + part.len() + usize::from(!part.ends_with(b"\n"))
                        <= RPC_INPUT_RECORD_BYTES,
                    "RPC pane input record exceeds {RPC_INPUT_RECORD_BYTES} bytes"
                );
                rpc_record.extend_from_slice(part);
                if part.ends_with(b"\n") {
                    let line = &rpc_record[..rpc_record.len() - 1];
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    ensure!(
                        !line.contains(&b'\r') && serde_json::from_slice::<Value>(line).is_ok(),
                        "invalid JSON record in RPC pane input"
                    );
                    let frame = pane.send_input(output.offset, &rpc_record, false)?;
                    if output.render(&mut stdout, frame)? {
                        return Ok(());
                    }
                    rpc_record.clear();
                }
            }
            continue;
        }
        let detach = tui
            .then(|| buffer[..count].iter().position(|&byte| byte == DETACH))
            .flatten();
        let input = &buffer[..detach.unwrap_or(count)];
        let eof = count == 0 && !tui && (allow_empty_eof || sent_input);
        if count == 0 && tui {
            return Ok(());
        }
        if !input.is_empty() || eof {
            sent_input |= !input.is_empty();
            let offset = if tui {
                output.offset
            } else {
                output.offset.or(Some(0))
            };
            let frame = pane.send_input(offset, input, eof)?;
            if output.render(&mut stdout, frame)? {
                return Ok(());
            }
        }
        if detach.is_some() {
            return Ok(());
        }
        stdin_open = count != 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(start: u64, data: &[u8], closed: bool) -> Frame {
        Frame {
            start,
            end: start + data.len() as u64,
            data: data.to_vec(),
            closed,
        }
    }

    #[test]
    fn render_does_not_repeat_bytes_from_an_overlapping_poll() {
        let mut output = Vec::new();
        let mut pane = Output::new(Mode::Tui);
        assert!(!pane.render(&mut output, frame(10, b"abc", false)).unwrap());
        assert!(!pane.render(&mut output, frame(10, b"ab", false)).unwrap());
        assert!(pane.render(&mut output, frame(11, b"bcde", true)).unwrap());
        assert_eq!(output, b"abcde");
        assert_eq!(pane.offset, Some(15));
        assert!(pane.render(&mut output, frame(16, b"x", true)).is_err());
    }

    #[test]
    fn render_structured_output_holds_partial_records_and_deduplicates_overlaps() {
        let mut pane = Output::new(Mode::Structured);
        let mut output = Vec::new();
        assert!(
            !pane
                .render(&mut output, frame(0, b"{\"value\":", false))
                .unwrap()
        );
        assert!(output.is_empty());
        assert!(
            pane.render(&mut output, frame(1, b"\"value\":1}\n{}\n", true))
                .unwrap()
        );
        assert_eq!(output, b"{\"value\":1}\n{}\n");
    }

    #[test]
    fn render_structured_output_caps_unfinished_records_across_frames() {
        let mut pane = Output::new(Mode::Structured);
        let mut output = Vec::new();
        let chunk = [b'x'; OUTPUT_BYTES];
        for offset in (0..MAX_RECORD_BYTES).step_by(OUTPUT_BYTES) {
            assert!(
                !pane
                    .render(&mut output, frame(offset as u64, &chunk, false))
                    .unwrap()
            );
        }
        let error = pane
            .render(&mut output, frame(MAX_RECORD_BYTES as u64, b"x", false))
            .unwrap_err();
        assert!(error.to_string().contains("record exceeds"));
        assert!(output.is_empty());
    }
}
