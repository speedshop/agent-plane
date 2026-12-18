from collections import deque
from contextlib import ExitStack, contextmanager
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import subprocess
import sys
import threading
from urllib.parse import urlsplit
from uuid import UUID

sys.path.insert(0, "/opt/agent-plane")
from restrictions import LIBC, PR_SET_PDEATHSIG, checked, confine, require_loopback


ROOT = Path("/opt/agent-plane")
CLAUDE = ROOT / "vendor/claude"
GUEST_BIN = Path(os.environ.get("AP_HARNESS_GUEST", "/boot-ap/ap-harness-guest"))
FIELDS = ("bash", "read", "write", "edit")
WORK = ROOT / "work"
DATA = Path("/data")
CONFIG = Path("/config")
LOCAL_API_PLACEHOLDER = "local-bridge-placeholder"
MAX_SESSION_TOKEN_BYTES = 8192


MCP_SLUG_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}")
LOOPBACK_URL_RE = re.compile(r"http://(?:127\.\d+\.\d+\.\d+|\[::1\])(?::[0-9]+)?(?:/[A-Za-z0-9_./~-]*)?")


def validate_loopback_url(raw, label):
    if not isinstance(raw, str) or not LOOPBACK_URL_RE.fullmatch(raw):
        raise ValueError(f"{label} must be a literal loopback HTTP base URL")
    url = urlsplit(raw)
    if not ipaddress.ip_address(url.hostname).is_loopback or url.port == 0:
        raise ValueError(f"{label} must be a literal loopback HTTP base URL")
    return raw, url.port or 80


def session():
    value = json.loads((CONFIG / "session.json").read_text())
    required = {"session_id", "sandbox", "model_id", "model_url"}
    allowed = required | {"mcp_url", "mcp_servers", "project", "repository", "thinking_level"}
    if not isinstance(value, dict) or not required.issubset(value.keys()) or not set(value.keys()).issubset(allowed):
        raise ValueError("expected session_id, sandbox, model_id and model_url")
    session_id = value["session_id"]
    if not isinstance(session_id, str) or str(UUID(session_id)) != session_id:
        raise ValueError("session_id must be a canonical UUID")
    if type(value["sandbox"]) is not bool:
        raise ValueError("sandbox must be boolean")
    model = value["model_id"]
    if not isinstance(model, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:/\-]{0,199}", model):
        raise ValueError("invalid model_id")
    model_url, model_port = validate_loopback_url(value["model_url"], "model_url")
    mcp_url = None
    mcp_port = None
    if value.get("mcp_url") is not None:
        mcp_url, mcp_port = validate_loopback_url(value["mcp_url"], "mcp_url")
    mcp_servers = []
    if value.get("mcp_servers") is not None:
        raw_servers = value["mcp_servers"]
        if not isinstance(raw_servers, list) or not all(
            isinstance(name, str) and MCP_SLUG_RE.fullmatch(name) for name in raw_servers
        ):
            raise ValueError("mcp_servers must be a list of safe MCP server names")
        if raw_servers and mcp_url is None:
            raise ValueError("mcp_servers requires mcp_url")
        mcp_servers = raw_servers
    project = value.get("project")
    if project is not None and (not isinstance(project, str) or len(project) > 256):
        raise ValueError("invalid project")
    repository = value.get("repository")
    if repository is not None and (not isinstance(repository, str) or len(repository) > 256):
        raise ValueError("invalid repository")
    thinking_level = value.get("thinking_level")
    if thinking_level is not None and thinking_level not in ("low", "medium", "high", "max"):
        thinking_level = None
    return (session_id, value["sandbox"], model, model_url, model_port, mcp_url, mcp_port, mcp_servers,
            project, repository, thinking_level)


def read_session_token():
    with (CONFIG / "session.token").open("rb") as file:
        token = file.read(MAX_SESSION_TOKEN_BYTES + 2).removesuffix(b"\n")
    if len(token) > MAX_SESSION_TOKEN_BYTES or not re.fullmatch(rb"[a-zA-Z0-9_.~+/-]+=*", token):
        raise ValueError("invalid sandbox session token")
    return token.decode("ascii")


def start_bridge():
    read_session_token()
    path = "/" + secrets.token_urlsafe(24)
    parent = os.getpid()

    def set_pdeathsig():
        checked(LIBC.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0))
        if os.getppid() != parent:
            os._exit(1)

    proc = subprocess.Popen(
        [str(GUEST_BIN), "sandbox-mcp", "--http", path],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        preexec_fn=set_pdeathsig,
    )
    line = proc.stdout.readline() if proc.stdout is not None else b""
    if proc.stdout is not None:
        proc.stdout.close()
    try:
        port = int(line.strip())
        if not (1 <= port <= 65535):
            raise ValueError("port out of range")
    except ValueError as err:
        proc.kill()
        raise ValueError("sandbox-mcp bridge failed to report listen port") from err
    return port, f"http://127.0.0.1:{port}{path}"


@contextmanager
def state_directory(parent, name, *, create=False):
    if create:
        try:
            os.mkdir(name, mode=0o700, dir_fd=parent)
        except FileExistsError:
            pass
    directory = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    try:
        yield directory
    finally:
        os.close(directory)


def write_claude_config(home):
    config = {
        "hasCompletedOnboarding": True,
        "customApiKeyResponses": {"approved": [LOCAL_API_PLACEHOLDER[-20:]], "rejected": []},
        "theme": "dark",
        "projects": {str(WORK): {"hasTrustDialogAccepted": True}},
    }
    temporary = ".claude.json." + secrets.token_hex(16)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=home)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(config, file)
        os.replace(temporary, ".claude.json", src_dir_fd=home, dst_dir_fd=home)
    except OSError:
        os.unlink(temporary, dir_fd=home)
        raise


def prepare_state(lock, session_id):
    with ExitStack() as stack:
        home = stack.enter_context(state_directory(lock, "claude", create=True))
        stack.enter_context(state_directory(home, "tmp", create=True))
        try:
            projects = stack.enter_context(state_directory(home, "projects"))
            project = stack.enter_context(state_directory(projects, str(WORK).replace("/", "-")))
        except FileNotFoundError:
            project = None
        write_claude_config(home)
        if project is None:
            return "--session-id"
        try:
            transcript = os.stat(f"{session_id}.jsonl", dir_fd=project, follow_symlinks=False)
        except FileNotFoundError:
            return "--session-id"
        if not stat.S_ISREG(transcript.st_mode) or transcript.st_nlink != 1:
            raise ValueError("session transcript must be an unaliased regular file")
        return "--resume"


def run_stream_json_supervisor(args, env, ports):
    parent = os.getpid()

    def confine_child():
        checked(LIBC.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0))
        if os.getppid() != parent:
            os._exit(1)
        confine(CLAUDE, WORK, DATA, ports)

    proc = subprocess.Popen(
        args,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=None,
        env=env,
        bufsize=0,
        preexec_fn=confine_child,
    )

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda s, _f: proc.send_signal(s))

    lock = threading.Lock()
    state = {
        "in_flight": False,
        "cancelling": False,
        "active_invocation_id": None,
        "interrupt_seq": 0,
        "awaiting_control_id": None,
    }
    pending = deque()
    stdin_eof = threading.Event()
    control_timer = [None]

    def clear_control_wait(expected_id=None):
        with lock:
            if expected_id is not None and state["awaiting_control_id"] != expected_id:
                return
            state["awaiting_control_id"] = None
            timer = control_timer[0]
            control_timer[0] = None
            if timer is not None:
                timer.cancel()
            flush_pending()

    def write_child(obj_or_line):
        if proc.stdin is None or proc.stdin.closed:
            return
        if isinstance(obj_or_line, dict):
            payload = (json.dumps(obj_or_line) + "\n").encode("utf-8")
        else:
            payload = (obj_or_line.rstrip("\r\n") + "\n").encode("utf-8")
        try:
            proc.stdin.write(payload)
            proc.stdin.flush()
        except BrokenPipeError:
            pass

    def send_interrupt():
        state["interrupt_seq"] += 1
        write_child({
            "type": "control_request",
            "request_id": f"ap-interrupt-{state['interrupt_seq']}",
            "request": {"subtype": "interrupt"},
        })

    def drop_pending_prompts():
        remaining = deque(
            item for item in pending
            if not (isinstance(item, dict) and item.get("type") == "user")
        )
        pending.clear()
        pending.extend(remaining)

    def flush_pending():
        while not state["in_flight"] and state["awaiting_control_id"] is None and pending:
            item = pending.popleft()
            if isinstance(item, dict) and item.get("type") == "user":
                state["in_flight"] = True
                state["cancelling"] = False
                inv_id = item.get("ap_invocation_id")
                state["active_invocation_id"] = inv_id if isinstance(inv_id, str) and inv_id else None
                forwarded = {k: v for k, v in item.items() if k != "ap_invocation_id"}
                write_child(forwarded)
                return
            if (
                isinstance(item, dict)
                and item.get("type") == "control_request"
                and isinstance(item.get("request"), dict)
                and item["request"].get("subtype") == "set_model"
            ):
                req_id = item.get("request_id") or "ap-set-model"
                state["awaiting_control_id"] = req_id
                write_child(item)
                timer = threading.Timer(15.0, clear_control_wait, args=(req_id,))
                timer.daemon = True
                control_timer[0] = timer
                timer.start()
                return
            write_child(item)
        if not state["in_flight"] and state["awaiting_control_id"] is None and not pending and stdin_eof.is_set():
            if proc.stdin is not None and not proc.stdin.closed:
                try:
                    proc.stdin.close()
                except OSError:
                    pass

    def pump_stdout():
        assert proc.stdout is not None
        for raw in proc.stdout:
            text = raw.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                ev = json.loads(text)
            except json.JSONDecodeError:
                ev = None

            out_line = None
            with lock:
                if state["cancelling"]:
                    if isinstance(ev, dict) and ev.get("type") == "result":
                        state["in_flight"] = False
                        state["cancelling"] = False
                        state["active_invocation_id"] = None
                        flush_pending()
                    continue
                inv_id = state["active_invocation_id"]
                if inv_id and isinstance(ev, dict):
                    ev["ap_invocation_id"] = inv_id
                    out_line = json.dumps(ev) + "\n"
                else:
                    out_line = text + "\n"
                if isinstance(ev, dict) and ev.get("type") == "control_response":
                    resp = ev.get("response") if isinstance(ev.get("response"), dict) else {}
                    resp_id = resp.get("request_id") or ev.get("request_id")
                    if resp.get("subtype") == "error":
                        sys.stderr.write(f"claude launcher: control_response error: {resp.get('error')}\n")
                        sys.stderr.flush()
                    if state["awaiting_control_id"] is not None and (
                        resp_id is None or resp_id == state["awaiting_control_id"]
                    ):
                        state["awaiting_control_id"] = None
                        timer = control_timer[0]
                        control_timer[0] = None
                        if timer is not None:
                            timer.cancel()
                        flush_pending()
                if isinstance(ev, dict) and ev.get("type") == "result":
                    state["in_flight"] = False
                    state["active_invocation_id"] = None
                    flush_pending()

            if out_line is not None:
                try:
                    sys.stdout.write(out_line)
                    sys.stdout.flush()
                except BrokenPipeError:
                    break

    stdout_thread = threading.Thread(target=pump_stdout, daemon=True)
    stdout_thread.start()

    try:
        for raw_line in sys.stdin:
            trimmed = raw_line.strip()
            if not trimmed:
                continue
            try:
                cmd = json.loads(trimmed)
            except json.JSONDecodeError:
                cmd = None

            with lock:
                is_cancel = isinstance(cmd, dict) and (
                    cmd.get("type") in ("ap_cancel", "cancel", "abort")
                    or (
                        cmd.get("type") == "control_request"
                        and isinstance(cmd.get("request"), dict)
                        and cmd["request"].get("subtype") == "interrupt"
                    )
                )
                if is_cancel:
                    drop_pending_prompts()
                    if state["in_flight"] and not state["cancelling"]:
                        state["cancelling"] = True
                        send_interrupt()
                    continue
                if isinstance(cmd, dict) and cmd.get("type") == "user":
                    drop_pending_prompts()
                    pending.append(cmd)
                    if state["in_flight"]:
                        if not state["cancelling"]:
                            state["cancelling"] = True
                            send_interrupt()
                    else:
                        flush_pending()
                    continue
                if state["in_flight"] or state["awaiting_control_id"] is not None or pending:
                    pending.append(cmd if isinstance(cmd, dict) else trimmed)
                elif (
                    isinstance(cmd, dict)
                    and cmd.get("type") == "control_request"
                    and isinstance(cmd.get("request"), dict)
                    and cmd["request"].get("subtype") == "set_model"
                ):
                    pending.append(cmd)
                    flush_pending()
                else:
                    write_child(cmd if isinstance(cmd, dict) else trimmed)
    finally:
        with lock:
            stdin_eof.set()
            if not state["in_flight"] and not pending and proc.stdin is not None and not proc.stdin.closed:
                try:
                    proc.stdin.close()
                except OSError:
                    pass

    code = proc.wait()
    stdout_thread.join(timeout=2.0)
    sys.exit(code)


MCP_TOOL_TIMEOUT_MS = "600000"


def build_claude_env(home, tmp, model_url):
    return {
        "ANTHROPIC_API_KEY": LOCAL_API_PLACEHOLDER,
        "ANTHROPIC_BASE_URL": model_url,
        "CLAUDE_CODE_DISABLE_ATTACHMENTS": "1",
        "CLAUDE_CODE_DISABLE_BUNDLED_SKILLS": "1",
        "CLAUDE_CODE_DISABLE_CLAUDE_MDS": "1",
        "CLAUDE_CODE_DISABLE_FILE_CHECKPOINTING": "1",
        "CLAUDE_CODE_DISABLE_FILE_MENTIONS": "1",
        "CLAUDE_CODE_DISABLE_IN_PROCESS_SHELL_READS": "1",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "CLAUDE_CODE_DISABLE_SHELL_HEAD_START": "1",
        "CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT": MCP_TOOL_TIMEOUT_MS,
        "CLAUDE_CODE_SKIP_PLUGIN_MCP_BUNDLES": "1",
        "CLAUDE_CODE_SKIP_PLUGIN_MCP_SERVERS": "1",
        "CLAUDE_CODE_TMPDIR": str(tmp),
        "CLAUDE_CONFIG_DIR": str(home),
        "DISABLE_AUTOUPDATER": "1",
        "DISABLE_ERROR_REPORTING": "1",
        "DISABLE_TELEMETRY": "1",
        "ENABLE_TOOL_SEARCH": "false",
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "MCP_TOOL_TIMEOUT": MCP_TOOL_TIMEOUT_MS,
        "PATH": "/nonexistent",
        "SHELL": "/nonexistent",
        "TERM": "xterm-256color",
        "TMPDIR": str(tmp),
    }


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("tui", "stream-json"):
        raise ValueError("usage: launcher [tui|stream-json]; stream-json reads a plain prompt from stdin")
    if os.geteuid() == 0:
        raise ValueError("Claude must run as an unprivileged user")
    require_loopback()
    os.umask(0o077)
    (session_id, sandbox, model, model_url, model_port, mcp_url, mcp_port, mcp_servers,
     project, repository, thinking_level) = session()
    lock = os.open(DATA, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise ValueError("another Claude process is writing to /data") from None
    os.set_inheritable(lock, True)

    identity = prepare_state(lock, session_id)
    home = DATA / "claude"
    tmp = home / "tmp"
    mcp = {"mcpServers": {}}
    ports = [model_port]
    allowed_tools = []
    if sandbox:
        port, url = start_bridge()
        ports.append(port)
        mcp["mcpServers"]["sandbox"] = {"type": "http", "url": url}
        allowed_tools.extend(f"mcp__sandbox__{name}" for name in FIELDS)
    if mcp_url is not None:
        ports.append(mcp_port)
        if mcp_servers:
            base = mcp_url.rstrip("/")
            for name in mcp_servers:
                mcp["mcpServers"][name] = {"type": "http", "url": f"{base}/{name}"}
                allowed_tools.append(f"mcp__{name}__*")
        else:
            mcp["mcpServers"]["agent-plane"] = {"type": "http", "url": mcp_url}
            allowed_tools.append("mcp__agent-plane__*")
    prompt_parts = [
        "You are running a hosted Agent Plane session. "
        + ("Use only the sandbox MCP tools for shell and filesystem operations. "
           "Repository files live under /workspace/repo in the remote sandbox, not in the harness working directory."
           if sandbox else "This session has no shell or filesystem tools.")
    ]
    if project or repository:
        ctx_lines = ["<workspace_context>"]
        if project:
            ctx_lines.append(f"Project: {project}")
        if repository:
            ctx_lines.append(f"Repository: {repository}")
        ctx_lines.append("</workspace_context>")
        prompt_parts.append("\n".join(ctx_lines))
    agents_md_path = CONFIG / "AGENTS.md"
    if agents_md_path.is_file():
        agents_text = agents_md_path.read_text(encoding="utf-8", errors="replace").strip()
        if agents_text:
            prompt_parts.append(agents_text)
    skills_dir = CONFIG / "skills"
    has_template_skills = skills_dir.is_dir() and any(skills_dir.iterdir())
    if has_template_skills:
        target_skills = home / "skills"
        target_skills.mkdir(mode=0o700, exist_ok=True)
        skill_blocks = []
        for entry in sorted(skills_dir.iterdir()):
            skill_file = entry / "SKILL.md"
            if entry.is_dir() and skill_file.is_file():
                skill_text = skill_file.read_text(encoding="utf-8", errors="replace").strip()
                dest = target_skills / entry.name
                dest.mkdir(mode=0o700, exist_ok=True)
                (dest / "SKILL.md").write_text(skill_text + "\n", encoding="utf-8")
                if skill_text:
                    skill_blocks.append(f'<skill name="{entry.name}">\n{skill_text}\n</skill>')
        if skill_blocks:
            prompt_parts.append("<template_skills>\n" + "\n\n".join(skill_blocks) + "\n</template_skills>")
    prompt = "\n\n".join(prompt_parts)

    args = [str(CLAUDE), "--restricted", "--tools", "", "--strict-mcp-config",
            "--mcp-config", json.dumps(mcp),
            "--setting-sources", "user" if has_template_skills else ""]
    if not has_template_skills:
        args.append("--disable-slash-commands")
    args.extend(["--permission-mode", "dontAsk", "--model", model, "--append-system-prompt", prompt])
    if thinking_level:
        args.extend(["--effort", thinking_level])
    args.extend([identity, session_id])
    if allowed_tools:
        args.extend(["--allowedTools", ",".join(allowed_tools)])
    if sys.argv[1] == "stream-json":
        args.extend(["--print", "--verbose", "--include-partial-messages", "--input-format", "stream-json", "--output-format", "stream-json"])
    env = build_claude_env(home, tmp, model_url)
    os.chdir(WORK)
    if sys.argv[1] == "stream-json":
        run_stream_json_supervisor(args, env, ports)
    confine(CLAUDE, WORK, DATA, ports)
    os.execve(CLAUDE, args, env)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f"claude launcher: {error}")
