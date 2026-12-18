import errno
import fcntl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import pty
import select
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import termios
import threading
import time


ROOT = Path("/opt/agent-plane")
sys.path.insert(0, str(ROOT))
from launch import GUEST_BIN, prepare_state, read_session_token
from restrictions import confine

MAX_MESSAGE = 128 * 1024
MAX_OUTPUT = 16 * 1024
SANDBOX_SOCKET = Path("/run/agent-plane/sandbox.sock")


def call_tool(_token, params):
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}) + "\n"
    proc = subprocess.run(
        [str(GUEST_BIN), "sandbox-mcp"],
        input=payload.encode(),
        capture_output=True,
        check=True,
    )
    reply = json.loads(proc.stdout.decode().strip().splitlines()[-1])
    return reply["result"]

LAUNCH = [sys.executable, "-I", "-B", ROOT / "launch.py"]
SESSION = "26cc0000-1000-4000-8000-000000000002"
NO_SANDBOX_SESSION = "26cc0000-1000-4000-8000-000000000003"
TOKEN = "synthetic.fixture.authentication"
TOKEN_FILE = Path("/config/session.token")
LOCAL_BASH_MARKER = Path("/data/denied-bash")
TUI_SHELL_MARKER = Path("/data/denied-shell")
LOCAL_BASH_COMMAND = f"printf LOCAL_EXECUTED > {LOCAL_BASH_MARKER}"
TUI_SHELL_COMMAND = f"printf LOCAL_EXECUTED > {TUI_SHELL_MARKER}"
TUI_SHELL_INPUT = f"<bash-input>{TUI_SHELL_COMMAND}</bash-input>\n"
MODEL = "claude-sonnet-4-6"
EXAMPLES = {
    "write": {"path": "probe.txt", "content": "red"},
    "edit": {"path": "probe.txt", "oldText": "red", "newText": "blue"},
    "read": {"path": "probe.txt"},
    "bash": {"command": "synthetic command (not executed)"},
}
TOOL_NAMES = {f"mcp__sandbox__{tool}" for tool in EXAMPLES}
files = {}
requests = []
model_requests = []


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.server.address_family == socket.AF_UNIX:
            self.sandbox(body)
        else:
            self.model(body)

    def send_json(self, body, status=200):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        try:
            self.wfile.write(json.dumps(body).encode())
        except BrokenPipeError:
            if self.server.address_family != socket.AF_UNIX:
                raise

    def sandbox(self, body):
        assert self.path == "/v1/tools"
        assert self.headers["Authorization"] == f"Bearer {TOKEN}"
        assert set(body) == {"tool", "arguments"} and TOKEN not in json.dumps(body)
        tool, arguments = body["tool"], body["arguments"]
        requests.append(tool)
        stdout = ""
        if tool == "read" and arguments == {"path": "capped"}:
            stdout = TOKEN + "z" * (2 * MAX_OUTPUT)
        elif tool == "read" and arguments == {"path": "oversized"}:
            stdout = "z" * MAX_MESSAGE
        elif tool == "read" and arguments == {"path": "rejected"}:
            return self.send_json({"error": TOKEN}, 503)
        elif tool == "read" and arguments == {"path": "startup_failed"}:
            return self.send_json({"error": "workspace_startup_failed", "detail": f".agents/setup failed (exit 1): {TOKEN}"}, 422)
        else:
            assert arguments == EXAMPLES[tool]
            if tool == "write":
                files[arguments["path"]] = arguments["content"]
            if tool == "edit":
                files[arguments["path"]] = files[arguments["path"]].replace(arguments["oldText"], arguments["newText"])
            if tool == "read":
                stdout = files[arguments["path"]]
            if tool == "bash":
                stdout = "SYNTHETIC_REMOTE_BASH"
        self.send_json({"stdout": stdout, "stderr": "", "exit_code": 0})

    def model(self, body):
        assert self.headers.get("x-api-key") == "local-bridge-placeholder"
        assert not self.headers.get("Authorization")
        if self.path == "/v1/messages/count_tokens":
            return self.send_json({"input_tokens": 100})
        assert self.path.split("?")[0] == "/v1/messages"
        assert body["model"] == MODEL and TOKEN not in json.dumps(body)
        history = json.dumps(body["messages"])
        recent_user = next(part["text"] for msg in reversed(body["messages"]) if msg["role"] == "user"
                           for part in reversed(msg["content"] if isinstance(msg["content"], list) else [{"text": msg["content"]}])
                           if isinstance(part.get("text"), str) and not part["text"].startswith(("<bash-stdout>", "<local-command-")))
        model_requests.append(recent_user)
        tools = {tool["name"] for tool in body.get("tools", [])}
        assert tools == (set() if recent_user == "NO_SANDBOX" else TOOL_NAMES)
        assert "DISCOVERY_CANARY" not in json.dumps(body)
        results = history.count('"type": "tool_result"')
        block = {"type": "text", "text": "SYNTHETIC_DONE"}
        if recent_user == "FIRST" and results < len(EXAMPLES):
            tool = list(EXAMPLES)[results]
            block = tool_use(results, f"mcp__sandbox__{tool}", EXAMPLES[tool])
        elif recent_user == "FIRST":
            assert "blue" in history and "SYNTHETIC_REMOTE_BASH" in history
        elif recent_user == "LOCAL_DENIED":
            assert all(marker in history for marker in ("FIRST", "TUI_TURN", "SYNTHETIC_REMOTE_BASH")), history
            if results == 4:
                block = tool_use(results, "Bash", {"command": LOCAL_BASH_COMMAND})
            elif results == 5:
                block = tool_use(results, "Read", {"file_path": "/config/session.token"})
            else:
                assert results == 6 and history.count('"is_error": true') >= 2
        elif recent_user == "NO_SANDBOX":
            if results == 0:
                block = tool_use(results, "mcp__sandbox__read", EXAMPLES["read"])
            else:
                assert results == 1 and '"is_error": true' in history
        elif recent_user.startswith("<bash-input>"):
            assert recent_user == TUI_SHELL_INPUT
            assert not TUI_SHELL_MARKER.exists()
            block["text"] = "SYNTHETIC_SHELL_DENIED"
        elif recent_user == "TUI_TURN":
            assert '"FIRST"' in history and "SYNTHETIC_REMOTE_BASH" in history
            block["text"] = "SYNTHETIC_TUI_DONE"
        else:
            raise AssertionError(f"unexpected fixture prompt: {recent_user!r}")
        self.send_message(block)

    def send_message(self, block):
        is_tool = block["type"] == "tool_use"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()

        def emit(event, **fields):
            payload = json.dumps({"type": event, **fields})
            self.wfile.write(f"event: {event}\ndata: {payload}\n\n".encode())

        emit("message_start", message={"id": "msg_fixture", "type": "message", "role": "assistant", "model": MODEL,
                                       "content": [], "stop_reason": None, "usage": {"input_tokens": 10, "output_tokens": 0}})
        emit("content_block_start", index=0, content_block={**block, "input": {}} if is_tool else {**block, "text": ""})
        emit("content_block_delta", index=0, delta={"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
             if is_tool else {"type": "text_delta", "text": block["text"]})
        emit("content_block_stop", index=0)
        emit("message_delta", delta={"stop_reason": "tool_use" if is_tool else "end_turn"}, usage={"output_tokens": 5})
        emit("message_stop")


def tool_use(index, name, arguments):
    return {"type": "tool_use", "id": f"toolu_fixture_{index}", "name": name, "input": arguments}


def stream_json(prompt):
    payload = json.dumps({"type": "user", "message": {"role": "user", "content": prompt}}) + "\n"
    result = subprocess.run([*LAUNCH, "stream-json"], input=payload, text=True, capture_output=True, timeout=25)
    assert result.returncode == 0, (result.stdout, result.stderr)
    records = [json.loads(line) for line in result.stdout.splitlines()]
    init = next(record for record in records if record.get("subtype") == "init")
    assert init["claude_code_version"] == "2.1.334" and init["slash_commands"] == [] and init["skills"] == []
    assert set(init["tools"]) == (set() if prompt == "NO_SANDBOX" else TOOL_NAMES)
    assert init["session_id"] == (NO_SANDBOX_SESSION if prompt == "NO_SANDBOX" else SESSION)
    assert records[-1]["subtype"] == "success" and records[-1]["result"] == "SYNTHETIC_DONE"
    assert TOKEN not in result.stdout + result.stderr


def tui():
    fd, terminal = pty.openpty()
    fcntl.ioctl(terminal, termios.TIOCSWINSZ, struct.pack("HHHH", 38, 118, 0, 0))
    attach = "import fcntl,os,sys,termios; fcntl.ioctl(0,termios.TIOCSCTTY); os.execv(sys.argv[1],sys.argv[1:])"
    child = os.posix_spawn(sys.executable, [sys.executable, "-Ic", attach, *LAUNCH, "tui"], os.environ,
                           setsid=True, file_actions=[(os.POSIX_SPAWN_DUP2, terminal, fd) for fd in range(3)])
    os.close(terminal)
    output = b""

    def wait_for(marker):
        nonlocal output
        deadline = time.monotonic() + 10
        while marker not in output and time.monotonic() < deadline:
            if select.select([fd], [], [], 0.2)[0]:
                try:
                    output += os.read(fd, 65536)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    break
        assert marker in output, output[-4000:]

    try:
        wait_for(b"don't ask on")
        contender = subprocess.run([*LAUNCH, "stream-json"], input="FIRST", text=True, capture_output=True, timeout=5)
        assert contender.returncode != 0 and "another Claude process" in contender.stderr
        os.write(fd, b"!")
        time.sleep(0.3)
        os.write(fd, (TUI_SHELL_COMMAND + "\r").encode())
        wait_for(b"SYNTHETIC_SHELL_DENIED")
        time.sleep(0.6)
        os.write(fd, b"TUI_TURN\r")
        wait_for(b"SYNTHETIC_TUI_DONE")
        time.sleep(0.6)
        os.write(fd, b"/login\r")
        wait_for(b"Unknown command: /login")
        time.sleep(0.6)
        os.write(fd, b"\x04")
        wait_for(b"Press Ctrl-D again to exit")
        os.write(fd, b"\x04")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            done, status = os.waitpid(child, os.WNOHANG)
            if done:
                child = None
                assert status == 0
                break
            time.sleep(0.05)
        assert child is None, output[-4000:]
        assert TOKEN.encode() not in output and not TUI_SHELL_MARKER.exists()
    finally:
        if child is not None:
            os.kill(child, signal.SIGKILL)
            os.waitpid(child, 0)
        os.close(fd)


def guards(port):
    child = os.fork()
    if not child:
        try:
            confine(ROOT / "vendor/claude", ROOT / "work", Path("/data"), [port])
            for action in (lambda: os.execv("/bin/sh", ["/bin/sh", "-c", "exit 8"]),
                           lambda: Path("/config/session.token").read_bytes(),
                           lambda: socket.create_connection(("127.0.0.1", port + 1), timeout=1)):
                try:
                    action()
                except PermissionError:
                    continue
                raise AssertionError("kernel guard unexpectedly allowed the operation")
        except Exception as error:
            print(error, file=sys.stderr)
            os._exit(1)
        os._exit(0)
    assert os.waitpid(child, 0)[1] == 0


def test_shell_canaries():
    for marker, command in ((LOCAL_BASH_MARKER, LOCAL_BASH_COMMAND), (TUI_SHELL_MARKER, TUI_SHELL_COMMAND)):
        subprocess.run(["/bin/sh", "-c", command], env={"PATH": "/nonexistent", "SHELL": "/nonexistent"},
                       check=True, timeout=5)
        assert marker.read_bytes() == b"LOCAL_EXECUTED"
        marker.unlink()


def test_read_session_token():
    maximum = b"a" * 8192
    for token, expected in ((b"abc+/=", "abc+/="), (maximum, maximum.decode()), (maximum + b"\n", maximum.decode())):
        TOKEN_FILE.write_bytes(token)
        assert read_session_token() == expected
    for token in (b"", b" token", b"token ", b"token\r\n", b"token\n\n", b"token\xff", maximum + b"a",
                  maximum + b"\nignored trailing content"):
        TOKEN_FILE.write_bytes(token)
        try:
            read_session_token()
        except ValueError as error:
            assert str(error) == "invalid sandbox session token"
        else:
            raise AssertionError("accepted invalid sandbox session token")


def test_prepare_state_aliases(home, transcript, saved):
    def rejects_state(message):
        result = subprocess.run([*LAUNCH, "stream-json"], input="FIRST", text=True, capture_output=True, timeout=5)
        assert result.returncode != 0 and not result.stdout and "claude launcher:" in result.stderr, result
        assert message in result.stderr, result.stderr

    outside = Path("/config/restored-alias")
    outside.mkdir()
    for directory in (home, home / "tmp", home / "projects", transcript.parent):
        directory.parent.mkdir(parents=True, exist_ok=True)
        directory.symlink_to(outside, target_is_directory=True)
        rejects_state(directory.name)
        assert not list(outside.iterdir())
        directory.unlink()
    transcript.parent.mkdir()
    target = outside / transcript.name
    target.write_bytes(saved)
    transcript.symlink_to(target)
    rejects_state("session transcript must be an unaliased regular file")
    assert target.read_bytes() == saved
    transcript.unlink()
    transcript.write_bytes(saved)
    alias = home.parent / "transcript-alias.jsonl"
    alias.hardlink_to(transcript)
    rejects_state("session transcript must be an unaliased regular file")
    assert alias.read_bytes() == transcript.read_bytes() == saved
    alias.unlink()

    config = home / ".claude.json"
    config.unlink()
    data = os.open(home.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for make_alias in (config.symlink_to, config.hardlink_to):
            make_alias(transcript)
            assert prepare_state(data, SESSION) == "--resume"
            assert not config.is_symlink() and config.stat().st_ino != transcript.stat().st_ino
            assert json.loads(config.read_text())["hasCompletedOnboarding"] is True
            assert transcript.read_bytes() == saved
            config.unlink()
    finally:
        os.close(data)
    config.symlink_to(transcript)


def test_claude_env_timeouts():
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import launch

    env = launch.build_claude_env(Path("/data/claude"), Path("/tmp/claude"), "http://127.0.0.1:9999")
    assert env["MCP_TOOL_TIMEOUT"] == "600000", env
    assert env["CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT"] == "600000", env


def main():
    test_claude_env_timeouts()
    test_shell_canaries()
    test_read_session_token()
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    sandbox = socketserver.UnixStreamServer(SANDBOX_SOCKET, Fixture)
    TOKEN_FILE.write_text(TOKEN + "\n")
    config = Path("/config/session.json")
    url = f"http://127.0.0.1:{server.server_port}"

    def configure(session_id, enabled):
        config.write_text(json.dumps({"session_id": session_id, "sandbox": enabled, "model_id": MODEL, "model_url": url}))

    guards(server.server_port)
    for fixture in (server, sandbox):
        threading.Thread(target=fixture.serve_forever, daemon=True).start()
    result = call_tool(TOKEN, {"name": "read", "arguments": {"path": "capped"}})
    value = json.loads(result["content"][0]["text"])
    assert value["stdout"].startswith("[redacted]") and value["stdout"].endswith("[output truncated]")
    for path in ("oversized", "rejected", TOKEN):
        result = call_tool(TOKEN, {"name": "read", "arguments": {"path": path}})
        assert result["isError"] and TOKEN not in json.dumps(result)
    startup_err = call_tool(TOKEN, {"name": "read", "arguments": {"path": "startup_failed"}})
    assert startup_err["isError"]
    err_text = startup_err["content"][0]["text"]
    assert "HTTP 422" in err_text
    assert "workspace_startup_failed: .agents/setup failed (exit 1): [redacted]" in err_text
    assert TOKEN not in err_text
    assert requests == ["read", "read", "read", "read"]
    requests.clear()
    configure(SESSION, True)
    home = Path("/data/claude")
    home.mkdir()
    (home / "settings.json").write_text(json.dumps({"apiKeyHelper": "DISCOVERY_CANARY", "env": {"ANTHROPIC_API_KEY": "DISCOVERY_CANARY"}}))
    (home / "CLAUDE.md").write_text("DISCOVERY_CANARY")
    stream_json("FIRST")
    transcript = home / "projects/-opt-agent-plane-work" / (SESSION + ".jsonl")
    assert transcript.is_file()
    tui()
    saved = transcript.read_bytes()
    assert b"TUI_TURN" in saved
    shutil.rmtree(home)
    test_prepare_state_aliases(home, transcript, saved)
    stream_json("LOCAL_DENIED")
    assert list(transcript.parent.glob("*.jsonl")) == [transcript], list(home.rglob("*.jsonl"))
    assert not LOCAL_BASH_MARKER.exists() and TOKEN not in transcript.read_text()
    assert requests == list(EXAMPLES)
    assert model_requests == ["FIRST"] * 5 + [TUI_SHELL_INPUT, "TUI_TURN"] + ["LOCAL_DENIED"] * 3
    configure(NO_SANDBOX_SESSION, False)
    TOKEN_FILE.unlink()
    stream_json("NO_SANDBOX")
    assert requests == list(EXAMPLES)
    print("PASS: four sandbox RPCs, bounded/authenticated bridge and tokens, denied local tools and TUI shell escape, alias-safe transcript recovery, one transcript and writer, no sandbox tools without grant, kernel confines file access, exec and TCP")


if __name__ == "__main__":
    main()
