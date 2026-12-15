import http.client
import json
import socket
from http.server import BaseHTTPRequestHandler, HTTPServer


SANDBOX_SOCKET = "/run/agent-plane/sandbox.sock"
FIELDS = {
    "bash": ("command",),
    "read": ("path",),
    "write": ("path", "content"),
    "edit": ("path", "oldText", "newText"),
}
TOOLS = [
    {
        "name": name,
        "description": f"{name.capitalize()} in the remote sandbox, never on the harness host.",
        "inputSchema": {
            "type": "object",
            "properties": {key: {"type": "string"} for key in keys},
            "required": list(keys),
            "additionalProperties": False,
        },
    }
    for name, keys in FIELDS.items()
]
MAX_MESSAGE = 128 * 1024
MAX_OUTPUT = 16 * 1024
PROTOCOL_VERSIONS = {"2025-03-26", "2025-06-18", "2025-11-25"}


class UnixConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(SANDBOX_SOCKET)


def tool_result(value, is_error=False):
    return {"content": [{"type": "text", "text": value}], "isError": is_error}


def call_tool(token, params):
    if not isinstance(params, dict):
        return tool_result("Invalid sandbox tool call", True)
    name, arguments = params.get("name"), params.get("arguments")
    fields = FIELDS.get(name) if isinstance(name, str) else None
    if fields is None or not isinstance(arguments, dict) or arguments.keys() != set(fields) or any(
        not isinstance(value, str) for value in arguments.values()
    ):
        return tool_result("Invalid sandbox tool or arguments", True)
    if any(token in value for value in arguments.values()):
        return tool_result("Sandbox tool arguments contain session authentication", True)
    body = json.dumps({"tool": name, "arguments": arguments}).encode()
    if len(body) > MAX_MESSAGE:
        return tool_result("Sandbox tool arguments exceed the size limit", True)

    connection = UnixConnection("sandbox", timeout=60)
    try:
        connection.request("POST", "/v1/tools", body, {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        with connection.getresponse() as response:
            if response.status != 200:
                err_wire = response.read(4096)
                detail = ""
                if err_wire:
                    raw = err_wire.decode("utf-8", errors="replace").strip()
                    if raw:
                        try:
                            parsed = json.loads(raw)
                            if isinstance(parsed, dict):
                                parts = [
                                    parsed[k].strip()
                                    for k in ("error", "detail")
                                    if isinstance(parsed.get(k), str) and parsed[k].strip()
                                ]
                                detail = ": ".join(parts)
                        except ValueError:
                            detail = raw
                safe_detail = detail.replace(token, "[redacted]") if detail else ""
                message = (
                    f"Sandbox endpoint rejected the request (HTTP {response.status}): {safe_detail}"
                    if safe_detail
                    else f"Sandbox endpoint rejected the request (HTTP {response.status})"
                )
                return tool_result(message, True)
            wire = response.read(MAX_MESSAGE + 1)
        if len(wire) > MAX_MESSAGE:
            return tool_result("Sandbox response exceeds the size limit", True)
        value = json.loads(wire)
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        return tool_result("Sandbox endpoint failed", True)
    finally:
        connection.close()
    if not isinstance(value, dict) or type(value.get("exit_code")) is not int or any(
        not isinstance(value.get(key), str) for key in ("stdout", "stderr")
    ):
        return tool_result("Invalid sandbox response", True)

    def cap(text):
        output = text.replace(token, "[redacted]").encode("utf-8", errors="replace")
        if len(output) > MAX_OUTPUT:
            return output[:MAX_OUTPUT].decode(errors="ignore") + "\n[output truncated]"
        return output.decode()

    return tool_result(json.dumps({
        "stdout": cap(value["stdout"]),
        "stderr": cap(value["stderr"]),
        "exit_code": value["exit_code"],
    }), value["exit_code"] != 0)


def bridge(token, path):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def setup(self):
            self.request.settimeout(10)
            super().setup()

        def empty(self, status):
            self.send_response(status)
            self.end_headers()

        def do_GET(self):
            self.empty(405)

        def do_POST(self):
            if self.path != path:
                return self.empty(404)
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > MAX_MESSAGE:
                    return self.empty(413)
                message = json.loads(self.rfile.read(length))
            except (ValueError, RecursionError):
                return self.empty(400)
            if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                return self.empty(400)
            if "id" not in message:
                return self.empty(202)
            method, params = message.get("method"), message.get("params")
            if method == "initialize":
                version = params.get("protocolVersion") if isinstance(params, dict) else None
                if not isinstance(version, str) or version not in PROTOCOL_VERSIONS:
                    version = "2025-11-25"
                result = {"protocolVersion": version, "capabilities": {"tools": {}}, "serverInfo": {"name": "sandbox", "version": "1"}}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                result = call_tool(token, params)
            elif method == "ping":
                result = {}
            else:
                result = None
            reply = {"jsonrpc": "2.0", "id": message["id"]}
            if result is None:
                reply["error"] = {"code": -32601, "message": "Method not found"}
            else:
                reply["result"] = result
            body = json.dumps(reply).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return HTTPServer(("127.0.0.1", 0), Handler)
