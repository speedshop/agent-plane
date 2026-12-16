import json
import os
import pathlib
import sys

root = pathlib.Path.cwd()
sys.stdout.write('{"ready":true}\n')
sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        request = json.loads(line)
        tool = request["tool"]
        args = request["arguments"]
        path = (root / args["path"]).resolve()
        if root not in path.parents:
            resp = {"exit_code": 1, "stdout": "", "stderr": "path outside workspace\n"}
        elif tool == "write":
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("wb") as stream:
                stream.write(args["content"].encode())
                stream.flush()
                os.fsync(stream.fileno())
            resp = {"exit_code": 0, "stdout": "", "stderr": ""}
        else:
            with path.open("rb") as stream:
                data = stream.read(262145)
            if len(data) > 262144:
                resp = {"exit_code": 1, "stdout": "", "stderr": "file exceeds 256 KiB\n"}
            elif tool == "read":
                resp = {"exit_code": 0, "stdout": data.decode(), "stderr": ""}
            elif tool == "edit":
                old = args["oldText"].encode()
                if not old or data.count(old) != 1:
                    resp = {"exit_code": 1, "stdout": "", "stderr": "edit must match exactly once\n"}
                else:
                    with path.open("wb") as stream:
                        stream.write(data.replace(old, args["newText"].encode(), 1))
                        stream.flush()
                        os.fsync(stream.fileno())
                    resp = {"exit_code": 0, "stdout": "", "stderr": ""}
            else:
                resp = {"exit_code": 1, "stdout": "", "stderr": "unknown file operation\n"}
    except Exception as exc:
        resp = {"exit_code": 1, "stdout": "", "stderr": f"{exc}\n"}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
