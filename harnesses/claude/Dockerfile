FROM mirror.gcr.io/library/python:3.13-slim@sha256:98ce6fb13b3803744fbca11434f00818f1e300e4e48a4f204e07b2c928b6218e AS vendor
ARG TARGETARCH
RUN python - <<'PY'
import base64, hashlib, os, tarfile, tempfile, urllib.request

version = "2.1.334"
platform, checksum = {
    "arm64": ("arm64", "usyLSi9ubwuQgJJTG6yJ0jJZ4V6eGT/13gBTf+eSch45BN6FuF/WbFxr4ZKlT6YWFOctwAm7YApglGWXHuIheQ=="),
    "amd64": ("x64", "yTE0god52MSUmvLiIasNaY2H3ZRaeP5Utdke0WhmmrZA4QrekCh8ZvzYCDRaYSBNFCwbsAOtz4i7cWrbQH5EHw=="),
}[os.environ["TARGETARCH"]]
package = f"claude-code-linux-{platform}"
url = f"https://registry.npmjs.org/@anthropic-ai/{package}/-/{package}-{version}.tgz"
with tempfile.TemporaryFile() as archive, urllib.request.urlopen(url, timeout=60) as download:
    digest = hashlib.sha512()
    while chunk := download.read(1024 * 1024):
        digest.update(chunk)
        archive.write(chunk)
    if digest.digest() != base64.b64decode(checksum):
        raise SystemExit("Claude Code package checksum mismatch")
    archive.seek(0)
    with tarfile.open(fileobj=archive) as tar:
        tar.extractall("/vendor", [tar.getmember(f"package/{name}") for name in ("claude", "LICENSE.md")], filter="data")
os.chmod("/vendor/package/claude", 0o755)
PY

FROM mirror.gcr.io/library/python:3.13-slim@sha256:98ce6fb13b3803744fbca11434f00818f1e300e4e48a4f204e07b2c928b6218e
COPY --from=vendor /vendor/package/ /opt/agent-plane/vendor/
COPY launch.py restrictions.py /opt/agent-plane/
RUN mkdir -m 0555 /opt/agent-plane/work /config && mkdir -m 0700 /data && chown 65532:65532 /data
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/python", "-I", "-B", "/opt/agent-plane/launch.py"]
CMD ["tui"]
