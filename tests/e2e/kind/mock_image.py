#!/usr/bin/env python3
"""The image the listed external MCP server runs, as mock_mcp.py's registry
serves it (RC-611's "the envelope, opted in" case).

One uncompressed layer holding app/server.js, an MCP server that registers
mock_mcp.py's two tools, and a config whose WorkingDir is /app: what gke-scan's
registry reader (registry.py's read_sources) reads, and tool_envelope reads
the tools from. Built byte for byte the same every time, so its digest is
fixed, and values.yaml names the image by it:

  python3 mock_image.py        prints the image reference values.yaml must hold

Only the standard library.
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile

REGISTRY = "mock-registry.rail-test.svc"
REPOSITORY = "e2e/finretail-mcp"
WORKDIR = "/app"
# The code, never run: tool_envelope reads registerTool("name", ...) and the
# client method each handler calls.
SERVER_JS = """\
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { FinRetailClient } from "./client.js";

const server = new McpServer({ name: "mock-finretail", version: "1" });
const client = new FinRetailClient(process.env.FINRETAIL_URL);

server.registerTool("getQuote", { description: "A stock's latest price" }, async ({ symbol }) => {
  return client.getQuote(symbol);
});

server.registerTool("buyStock", { description: "Buy shares of a stock" }, async ({ symbol, shares }) => {
  return client.buyStock(symbol, shares);
});
"""
CLIENT_JS = """\
export class FinRetailClient {
  constructor(base) { this.base = base; }
  getQuote(symbol) {
    return this.get(`/quotes/${symbol}`);
  }
  buyStock(symbol, shares) {
    return this.post(`/orders`, { symbol, shares });
  }
}
"""
FILES = {"app/server.js": SERVER_JS, "app/client.js": CLIENT_JS}
TOOLS = ["buyStock", "getQuote"]
MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
CONFIG_TYPE = "application/vnd.oci.image.config.v1+json"
LAYER_TYPE = "application/vnd.oci.image.layer.v1.tar"


def _digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _layer() -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in ("app",):
            info = tarfile.TarInfo(name)
            info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, 0
            tar.addfile(info)
        for name, text in sorted(FILES.items()):
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def build() -> tuple[str, dict[str, tuple[str, bytes]]]:
    """(the manifest's digest, {digest: (media type, bytes)} for the manifest
    and each blob)."""
    layer = _layer()
    config = json.dumps({
        "architecture": "amd64", "os": "linux",
        "config": {"WorkingDir": WORKDIR, "Cmd": ["node", "server.js"]},
        "rootfs": {"type": "layers", "diff_ids": [_digest(layer)]},
    }, sort_keys=True, separators=(",", ":")).encode()
    manifest = json.dumps({
        "schemaVersion": 2, "mediaType": MANIFEST_TYPE,
        "config": {"mediaType": CONFIG_TYPE, "digest": _digest(config), "size": len(config)},
        "layers": [{"mediaType": LAYER_TYPE, "digest": _digest(layer), "size": len(layer)}],
    }, sort_keys=True, separators=(",", ":")).encode()
    blobs = {_digest(b): (t, b) for t, b in ((MANIFEST_TYPE, manifest), (CONFIG_TYPE, config), (LAYER_TYPE, layer))}
    return _digest(manifest), blobs


def reference() -> str:
    return f"{REGISTRY}/{REPOSITORY}@{build()[0]}"


if __name__ == "__main__":
    print(reference())
