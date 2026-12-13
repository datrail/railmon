#!/usr/bin/env python3
"""Put the external MCP servers' names (mock_mcp.EXTERNAL_HOSTS) in CoreDNS's
Corefile, as a hosts block answering them with IP, between markers so a run
on a cluster that has one replaces it. Reads the coredns ConfigMap's JSON on
stdin, writes it back on stdout.

  kubectl -n kube-system get configmap coredns -o json | python3 coredns_hosts.py IP | kubectl apply -f -
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mock_mcp  # noqa: E402

BEGIN, END = "# e2e-external begin", "# e2e-external end"


def with_hosts(corefile: str, ip: str) -> str:
    corefile = re.sub(rf"[ \t]*{BEGIN}.*?{END}\n", "", corefile, flags=re.S)
    block = (f"    {BEGIN}\n    hosts {{\n        {ip} {' '.join(mock_mcp.EXTERNAL_HOSTS.values())}\n"
             f"        fallthrough\n    }}\n    {END}\n")
    at = re.search(r"^[ \t]*kubernetes\b", corefile, flags=re.M)
    if at is None:
        raise SystemExit("coredns_hosts.py: no kubernetes plugin in the Corefile to put the hosts block before")
    return corefile[:at.start()] + block + corefile[at.start():]


def main() -> None:
    configmap = json.load(sys.stdin)
    configmap["data"]["Corefile"] = with_hosts(configmap["data"]["Corefile"], sys.argv[1])
    for key in ("resourceVersion", "uid", "creationTimestamp", "managedFields"):
        configmap["metadata"].pop(key, None)
    json.dump(configmap, sys.stdout)


if __name__ == "__main__":
    main()
