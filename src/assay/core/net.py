"""Name resolution through Google's resolver, for networks whose own resolver returns dead addresses for some hosts
(Telegraph's node, workers.dev). Opt-in: set TELEGRAPH_DNS=google."""
from __future__ import annotations

import os
import socket
import subprocess

_PINNED: dict[str, str] = {}
_REAL = socket.getaddrinfo


def _getaddrinfo(host, *args, **kw):
    return _REAL(_PINNED.get(host, host), *args, **kw)


def pin_dns(*hosts: str) -> None:
    if os.environ.get("TELEGRAPH_DNS") != "google":
        return
    for host in hosts:
        answers = subprocess.run(["dig", "+short", "@8.8.8.8", host], capture_output=True, text=True, check=True).stdout
        _PINNED[host] = next(a for a in answers.split() if a.replace(".", "").isdigit())
    socket.getaddrinfo = _getaddrinfo
