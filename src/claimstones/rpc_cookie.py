"""Where the indexer RPC's cookie is found without a flag.

docs/spec/indexer-rpc.md §Auth: besides the cookie beside its database,
the server writes a copy to a fixed per-user place, as bitcoind keeps
its .cookie in the datadir: ~/.claimstones/rpc.cookie for mainnet, and
a network folder beside it for the others. The network is read from
the server's port (the spec's port table), so a server on any other
port writes no copy. Wallets and claimstones-cli look there when they
are given no credentials and the server is on this machine.

Kept free of heavy imports: the wallet and the server both use it.
"""

from __future__ import annotations

import os
from urllib.parse import urlsplit

# The spec's ports (indexer-rpc.md §Transport) -> folder under
# ~/.claimstones; mainnet has none.
_FOLDERS = {7332: "", 17332: "testnet", 37332: "signet", 17443: "regtest"}

_LOCAL = {"127.0.0.1", "localhost", "::1"}


def default_cookie_path(port: int) -> str | None:
    """The fixed place for a server on this port, or None."""
    folder = _FOLDERS.get(port)
    if folder is None:
        return None
    base = os.path.join(os.path.expanduser("~"), ".claimstones")
    return os.path.join(base, folder, "rpc.cookie") if folder \
        else os.path.join(base, "rpc.cookie")


def write_default_copy(port: int, credential: str) -> str | None:
    """Write the server's copy; returns its path, None for other ports."""
    path = default_cookie_path(port)
    if path is None:
        return None
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(credential)
    return path


def cookie_for_url(url: str) -> str | None:
    """The copy for a server on this machine at url, if one exists."""
    parts = urlsplit(url)
    if parts.hostname not in _LOCAL or parts.port is None:
        return None
    path = default_cookie_path(parts.port)
    return path if path and os.path.exists(path) else None
