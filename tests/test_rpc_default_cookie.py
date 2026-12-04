"""The indexer RPC's cookie is found without a flag (indexer-rpc.md §Auth).

The server writes a copy of its cookie to a fixed per-user place,
~/.claimstones/rpc.cookie for mainnet and a network folder beside it
for the others, chosen by its port. The wallet and claimstones-cli look
there when no -rpccookie or -rpcuser is given and the server is on
this machine.
"""

import os

import pytest

from claimstones import rpc_cookie
from claimstones.cli import rpc_cli
from claimstones.indexer.rpc import write_cookie
from claimstones.wallet import cli as wallet_cli


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    return tmp_path


def test_place_per_port(home):
    base = home / ".claimstones"
    assert rpc_cookie.default_cookie_path(7332) == str(base / "rpc.cookie")
    assert rpc_cookie.default_cookie_path(37332) == str(
        base / "signet" / "rpc.cookie")
    assert rpc_cookie.default_cookie_path(17332) == str(
        base / "testnet" / "rpc.cookie")
    assert rpc_cookie.default_cookie_path(17443) == str(
        base / "regtest" / "rpc.cookie")
    assert rpc_cookie.default_cookie_path(9999) is None


def test_server_copy_is_found_by_url(home):
    path = rpc_cookie.default_cookie_path(37332)
    assert rpc_cookie.cookie_for_url("http://127.0.0.1:37332") is None
    cred = write_cookie(str(home / "beside.cookie"))
    rpc_cookie.write_default_copy(37332, cred)
    with open(path, encoding="ascii") as f:
        assert f.read() == cred
    assert rpc_cookie.cookie_for_url("http://127.0.0.1:37332") == path
    assert rpc_cookie.cookie_for_url("http://localhost:37332/") == path
    # Another port, or a server elsewhere, is not this cookie's.
    assert rpc_cookie.cookie_for_url("http://127.0.0.1:7332") is None
    assert rpc_cookie.cookie_for_url("http://10.0.0.5:37332") is None


def test_write_cookie_keeps_a_given_credential(home):
    cred = write_cookie(str(home / "a.cookie"))
    assert write_cookie(str(home / "b.cookie"), cred) == cred


def test_rpc_cli_uses_the_default(home):
    rpc_cookie.write_default_copy(7332, "__cookie__:ab")
    args = rpc_cli.build_parser().parse_args(["getindexinfo"])
    assert rpc_cli.read_credential(args) == "__cookie__:ab"
    args = rpc_cli.build_parser().parse_args(
        ["-rpcuser", "u", "-rpcpassword", "p", "getindexinfo"])
    assert rpc_cli.read_credential(args) == "u:p"


def test_wallet_uses_the_default(home):
    rpc_cookie.write_default_copy(7332, "__cookie__:cd")
    args = wallet_cli.build_parser().parse_args([])
    assert wallet_cli.make_rpc(args)._auth() == "__cookie__:cd"
    other = home / "other.cookie"
    other.write_text("__cookie__:ef", encoding="ascii")
    args = wallet_cli.build_parser().parse_args(["-rpccookie", str(other)])
    assert wallet_cli.make_rpc(args)._auth() == "__cookie__:ef"


def test_no_default_no_auth(home):
    args = wallet_cli.build_parser().parse_args([])
    assert wallet_cli.make_rpc(args)._auth() is None
    args = rpc_cli.build_parser().parse_args(["getindexinfo"])
    assert rpc_cli.read_credential(args) is None
