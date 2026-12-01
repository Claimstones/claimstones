"""The indexer RPC server (src/claimstones/indexer/rpc.py) and the
claimstones-cli client, over a real LMDB store and a live HTTP server
on an ephemeral port. The node is a scripted fake: one retarget period
at the genesis difficulty, so the expected seed counts are computed
with the same walker arithmetic the server uses."""

import json
import threading
from collections import Counter

import pytest

from claimstones.bitcoin.bech32 import script_to_address
from claimstones.cli import rpc_cli
from claimstones.indexer.rpc import (IndexQueries, NbitsCache, make_server,
                                     write_cookie)
from claimstones.indexer.store_lmdb import LmdbBirthStore
from claimstones.indexer.birth import PLAIN
from claimstones.lineage.walker import (WorkTable, seeds_from_work,
                                        work_scaled)

TXID_A = bytes(range(32))            # internal (digest) order
TXID_B = bytes(range(32))[::-1]
SCRIPT_A = bytes.fromhex("5120") + bytes(32)          # p2tr, key = zeros
SCRIPT_B = bytes.fromhex("0014") + bytes(20)          # p2wpkh
RUNS_A = [(100, 5_000), (170, 2_500)]
RUNS_B = [(120, 1_000), (PLAIN, 600)]
CHAINWORK_HEX = "%064x" % (1 << 40)
GENESIS_BITS = "1d00ffff"
TIP = 200
TIP_TIME = 1_763_100_000
BLOCK_MEDIANS = {TIP: 5, TIP - 1: 1, TIP - 2: 3}   # older blocks: empty, 0


def fake_node(method, *params):
    if method == "getblockchaininfo":
        return {"chain": "regtest", "blocks": TIP, "chainwork": CHAINWORK_HEX}
    if method == "getblockhash":
        return "00" * 32
    if method == "getblockheader":
        return {"bits": GENESIS_BITS, "time": TIP_TIME}
    if method == "sendrawtransaction":
        return "feed" * 16
    if method == "getblockstats":
        h, fields = params
        assert fields == ["feerate_percentiles"]
        median = BLOCK_MEDIANS.get(h, 0)
        return {"feerate_percentiles": [0, 0, median, median + 4, 20]}
    raise AssertionError(f"unexpected node call {method}")


@pytest.fixture(scope="module")
def served(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("rpcidx")
    db = str(tmp / "birth.lmdb")
    store = LmdbBirthStore(db, map_mb=64)
    store.begin()
    store.put(TXID_A, 0, SCRIPT_A, RUNS_A, height=170)
    store.put(TXID_A, 1, SCRIPT_B, RUNS_B, height=170, seeds=1234)
    store.put(TXID_B, 3, SCRIPT_A, [(150, 42)], height=171, seeds=5)
    store.set_meta("height", str(TIP))
    store.set_meta(f"hash:{TIP}", "ab" * 32)        # as the daemon records it
    store.set_meta("ledger_height", "150")
    store.stats["lands"] = 2
    store.stats["landed"] = 1239
    store.commit()
    store.close()

    reader = LmdbBirthStore(db, map_mb=64, readonly=True)
    cookie = str(tmp / "rpc.cookie")
    credential = write_cookie(cookie)
    queries = IndexQueries(reader, node=fake_node,
                           nbits_cache=NbitsCache(str(tmp / "nbits.json")))
    server = make_server(queries, "127.0.0.1", 0, credential)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    yield {"url": url, "cookie": cookie, "credential": credential}
    server.shutdown()
    server.server_close()
    reader.close()


def rpc(served, method, *params, credential=...):
    cred = served["credential"] if credential is ... else credential
    return rpc_cli.call(served["url"], cred, method, list(params))


def test_getindexinfo(served):
    reply = rpc(served, "getindexinfo")
    assert reply["error"] is None
    info = reply["result"]
    assert info["height"] == TIP
    assert info["utxos"] == 3
    assert info["runs"] == 5
    assert info["schema"] == "3"
    assert (info["lands"], info["landed"], info["burned"]) == (2, 1239, 0)
    assert info["ledger_height"] == 150
    assert info["time"] == TIP_TIME                 # the index tip's header


def test_getorchidbalance_by_script_and_outpoint(served):
    addr_a = script_to_address("bcrt", SCRIPT_A)
    r = rpc(served, "getorchidbalance", addr_a)["result"]
    assert r["height"] == TIP
    assert r["seeds"] == 5                          # only TXID_B:3 on A
    assert r["utxos"] == [{"txid": TXID_B[::-1].hex(), "vout": 3, "seeds": 5}]
    by_hex = rpc(served, "getorchidbalance", SCRIPT_B.hex())["result"]
    assert by_hex["seeds"] == 1234
    assert by_hex["utxos"] == [{"txid": TXID_A[::-1].hex(), "vout": 1,
                                "seeds": 1234}]
    one = rpc(served, "getorchidbalance",
              {"txid": TXID_A[::-1].hex(), "vout": 1})["result"]
    assert one["seeds"] == 1234 and len(one["utxos"]) == 1
    none = rpc(served, "getorchidbalance",
               {"txid": TXID_A[::-1].hex(), "vout": 0})["result"]
    assert none == {"height": TIP, "seeds": 0, "utxos": []}
    assert rpc(served, "getorchidbalance",
               {"txid": "ab" * 32, "vout": 0})["error"]["code"] == -5


def test_getorchidbalance_without_a_ledger(tmp_path):
    """A reader on an index the fused daemon never wrote: the method
    exists and says why it cannot answer, rather than answering 0."""
    import lmdb
    from claimstones.indexer.rpc import RpcFault
    env = lmdb.open(str(tmp_path / "old"), max_dbs=4, map_size=64 << 20)
    env.open_db(b"utxo")
    env.open_db(b"undo")
    env.open_db(b"addr", dupsort=True)
    d_meta = env.open_db(b"meta")
    with env.begin(write=True) as txn:
        txn.put(b"schema", b"3", db=d_meta)
    env.close()
    reader = LmdbBirthStore(str(tmp_path / "old"), map_mb=64, readonly=True)
    try:
        q = IndexQueries(reader)
        info = q.getindexinfo()
        assert info["ledger_height"] is None
        assert info["time"] is None                 # no node: no block time
        with pytest.raises(RpcFault) as e:
            q.getorchidbalance(SCRIPT_A.hex())
        assert "no ledger half" in str(e.value)
    finally:
        reader.close()


def test_getbirthruns_display_order_and_plain(served):
    txid_display = TXID_A[::-1].hex()
    r = rpc(served, "getbirthruns", txid_display, 1)["result"]
    assert r["runs"] == [[120, 1_000], ["plain", 600]]
    assert r["sats"] == 1_600
    assert r["latent_sats"] == 1_000


def test_getbirthruns_missing(served):
    reply = rpc(served, "getbirthruns", "ab" * 32, 0)
    assert reply["error"]["code"] == -5


def test_getaddressutxos_by_address_and_script(served):
    addr = script_to_address("bcrt", SCRIPT_A)
    by_addr = rpc(served, "getaddressutxos", addr)["result"]
    by_hex = rpc(served, "getaddressutxos", SCRIPT_A.hex())["result"]
    assert by_addr == by_hex
    assert {(u["txid"], u["vout"]) for u in by_addr} == {
        (TXID_A[::-1].hex(), 0), (TXID_B[::-1].hex(), 3)}


def test_getlatent_matches_walker_arithmetic(served):
    addr = script_to_address("bcrt", SCRIPT_A)
    r = rpc(served, "getlatent", addr)["result"]
    table = WorkTable(fake_node, NbitsCache(None), TIP)
    chainwork = int(CHAINWORK_HEX, 16)
    expected = seeds_from_work(
        work_scaled(Counter({100: 5_000, 170: 2_500, 150: 42}), table),
        chainwork)
    assert r["seeds"] == expected
    assert r["valued_at_height"] == TIP
    per_utxo = {(u["txid"], u["vout"]): u["seeds"] for u in r["utxos"]}
    assert per_utxo[(TXID_A[::-1].hex(), 0)] == seeds_from_work(
        work_scaled(Counter({100: 5_000, 170: 2_500}), table), chainwork)


def test_first_n_outputs_of_a_script(served):
    """indexer-rpc.md, The first N outputs: with a limit only the first N
    outputs in outpoint order are read and valued, and the reply says how
    many the script has."""
    a0 = (TXID_A[::-1].hex(), 0)            # TXID_A sorts before TXID_B
    listed = rpc(served, "getaddressutxos", SCRIPT_A.hex(), 1)["result"]
    assert [(u["txid"], u["vout"]) for u in listed] == [a0]

    r = rpc(served, "getlatent", SCRIPT_A.hex(), 1)["result"]
    assert [(u["txid"], u["vout"]) for u in r["utxos"]] == [a0]
    assert (r["utxo_count"], r["cut_off"]) == (2, True)
    table = WorkTable(fake_node, NbitsCache(None), TIP)
    assert r["seeds"] == seeds_from_work(
        work_scaled(Counter({100: 5_000, 170: 2_500}), table),
        int(CHAINWORK_HEX, 16))             # the first output's runs only

    whole = rpc(served, "getlatent", SCRIPT_A.hex())["result"]
    assert (whole["utxo_count"], whole["cut_off"]) == (2, False)
    roomy = rpc(served, "getlatent", SCRIPT_A.hex(), 550)["result"]
    assert (len(roomy["utxos"]), roomy["cut_off"]) == (2, False)

    # balances: among the first N outputs, and TXID_B:3 is the second
    assert rpc(served, "getorchidbalance", SCRIPT_A.hex(), 1)["result"][
        "seeds"] == 0
    assert rpc(served, "getorchidbalance", SCRIPT_A.hex(), 2)["result"][
        "seeds"] == 5

    for bad in (0, -1, "5", True, 1.5):
        for method in ("getaddressutxos", "getlatent", "getorchidbalance"):
            assert rpc(served, method, SCRIPT_A.hex(), bad)["error"][
                "code"] == -32602


def test_getlatent_single_outpoint(served):
    r = rpc(served, "getlatent",
            {"txid": TXID_B[::-1].hex(), "vout": 3})["result"]
    assert len(r["utxos"]) == 1
    assert r["utxos"][0]["sats"] == 42
    assert (r["utxo_count"], r["cut_off"]) == (1, False)


def test_sendrawtransaction_passthrough(served):
    assert rpc(served, "sendrawtransaction", "beef")["result"] == "feed" * 16


def test_getfeerate_median_of_the_last_blocks(served):
    out = rpc(served, "getfeerate")["result"]
    assert out == {"fee_rate": 3, "height": TIP, "blocks": 3,
                   "block_medians": [5, 1, 3]}
    assert rpc(served, "getfeerate", 1)["result"]["fee_rate"] == 5
    assert rpc(served, "getfeerate", 2)["result"]["fee_rate"] == 3   # (5+1)/2


def test_getfeerate_floor_and_bounds(served):
    # TIP-3 .. TIP-9 are empty blocks (median 0): the floor is 1 sat/vB
    out = rpc(served, "getfeerate", 10)["result"]
    assert out["block_medians"][3:] == [0] * 7
    assert out["fee_rate"] == 1
    for bad in (0, 11, "3", True):
        assert rpc(served, "getfeerate", bad)["error"]["code"] == -32602


def test_auth_required(served):
    import urllib.error
    with pytest.raises(urllib.error.HTTPError) as e:
        rpc(served, "getindexinfo", credential="__cookie__:wrong")
    assert e.value.code == 401


def test_unknown_method(served):
    assert rpc(served, "eatblock")["error"]["code"] == -32601


def test_no_node_error():
    queries = IndexQueries.__new__(IndexQueries)
    queries.node = None
    from claimstones.indexer.rpc import RpcFault
    with pytest.raises(RpcFault) as e:
        queries._require_node("getlatent")
    assert e.value.code == -10


def test_cli_end_to_end(served, capsys):
    code = rpc_cli.main(["-rpcurl", served["url"],
                         "-rpccookie", served["cookie"], "getindexinfo"])
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["height"] == TIP


def test_cli_error_path(served, capsys):
    code = rpc_cli.main(["-rpcurl", served["url"],
                         "-rpccookie", served["cookie"], "eatblock"])
    assert code == 1
    assert "-32601" in capsys.readouterr().err.replace(" ", "")
