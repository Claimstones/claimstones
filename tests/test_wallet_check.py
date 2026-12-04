"""Check, watch-only (wallet/check.py, wallet/cli.py): the gap-limit
walk against a fake indexer RPC, valuation and the no-node fallback,
dedup of a coin pasted twice over, and the report wording."""

from __future__ import annotations

import io
import unittest
from unittest import mock

from claimstones.bitcoin.descriptors import GAP_LIMIT, parse_line
from claimstones.wallet.check import orchids, run_check
from claimstones.wallet.cli import (_ago, _index_at, do_balance, do_check,
                                    print_report)
from claimstones.wallet.rpc import NO_NODE, WalletRpcError

BIP84_ZPUB = ("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1AD"
              "qtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs")
BIP84_FIRST = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"


def utxo(salt: int, sats: int, plain: int = 0) -> dict:
    runs = [[100, sats - plain]] + ([["plain", plain]] if plain else [])
    return {"txid": f"{salt:02x}" * 32, "vout": salt, "runs": runs,
            "sats": sats, "latent_sats": sats - plain}


class FakeRpc:
    """Coins keyed by script hex; seeds valued at one per ten latent sats."""

    def __init__(self, coins: dict[str, list[dict]], node: bool = True):
        self.coins = coins
        self.node = node
        self.latent_calls = 0

    def getaddressutxos(self, script_hex: str) -> list[dict]:
        return [dict(u) for u in self.coins.get(script_hex, [])]

    def getindexinfo(self) -> dict:
        return {"height": 972_618, "time": None}

    def getlatent(self, script_hex: str, limit=None) -> dict:
        if not self.node:
            raise WalletRpcError(NO_NODE, "getlatent needs the host node")
        self.latent_calls += 1
        coins = self.coins.get(script_hex, [])
        utxos = [dict(u, seeds=u["latent_sats"] // 10)
                 for u in coins[:limit]]
        return {"valued_at_height": 972_618, "chainwork": "9c",
                "seeds": sum(u["seeds"] for u in utxos), "utxos": utxos,
                "utxo_count": len(coins)}


def zpub_scripts():
    receive, change = parse_line(BIP84_ZPUB)
    return receive, change


class RunCheckTests(unittest.TestCase):
    def test_single_address(self):
        receive, _ = zpub_scripts()
        script = receive.derive(0).script.hex()
        rpc = FakeRpc({script: [utxo(1, 50_000)]})
        report = run_check([BIP84_FIRST], rpc)
        self.assertEqual(len(report.utxos), 1)
        self.assertEqual(report.branches, 1)
        self.assertEqual(report.scripts, 1)
        self.assertEqual(report.total_sats, 50_000)
        self.assertEqual(report.total_seeds, 5_000)
        self.assertEqual(report.valued_at_height, 972_618)
        self.assertFalse(report.no_node)
        self.assertEqual(report.utxos[0].address, BIP84_FIRST)

    def test_zpub_walks_both_branches(self):
        receive, change = zpub_scripts()
        rpc = FakeRpc({
            receive.derive(0).script.hex(): [utxo(1, 50_000)],
            receive.derive(15).script.hex(): [utxo(2, 30_000, plain=10_000)],
            change.derive(0).script.hex(): [utxo(3, 7_000)],
        })
        report = run_check([BIP84_ZPUB], rpc)
        self.assertEqual(len(report.utxos), 3)
        self.assertEqual(report.branches, 2)
        # receive: hit at 15 extends the walk to 36; change: one window
        # past the hit at 0.
        self.assertEqual(report.scripts, (15 + GAP_LIMIT + 1) + (GAP_LIMIT + 1))
        self.assertEqual(report.total_sats, 87_000)
        self.assertEqual(report.total_latent_sats, 77_000)
        self.assertEqual(report.total_seeds, 7_700)
        self.assertEqual(rpc.latent_calls, 3)

    def test_coin_pasted_twice_counts_once(self):
        receive, _ = zpub_scripts()
        rpc = FakeRpc({receive.derive(0).script.hex(): [utxo(1, 50_000)]})
        report = run_check([BIP84_FIRST, BIP84_ZPUB], rpc)
        self.assertEqual(len(report.utxos), 3 - 2)
        self.assertEqual(report.total_sats, 50_000)
        self.assertEqual(report.branches, 3)   # the address + two branches

    def test_without_a_node_the_coins_still_show(self):
        receive, _ = zpub_scripts()
        rpc = FakeRpc({receive.derive(0).script.hex(): [utxo(1, 50_000)]},
                      node=False)
        report = run_check([BIP84_FIRST], rpc)
        self.assertTrue(report.no_node)
        self.assertIsNone(report.total_seeds)
        self.assertIsNone(report.utxos[0].seeds)
        self.assertEqual(report.total_sats, 50_000)

    def test_orchids_formatting(self):
        self.assertEqual(orchids(929), "9.29")
        self.assertEqual(orchids(100), "1.00")
        self.assertEqual(orchids(5), "0.05")
        self.assertEqual(orchids(0), "0.00")
        self.assertEqual(orchids(123_456_789), "1,234,567.89")


class ReportTests(unittest.TestCase):
    def test_wording(self):
        receive, _ = zpub_scripts()
        rpc = FakeRpc({receive.derive(0).script.hex(): [utxo(1, 50_000)]})
        out = io.StringIO()
        print_report(run_check([BIP84_FIRST], rpc), out)
        text = out.getvalue()
        self.assertIn("est. orchid amount 50.00*", text)   # 5000 seeds
        self.assertIn("* estimate based on claim height 972,618"
                      " - claim amount decreases ~3%/month", text)
        self.assertIn("1 branch, 1 script asked", text)        # Check shows the search
        self.assertRegex(text, r"\ntotal satoshis +50,000\n")
        self.assertRegex(text, r"\ntotal est\. orchid amount +50\.00\*\n")
        self.assertNotIn("total orchids", text)                # Balance's line only
        # Orchids are amounts, never a "worth" (wallet-policy §Wording).
        self.assertNotIn("worth", text)
        self.assertNotIn("production cost", text)

    def test_xpub_rows_end_with_their_full_address(self):
        receive, change = zpub_scripts()
        first, other = receive.derive(0), change.derive(3)
        rpc = FakeRpc({first.script.hex(): [utxo(1, 50_000), utxo(2, 9_000)],
                       other.script.hex(): [utxo(3, 7_000)]})
        out = io.StringIO()
        print_report(run_check([BIP84_ZPUB], rpc), out)
        rows = [l for l in out.getvalue().splitlines() if " sats " in l
                and not l.lstrip().startswith("total")]
        self.assertEqual([r.split()[0][:4] for r in rows], ["0101", "0202", "0303"])
        self.assertTrue(rows[0].endswith(f"   adr {first.address}"))
        self.assertTrue(rows[1].endswith(f"   adr {first.address}"))
        self.assertTrue(rows[2].endswith(f"   adr {other.address}"))
        # a pasted address is its own heading: no adr on its rows
        out = io.StringIO()
        print_report(run_check([BIP84_FIRST], rpc), out)
        self.assertEqual(out.getvalue().count(BIP84_FIRST), 1)

    def test_balance_layout(self):
        # The signet balance of 2026-11-14, shape for shape: plain coins,
        # orchids served apart (landed + received), totals aligned.
        receive, _ = zpub_scripts()
        script = receive.derive(0).script.hex()

        class WithBalance(FakeRpc):
            def getorchidbalance(self, target):
                return {"utxos": [{"seeds": 310_000}, {"seeds": 109}]}

        key = mock.Mock(script=bytes.fromhex(script))
        key.address.return_value = BIP84_FIRST
        rpc = WithBalance({script: [utxo(1, 8_394, plain=8_394),
                                    utxo(2, 330, plain=330)]})
        out = io.StringIO()
        self.assertEqual(do_balance(rpc, key, "main", out), 0)
        text = out.getvalue()
        self.assertIn("2 UTXOs found — index at block 972,618\n", text)   # no search line
        self.assertIn("total satoshis   8,724\n", text)
        self.assertIn("total orchids    3,101.09\n", text)       # whole parts aligned
        self.assertNotIn("total est.", text)                    # 0: left out
        self.assertNotIn("unclaimed orchids", text)
        self.assertIn("8,394 sats  0 unclaimed   est. orchid amount 0.00*", text)
        self.assertIn("  330 sats  0 unclaimed", text)           # columns as wide as needed

    def test_balance_names_the_estimate_unclaimed_orchids(self):
        receive, _ = zpub_scripts()
        rpc = FakeRpc({receive.derive(0).script.hex(): [utxo(1, 50_000)]})
        out = io.StringIO()
        print_report(run_check([BIP84_FIRST], rpc), out, settled=310_109)
        text = out.getvalue()
        self.assertRegex(text, r"\ntotal orchids +3,101\.09\n")
        self.assertRegex(text, r"\nunclaimed orchids +50\.00\*\n")
        self.assertNotIn("total est.", text)

    def test_index_block_and_its_age(self):
        now = 1_763_200_000
        self.assertEqual(_ago(None, now), "")
        self.assertEqual(_ago(now - 30, now), " (less than a minute ago)")
        self.assertEqual(_ago(now - 60, now), " (1 minute ago)")
        self.assertEqual(_ago(now - 12 * 60 - 5, now), " (12 minutes ago)")
        self.assertEqual(_ago(now - 3600, now), " (1 hr 0 minutes ago)")
        self.assertEqual(_ago(now - 2 * 3600 - 5 * 60, now), " (2 hrs 5 minutes ago)")
        self.assertEqual(_ago(now + 600, now), " (less than a minute ago)")  # clock skew
        with mock.patch("time.time", lambda: now):
            self.assertEqual(_index_at({"height": 330_946, "time": now - 7500}),
                             "index at block 330,946 (2 hrs 5 minutes ago)")
        self.assertEqual(_index_at({"height": 5, "time": None}), "index at block 5")
        self.assertEqual(_index_at(None), "")

    def test_no_node_wording(self):
        receive, _ = zpub_scripts()
        rpc = FakeRpc({receive.derive(0).script.hex(): [utxo(1, 50_000)]},
                      node=False)
        out = io.StringIO()
        print_report(run_check([BIP84_FIRST], rpc), out)
        text = out.getvalue()
        self.assertIn("no host node", text)
        self.assertNotIn("est. orchid amount", text)

    def test_do_check_refuses_bad_input(self):
        rc = do_check(FakeRpc({}), "main", ["xprv9s21ZrQH143K3QTDL4LXw2F7HEK3"
                                            "wJUD2nW2nRk4stbPy6cq3jPPqjiChkVv"
                                            "vNKmPGJxWUtg6LnF5kejMRNNU3TGtRBe"
                                            "Jgk33yuGBxrMPHi"], io.StringIO())
        self.assertEqual(rc, 1)

    def test_do_check_empty_result(self):
        out = io.StringIO()
        rc = do_check(FakeRpc({}), "main", [BIP84_FIRST], out)
        self.assertEqual(rc, 0)
        self.assertIn("0 UTXOs found", out.getvalue())


if __name__ == "__main__":
    unittest.main()


LEGACY = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
P2WSH = "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3"


class LegacyNoteTests(unittest.TestCase):
    """A legacy address cannot be claimed from here (land-psbt.md
    §Refusals); check says so before anyone tries."""

    def report_text(self, address):
        script = parse_line(address, "main")[0].derive(0).script.hex()
        rpc = FakeRpc({script: [utxo(1, 50_000)]})
        out = io.StringIO()
        self.assertEqual(do_check(rpc, "main", [address], out=out), 0)
        return out.getvalue()

    def test_legacy_address_is_marked_with_the_way_out(self):
        text = self.report_text(LEGACY)
        self.assertIn(f"{LEGACY}  (legacy address)", text)
        self.assertIn("cannot be claimed from a legacy address", text)
        self.assertIn("send the bitcoin to a single-key segwit (bc1q...,"
                      " 42 characters) or taproot (bc1p...) address", text)

    def test_script_address_is_marked_with_the_way_out(self):
        text = self.report_text(P2WSH)
        self.assertIn(f"{P2WSH}  (script address)", text)
        self.assertIn("cannot be claimed from a script address", text)
        self.assertIn("send the bitcoin to a single-key segwit (bc1q...,"
                      " 42 characters) or taproot (bc1p...) address", text)
        self.assertNotIn("legacy", text)

    def test_segwit_address_has_no_note(self):
        text = self.report_text(BIP84_FIRST)
        self.assertNotIn("legacy", text)
        self.assertNotIn("script address", text)


class ManyOutputsTests(unittest.TestCase):
    """The CLI reads every output; it says how many before reading,
    lists the most orchids first, 20 at a time, and the user can stop
    the list and go to the summary."""

    def setUp(self):
        script = parse_line(BIP84_FIRST, "main")[0].derive(0).script.hex()
        # 600 coins, coin n with n * 100 sats: the largest is number 600
        coins = [{"txid": f"{n:064x}", "vout": 0, "runs": [[100, n * 100]],
                  "sats": n * 100, "latent_sats": n * 100}
                 for n in range(1, 601)]
        self.rpc = FakeRpc({script: coins})

    def rows(self, text):
        return [l for l in text.splitlines()
                if l.startswith("    ") and " unclaimed" in l]

    def test_count_first_then_sorted(self):
        out = io.StringIO()
        do_check(self.rpc, "main", [BIP84_FIRST], out=out)
        text = out.getvalue()
        self.assertIn(f"{BIP84_FIRST}: 600 outputs, reading them all", text)
        self.assertLess(text.index("reading them all"),
                        text.index(" unclaimed"))
        rows = self.rows(text)
        self.assertEqual(len(rows), 600)               # no pager: all rows
        self.assertIn("60,000 sats", rows[0])           # the largest first
        self.assertIn("100 sats", rows[-1])
        self.assertIn("a claim spends at most 550 outputs", text)

    def test_pager_stops_at_the_summary(self):
        asked = []

        def more(shown, total):
            asked.append((shown, total))
            return len(asked) < 2                       # Enter once, then q
        out = io.StringIO()
        do_check(self.rpc, "main", [BIP84_FIRST], out=out, more=more)
        text = out.getvalue()
        self.assertEqual(len(self.rows(text)), 40)
        self.assertEqual(asked, [(20, 600), (40, 600)])
        self.assertIn("560 more rows not shown", text)
        self.assertRegex(text, r"total satoshis +18,030,000\n")   # all 600
