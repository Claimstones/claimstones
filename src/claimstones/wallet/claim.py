"""Claim: the wallet claims its unclaimed orchids; they land on its own address.

The in-wallet half of wallet-policy.md §What a wallet can do — Check
found the coins, Claim claims them. The transaction is the claim
template of wallet/land.py: two outputs, the LAND-only envelope and
the wallet's own change; the claimed orchids ride to output 1 by the
default rule, and the only cost is the miner fee.

Coin selection: the coins on the wallet address with unclaimed orchids,
most orchids first, at most `batch` of them (CLAIM_BATCH, 550, by
default; wallet/batch.py); the rest wait for the next claim. Coins with
nothing left to claim stay untouched (coin control — a settled orchid
coin is never pulled into a transaction it has no business in).

Pure logic, the RPC client injected: plan_claim builds and verifies
the PSBT, sign_claim verifies again right before signing (the two
moments of wallet-policy.md §Envelope scan), and the caller sends the
result wherever it talks to.
"""

from __future__ import annotations

from dataclasses import dataclass

from claimstones.bitcoin.psbt import Psbt, Transaction
from claimstones.bitcoin.txparse import TxOut
from claimstones.wallet.keys import WalletKey
from claimstones.wallet.batch import check_batch, choose
from claimstones.wallet.land import (
    CLAIM_BATCH, ClaimSummary, FundingInput, TemplateError, build_claim,
    verify_land,
)
from claimstones.wallet.rpc import IndexerRpc


@dataclass(frozen=True)
class ClaimPlan:
    psbt: Psbt
    summary: ClaimSummary
    latent_sats: int            # what the claim lands
    seeds: int | None           # est. orchids to be landed; None without a node
    valued_at_height: int | None
    skipped: int                # coins with nothing left to land, left out
    left_outputs: int = 0       # coins with orchids left for a later claim
    left_seeds: int | None = None


def plan_claim(key: WalletKey, rpc: IndexerRpc, fee_rate: float,
               batch: int = CLAIM_BATCH) -> ClaimPlan:
    check_batch(batch)
    script_hex = key.script.hex()
    utxos = rpc.getaddressutxos(script_hex)
    coins = [u for u in utxos if u["latent_sats"] > 0]
    if not coins:
        raise TemplateError(
            "every UTXO on the wallet address is already claimed" if utxos
            else "the wallet address holds no UTXOs")

    picked = choose(rpc, script_hex, coins, batch)
    inputs = [FundingInput(bytes.fromhex(u["txid"])[::-1], u["vout"],
                           TxOut(u["sats"], key.script))
              for u in picked.chosen]
    psbt, summary = build_claim(inputs, key.script, key.internal_key, fee_rate)
    return ClaimPlan(psbt, summary,
                     sum(u["latent_sats"] for u in picked.chosen),
                     picked.seeds_of(picked.chosen), picked.valued_at_height,
                     len(utxos) - len(coins), len(picked.left),
                     picked.seeds_of(picked.left))


def sign_claim(plan: ClaimPlan, key: WalletKey) -> Transaction:
    """Verify, sign every input, finalize, verify the signed result."""
    prevouts = plan.psbt.prevouts()
    verify_land(plan.psbt.tx, prevouts, key.script, plan.summary)
    for n in range(len(plan.psbt.inputs)):
        plan.psbt.inputs[n].tap_key_sig = key.sign(plan.psbt.tx, prevouts, n)
    tx = plan.psbt.finalize()
    verify_land(tx, prevouts, key.script, plan.summary)
    return tx
