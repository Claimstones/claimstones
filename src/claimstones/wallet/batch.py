"""The CLI wallet's claims: every output read, most orchids first, in batches.

The CLI talks to the user's own indexer or a service they chose, so it
reads every output of an address. One claim spends at most CLAIM_BATCH
of them (fewer if the user asks): those with the most estimated
unclaimed orchids. Outputs already claimed have nothing left and stay
out, so the next claim moves on to the rest by itself.

The site's builder keeps its own rule, the first CLAIM_BATCH in outpoint
order (`collect.py` `plan_collect`, land-psbt.md §Batches), and this
module leaves it untouched: both end in the same templates,
`build_collect` and `build_claim` (wallet/land.py).

Legacy (P2PKH) and script (P2WSH) funding addresses are refused here
with the way out; the site's builder has its own refusals
(indexer/land_builder.py, wallet/land.py script_type).
"""

from __future__ import annotations

from dataclasses import dataclass

from claimstones.bitcoin.descriptors import CheckInputError, parse_line
from claimstones.bitcoin.txparse import TxOut
from claimstones.wallet.collect import CollectPlan
from claimstones.wallet.land import (CLAIM_BATCH, FundingInput, TemplateError,
                                     build_collect)
from claimstones.wallet.rpc import NO_NODE, IndexerRpc, WalletRpcError

# Addresses no claim can be built for, and the way out: the same words as
# the site's note (site/www common.js noClaimNote). Wording placeholder
# until Svein's review.
_WAY_OUT = (
    " To claim them, send the bitcoin to a single-key segwit (bc1q..., 42"
    " characters) or taproot (bc1p...) address first, then claim there."
    " The sats keep their unclaimed orchids when they move; only the sats"
    " paid as fee go to the miner.")
LEGACY_REFUSAL = (
    "orchids cannot be claimed from a legacy address (1...): its signer"
    " needs the previous transactions, which the server does not supply."
    + _WAY_OUT)
SCRIPT_HASH_REFUSAL = (
    "orchids cannot be claimed from a script address (bc1q..., 62"
    " characters, usually a multisig wallet): the claim needs the script"
    " behind the address, which the address does not show." + _WAY_OUT)


def is_legacy_script(script: bytes) -> bool:
    return (len(script) == 25 and script[:3] == bytes([0x76, 0xA9, 0x14])
            and script[-2:] == bytes([0x88, 0xAC]))


def is_script_hash(script: bytes) -> bool:
    """P2WSH: witness v0, a 32-byte script hash."""
    return len(script) == 34 and script[:2] == bytes([0x00, 0x20])


def no_claim_refusal(script: bytes) -> str | None:
    """Why no claim can be built from this script, with the way out;
    None when the template can try."""
    if is_legacy_script(script):
        return LEGACY_REFUSAL
    if is_script_hash(script):
        return SCRIPT_HASH_REFUSAL
    return None


def check_batch(batch: int) -> int:
    """1 to CLAIM_BATCH: 550 inputs fit one transaction for every key
    type the template takes, uncompressed legacy keys included."""
    if not 1 <= batch <= CLAIM_BATCH:
        raise TemplateError(
            f"a claim spends 1 to {CLAIM_BATCH} outputs, not {batch}")
    return batch


def outpoint(u: dict) -> str:
    return f"{u['txid']}:{u['vout']}"


def valuation(rpc: IndexerRpc, script_hex: str
              ) -> tuple[dict[str, int] | None, int | None]:
    """Seeds per outpoint and the height they are valued at; (None, None)
    from a server without a host node."""
    try:
        latent = rpc.getlatent(script_hex)
    except WalletRpcError as e:
        if e.code != NO_NODE:
            raise
        return None, None
    return ({outpoint(u): u["seeds"] for u in latent["utxos"]},
            latent["valued_at_height"])


def most_orchids_first(coins: list[dict],
                       seeds: dict[str, int] | None) -> list[dict]:
    """Largest estimated orchids first; without a node, most unclaimed
    sats first. Ties by outpoint, so the order is the same every time."""
    def key(u):
        value = seeds.get(outpoint(u), 0) if seeds is not None \
            else u["latent_sats"]
        return (-value, -u["latent_sats"], outpoint(u))
    return sorted(coins, key=key)


@dataclass(frozen=True)
class Batch:
    chosen: list[dict]          # spent by this claim, most orchids first
    left: list[dict]            # unclaimed outputs left for later claims
    seeds: dict[str, int] | None
    valued_at_height: int | None

    def seeds_of(self, coins: list[dict]) -> int | None:
        if self.seeds is None:
            return None
        return sum(self.seeds.get(outpoint(u), 0) for u in coins)


def choose(rpc: IndexerRpc, script_hex: str, coins: list[dict],
           batch: int) -> Batch:
    seeds, valued_at = valuation(rpc, script_hex)
    ordered = most_orchids_first(coins, seeds)
    return Batch(ordered[:batch], ordered[batch:], seeds, valued_at)


@dataclass(frozen=True)
class BatchCollectPlan(CollectPlan):
    left_outputs: int = 0       # unclaimed outputs this claim leaves
    left_seeds: int | None = None


def plan_collect_all(orchids_script: bytes, funding_address: str,
                     rpc: IndexerRpc, fee_rate: float,
                     network: str | None = "main",
                     batch: int = CLAIM_BATCH) -> BatchCollectPlan:
    """The CLI's external claim: every output read, the `batch` with
    the most unclaimed orchids spent, through the site's own template."""
    check_batch(batch)
    try:
        branches = parse_line(funding_address, network)
    except CheckInputError as e:
        raise TemplateError(str(e)) from None
    if len(branches) != 1 or branches[0].ranged:
        raise TemplateError(
            "one funding address per transaction — an address, not an "
            "xpub or ranged descriptor")
    script = branches[0].derive(0).script
    refusal = no_claim_refusal(script)
    if refusal:
        raise TemplateError(refusal)
    script_hex = script.hex()

    utxos = rpc.getaddressutxos(script_hex)
    if not utxos:
        raise TemplateError(f"no UTXOs on {funding_address}")
    coins = [u for u in utxos if u["latent_sats"] > 0]
    if not coins:
        raise TemplateError(
            f"every UTXO on {funding_address} is already claimed")
    picked = choose(rpc, script_hex, coins, batch)
    inputs = [FundingInput(bytes.fromhex(u["txid"])[::-1], u["vout"],
                           TxOut(u["sats"], script))
              for u in picked.chosen]
    psbt, summary = build_collect(inputs, orchids_script, script, fee_rate)
    return BatchCollectPlan(
        psbt, summary, funding_address, orchids_script,
        sum(u["latent_sats"] for u in picked.chosen),
        picked.seeds_of(picked.chosen), picked.valued_at_height,
        len(utxos), left_outputs=len(picked.left),
        left_seeds=picked.seeds_of(picked.left))
