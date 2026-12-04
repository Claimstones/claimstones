# Spec 8 — Land service builder (draft)

A small service that builds the claim-and-collect PSBT of
`wallet-policy.md` §Transaction templates for anyone who can sign with
an ordinary bitcoin wallet. It exists so orchids can be claimed with no
claimstones wallet at all: name the address holding the bitcoin and the
address that will keep the orchids, sign what comes back in the wallet
you already trust, broadcast anywhere. Drafted 2026-11-08.

Trust is the whole design: the service never sees a key, never takes
custody, and builds a transaction whose outputs the signer's own wallet
displays — all the bitcoin returns to the address it came from, minus
the miner fee and the 330-sat carrier. Every PSBT is checkable against
the public `verifyCollect` rules (`wallet-policy.md` §Envelope scan),
so anyone can audit the service — or run their own beside their own
node. A PSBT service that cannot be independently verified is
indistinguishable from phishing; this one invites the check.

## Transport

- Its own process (`claimstones.indexer.land_builder`) beside the
  gateway, default bind `127.0.0.1:7334`. It is the one exception to
  the gateway's GET-only rule, kept out of the gateway so Spec 7's
  promise stays whole: the edge forwards exactly `POST /v1/land` here
  and nothing else.
- JSON in and out; errors as the gateway shapes them (`{"error": msg}`,
  400 bad input / 404 no such path / 405 not POST / 413 body over 4 KB /
  502 backend unavailable).
- No auth: boundedness and the edge's rate limits are the protection,
  and building a PSBT mutates nothing — the chain only changes if the
  user signs and broadcasts.

## Request

```json
{"address": "bc1q... (holds the bitcoin)",
 "orchids_to": "bc1p... (keeps the orchids)",
 "fee_rate": 4}
```

One funding address per transaction (this fixes, for the service, the
multi-address question `wallet-policy.md` leaves open — the return
output is then always unambiguous). `fee_rate` in sat/vB is optional
(1..1000); the default is Spec 6 `getfeerate`, the median of the median
fee rates of the last 3 blocks, at least 1 sat/vB (decided 2026-11-16:
it needs neither a mempool — the mainnet host node runs `blocksonly` —
nor a transaction index). The fee must respect `verifyCollect`'s bound:
at most a fifth of the input sats.

## Answer

```json
{"psbt": "<base64>",
 "summary": {"inputs": 3, "input_sats": 150000, "carrier_sats": 330,
             "return_sats": 148870, "fee_sats": 800, "fee_rate": 4,
             "seeds": 101, "height": 981234,
             "utxo_count": 3, "cut_off": false,
             "orchids_to_coins": 0, "orchids_to_latent_sats": 0},
 "as_of": 1794834651}
```

The transaction is exactly the claim-and-collect template: output 0 the
LAND-only envelope, output 1 `orchids_to` with `carrier_sats`, output 2
the funding address with everything else. Per input `witness_utxo`
only (decided 2026-11-16). The service cannot supply `non_witness_utxo`:
its nodes keep no transaction index and the mainnet one is pruned, so
an older previous transaction is simply not there. The signing wallet
has them — they are its own coins — and adds them where its signer
wants them (hardware signers insist for segwit v0 since the 2020
fee-attack fix; Core's `walletprocesspsbt` fills them in, Sparrow is
expected to: confirmed or refuted by the signing matrix, test round
4). Taproot needs nothing more, its signature commits to every input
amount. The transaction spends every UTXO on the funding address, up
to 550 (§Batches): `inputs` is how many it spends and `seeds` covers
those; `utxo_count` is how many the address has, and `cut_off` is true
when that is more. `orchids_to_coins` and
`orchids_to_latent_sats` are what the orchid address already holds
(among its first 550 outputs: enough for a warning):
unclaimed bitcoin there means a wallet that spends from it, or an
address that is not the claimer's (the signet trial sent a claim to
a faucet's address, copied from its payout, and the faucet swept the
carrier into its next payout). The frontend warns; the builder does
not refuse. The `summary` is what
`verifyCollect` checks the PSBT against, and what the frontend must
show before signing, in the mandated wording: the signer pays the miner
fee plus 330 sats, nothing more. Fee guidance is inherited from
`wallet-policy.md`: raise fees by CPFP on output 2 only; "Increase
fee" (RBF) in the signing wallet rebuilds the transaction and drops
the envelope.

## Batches

One claim spends at most 550 outputs (`CLAIM_BATCH` in
`wallet/land.py`, decided 2026-12-01). An address with more is claimed
in batches: the builder takes the first 550 in the index's outpoint
order (Spec 6 §The first N outputs), the answer says so (`cut_off`,
`utxo_count`), and when that claim has confirmed the next lookup and
the next claim start at the outputs that follow. The lookup (Spec 7)
reads and values the same 550, so what the page shows is what the claim
spends.

- Why a number at all: a transaction above 100 000 vB is not relayed,
  and a lookup that reads every output of a large address takes
  minutes. Before this, 6 221 addresses could not be claimed at all.
- Why 550 for every address type: it is what fits the largest input, a
  legacy one signed with an uncompressed key (up to 181 vB). The
  builder cannot see the key behind an address, so one number that
  always holds is simpler to explain than one per type.
- Every output in the batch is spent, also one with nothing left to
  claim, such as an earlier claim's return output: the batch stays the
  index's first 550 whatever they hold, and every claim leaves the
  address with fewer outputs.
- Which outputs come first is decided by outpoint order, never by
  size. A batch of very small outputs may not cover its own fee, and
  the builder then refuses with the arithmetic (§Refusals).
- The CLI wallet (decided 2026-12-04) reads every output instead: it
  talks to the user's own indexer or a service they chose, so it has no
  reason to bound the read. Its claims, of its own address and of
  another wallet's, spend at most 550 outputs (fewer if the user asks)
  with the most estimated unclaimed orchids first, and leave out outputs
  with nothing left to claim (`wallet/batch.py`). Same template, same
  refusals; only the choice of inputs differs.

## Refusals

- Tip below `ACTIVATION_HEIGHT`, or `ACTIVATION_HEIGHT` unset: refuse.
  An envelope below activation is ignored by every indexer; building
  one would waste the signer's sats.
- More UTXOs than one transaction can carry: a transaction above
  100 000 vB (Core's `MAX_STANDARD_TX_WEIGHT`) is not relayed, so the
  template refuses past it — about 1 450 segwit or 1 700 taproot UTXOs.
  The check is in the shared template code (`wallet/land.py`). The
  builder never reaches it, since it gives the template at most 550
  UTXOs (§Batches), and the CLI wallet at most 550 either.
- A legacy funding address (`1…`, `m…`, `n…`): its signer always needs
  the previous transactions, which the service cannot supply (above).
  The message says to move the bitcoin to a segwit or taproot address
  first, or to use a Claimstones wallet.
- An address of another network than the index's, script hex instead
  of an address, or the same address on both sides.
- Inputs too small to cover carrier + fee with a non-dust return:
  refuse with the arithmetic in the message.

## Service fee variant ([decide], off at launch)

A hosted service may charge in orchids — never in sats — by adding one
edict to the envelope: asset 0:0, the fee amount, to an output 3 paying
the service's own address `carrier_sats`; the unallocated remainder
still lands on output 1 by the default rule. The fee is thereby visible
in the PSBT itself and bounded by the same verification: a checker
knowing the variant verifies the fee equals what the service quoted.
Whether and when a hosted instance charges is deployment, not protocol;
the shape is specced here so the trust model is public before any fee
exists.

## What it will not do

No keys, no signing, no custody, no sweep of anything but the named
address. No broadcast at launch — the signer's wallet does that;
accepting the signed transaction back and forwarding it to Spec 6
`sendrawtransaction` is not offered at launch (decided 2026-11-12); adding
it later needs no protocol change. Collecting settled orchids (as
opposed to claiming unclaimed orchids) waits on per-outpoint balances from
the index, exactly as the wallet's external form does.
