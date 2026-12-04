# The wallet: a user guide

`claimstones-wallet` is the reference wallet of this repository: a small
command-line program for holding, checking and claiming orchids. It is
self-custodial — the key never leaves your machine, and everything the
wallet signs is built and checked locally. It is written against
`docs/spec/wallet-policy.md`; this guide is the same material in plain
words, for someone who wants to use the wallet rather than build one.

A claim is an ordinary Bitcoin transaction carrying a claimstone, a
marker in the runestone format; coins are tracked by the ordinals
rules for numbering sats.

**Bitcoin mainnet starts at block 980 000** (the activation height,
expected around 12 December 2026). No claim in an earlier block counts,
so do not claim on mainnet before that block has passed. The test
networks are active already.

## Starting it

Installing the repository gives you the command:

```
pip install -e .
claimstones-wallet
```

With no arguments it opens a menu. The wallet talks to a claimstones
server (`docs/spec/indexer-rpc.md`) — by default one on your own
machine at `http://127.0.0.1:7332`.

A worked example, everything on one machine, from the repository
folder. The server serves the birth index and writes its auth cookie
`rpc.cookie` beside the index, with a copy in `~/.claimstones` that
the wallet finds on its own; the default URL already matches too, so
the wallet needs no flags:

```
cd claimstones
python -m claimstones.indexer.rpc --db <path>/birth.lmdb ^
    --node-url http://127.0.0.1:8332 --node-cookie <bitcoin datadir>/.cookie
claimstones-wallet
```

(`^` continues a line on Windows; use `\` on Linux. Without the
`--node-*` flags the server still serves coins and runs exactly, but
cannot work out their orchids at the tip or relay transactions.)

| flag | meaning |
|---|---|
| `-rpcurl` | the server to ask (default `http://127.0.0.1:7332`) |
| `-rpccookie` | the server's `rpc.cookie` file, for a server on this machine (default: the copy the server writes to `~/.claimstones`) |
| `-rpcuser` / `-rpcpassword` | fixed credentials, for a remote server |
| `-network` | `main`, `test`, `signet` or `regtest` (default `main`) |
| `-wallet` | the wallet file (default `~/.claimstones/wallet.code`) |
| `-log` | append the session to a file, as the screen shows it with your answers; the wallet code and the password are never written |

Trust the server the way an Electrum user trusts an Electrum server:
for what it *shows*, never for what you *sign*. The wallet builds and
verifies every transaction itself; a wrong or malicious server can
show you wrong numbers, but it cannot make the wallet sign something
other than the exact transaction it describes to you. A server cannot
spend, redirect or lose your orchids.

## Your wallet and the wallet code

The first time, choose `[n] new wallet`. The wallet prints two things:

- **your address** — one taproot address (`bc1p...`), reused for
  everything; and
- **your wallet code** — one line starting `orchid1...`.

The wallet code is the entire backup. There is no seed phrase: the
code is the key. Write it down somewhere safe, on paper if the wallet
will ever hold something that matters. On any machine, `[r] restore
from wallet code` recovers the whole wallet from the code alone.

Two warnings, both absolute:

- **Anyone who knows the code owns the orchids.** Treat it like a private key.
- **If the code is lost and the wallet file is gone, nothing can
  recover the wallet.** Nobody operates claimstones; there is no one
  to ask.

The wallet file (default `~/.claimstones/wallet.code`) holds the code,
created readable by your user only, and deserves the same care as a
Bitcoin Core wallet file. Creating or restoring a wallet always sets a
**password** of at least 6 characters: the file is locked
(scrypt-stretched, authenticated), and the wallet asks for the
password when it opens — the same idea as bitcoind's wallet
encryption — and again before it shows the wallet code ([o] backup)
and as the last step of Send and Withdraw, after your yes, so a wallet
left open on a screen cannot be emptied or copied. [p] changes the
password: the wallet writes the relocked file beside the old one,
checks it, and only then replaces the old one. (A wallet file made
before passwords were required has an empty one — press Enter — until
[p] sets one.) The password protects the file on disk; it is not
the backup. The wallet code alone restores everything, password
forgotten or not — and whoever has the code never needs the password.
The wallet never overwrites an existing wallet file with another
wallet — restoring over one is refused, so a mistake cannot destroy a
wallet silently; [p] only ever rewrites it with the same key.

`claimstones-wallet backup` (or `[o]` in the menu) shows the wallet
code again, for the day the paper needs rewriting.

## Receiving

Give out your address. Two different things arrive on it:

- **Bitcoin** sent to the address stays your bitcoin, and carries
  unclaimed orchids you can claim (below).
- **Orchids** sent by another wallet arrive as settled balance,
  riding on a small coin (330 sats) created by the sender.

The menu shows the address whenever a wallet is loaded, and
`claimstones-wallet address` (or `[a]`) prints it for copying.

## Check: look at any bitcoin, yours or not

`[c]` in the menu, or directly:

```
claimstones-wallet check bc1q...
claimstones-wallet check zpub6r... "wpkh([fingerprint/84h/0h/0h]xpub.../<0;1>/*)"
```

Paste any address, any xpub (`xpub`/`ypub`/`zpub` and testnet kin) or
any single-key descriptor, one per line. Check is watch-only: no keys
are involved and nothing can be spent. For an xpub the wallet derives
the addresses itself and scans with the standard gap limit of 20, so
it finds what any ordinary wallet would have used.

Check reads every output of the address, however many. For an address
with more than 550 it first says how many there are, since reading
them all can take a while. The list shows the coins with the most
orchids first, 20 at a time: Enter shows 20 more, `q` goes straight to
the summary, whose totals always cover every coin. When the output is
not a terminal (piped to a file, for instance) the whole list prints.

Each coin shows three figures:

- **sats** — the coin's bitcoin, untouched by anything here;
- **unclaimed** — the sats whose orchids are still unclaimed;
- **est. orchids to be landed** — the orchids a claim would land now.

The orchid figure is an estimate, fixed only when the claim is mined;
it is set by the chain's work (`constants.md`) and is never a price —
nothing here has a market. Unclaimed orchids do not expire, but shrink
about 3 % a month as the chain's work grows: claiming sooner lands
more, and there is no deadline.

If the server runs without a host node it cannot work out orchids at the tip; the
coins and their unclaimed sats still show exactly, and the report says
why the orchid figure is missing.

## Claim: orchids to your own address

`[k]` in the menu, or directly (the number is the fee rate in sat/vB):

```
claimstones-wallet claim 2
```

A claim takes the coins on your address that still carry unclaimed
orchids, those with the most orchids first, at most 550 of them, and
claims them in one transaction. The menu asks how many (Enter for 550;
`-batch N` on the command line); fewer means a smaller fee. More coins
than that are claimed in turns: the plan says how many wait, and once
this claim has confirmed, the next one takes them. They land in the orchid
ledger as balance on the same address. Coins already claimed stay
untouched. You choose the fee rate; the wallet shows the whole plan
before anything is signed:

- which coins go in, their sats and unclaimed sats;
- the est. orchids to be landed;
- the network fee, and the sats that return to your own address.

**Claiming does not spend your bitcoin; you pay a network fee.** The
sats go in and come back to the same address, minus only the fee.
Confirm with `y`, and the wallet signs and hands the transaction to
the server to relay. Once the transaction confirms, Check shows the
coins as claimed and the orchids as balance.

The wallet refuses a claim where the fee would eat more than a fifth
of the coins — small coins at a high fee rate are better left until
fees are low, since unclaimed orchids do not expire.

## Claim from another wallet

Claim works on the wallet's own address. For bitcoin you keep
elsewhere — a hardware wallet, Sparrow, any wallet that can sign a
PSBT — the wallet builds the claim for that wallet to sign. The
bitcoin goes back to the address it came from, less the fee and 330
sats, and the orchids land on this wallet's address:

```
claimstones-wallet collect <funding address> <fee rate>
```

(or `[e]` in the menu). The wallet reads every coin on that address
and builds one transaction from those with the most unclaimed orchids,
at most 550 (or the number you give; claim again for the rest once it
has confirmed), and writes a `.psbt` beside the wallet file, to
sign in the wallet that holds the coins. **The signer pays the miner
fee plus 330 sats, nothing more** — all the rest of the bitcoin
returns to the address it came from, and the orchids arrive on this
wallet's address. The review in the signing wallet shows exactly
that: an OP_RETURN, 330 sats to your orchid address, the remainder
back to yourself.

Sign and broadcast there; nothing comes back here. Once the
transaction confirms, Balance shows the 330-sat coin that carried the
orchids home, and Check shows the returned coin with 0 unclaimed.

There is no deadline on signing: the landed amount is fixed by the
block the transaction confirms in, and the PSBT only fails if one of
the coins is spent first. To raise the fee later, use CPFP in your
other wallet: spend the returned coin at a higher rate, and the
transaction confirms unchanged. Do not use "Increase fee" (RBF): a
wallet that did not build the transaction rebuilds it from the
payments it recognises, drops the envelope, and the claim silently
does not happen — you pay the fee and keep the unclaimed coins, and
nothing tells you. (Seen on signet with Sparrow, 2026-11-13.)

Legacy addresses (`1...`) are refused for now: their signers need each
coin's full previous transaction, which this server does not serve.
Segwit and taproot addresses (`bc1...`, and `3...` wrapping segwit)
work. Check marks a legacy address as such and says the way out: send
the bitcoin to a segwit or taproot address (this wallet's own is one),
then claim there; the sats keep their unclaimed orchids when they move.

## What the wallet will never do

These are rules from `docs/spec/wallet-policy.md`, enforced in code:

- It never signs a transaction it has not fully decoded, including
  its own: every build is verified against the plan you confirmed,
  when it is built and again at the moment of signing.
- It only ever builds the fixed transaction templates of the spec —
  never a freehand transaction.
- It never selects a coin carrying orchid balance as fee material for
  something else; settled coins move only when you send orchids, and
  then whatever is not sent returns to the wallet address.

## Send: pay orchids to someone

```
claimstones-wallet send <address> <orchids> <fee rate>
```

(or `[s]` in the menu; the amount is in orchids, e.g. `12.34`). The
orchids travel to the recipient on a 330-sat coin the wallet creates;
the miner fee comes from this wallet's own sats, and everything else —
change and the remaining orchids — returns to the wallet address.
Nothing in release 1 charges orchids for anything.

The recipient's address should be their orchid wallet's (taproot or
native segwit — the 330-sat coin is below a legacy address's dust
bound, and the wallet refuses rather than build a transaction the
network would drop). Coin control is automatic: settled orchid coins
cover the amount, largest first; plain coins pay the fee, and only if
they run out does the wallet add its other orchid coins, whose orchids
come straight back in the change. A coin with unclaimed sats is never
added — claim it first.

Sending needs settled balances per coin from the server
(`getorchidbalance`); a server without them makes Send refuse with
exactly that reason.

## Withdraw: bitcoin leaves, orchids stay

```
claimstones-wallet withdraw <address> <sats> <fee rate>
```

(or `[w]` in the menu). For when bitcoin was moved onto the wallet
only to claim, and now goes back. **Your orchids stay in this wallet;
only bitcoin leaves.** The transaction carries a mandatory envelope
pinning every settled orchid to the wallet's own change — without it,
an ordinary spend would sweep the balance to the destination. That is
why Withdraw exists as a command instead of "just send from the file".

One caution the envelope cannot cover: *unclaimed* orchids ride the
sats themselves. The wallet spends already-claimed coins first, and if
the amount forces coins with unclaimed orchids into the transaction, it
says how much and asks whether to claim first — claiming before
withdrawing keeps those orchids here.

## Coming next

The end-to-end trial on regtest and signet before any of this touches
mainnet.
