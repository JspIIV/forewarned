# Forewarned

**Internet Court rulings on whether a scam link was already on ChainPatrol's blocklist when a victim's transaction
went through. GenLayer validators read ChainPatrol and the chain themselves; no model is asked.**

ChainPatrol · Internet Court · GenLayer.

After a phishing loss the first question is always the same: could anyone have known? A wallet that promised to warn,
a compensation fund, an insurer or a security vendor with a service level all need the same fact settled, and settled
the same way for everyone: was the link on the list before the victim signed? Forewarned turns that fact into a ruling
other contracts can read.

- **Contract (GenLayer Bradbury Phase 3):** [`0xe129057EB04d2Bbeb3A6E725dDdD4Ed6f432fcaB`](https://scan.bradbury.genlayer.com/address/0xe129057EB04d2Bbeb3A6E725dDdD4Ed6f432fcaB)
- **Skill:** [`SKILL.md`](SKILL.md)

```text
anybody ──rule(url, chain_id, tx_hash)──▶ Forewarned (GenLayer Bradbury)
            ├─ every validator POSTs ChainPatrol's public asset check: status, firstClassifiedAt
            ├─ reads the transaction's block, block time and sender from two RPCs of its chain, which must agree
            ├─ waits until the block is buried (12 on Ethereum, 60 on Optimism and Base, 240 on Arbitrum)
            └─ FOREWARNED / UNWARNED / NOT_LISTED, bound field by field
other contracts ──forewarned(url, chain_id, tx_hash)──▶ true / false
```

## How it rules

1. **The listing.** `POST https://app.chainpatrol.io/api/v2/asset/check` with `{"type":"URL","content":link}`:
   `status` (BLOCKED, ALLOWED, UNKNOWN) and, for a blocked link, `firstClassifiedAt`.
2. **The moment.** The transaction's block, block time and sender from both RPCs of its chain. They must agree, and
   the block must be buried past the chain's depth.
3. **The verdict.**

| Verdict | When | Final |
|---|---|---|
| `FOREWARNED` | BLOCKED, first classified strictly before the block's time | yes |
| `UNWARNED` | BLOCKED, first classified at or after the block's time | yes |
| `NOT_LISTED` | ALLOWED or UNKNOWN at the time of the ruling | no: a later ruling replaces it |

No ruling is stored when the answer is `PENDING` (not in a block on both RPCs, or not deep enough), `UNCHECKABLE`
(neither RPC knows the hash), `SPLIT` (the RPCs disagree on block, time or sender) or `UNREADABLE` (ChainPatrol or an
RPC could not be read, or answered with an error).

## Why it holds

- **The contract fetches its own evidence.** Nobody hands it a listing time or a block time.
- **Consensus binds every field.** Validators agree on the whole stored record (link, chain, transaction, block, block
  time, sender, status, classification time, verdict), not only on the verdict.
- **Final rulings stay final.** A FOREWARNED or UNWARNED ruling is never overwritten; NOT_LISTED can be asked again,
  because a list can catch up.
- **Nothing half read is stored.** A cut off, malformed or error answer, a disagreement between RPCs, or a shallow
  block stores nothing.
- **The link is normalised once.** Scheme, case and a trailing slash are dropped and a query string is refused, so
  one page cannot be ruled twice under two spellings.

## Tests

```bash
python tests/forewarned_rules.py          # 88 checks, offline
python tests/forewarned_rules.py --live   # also asks ChainPatrol and the RPCs for real
node scripts/verify.mjs                   # deployed code equals contracts/forewarned.py
```

## Proven on Bradbury, with real blocklisted pages

| Case | Transaction | Court (Bradbury) | Ruling |
|---|---|---|---|
| jumper.markets, an Ethereum transaction after it was blocked | [`0xa57cfabb`](https://etherscan.io/tx/0xa57cfabbf57ce208f52a084494827d635c56fbcbd2c11d54f8ee147817ce5293) | [`0x03338949`](https://scan.bradbury.genlayer.com/tx/0x03338949acc07e1922f26ca8308b8719674b65a3e16601c5e6eaf546dd63ea63) | **FOREWARNED**: ChainPatrol blocked jumper.markets at 2026-12-18T14:47:03.951Z, 751 s before block 26657985. |
| jumper.markets, an Ethereum transaction minutes before | [`0xd88ad530`](https://etherscan.io/tx/0xd88ad530bd47d331edf4637720944b2375aca6f6cc6959ad886934d66fa0708b) | [`0x86dc0e1d`](https://scan.bradbury.genlayer.com/tx/0x86dc0e1d1e25566e819478285164f9f8a837f10134e3047c1054f571dec18993) | **UNWARNED**: ChainPatrol first blocked jumper.markets at 2026-12-18T14:47:03.951Z, 400 s after block 26657890. |
| base-careers.online, a Base transaction after it was blocked | [`0x13398b98`](https://basescan.org/tx/0x13398b98706feb816feffee20ca1b8abfdec212cc2cacd58754efdfc3db2359a) | [`0xa3ef94ed`](https://scan.bradbury.genlayer.com/tx/0xa3ef94edd63f6a85dff3e9344858a1a636e206046c6c3eaad1d840e89e346423) | **FOREWARNED**: ChainPatrol blocked base-careers.online at 2026-12-18T14:16:57.836Z, 1743 s before block 72073930. |
| a fake Kraken support page on sites.google.com (a path) | [`0xa57cfabb`](https://etherscan.io/tx/0xa57cfabbf57ce208f52a084494827d635c56fbcbd2c11d54f8ee147817ce5293) | [`0x5f0079bd`](https://scan.bradbury.genlayer.com/tx/0x5f0079bd0c85b167a045b418b8a5e6d285c0607d46b6c17eee0f1ec0183aead6) | **FOREWARNED**: ChainPatrol blocked sites.google.com/view/kraken-live-chat-us/home at 2026-12-18T14:50:35.291Z, 539 s before block 26657985. |
| jumper.markets, a transaction 16 s before it was blocked | [`0xee190aeb`](https://etherscan.io/tx/0xee190aeb2debcf6e04f5feb003d0fb02a8ce61524ca8ca635f16abcb8f48b819) | [`0xda4d003d`](https://scan.bradbury.genlayer.com/tx/0xda4d003d62d62a5985e5a73b69434d0a5237845d3451bef1ce2500c519e51464) | **UNWARNED**: ChainPatrol first blocked jumper.markets at 2026-12-18T14:47:03.951Z, 16 s after block 26657922. |
| the fake Kraken page, minutes before it was blocked | [`0xee190aeb`](https://etherscan.io/tx/0xee190aeb2debcf6e04f5feb003d0fb02a8ce61524ca8ca635f16abcb8f48b819) | [`0xc7ab8918`](https://scan.bradbury.genlayer.com/tx/0xc7ab8918b43dc7b6c4ea24a4d966ea3756f8a21abdf9c1fdd42c88523a6da287) | **UNWARNED**: ChainPatrol first blocked sites.google.com/view/kraken-live-chat-us/home at 2026-12-18T14:50:35.291Z, 228 s after block 26657922. |
| uniswap.org, which ChainPatrol allows | [`0xee190aeb`](https://etherscan.io/tx/0xee190aeb2debcf6e04f5feb003d0fb02a8ce61524ca8ca635f16abcb8f48b819) | [`0xc8810e13`](https://scan.bradbury.genlayer.com/tx/0xc8810e13c6a3fa2e65e3df217befa00913778c8a06e460b467a5475115367a28) | **NOT_LISTED**: ChainPatrol does not block uniswap.org (ALLOWED) at the time of this ruling. |
| a hash Ethereum never saw | | [`0x4b1b8299`](https://scan.bradbury.genlayer.com/tx/0x4b1b82991c0f69d8ff01fecd39a9def86a2336969f613237161e240b99731c7d) | nothing stored |
| a chain the court does not read | | [`0x8ccf9c3b`](https://scan.bradbury.genlayer.com/tx/0x8ccf9c3b2d7c9fee094fd1e8b7b98523e079ee80d0feec27c699a4d455c0e32b) | nothing stored |
| something that is not a link | | [`0xcaf47db9`](https://scan.bradbury.genlayer.com/tx/0xcaf47db9c1a5f22ebe5a26a961fd7f0dcbe0236668a4af61dda6ad8b8bfffc89) | nothing stored |

Every transaction, check and round output is in [`results/proof.json`](results/proof.json); [`results/run.log`](results/run.log) is the run. A first attempt at the Kraken case ended in a leader timeout on Bradbury and stored nothing; it was sent again.

## Limits

- It rules on what the blocklist knew at the moment of the block, not on whether the link caused the transaction.
- ChainPatrol's `firstClassifiedAt` is the only clock for the listing; a link ChainPatrol never classified is
  NOT_LISTED.
- It moves no money.
