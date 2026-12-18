---
name: forewarned-blocklist-timing
description: Get an Internet Court ruling on whether a scam link was already on ChainPatrol's blocklist when a victim's transaction went through. GenLayer validators read ChainPatrol's public asset check (status and the moment it first classified the link) and the transaction's block time and sender from two RPCs that must agree, and rule FOREWARNED, UNWARNED or NOT_LISTED, with no model asked. Use when a wallet's warning promise, a compensation fund, an insurer or a security vendor's service level depends on "was this link already known when the user signed".
---

# Forewarned: Internet Court rulings on blocklist timing

## Deployed on GenLayer Bradbury Phase 3

| Contract | Address | Source |
|---|---|---|
| Forewarned (Intelligent Contract, the court) | `0xe129057EB04d2Bbeb3A6E725dDdD4Ed6f432fcaB` | `contracts/forewarned.py` |

RPC: `https://rpc.bradbury.genlayer.com` (genlayer-js 2.1.0; reads only, sends go to `https://rpc.testnet-chain.genlayer.com`). Explorer: `https://scan.bradbury.genlayer.com`.

## What it can rule on

| Chain | RPCs read (both must agree) | Blocks a ruling waits for |
|---|---|---|
| Ethereum (1) | rpc.mevblocker.io, gateway.tenderly.co/public/mainnet | 12 |
| Optimism (10) | optimism.drpc.org, gateway.tenderly.co/public/optimism | 60 |
| Base (8453) | base.drpc.org, gateway.tenderly.co/public/base | 60 |
| Arbitrum (42161) | arbitrum.drpc.org, gateway.tenderly.co/public/arbitrum | 240 |

Any link given as a host with an optional path (`scam.example`, `sites.google.com/view/fake-support/home`). The scheme,
letter case and a trailing slash are dropped before the link is read; a query string is refused, not guessed at.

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

## Workflow

1. **Anybody asks the court:**
   ```js
   const fee = await fees(client);   // see scripts/net.mjs
   await client.writeContract({ address: FOREWARNED, functionName: 'rule', args: ['scam.example/claim', 1, txHash], fees: fee });
   ```
2. **Gate on the ruling** from another Intelligent Contract:
   ```python
   court = gl.contract.get_at(gl.Address(FOREWARNED)).view()
   if court.forewarned("scam.example/claim", 1, tx_hash):
       ...  # the link was on the blocklist before the victim signed
   ```
   `verdict(url, chain_id, tx_hash)` returns the whole ruling: verdict, block, time, sender, status, classified_at,
   gap_s, sources and an evidence digest.

## Limits

- It rules on what the blocklist knew at the moment of the block, not on whether the link caused the transaction.
- ChainPatrol's `firstClassifiedAt` is the only clock for the listing; a link ChainPatrol never classified is
  NOT_LISTED.
- It moves no money.
