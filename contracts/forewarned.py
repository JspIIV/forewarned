# v0.4.0
# { "Depends": "py-genlayer:kzybg95x1gn21dw72m7hyg0maaap04n4nx55j9yt6fkdqxtz6bz0" }
"""Forewarned: Internet Court rulings on whether a scam link was already on ChainPatrol's blocklist when a victim's
transaction went through.

After a drain the question that decides who carries the loss is a question of timing. A wallet that promised to warn
its users, a compensation fund, an insurer, a security vendor with a service level: each of them asks whether the
link that did it was already known. Today that is a screenshot and an argument. Forewarned makes it a ruling other
contracts can act on.

rule(url, chain_id, tx_hash), open to anybody, names the link and the transaction. Everything else comes from sources
nobody in the dispute controls:

  the listing   ChainPatrol's public asset check for the link: its status and the moment ChainPatrol first
                classified it
  the moment    the transaction's block, its time and its sender, from two independent RPCs that must agree, and
                buried deep enough that it will not move

and rules:

  FOREWARNED  ChainPatrol had blocked the link before the block that carried the transaction
  UNWARNED    ChainPatrol blocks the link, but first classified it at or after that block
  NOT_LISTED  ChainPatrol does not block the link at the time of the ruling

FOREWARNED and UNWARNED are final: a first classification cannot move back in time. NOT_LISTED can be asked again,
since the link may be blocked later, and a later ruling replaces it. A transaction not yet buried, a chain the court
does not read, two RPCs that disagree, ChainPatrol unreadable or an answer the court does not know: no ruling, and the
same call can be made again.

The court does not claim the link caused the transaction; it rules on what the blocklist knew at that moment. No
model is asked anything. Other contracts read it with verdict(url, chain_id, tx_hash) and forewarned(...).
"""

import genlayer as gl
import hashlib
import json
import re

CHAINPATROL = "https://app.chainpatrol.io/api/v2/asset/check"
HEADERS = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "forewarned-court/1.0"}

# chain id -> (name, first RPC, second RPC, blocks a ruling waits for). Two operators per chain, both reachable from
# GenLayer's validators.
CHAINS = {
    1: ("ethereum", "https://rpc.mevblocker.io", "https://gateway.tenderly.co/public/mainnet", 12),
    10: ("optimism", "https://optimism.drpc.org", "https://gateway.tenderly.co/public/optimism", 60),
    8453: ("base", "https://base.drpc.org", "https://gateway.tenderly.co/public/base", 60),
    42161: ("arbitrum", "https://arbitrum.drpc.org", "https://gateway.tenderly.co/public/arbitrum", 240),
}

FOREWARNED, UNWARNED, NOT_LISTED = "FOREWARNED", "UNWARNED", "NOT_LISTED"
FINAL = (FOREWARNED, UNWARNED, NOT_LISTED)
PENDING, UNCHECKABLE, SPLIT, UNREADABLE = "PENDING", "UNCHECKABLE", "SPLIT", "UNREADABLE"

HASH = re.compile(r"^0x[0-9a-f]{64}$")
LINK = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(/[a-z0-9._~%!$&'()*+,;=:@/-]*)?$")
ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.(\d{1,6}))?Z$")


def _now() -> int:
    from datetime import datetime, timezone
    return int(datetime.now(timezone.utc).timestamp())


def tx_of(text) -> str:
    t = str(text if text is not None else "").strip().lower()
    return t if HASH.match(t) else ""


def link_of(text) -> str:
    """The link as the court keys it: lower case, no scheme, no trailing slash, at most 200 characters; "" if it is
    not a host with an optional path."""
    t = str(text if text is not None else "").strip().lower()
    for scheme in ("https://", "http://"):
        if t.startswith(scheme):
            t = t[len(scheme):]
    t = t.rstrip("/")
    return t if 3 < len(t) <= 200 and LINK.match(t) else ""


def hex_int(text) -> int:
    try:
        return int(str(text), 16)
    except Exception:
        return -1


def iso_ms(text) -> int:
    """An ISO 8601 UTC time as milliseconds since 1970, or -1. Exact integer arithmetic."""
    m = ISO.match(str(text if text is not None else ""))
    if not m:
        return -1
    y, mo, d, h, mi, s = (int(m.group(i)) for i in range(1, 7))
    if not (1 <= mo <= 12 and 1 <= d <= 31 and h < 24 and mi < 60 and s < 61):
        return -1
    a = (14 - mo) // 12
    yy, mm = y + 4800 - a, mo + 12 * a - 3
    days = d + (153 * mm + 2) // 5 + 365 * yy + yy // 4 - yy // 100 + yy // 400 - 32045 - 2440588
    frac = (m.group(8) or "") + "000"
    return ((days * 86400 + h * 3600 + mi * 60 + s) * 1000) + int(frac[:3])


def _b(value) -> bytes:
    return bytes(value) if isinstance(value, (bytes, bytearray, memoryview)) else str(value).encode("utf-8")


def _json(res):
    status = int(getattr(res, "status", 0) or 0)
    try:
        return status, json.loads(_b(getattr(res, "body", b"") or b"").decode("utf-8"))
    except Exception:
        return status, None


# ------------------------------------------------------------------ the listing

def read_listing(status: int, doc):
    """(status, first classified as given, its milliseconds) from ChainPatrol's answer, or None if the answer is not
    a clean one: an HTTP error, an error code, a status the court does not know, or a block with no time."""
    if status != 200 or not isinstance(doc, dict) or doc.get("code") or doc.get("message"):
        return None
    st = str(doc.get("status", ""))
    if st not in ("BLOCKED", "ALLOWED", "UNKNOWN"):
        return None
    first = doc.get("firstClassifiedAt")
    if st != "BLOCKED":
        return (st, "", -1)
    ms = iso_ms(first)
    return (st, str(first), ms) if ms > 0 else None


def listing(link: str):
    try:
        res = gl.nondet.web.post(CHAINPATROL, body=json.dumps({"type": "URL", "content": link}).encode("utf-8"), headers=HEADERS)
    except Exception:
        return None
    status, doc = _json(res)
    return read_listing(status, doc)


# ------------------------------------------------------------------ the moment

def _req(i: int, method: str, params: list) -> dict:
    return {"jsonrpc": "2.0", "id": i, "method": method, "params": params}


def _batch(url: str, reqs: list):
    """The results of the requests, in order, or None if any of them failed."""
    doc = None
    for _ in range(3):      # public RPCs shed load now and then: two more tries before giving up
        try:
            status, doc = _json(gl.nondet.web.post(url, body=json.dumps(reqs).encode("utf-8"),
                                                   headers={"Content-Type": "application/json"}))
        except Exception:
            return None     # not reachable at all: trying again would only wait out the same timeout
        if status < 400 and isinstance(doc, list) and all(isinstance(i, dict) and "error" not in i for i in doc):
            break
        doc = None
    if doc is None:
        return None
    got = {str(item.get("id")): item.get("result") for item in doc}
    ids = [str(q["id"]) for q in reqs]
    return [got[i] for i in ids] if all(i in got for i in ids) else None


def moment(url: str, tx: str):
    """{found, head, block, time, from} from one RPC, or None if it could not be read."""
    first = _batch(url, [_req(0, "eth_getTransactionByHash", [tx]), _req(1, "eth_blockNumber", [])])
    if first is None:
        return None
    t, head = first
    if t is None:
        return {"found": False}
    if not isinstance(t, dict):
        return None
    block = hex_int(t.get("blockNumber"))
    sender = str(t.get("from", "")).lower()
    if block < 0:
        return {"found": True, "mined": False}
    got = _batch(url, [_req(0, "eth_getBlockByNumber", [hex(block), False])])
    b = got[0] if got else None
    if not isinstance(b, dict) or hex_int(b.get("number")) != block or hex_int(b.get("timestamp")) <= 0:
        return None
    if str(t.get("hash", "")).lower() != tx or tx not in [str(h).lower() for h in (b.get("transactions") or [])]:
        return None
    return {"found": True, "mined": True, "head": hex_int(head), "block": block, "time": hex_int(b.get("timestamp")), "from": sender}


# ------------------------------------------------------------------ the verdict

def judge(chain: int, link: str, listed, first, second) -> dict:
    if listed is None:
        return {"verdict": UNREADABLE, "why": "ChainPatrol could not be read for this link."}
    if first is None or second is None:
        return {"verdict": UNREADABLE, "why": "a chain RPC could not be read."}
    if not first.get("found") and not second.get("found"):
        return {"verdict": UNCHECKABLE, "why": "neither RPC knows this transaction on " + CHAINS[chain][0] + "."}
    if not first.get("mined") or not second.get("mined"):
        return {"verdict": PENDING, "why": "the transaction is not in a block on both RPCs yet."}
    if any(first[k] != second[k] for k in ("block", "time", "from")):
        return {"verdict": SPLIT, "why": "the two RPCs place the transaction differently."}
    depth = CHAINS[chain][3]
    if min(first["head"], second["head"]) - first["block"] < depth:
        return {"verdict": PENDING, "why": "the block is not " + str(depth) + " blocks deep yet."}
    status, classified, ms = listed
    base = {"link": link, "chain": chain, "block": first["block"], "time": first["time"], "from": first["from"],
            "status": status, "classified_at": classified}
    when_ms = first["time"] * 1000
    if status != "BLOCKED":
        base.update({"verdict": NOT_LISTED, "gap_s": 0,
                     "why": "ChainPatrol does not block " + link + " (" + status + ") at the time of this ruling."})
    elif ms < when_ms:
        gap = (when_ms - ms) // 1000
        base.update({"verdict": FOREWARNED, "gap_s": gap,
                     "why": "ChainPatrol blocked " + link + " at " + classified + ", " + str(gap) + " s before block " + str(first["block"]) + "."})
    else:
        gap = (ms - when_ms) // 1000
        base.update({"verdict": UNWARNED, "gap_s": gap,
                     "why": "ChainPatrol first blocked " + link + " at " + classified + ", " + str(gap) + " s after block " + str(first["block"]) + "."})
    return base


def evidence(got: dict) -> str:
    """A digest of what the round agreed: anyone can recompute it from ChainPatrol and the chain."""
    keys = ("verdict", "link", "chain", "block", "time", "from", "status", "classified_at", "gap_s")
    body = json.dumps({k: got.get(k) for k in keys}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def check(chain: int, link: str, tx: str) -> dict:
    listed = listing(link)
    first = second = None
    if listed is not None:
        _, a, b, _ = CHAINS[chain]
        first = moment(a, tx)
        second = moment(b, tx) if first is not None else None
    got = judge(chain, link, listed, first, second)
    got["evidence"] = evidence(got)
    return got


def _key(link: str, chain: int, tx: str) -> str:
    return link + "|" + str(chain) + ":" + tx


class Forewarned(gl.contract.Contract):
    # "link|chain:tx" -> ruling JSON
    rulings: gl.storage.TreeMap[str, str]
    ids: gl.storage.DynArray[str]

    def __init__(self) -> None:
        pass

    @gl.public.write
    def rule(self, url: str, chain_id: int, tx_hash: str) -> str:
        """Rule on whether ChainPatrol had blocked `url` before transaction tx_hash on chain chain_id. Open to
        anybody. FOREWARNED and UNWARNED are final; NOT_LISTED can be asked again."""
        link, tx = link_of(url), tx_of(tx_hash)
        try:
            chain = int(chain_id)
        except Exception:
            chain = -1
        if not link:
            return json.dumps({"ok": False, "error": "give the link as a host with an optional path, like scam.example/claim"})
        if chain not in CHAINS:
            return json.dumps({"ok": False, "error": "the court reads chains " + ", ".join(str(c) for c in CHAINS)})
        if not tx:
            return json.dumps({"ok": False, "error": "give the transaction hash as 0x and 64 hex characters"})
        key = _key(link, chain, tx)
        before = self.rulings.get(key, None)
        if before is not None and json.loads(before).get("verdict") != NOT_LISTED:
            return json.dumps({"ok": False, "error": "the court has already ruled on this link and transaction"})

        def lead() -> dict:
            return check(chain, link, tx)

        def agree(leaders_res) -> bool:
            if not isinstance(leaders_res, gl.vm.Return) or not isinstance(leaders_res.calldata, dict):
                return False
            # every field is a fact read from ChainPatrol or the chain, so the whole record must match: a leader
            # cannot keep the verdict and change a time, a block or a sender
            return check(chain, link, tx) == leaders_res.calldata

        got = gl.vm.run_nondet(lead, agree)
        verdict = str(got.get("verdict", "")) if isinstance(got, dict) else ""
        if verdict not in FINAL:
            return json.dumps({"ok": False, "verdict": verdict, "error": str(got.get("why", "a source could not be read.")) + " Nothing changed."})
        if got.get("evidence") != evidence(got):
            return json.dumps({"ok": False, "verdict": verdict, "error": "the ruling does not match its evidence; nothing changed."})
        record = dict(got)
        record.update({"tx": tx, "chain_name": CHAINS[chain][0], "ruled_at": _now(), "by": gl.message.sender_address.as_hex.lower(),
                       "sources": {"listing": CHAINPATROL, "chain": list(CHAINS[chain][1:3])}})
        if before is None:
            self.ids.append(key)
        self.rulings[key] = json.dumps(record)
        return json.dumps({"ok": True, "verdict": verdict, "why": got.get("why", ""), "evidence": got.get("evidence", "")})

    # ------------------------------------------------------------------ reads

    @gl.public.view
    def verdict(self, url: str, chain_id: int, tx_hash: str) -> str:
        """The ruling, or {"exists": false}. What other contracts gate on."""
        stored = self.rulings.get(_key(link_of(url), int(chain_id), tx_of(tx_hash)), None)
        return stored if stored is not None else json.dumps({"exists": False})

    @gl.public.view
    def forewarned(self, url: str, chain_id: int, tx_hash: str) -> bool:
        """True only for a FOREWARNED ruling: the link was on the blocklist before the transaction."""
        stored = self.rulings.get(_key(link_of(url), int(chain_id), tx_of(tx_hash)), None)
        return stored is not None and json.loads(stored).get("verdict") == FOREWARNED

    @gl.public.view
    def policy(self) -> str:
        return json.dumps({
            "listing": "ChainPatrol's public asset check: status, and firstClassifiedAt for a blocked link",
            "moment": "the transaction's block time and sender, equal on two RPCs, buried past the chain's depth",
            "forewarned_when": "BLOCKED, first classified strictly before the block's time",
            "unwarned_when": "BLOCKED, first classified at or after the block's time",
            "not_listed_when": "ALLOWED or UNKNOWN at the time of the ruling; can be asked again",
            "chains": {str(k): {"name": v[0], "depth": v[3]} for k, v in CHAINS.items()},
            "verdicts": list(FINAL), "no_ruling": [PENDING, UNCHECKABLE, SPLIT, UNREADABLE], "model": "none",
        })

    @gl.public.view
    def page(self, start: int, count: int) -> str:
        total = len(self.ids)
        begin = max(0, int(start))
        want = min(50, max(1, int(count)))
        out = []
        pos = total - 1 - begin
        while pos >= 0 and len(out) < want:
            out.append(json.loads(self.rulings[self.ids[pos]]))
            pos -= 1
        return json.dumps({"total": total, "items": out})
