"""Unit checks for contracts/forewarned.py against a stub of the GenLayer runtime.

  python tests/forewarned_rules.py          all checks, offline
  python tests/forewarned_rules.py --live   the contract's own readers against the real ChainPatrol and Ethereum RPCs
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stub  # noqa: E402

passed = failed = 0


def ok(label, cond):
    global passed, failed
    if cond:
        passed += 1
    else:
        failed += 1
        print("FAIL", label)


TX = "0x" + "ab" * 32
OTHER = "0x" + "cd" * 32
VICTIM = "0x" + "9" * 40
T_BLOCK = 1797595200                   # 2026-12-18T12:00:00Z
BEFORE = "2026-12-18T11:59:59.999Z"    # 1 ms before the block
SAME = "2026-12-18T12:00:00.000Z"      # the block's own second
AFTER = "2026-12-18T13:00:00.000Z"


def world(head=1100, block=1000):
    m, gl = stub.load()
    web = gl.nondet.web
    _, a, b, _ = m.CHAINS[1]
    for url in (a, b):
        ch = stub.Chain(head)
        ch.txs[TX] = (block, VICTIM)
        ch.times[block] = T_BLOCK
        web.chains[url] = ch
    return m, gl, web, a, b


def patrol(web, link, status, first=None, code=200):
    web.patrol[link] = (code, {"status": status, "firstClassifiedAt": first, "statusUpdatedAt": first,
                               "sources": [{"source": "chainpatrol", "status": status}]})


def rule(m, gl, c, url, chain=1, tx=TX):
    try:
        return json.loads(c.rule(url, chain, tx))
    except stub.RoundFailed:
        return {"ok": False, "round": "failed"}


# ------------------------------------------------------------------ pure helpers
m, gl, web, a, b = world()
ok("iso_ms reads milliseconds", m.iso_ms("2026-12-18T12:00:00.000Z") == T_BLOCK * 1000)
ok("iso_ms reads no fraction", m.iso_ms("2026-12-18T12:00:00Z") == T_BLOCK * 1000)
ok("iso_ms reads one fraction digit", m.iso_ms("2026-12-18T12:00:00.5Z") == T_BLOCK * 1000 + 500)
ok("iso_ms epoch", m.iso_ms("1970-01-01T00:00:00Z") == 0)
ok("iso_ms leap day", m.iso_ms("2024-02-29T00:00:00Z") == 1709164800000)
for bad in ("", None, "2026-12-18 12:00:00Z", "2026-12-18T12:00:00+01:00", "2026-13-01T00:00:00Z", "yesterday"):
    ok("iso_ms refuses %r" % (bad,), m.iso_ms(bad) == -1)
ok("link strips scheme and slash", m.link_of("HTTPS://Jumper.Markets/") == "jumper.markets")
ok("link keeps a path", m.link_of("sites.google.com/view/kraken-live-chat-us/home") == "sites.google.com/view/kraken-live-chat-us/home")
for bad in ("", "localhost", "a b.com", "javascript:alert(1)", "x.com/\"quote", "ftp://x.com", "." * 5, "x" * 300 + ".com"):
    ok("link refuses %r" % bad[:30], m.link_of(bad) == "")
ok("tx_of lowercases", m.tx_of(TX.upper().replace("0X", "0x")) == TX)
ok("tx_of refuses short", m.tx_of("0x1234") == "")

# ------------------------------------------------------------------ reading ChainPatrol
ok("BLOCKED with a time is read", m.read_listing(200, {"status": "BLOCKED", "firstClassifiedAt": BEFORE}) == ("BLOCKED", BEFORE, T_BLOCK * 1000 - 1))
ok("BLOCKED without a time is unreadable", m.read_listing(200, {"status": "BLOCKED", "firstClassifiedAt": None}) is None)
ok("ALLOWED is read without a time", m.read_listing(200, {"status": "ALLOWED"}) == ("ALLOWED", "", -1))
ok("UNKNOWN is read", m.read_listing(200, {"status": "UNKNOWN"})[0] == "UNKNOWN")
ok("an HTTP error is unreadable", m.read_listing(429, {"status": "BLOCKED", "firstClassifiedAt": BEFORE}) is None)
ok("a 3xx is unreadable", m.read_listing(302, {"status": "BLOCKED", "firstClassifiedAt": BEFORE}) is None)
ok("an error code is unreadable", m.read_listing(200, {"status": "UNKNOWN", "code": "parse-error", "message": "Invalid"}) is None)
ok("an unknown status is unreadable", m.read_listing(200, {"status": "QUARANTINED"}) is None)
ok("a non-object is unreadable", m.read_listing(200, ["BLOCKED"]) is None)

# ------------------------------------------------------------------ the three verdicts
m, gl, web, a, b = world()
c = stub.fresh(m)
patrol(web, "drain.example", "BLOCKED", BEFORE)
r = rule(m, gl, c, "https://drain.example/")
ok("blocked 1 ms before the block is FOREWARNED", r.get("verdict") == "FOREWARNED")
rec = json.loads(c.verdict("drain.example", 1, TX))
ok("the record keeps the sender, block and time", rec["from"] == VICTIM and rec["block"] == 1000 and rec["time"] == T_BLOCK)
ok("the record keeps the classification time as given", rec["classified_at"] == BEFORE and rec["gap_s"] == 0)
ok("the evidence digest follows from the record", rec["evidence"] == m.evidence(rec))
ok("forewarned() is true", c.forewarned("DRAIN.example", 1, TX) is True)
ok("FOREWARNED is final", "already ruled" in rule(m, gl, c, "drain.example").get("error", ""))

m, gl, web, a, b = world()
c = stub.fresh(m)
patrol(web, "drain.example", "BLOCKED", SAME)
ok("blocked in the block's own second is UNWARNED (not strictly before)", rule(m, gl, c, "drain.example").get("verdict") == "UNWARNED")
ok("forewarned() is false for UNWARNED", c.forewarned("drain.example", 1, TX) is False)
ok("UNWARNED is final", "already ruled" in rule(m, gl, c, "drain.example").get("error", ""))

m, gl, web, a, b = world()
c = stub.fresh(m)
patrol(web, "drain.example", "BLOCKED", AFTER)
rule(m, gl, c, "drain.example")
rec = json.loads(c.verdict("drain.example", 1, TX))
ok("blocked an hour later is UNWARNED with a 3600 s gap", rec["verdict"] == "UNWARNED" and rec["gap_s"] == 3600)

for st in ("ALLOWED", "UNKNOWN"):
    m, gl, web, a, b = world()
    c = stub.fresh(m)
    patrol(web, "fine.example", st)
    r = rule(m, gl, c, "fine.example")
    ok(st + " is NOT_LISTED", r.get("verdict") == "NOT_LISTED")

# NOT_LISTED can be asked again, and a later ruling replaces it without a second index entry
m, gl, web, a, b = world()
c = stub.fresh(m)
patrol(web, "new.example", "UNKNOWN")
rule(m, gl, c, "new.example")
patrol(web, "new.example", "BLOCKED", AFTER)
r = rule(m, gl, c, "new.example")
ok("NOT_LISTED can be ruled again and becomes UNWARNED", r.get("verdict") == "UNWARNED")
ok("the replaced ruling keeps one index entry", json.loads(c.page(0, 10))["total"] == 1)

# ------------------------------------------------------------------ no ruling
def nothing(label, setup, url="drain.example", chain=1, tx=TX, why=None):
    m, gl, web, a, b = world()
    c = stub.fresh(m)
    patrol(web, "drain.example", "BLOCKED", BEFORE)
    setup(m, gl, web, a, b)
    r = rule(m, gl, c, url, chain, tx)
    ok(label + " stores nothing", r.get("ok") is False and json.loads(c.page(0, 10))["total"] == 0)
    if why:
        ok(label + " says why", why in json.dumps(r))


nothing("ChainPatrol unreachable", lambda m, gl, w, a, b: w.patrol.__setitem__("drain.example", (200, None)), why="ChainPatrol")
nothing("ChainPatrol rate limited", lambda m, gl, w, a, b: w.patrol.__setitem__("drain.example", (429, {"error": "slow down"})))
nothing("ChainPatrol HTML page", lambda m, gl, w, a, b: w.patrol.__setitem__("drain.example", (200, b"<html>gateway</html>")))
nothing("ChainPatrol cut short", lambda m, gl, w, a, b: w.patrol.__setitem__("drain.example", (200, b'{"status":"BLOC')))
nothing("first RPC down", lambda m, gl, w, a, b: setattr(w.chains[a], "down", True), why="RPC")
nothing("second RPC down", lambda m, gl, w, a, b: setattr(w.chains[b], "down", True))
nothing("RPC answers an error", lambda m, gl, w, a, b: w.chains[b].broken.add("eth_getBlockByNumber"))
nothing("transaction unknown", lambda m, gl, w, a, b: None, tx=OTHER, why="UNCHECKABLE")
nothing("transaction not mined", lambda m, gl, w, a, b: w.chains[b].pending.add(TX), why="PENDING")
nothing("block not deep enough", lambda m, gl, w, a, b: (setattr(w.chains[a], "head", 1005), setattr(w.chains[b], "head", 1005)), why="deep")
nothing("RPCs disagree on the sender", lambda m, gl, w, a, b: w.chains[b].txs.__setitem__(TX, (1000, "0x" + "8" * 40)), why="SPLIT")
nothing("RPCs disagree on the time", lambda m, gl, w, a, b: w.chains[b].times.__setitem__(1000, T_BLOCK + 12), why="SPLIT")
nothing("block that does not hold the tx", lambda m, gl, w, a, b: (w.chains[a].txs.__setitem__(OTHER, (999, VICTIM)), w.chains[a].times.__setitem__(999, T_BLOCK), w.chains[a].txs.__setitem__(TX, (999, VICTIM)), w.chains[a].txs.pop(OTHER)) and None)
nothing("unsupported chain", lambda m, gl, w, a, b: None, chain=56, why="reads chains")
nothing("bad link", lambda m, gl, w, a, b: None, url="not a link", why="host")
nothing("bad hash", lambda m, gl, w, a, b: None, tx="0x12", why="64 hex")

# ------------------------------------------------------------------ the round binds every field
m, gl, web, a, b = world()
c = stub.fresh(m)
patrol(web, "drain.example", "BLOCKED", BEFORE)
leader = m.check(1, "drain.example", TX)
for field, value in (("verdict", "UNWARNED"), ("from", "0x" + "8" * 40), ("block", 999), ("time", T_BLOCK - 1),
                     ("classified_at", AFTER), ("gap_s", 99), ("status", "ALLOWED"), ("evidence", "0" * 64), ("link", "other.example")):
    forged = dict(leader)
    forged[field] = value
    ok("a leader that changes %s is refused" % field, m.check(1, "drain.example", TX) != forged)
ok("an honest leader is accepted", m.check(1, "drain.example", TX) == leader)

# a link re-classified between the leader's read and the validators' read: the round fails, nothing is stored
m, gl, web, a, b = world()
c = stub.fresh(m)
patrol(web, "drain.example", "UNKNOWN")
gl.vm.validator = lambda: patrol(web, "drain.example", "BLOCKED", AFTER)
r = rule(m, gl, c, "drain.example")
ok("a listing that changes mid-round stores nothing", r.get("round") == "failed" and json.loads(c.page(0, 10))["total"] == 0)
gl.vm.validator = None

# ------------------------------------------------------------------ reads
m, gl, web, a, b = world()
c = stub.fresh(m)
ok("verdict of nothing is exists:false", json.loads(c.verdict("drain.example", 1, TX)) == {"exists": False})
ok("forewarned of nothing is false", c.forewarned("drain.example", 1, TX) is False)
p = json.loads(c.policy())
ok("policy names no model", p["model"] == "none" and set(p["verdicts"]) == {"FOREWARNED", "UNWARNED", "NOT_LISTED"})
patrol(web, "drain.example", "BLOCKED", BEFORE)
patrol(web, "fine.example", "ALLOWED")
rule(m, gl, c, "drain.example")
rule(m, gl, c, "fine.example")
pg = json.loads(c.page(0, 10))
ok("page lists newest first", pg["total"] == 2 and pg["items"][0]["link"] == "fine.example")
ok("each record names its asker", pg["items"][0]["by"] == "0x" + "1" * 40)

# ------------------------------------------------------------------ live
if "--live" in sys.argv:
    m, gl = stub.load(live=True)
    for link in ("metamask.io", "jumper.markets"):
        print("live listing", link, m.listing(link))
    _, a, b, _ = m.CHAINS[1]
    import subprocess
    head = json.loads(subprocess.run(["curl", "-s", "-X", "POST", "-H", "Content-Type: application/json", "--data",
                                      '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["finalized",false]}', a],
                                     capture_output=True).stdout)["result"]
    tx = head["transactions"][0]
    ok("live: both RPCs place a finalized tx the same way", m.moment(a, tx) == m.moment(b, tx) or
       {k: v for k, v in m.moment(a, tx).items() if k != "head"} == {k: v for k, v in m.moment(b, tx).items() if k != "head"})
    print("live check", m.check(1, "jumper.markets", tx))

print("%d of %d checks pass" % (passed, passed + failed))
sys.exit(1 if failed else 0)
