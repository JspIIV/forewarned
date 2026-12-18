// Prove Forewarned on GenLayer Bradbury with real transactions and real ChainPatrol listings. pchg, a stranger to every
// one of them, asks the court; the listing comes from ChainPatrol and each transaction from two RPCs of its chain.
// Resumable (results/state.json).
//   PCHG=<keystore password> node scripts/prove.mjs
import { Wallet } from 'ethers';
import fs from 'fs'; import os from 'os'; import path from 'path'; import url from 'url';
import { client, reader, fees } from './net.mjs';

const ROOT = path.join(path.dirname(url.fileURLToPath(import.meta.url)), '..');
const dep = JSON.parse(fs.readFileSync(path.join(ROOT, 'deployment.json'), 'utf8'));
const AT = dep.address;
if (!process.env.PCHG) { console.error('set PCHG to the keystore password'); process.exit(1); }
const w = await Wallet.fromEncryptedJson(fs.readFileSync(path.join(os.homedir(), '.genlayer', 'keystores', 'pchg.json'), 'utf8'), process.env.PCHG);
const gl = client(w.privateKey);
const anybody = reader();
const STATE = path.join(ROOT, 'results', 'state.json');
fs.mkdirSync(path.join(ROOT, 'results'), { recursive: true });
const st = fs.existsSync(STATE) ? JSON.parse(fs.readFileSync(STATE, 'utf8')) : {};
const save = () => fs.writeFileSync(STATE, JSON.stringify(st, null, 2));
const out = (st.transcript = []), checks = (st.checks = []), txs = st.txs || (st.txs = []);
const say = (l) => { console.log(l); out.push(l); save(); };
const check = (label, ok, detail = '') => { checks.push({ label, ok: !!ok, detail }); say(`  ${ok ? 'PASS' : 'FAIL'}  ${label}${detail ? ' | ' + detail : ''}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function retry(fn, tries = 8) {
  for (let i = 1; ; i++) {
    try { return await fn(); } catch (e) { if (i >= tries) throw e; await sleep(4000 * i); }
  }
}
const read = (fn, args) => retry(() => anybody.readContract({ address: AT, functionName: fn, args }));
const rpc = (u, method, params) => retry(async () => {
  const r = await fetch(u, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  return (await r.json()).result;
});

const ETH = 1, BASE = 8453;
// Real transactions, chosen once and kept: a finalized one from after the listings, and one from before.
if (!st.picked) {
  const eth = await rpc('https://gateway.tenderly.co/public/mainnet', 'eth_getBlockByNumber', ['finalized', false]);
  const base = await rpc('https://gateway.tenderly.co/public/base', 'eth_getBlockByNumber', ['finalized', false]);
  const old = await rpc('https://gateway.tenderly.co/public/mainnet', 'eth_getBlockByNumber', ['0x' + (26657890).toString(16), false]);
  st.picked = { eth_after: eth.transactions[1], base_after: base.transactions[1], eth_before: old.transactions[0] };
  save();
}
const P = st.picked;
const CASES = [
  { key: 'JUMPER_AFTER', url: 'https://jumper.markets', chain: ETH, tx: P.eth_after, want: 'FOREWARNED', label: 'jumper.markets, an Ethereum transaction sent after ChainPatrol blocked it' },
  { key: 'JUMPER_BEFORE', url: 'jumper.markets', chain: ETH, tx: P.eth_before, want: 'UNWARNED', label: 'jumper.markets, an Ethereum transaction sent minutes before it was blocked' },
  { key: 'CAREERS_BASE', url: 'base-careers.online', chain: BASE, tx: P.base_after, want: 'FOREWARNED', label: 'base-careers.online, a Base transaction after it was blocked' },
  { key: 'KRAKEN_PAGE', url: 'https://sites.google.com/view/kraken-live-chat-us/home', chain: ETH, tx: P.eth_after, want: 'FOREWARNED', label: 'a fake Kraken support page on sites.google.com (a path, not a whole host)' },
  { key: 'JUMPER_EDGE', url: 'https://jumper.markets', chain: ETH, tx: P.eth_edge, want: 'UNWARNED', label: 'jumper.markets, an Ethereum transaction 16 s before ChainPatrol blocked it' },
  { key: 'KRAKEN_EDGE', url: 'https://sites.google.com/view/kraken-live-chat-us/home', chain: ETH, tx: P.eth_edge, want: 'UNWARNED', label: 'the fake Kraken page, the same transaction, minutes before it was blocked' },
  { key: 'UNISWAP', url: 'uniswap.org', chain: ETH, tx: P.eth_edge, want: 'NOT_LISTED', label: 'uniswap.org, which ChainPatrol allows' },
];
const NONE = [
  { key: 'UNKNOWN_TX', url: 'jumper.markets', chain: ETH, tx: '0x' + '00'.repeat(31) + '01', label: 'a hash Ethereum never saw' },
  { key: 'OTHER_CHAIN', url: 'jumper.markets', chain: 56, tx: P.eth_edge, label: 'a chain the court does not read' },
  { key: 'NOT_A_LINK', url: 'javascript:alert(1)', chain: ETH, tx: P.eth_edge, label: 'something that is not a link' },
];

async function rule(c) {
  if (st[c.key]?.final) return st[c.key];
  let hash = st[c.key]?.hash;
  if (!hash) {
    const f = await retry(() => fees(gl));
    hash = await gl.writeContract({ address: AT, functionName: 'rule', args: [c.url, c.chain, c.tx], value: 0n, fees: f });
    txs.push({ label: `rule ${c.key}`, hash });
    st[c.key] = { hash }; save();
  }
  let t;
  for (let i = 0; i < 120; i++) {
    await sleep(10000);
    try { t = await anybody.getTransaction({ hash }); } catch { continue; }
    if (['FINALIZED', 'ACCEPTED', 'UNDETERMINED', 'CANCELED'].includes(t.statusName)) break;
  }
  const v = JSON.parse(await read('verdict', [c.url, c.chain, c.tx]));
  st[c.key] = { hash, status: t?.statusName, result: t?.txExecutionResultName, ruling: v, final: t?.statusName === 'FINALIZED' || t?.statusName === 'ACCEPTED' };
  save();
  return st[c.key];
}

say('Forewarned, proven on GenLayer Bradbury with real transactions and real ChainPatrol listings');
say(`  court ${AT} | asked by pchg ${w.address.toLowerCase()} | listing: ChainPatrol | each transaction: two RPCs of its chain`);
say('\nrulings');
for (const c of CASES) {
  let r = await rule(c);
  for (let k = 0; k < 3 && r.ruling.exists === false; k++) { say(`    ${c.key}: no ruling stored yet (${r.status} ${r.result}); asking again`); delete st[c.key]; r = await rule(c); }
  const v = r.ruling;
  check(`${c.label}: ${v.verdict}, wanted ${c.want}`, v.verdict === c.want, String(v.why || '').slice(0, 240));
}
say('\nno ruling where there is nothing to rule on');
for (const c of NONE) {
  const r = await rule(c);
  check(`${c.label}: nothing stored`, r.ruling.exists === false, `round ${r.status} ${r.result}`);
}

say('\nreads other contracts gate on');
const first = st.JUMPER_AFTER.ruling;
check('forewarned() is true for the FOREWARNED ruling', (await read('forewarned', ['jumper.markets', ETH, P.eth_after])) === true);
check('forewarned() is false for UNWARNED and NOT_LISTED',
  (await read('forewarned', ['jumper.markets', ETH, P.eth_before])) === false && (await read('forewarned', ['uniswap.org', ETH, P.eth_edge])) === false);
check('every ruling names the sender, block time, classification time and an evidence digest',
  CASES.every((c) => /^0x[0-9a-f]{40}$/.test(st[c.key].ruling.from) && st[c.key].ruling.time > 0 && /^[0-9a-f]{64}$/.test(st[c.key].ruling.evidence)));

say('\na final ruling is never changed');
if (!st.again) {
  const f = await retry(() => fees(gl));
  st.again = await gl.writeContract({ address: AT, functionName: 'rule', args: ['jumper.markets', ETH, P.eth_after], value: 0n, fees: f });
  txs.push({ label: 'rule JUMPER_AFTER again', hash: st.again }); save();
}
for (let i = 0; i < 60; i++) { await sleep(8000); try { const t = await anybody.getTransaction({ hash: st.again }); if (['FINALIZED', 'ACCEPTED'].includes(t.statusName)) break; } catch {} }
const after = JSON.parse(await read('verdict', ['jumper.markets', ETH, P.eth_after]));
check('asking again leaves the ruling as it was', after.evidence === first.evidence && after.ruled_at === first.ruled_at);
const pg = JSON.parse(await read('page', [0, 20]));
check('the court lists exactly its seven rulings', pg.total === CASES.length, pg.items.map((i) => i.verdict).join(', '));

const passed = checks.filter((c) => c.ok).length;
say(`\n${passed}/${checks.length} checks passed`);
fs.writeFileSync(path.join(ROOT, 'results', 'proof.json'), JSON.stringify({ court: AT, checks, picked: P, rulings: Object.fromEntries(CASES.map((c) => [c.key, st[c.key]?.ruling])), txs, transcript: out }, null, 2));
process.exit(passed === checks.length ? 0 : 1);
