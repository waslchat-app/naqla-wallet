// End-to-end check against a locally running server: two accounts, one real payment on testnet.
import * as Stellar from '@stellar/stellar-base';
import { Buffer } from 'buffer';
import { generateMnemonic, deriveStellarSeed } from '../src/browser/crypto.js';

const BASE = process.env.BASE || 'http://localhost:3311';
const stamp = Date.now().toString(36);

async function j(path, opts = {}, cookie) {
  const res = await fetch(BASE + path, {
    ...opts,
    headers: { 'Content-Type': 'application/json', ...(cookie ? { cookie } : {}), ...(opts.headers || {}) },
  });
  const text = await res.text();
  let body;
  try { body = JSON.parse(text); } catch { body = text; }
  return { status: res.status, body, cookie: (res.headers.getSetCookie?.() || [])[0] || '' };
}

async function makeAccount(label) {
  const mnemonic = await generateMnemonic(128);
  const raw = await deriveStellarSeed(mnemonic);
  const kp = Stellar.Keypair.fromRawEd25519Seed(Buffer.from(raw));
  const email = `e2e-${label}-${stamp}@naqla.test`;
  const signup = await j('/api/signup', { method: 'POST', body: JSON.stringify({ email, password: 'TestPass123!', displayName: 'E2E ' + label, publicKey: kp.publicKey() }) });
  console.log(`signup ${label}: ${signup.status} funded=${signup.body.funded} addr=${kp.publicKey().slice(0,8)}…`);
  if (signup.status !== 200) throw new Error('signup failed: ' + JSON.stringify(signup.body));
  return { label, mnemonic, kp, email, cookie: signup.cookie.split(';')[0] };
}

const a = await makeAccount('a');
const b = await makeAccount('b');

await new Promise((r) => setTimeout(r, 4000));

const balA = await j(`/api/wallet/${a.kp.publicKey()}`, {}, a.cookie);
const balB = await j(`/api/wallet/${b.kp.publicKey()}`, {}, b.cookie);
console.log('balance A', balA.body.balance, 'funded', balA.body.funded, '| B', balB.body.balance, 'funded', balB.body.funded);

const prep = await j('/api/tx/prepare', { method: 'POST', body: JSON.stringify({ to: b.kp.publicKey(), amount: 12.5, memo: 'e2e' }) }, a.cookie);
console.log('prepare', prep.status, prep.body.error || 'ok');
const tx = Stellar.TransactionBuilder.fromXDR(prep.body.xdr, prep.body.networkPassphrase);
tx.sign(a.kp);
const sub = await j('/api/tx/submit', { method: 'POST', body: JSON.stringify({ xdr: tx.toXDR() }) }, a.cookie);
console.log('submit', sub.status, JSON.stringify(sub.body).slice(0, 220));

await new Promise((r) => setTimeout(r, 3000));
const afterB = await j(`/api/wallet/${b.kp.publicKey()}`, {}, b.cookie);
const hit = (afterB.body.history || []).find((h) => h.hash === sub.body.hash);
console.log('B balance after', afterB.body.balance, '| tx in B history:', !!hit, hit ? `${hit.direction} ${hit.amount} from ${hit.counterparty.slice(0,8)}…` : '');

const lookup = await j(`/api/lookup?email=${encodeURIComponent(a.email)}`, {}, b.cookie);
console.log('lookup', lookup.status, lookup.body.publicKey === a.kp.publicKey);

// negative checks
const badLogin = await j('/api/login', { method: 'POST', body: JSON.stringify({ email: a.email, password: 'wrong-password' }) });
console.log('wrong password ->', badLogin.status);
const dup = await j('/api/signup', { method: 'POST', body: JSON.stringify({ email: a.email, password: 'TestPass123!', displayName: 'x', publicKey: b.kp.publicKey() }) });
console.log('duplicate signup ->', dup.status);
const noAuth = await j(`/api/wallet/${a.kp.publicKey()}`, {});
console.log('wallet without session ->', noAuth.status);
// someone else's key trying to move our funds
const evil = Stellar.Keypair.random();
const prep2 = await j('/api/tx/prepare', { method: 'POST', body: JSON.stringify({ to: evil.publicKey(), amount: 1 }) }, a.cookie);
const tx2 = Stellar.TransactionBuilder.fromXDR(prep2.body.xdr, prep2.body.networkPassphrase);
tx2.sign(b.kp); // wrong signer
const sub2 = await j('/api/tx/submit', { method: 'POST', body: JSON.stringify({ xdr: tx2.toXDR() }) }, b.cookie);
console.log('submit someone else\'s tx from another session ->', sub2.status, sub2.body.error);

console.log(JSON.stringify({ emailA: a.email, emailB: b.email, addrA: a.kp.publicKey(), addrB: b.kp.publicKey(), hash: sub.body.hash, explorer: sub.body.explorer }));
