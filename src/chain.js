'use strict';
// Everything that talks to the Stellar testnet lives here.
const {
  Horizon,
  Keypair,
  TransactionBuilder,
  Networks,
  Asset,
  Operation,
  Memo,
  StrKey,
} = require('@stellar/stellar-sdk');

const HORIZON_URL = process.env.HORIZON_URL || 'https://horizon-testnet.stellar.org';
const FRIENDBOT_URL = process.env.FRIENDBOT_URL || 'https://friendbot.stellar.org';
const EXPLORER = process.env.EXPLORER_URL || 'https://stellar.expert/explorer/testnet';
const NETWORK = Networks.TESTNET;
const MIN_RESERVE = 1; // one account, no subentries: 2 * 0.5 XLM

const server = new Horizon.Server(HORIZON_URL, { allowHttp: false });

function explorerTx(hash) {
  return `${EXPLORER}/tx/${hash}`;
}

function explorerAccount(address) {
  return `${EXPLORER}/account/${address}`;
}

async function getBalance(address) {
  let value;
  try {
    const account = await server.loadAccount(address);
    const native = account.balances.find((b) => b.asset_type === 'native');
    value = { funded: true, balance: native ? native.balance : '0', sequence: account.sequenceNumber() };
  } catch (err) {
    if (err && err.response && err.response.status === 404) {
      value = { funded: false, balance: '0' };
    } else {
      throw err;
    }
  }
  return value;
}

function mapPayment(record, address) {
  if (record.type === 'create_account') {
    const inbound = record.account === address;
    return {
      hash: record.transaction_hash,
      createdAt: record.created_at,
      direction: inbound ? 'in' : 'out',
      amount: record.starting_balance,
      asset: 'XLM',
      counterparty: inbound ? record.funder : record.account,
      successful: record.transaction_successful !== false,
      kind: 'create',
    };
  }
  if (record.type !== 'payment') return null;
  const inbound = record.to === address;
  const asset = record.asset_type === 'native' ? 'XLM' : record.asset_code || 'TOKEN';
  return {
    hash: record.transaction_hash,
    createdAt: record.created_at,
    direction: inbound ? 'in' : 'out',
    amount: record.amount,
    asset,
    counterparty: inbound ? record.from : record.to,
    successful: record.transaction_successful !== false,
    kind: 'payment',
  };
}

async function getHistory(address, limit = 25) {
  const page = await server.payments().forAccount(address).order('desc').limit(limit).call();
  return page.records.map((r) => mapPayment(r, address)).filter(Boolean);
}

async function preparePayment({ from, to, amount, memo }) {
  const account = await server.loadAccount(from);
  let baseFee = 100;
  try {
    baseFee = await server.fetchBaseFee();
  } catch (_) {
    /* keep the default */
  }
  const builder = new TransactionBuilder(account, {
    fee: String(Math.max(baseFee, 100)),
    networkPassphrase: NETWORK,
  })
    .addOperation(Operation.payment({ destination: to, asset: Asset.native(), amount: String(amount) }))
    .setTimeout(180);
  if (memo) builder.addMemo(Memo.text(memo));
  const tx = builder.build();
  return {
    xdr: tx.toXDR(),
    networkPassphrase: NETWORK,
    feeStroops: Math.max(baseFee, 100),
    minReserve: MIN_RESERVE,
  };
}

async function submitSigned(xdr) {
  const tx = TransactionBuilder.fromXDR(xdr, NETWORK);
  try {
    const result = await server.submitTransaction(tx);
    return { hash: result.hash, ledger: result.ledger, explorer: explorerTx(result.hash) };
  } catch (err) {
    const codes = err && err.response && err.response.data && err.response.data.extras
      ? err.response.data.extras.result_codes
      : null;
    const e = new Error('submit_failed');
    e.codes = codes;
    throw e;
  }
}

async function fund(address) {
  const res = await fetch(`${FRIENDBOT_URL}/?addr=${encodeURIComponent(address)}`, {
    method: 'GET',
    headers: { accept: 'application/json' },
  });
  const text = await res.text();
  return { ok: res.ok, status: res.status, detail: text.slice(0, 300) };
}

function isValidAddress(address) {
  try {
    return StrKey.isValidEd25519PublicKey(String(address || '').trim());
  } catch (_) {
    return false;
  }
}

module.exports = {
  NETWORK,
  NETWORK_NAME: 'TESTNET',
  EXPLORER,
  MIN_RESERVE,
  HORIZON_URL,
  getBalance,
  getHistory,
  preparePayment,
  submitSigned,
  fund,
  isValidAddress,
  explorerTx,
  explorerAccount,
  Keypair,
};
