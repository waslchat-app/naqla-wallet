// Mnemonic (BIP-39) + Stellar key derivation (SLIP-0010 ed25519, m/44'/148'/0')
// and local encryption of the recovery phrase. Everything here runs in the browser.
import wordlist from './wordlist.js';

const enc = new TextEncoder();
const WORD_INDEX = new Map(wordlist.map((w, i) => [w, i]));

function bytesToBits(bytes) {
  let out = '';
  for (const b of bytes) out += b.toString(2).padStart(8, '0');
  return out;
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

async function hmacSha512(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-512' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, dataBytes));
}

export function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

export async function generateMnemonic(strength = 128) {
  const entropy = randomBytes(strength / 8);
  return entropyToMnemonic(entropy);
}

export async function entropyToMnemonic(entropy) {
  const hash = await sha256(entropy);
  const checksumBits = entropy.length / 4;
  const bits = bytesToBits(entropy) + bytesToBits(hash).slice(0, checksumBits);
  const words = [];
  for (let i = 0; i < bits.length; i += 11) {
    words.push(wordlist[parseInt(bits.slice(i, i + 11), 2)]);
  }
  return words.join(' ');
}

export function normalizeMnemonic(mnemonic) {
  return String(mnemonic || '')
    .toLowerCase()
    .replace(/[\u200c\u200d\u200e\u200f]/g, '')
    .replace(/[^a-z\s]/g, ' ')
    .trim()
    .replace(/\s+/g, ' ');
}

export async function validateMnemonic(mnemonic) {
  const words = normalizeMnemonic(mnemonic).split(' ').filter(Boolean);
  if (![12, 15, 18, 21, 24].includes(words.length)) return false;
  if (words.some((w) => !WORD_INDEX.has(w))) return false;
  let bits = '';
  for (const w of words) bits += WORD_INDEX.get(w).toString(2).padStart(11, '0');
  const checksumBits = bits.length / 33;
  const entropyBits = bits.slice(0, bits.length - checksumBits);
  const checksum = bits.slice(bits.length - checksumBits);
  const entropy = new Uint8Array(entropyBits.length / 8);
  for (let i = 0; i < entropy.length; i++) entropy[i] = parseInt(entropyBits.slice(i * 8, i * 8 + 8), 2);
  const hash = await sha256(entropy);
  return bytesToBits(hash).slice(0, checksumBits) === checksum;
}

// BIP-39 seed: PBKDF2-HMAC-SHA512(mnemonic, "mnemonic"+passphrase, 2048)
export async function mnemonicToSeed(mnemonic, passphrase = '') {
  const material = await crypto.subtle.importKey('raw', enc.encode(normalizeMnemonic(mnemonic)), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: enc.encode('mnemonic' + passphrase), iterations: 2048, hash: 'SHA-512' },
    material,
    512
  );
  return new Uint8Array(bits);
}

const HARDENED = 0x80000000;

function parsePath(path) {
  return path
    .replace(/^m\/?/, '')
    .split('/')
    .filter(Boolean)
    .map((part) => {
      const hardened = part.endsWith("'") || part.endsWith('h');
      const index = parseInt(hardened ? part.slice(0, -1) : part, 10);
      if (Number.isNaN(index)) throw new Error('bad derivation path');
      return hardened ? index + HARDENED : index;
    });
}

// SLIP-0010 ed25519: only hardened derivation is defined.
export async function deriveEd25519(seed, path) {
  let I = await hmacSha512(enc.encode('ed25519 seed'), seed);
  let key = I.slice(0, 32);
  let chain = I.slice(32);
  for (const index of parsePath(path)) {
    const data = new Uint8Array(1 + 32 + 4);
    data[0] = 0;
    data.set(key, 1);
    const i = index >>> 0;
    data[33] = (i >>> 24) & 0xff;
    data[34] = (i >>> 16) & 0xff;
    data[35] = (i >>> 8) & 0xff;
    data[36] = i & 0xff;
    const J = await hmacSha512(chain, data);
    key = J.slice(0, 32);
    chain = J.slice(32);
  }
  return key;
}

export const STELLAR_PATH = "m/44'/148'/0'";

export async function deriveStellarSeed(mnemonic) {
  const seed = await mnemonicToSeed(mnemonic);
  return deriveEd25519(seed, STELLAR_PATH);
}

// --- local encryption of the recovery phrase (AES-GCM, key from the password) ---

function b64(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function unb64(str) {
  const raw = atob(str);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

async function passwordKey(password, salt) {
  const material = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 210000, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function encryptMnemonic(mnemonic, password) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await passwordKey(password, salt);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(normalizeMnemonic(mnemonic)));
  return { v: 1, salt: b64(salt), iv: b64(iv), ct: b64(new Uint8Array(ct)) };
}

export async function decryptMnemonic(vault, password) {
  const salt = unb64(vault.salt);
  const iv = unb64(vault.iv);
  const key = await passwordKey(password, salt);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, unb64(vault.ct));
  return new TextDecoder().decode(pt);
}
