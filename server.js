'use strict';
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const compression = require('compression');
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');
const chain = require('./src/chain');

const PORT = process.env.PORT || 3000;
const SESSION_DAYS = 30;
const COOKIE = 'naqla_session';

if (!process.env.DATABASE_URL) {
  console.error('DATABASE_URL is required');
  process.exit(1);
}

function pgConfig(url) {
  const u = new URL(url);
  return {
    host: u.hostname,
    port: Number(u.port || 5432),
    user: decodeURIComponent(u.username),
    password: decodeURIComponent(u.password),
    database: decodeURIComponent(u.pathname.replace(/^\//, '')) || 'postgres',
    ssl: { rejectUnauthorized: false },
    max: 5,
    idleTimeoutMillis: 20000,
    connectionTimeoutMillis: 10000,
  };
}

const pool = new Pool(pgConfig(process.env.DATABASE_URL));
pool.on('error', (err) => console.error('pg pool error', err.message));

async function initDb() {
  await pool.query(`
    create table if not exists users (
      id serial primary key,
      email text not null,
      email_norm text not null unique,
      password_hash text not null,
      display_name text not null,
      public_key text not null unique,
      created_at timestamptz not null default now(),
      last_seen timestamptz
    );
  `);
  await pool.query(`
    create table if not exists sessions (
      token_hash text primary key,
      user_id integer not null references users(id) on delete cascade,
      created_at timestamptz not null default now(),
      expires_at timestamptz not null
    );
  `);
  await pool.query('create index if not exists sessions_user_idx on sessions(user_id);');
}

function isEmail(value) {
  return typeof value === 'string' && value.length <= 160 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(value.trim());
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function parseCookies(header) {
  const out = {};
  for (const part of String(header || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx > -1) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function setSessionCookie(res, token) {
  const maxAge = SESSION_DAYS * 24 * 60 * 60;
  res.setHeader(
    'Set-Cookie',
    `${COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`
  );
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`);
}

const rate = new Map();
function limited(key, max, windowMs) {
  const now = Date.now();
  const entry = rate.get(key);
  if (!entry || now > entry.reset) {
    rate.set(key, { count: 1, reset: now + windowMs });
    return false;
  }
  entry.count += 1;
  return entry.count > max;
}

async function currentUser(req) {
  const token = parseCookies(req.headers.cookie)[COOKIE];
  if (!token) return null;
  const { rows } = await pool.query(
    `select u.id, u.email, u.display_name, u.public_key
       from sessions s join users u on u.id = s.user_id
      where s.token_hash = $1 and s.expires_at > now()`,
    [hashToken(token)]
  );
  return rows[0] || null;
}

function requireUser(req, res, next) {
  currentUser(req)
    .then((user) => {
      if (!user) return res.status(401).json({ error: 'unauthorized', message: 'محتاج تسجل دخول تاني.' });
      req.user = user;
      next();
    })
    .catch(next);
}

async function createSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  const expires = new Date(Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000);
  await pool.query('insert into sessions (token_hash, user_id, expires_at) values ($1,$2,$3)', [
    hashToken(token),
    userId,
    expires,
  ]);
  return token;
}

function publicUser(row) {
  return { email: row.email, displayName: row.display_name, publicKey: row.public_key };
}

const app = express();
app.set('trust proxy', 1);
app.use(compression());
app.use(express.json({ limit: '32kb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  next();
});
app.use(
  express.static(path.join(__dirname, 'public'), {
    index: false,
    etag: true,
    // the app shell and its bundle must never be served stale after a deploy
    setHeaders: (res, filePath) => {
      if (/\.(html|js)$/.test(filePath)) res.setHeader('Cache-Control', 'no-cache');
    },
  })
);

app.get('/health', async (req, res) => {
  try {
    await pool.query('select 1');
    res.json({ ok: true, network: 'testnet', time: new Date().toISOString() });
  } catch (err) {
    res.status(500).json({ ok: false, error: 'db', message: err.message });
  }
});

app.get('/api/config', (req, res) => {
  res.json({
    network: 'TESTNET',
    networkPassphrase: chain.NETWORK,
    explorer: chain.EXPLORER,
    minReserve: chain.MIN_RESERVE,
    testnet: true,
  });
});

app.post('/api/signup', async (req, res, next) => {
  try {
    if (limited('signup:' + req.ip, 15, 10 * 60 * 1000)) {
      return res.status(429).json({ error: 'rate', message: 'محاولات كتير. جرب بعد شوية.' });
    }
    const { email, password, displayName, publicKey } = req.body || {};
    if (!isEmail(email)) return res.status(400).json({ error: 'email', message: 'اكتب بريد إلكتروني صح.' });
    if (typeof password !== 'string' || password.length < 8) {
      return res.status(400).json({ error: 'password', message: 'كلمة السر لازم ٨ حروف على الأقل.' });
    }
    const name = String(displayName || '').trim();
    if (name.length < 1 || name.length > 40) {
      return res.status(400).json({ error: 'name', message: 'اكتب اسمك (أقل من ٤٠ حرف).' });
    }
    if (!chain.isValidAddress(publicKey)) {
      return res.status(400).json({ error: 'address', message: 'العنوان مش صحيح. جرّب تعمل المحفظة تاني.' });
    }
    const emailNorm = email.trim().toLowerCase();
    const exists = await pool.query('select 1 from users where email_norm = $1 or public_key = $2', [
      emailNorm,
      publicKey,
    ]);
    if (exists.rowCount) {
      return res.status(409).json({ error: 'exists', message: 'البريد ده متسجل قبل كده. سجل دخول.' });
    }
    const passwordHash = await bcrypt.hash(password, 10);
    const { rows } = await pool.query(
      `insert into users (email, email_norm, password_hash, display_name, public_key)
       values ($1,$2,$3,$4,$5) returning id, email, display_name, public_key`,
      [email.trim(), emailNorm, passwordHash, name, publicKey]
    );
    const user = rows[0];
    let funded = false;
    try {
      const f = await chain.fund(publicKey);
      funded = f.ok || /already|exist/i.test(f.detail || '');
    } catch (err) {
      console.error('friendbot failed', err.message);
    }
    const token = await createSession(user.id);
    setSessionCookie(res, token);
    res.json({ user: publicUser(user), funded });
  } catch (err) {
    next(err);
  }
});

app.post('/api/login', async (req, res, next) => {
  try {
    if (limited('login:' + req.ip, 30, 10 * 60 * 1000)) {
      return res.status(429).json({ error: 'rate', message: 'محاولات كتير. جرب بعد شوية.' });
    }
    const { email, password } = req.body || {};
    if (!isEmail(email) || typeof password !== 'string') {
      return res.status(400).json({ error: 'input', message: 'البريد أو كلمة السر مش صح.' });
    }
    const { rows } = await pool.query('select * from users where email_norm = $1', [email.trim().toLowerCase()]);
    const user = rows[0];
    const ok = user ? await bcrypt.compare(password, user.password_hash) : false;
    if (!ok) return res.status(401).json({ error: 'bad_credentials', message: 'البريد أو كلمة السر مش صح.' });
    await pool.query('update users set last_seen = now() where id = $1', [user.id]);
    const token = await createSession(user.id);
    setSessionCookie(res, token);
    res.json({ user: publicUser(user) });
  } catch (err) {
    next(err);
  }
});

app.post('/api/logout', async (req, res, next) => {
  try {
    const token = parseCookies(req.headers.cookie)[COOKIE];
    if (token) await pool.query('delete from sessions where token_hash = $1', [hashToken(token)]);
    clearSessionCookie(res);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

app.get('/api/me', async (req, res, next) => {
  try {
    const user = await currentUser(req);
    if (!user) return res.status(401).json({ error: 'unauthorized' });
    res.json({ user: publicUser(user) });
  } catch (err) {
    next(err);
  }
});

app.get('/api/lookup', requireUser, async (req, res, next) => {
  try {
    const email = String(req.query.email || '').trim().toLowerCase();
    if (!isEmail(email)) return res.status(400).json({ error: 'email', message: 'اكتب بريد إلكتروني صح.' });
    const { rows } = await pool.query('select display_name, public_key from users where email_norm = $1', [email]);
    if (!rows.length) return res.status(404).json({ error: 'not_found', message: 'مفيش حساب بالبريد ده.' });
    res.json({ displayName: rows[0].display_name, publicKey: rows[0].public_key });
  } catch (err) {
    next(err);
  }
});

app.get('/api/wallet/:address', requireUser, async (req, res, next) => {
  try {
    const address = String(req.params.address || '').trim();
    if (!chain.isValidAddress(address)) {
      return res.status(400).json({ error: 'address', message: 'العنوان مش صحيح.' });
    }
    const [balance, history] = await Promise.all([
      chain.getBalance(address),
      chain.getHistory(address, 25).catch((err) => {
        console.error('history failed', err.message);
        return [];
      }),
    ]);
    res.json({
      address,
      funded: balance.funded,
      balance: balance.balance,
      minReserve: chain.MIN_RESERVE,
      explorer: chain.explorerAccount(address),
      history: history.map((h) => ({ ...h, explorer: chain.explorerTx(h.hash) })),
    });
  } catch (err) {
    next(err);
  }
});

app.post('/api/wallet/fund', requireUser, async (req, res, next) => {
  try {
    const address = String((req.body || {}).address || '').trim();
    if (address !== req.user.public_key) {
      return res.status(403).json({ error: 'forbidden', message: 'تقدر تموّل محفظتك بس.' });
    }
    if (limited('fund:' + req.user.id, 5, 60 * 60 * 1000)) {
      return res.status(429).json({ error: 'rate', message: 'حاولت كتير. استنى شوية.' });
    }
    const result = await chain.fund(address);
    res.json({ ok: result.ok, detail: result.detail });
  } catch (err) {
    next(err);
  }
});

app.post('/api/tx/prepare', requireUser, async (req, res, next) => {
  try {
    const { to, amount, memo } = req.body || {};
    const destination = String(to || '').trim();
    if (!chain.isValidAddress(destination)) {
      return res.status(400).json({ error: 'address', message: 'عنوان المستلم مش صح.' });
    }
    const value = Number(amount);
    if (!Number.isFinite(value) || value <= 0) {
      return res.status(400).json({ error: 'amount', message: 'اكتب مبلغ أكبر من صفر.' });
    }
    if (Math.abs(Math.round(value * 1e7) - value * 1e7) > 1e-6) {
      return res.status(400).json({ error: 'amount', message: 'أقصى ٧ أرقام عشرية.' });
    }
    const text = String(memo || '').trim();
    if (text.length > 28) {
      return res.status(400).json({ error: 'memo', message: 'الملاحظة أقصاها ٢٨ حرف.' });
    }
    const prepared = await chain.preparePayment({
      from: req.user.public_key,
      to: destination,
      amount: value.toFixed(7),
      memo: text || null,
    });
    res.json(prepared);
  } catch (err) {
    if (err && err.response && err.response.status === 404) {
      return res.status(400).json({ error: 'unfunded', message: 'محفظتك لسه مش مموّلة على الشبكة.' });
    }
    next(err);
  }
});

app.post('/api/tx/submit', requireUser, async (req, res, next) => {
  try {
    const xdr = String((req.body || {}).xdr || '');
    if (!xdr) return res.status(400).json({ error: 'xdr', message: 'مفيش معاملة للتوقيع.' });
    let parsed;
    try {
      const { TransactionBuilder } = require('@stellar/stellar-sdk');
      parsed = TransactionBuilder.fromXDR(xdr, chain.NETWORK);
    } catch (err) {
      return res.status(400).json({ error: 'xdr', message: 'المعاملة مش مقروءة.' });
    }
    if (parsed.source !== req.user.public_key) {
      return res.status(403).json({ error: 'forbidden', message: 'المعاملة مش من محفظتك.' });
    }
    const result = await chain.submitSigned(xdr);
    res.json(result);
  } catch (err) {
    if (err && err.message === 'submit_failed') {
      const codes = err.codes || {};
      const flat = Object.values(codes).flat().join(', ');
      let message = 'الشبكة رفضت المعاملة.';
      if (/op_underfunded|op_low_reserve/.test(flat)) message = 'الرصيد مش كافي (لازم تسيب ١ XLM في المحفظة).';
      else if (/op_no_destination/.test(flat)) message = 'عنوان المستلم لسه مش مفتوح على الشبكة.';
      else if (/tx_bad_seq/.test(flat)) message = 'حصل تعارض. جرّب تاني.';
      return res.status(400).json({ error: 'submit', message, codes });
    }
    next(err);
  }
});

app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) return next();
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.use((err, req, res, next) => {
  console.error('error', err && err.message);
  if (res.headersSent) return next(err);
  res.status(500).json({ error: 'server', message: 'حصل خطأ في السيرفر. جرّب تاني.' });
});

initDb()
  .then(() => {
    app.listen(PORT, () => console.log(`naqla listening on ${PORT}`));
  })
  .catch((err) => {
    console.error('db init failed', err.message);
    process.exit(1);
  });
