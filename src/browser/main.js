import * as Stellar from '@stellar/stellar-base';
import QRCode from 'qrcode';
import jsQR from 'jsqr';
import { Buffer } from 'buffer';
import {
  generateMnemonic,
  validateMnemonic,
  normalizeMnemonic,
  deriveStellarSeed,
  encryptMnemonic,
  decryptMnemonic,
} from './crypto.js';

// stellar-base expects a global Buffer in the browser; esbuild gives us the module.
if (typeof globalThis.Buffer === 'undefined') globalThis.Buffer = Buffer;

const app = document.getElementById('app');
const FEE = 0.00001;

const state = {
  view: 'loading',
  tab: 'login',
  user: null,
  keypair: null,
  wallet: null,
  pending: null, // signup in progress: {mnemonic, email, password, displayName}
  draft: null, // send in progress: {to, amount, memo}
  result: null,
  error: '',
  busy: false,
  unlockPassword: '',
  restoreReason: '',
  scanner: null,
  seedBackedUp: false,
  savedAck: false,
  recoveryWords: null,
  recoveryError: '',
};

// ---------- small helpers ----------

const esc = (s) =>
  String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const fmt = (v) => {
  const n = Number(v);
  if (!Number.isFinite(n)) return '0';
  return n.toLocaleString('en-US', { maximumFractionDigits: 7 });
};

const shortAddr = (a) => (a ? `${a.slice(0, 5)}…${a.slice(-5)}` : '');

function toast(message, kind = 'info') {
  const el = document.getElementById('toast');
  el.textContent = message;
  el.className = `toast ${kind}`;
  el.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => {
    el.hidden = true;
  }, 3600);
}

async function api(path, options = {}) {
  const res = await fetch(`/api${path}`, {
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  let body = {};
  try {
    body = await res.json();
  } catch (_) {
    /* empty body */
  }
  if (!res.ok) {
    const err = new Error(body.message || 'حصل خطأ. جرّب تاني.');
    err.code = body.error;
    throw err;
  }
  return body;
}

async function copyText(text, okMessage = 'اتنسخ ✓') {
  try {
    await navigator.clipboard.writeText(text);
    toast(okMessage, 'ok');
  } catch (_) {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
    toast(okMessage, 'ok');
  }
}

function timeAgo(iso) {
  const then = new Date(iso).getTime();
  if (!Number.isFinite(then)) return '';
  const diff = Math.max(0, Date.now() - then);
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return 'دلوقتي';
  if (mins < 60) return `من ${mins} دقيقة`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `من ${hours} ساعة`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `من ${days} يوم`;
  return new Date(iso).toLocaleDateString('ar-EG', { day: 'numeric', month: 'short' });
}

// ---------- local key vault ----------

const vaultKey = (email) => `naqla.vault.v1.${String(email || '').toLowerCase()}`;

function loadVault(email) {
  try {
    const raw = localStorage.getItem(vaultKey(email));
    return raw ? JSON.parse(raw) : null;
  } catch (_) {
    return null;
  }
}

function saveVault(email, vault) {
  localStorage.setItem(vaultKey(email), JSON.stringify(vault));
}

async function keypairFromMnemonic(mnemonic) {
  const raw = await deriveStellarSeed(mnemonic);
  return Stellar.Keypair.fromRawEd25519Seed(Buffer.from(raw));
}

// ---------- data ----------

async function refreshWallet() {
  if (!state.user) return;
  const data = await api(`/wallet/${state.user.publicKey}`);
  state.wallet = data;
  return data;
}

// ---------- views ----------

const views = {
  loading() {
    return { html: '<div class="loading"><div class="spinner"></div><p>لحظة…</p></div>' };
  },

  auth() {
    const tab = state.tab;
    return {
      html: `
      <div class="brand"><div class="brand-mark">ن</div><div class="brand-name">نَقلة</div></div>
      <p class="subtitle">محفظة تجريبية على شبكة Stellar Testnet — تحويلات حقيقية بعملات قيمتها صفر.</p>
      <div class="tabs">
        <button data-act="tab" data-tab="login" class="${tab === 'login' ? 'active' : ''}">تسجيل الدخول</button>
        <button data-act="tab" data-tab="signup" class="${tab === 'signup' ? 'active' : ''}">حساب جديد</button>
      </div>
      <div class="card">
        ${
          tab === 'login'
            ? `<label class="label">البريد الإلكتروني</label>
               <input class="input" id="email" type="email" inputmode="email" dir="ltr" autocomplete="email" placeholder="you@example.com">
               <label class="label">كلمة السر</label>
               <input class="input" id="password" type="password" autocomplete="current-password" placeholder="••••••••">
               <div class="stack" style="margin-top:16px">
                 <button class="btn btn-primary btn-wide" data-act="login" ${state.busy ? 'disabled' : ''}>دخول</button>
               </div>
               <p class="muted center" style="margin-top:12px">لو بتفتح المحفظة على جهاز جديد، سجّل دخول وبعدها اكتب كلمات الاستعادة.</p>`
            : `<label class="label">اسمك</label>
               <input class="input" id="displayName" maxlength="40" placeholder="مثال: سعد">
               <label class="label">البريد الإلكتروني</label>
               <input class="input" id="email" type="email" inputmode="email" dir="ltr" autocomplete="email" placeholder="you@example.com">
               <label class="label">كلمة السر (٨ حروف على الأقل)</label>
               <input class="input" id="password" type="password" autocomplete="new-password" placeholder="••••••••">
               <div class="stack" style="margin-top:16px">
                 <button class="btn btn-primary btn-wide" data-act="signup-start" ${state.busy ? 'disabled' : ''}>إنشاء محفظة</button>
               </div>
               <p class="muted center" style="margin-top:12px">المفاتيح بتتولد على جهازك، والسيرفر بيحفظ البريد والعنوان بس.</p>`
        }
        ${state.error ? `<p class="err">${esc(state.error)}</p>` : ''}
      </div>
      <p class="foot">مفيش فلوس حقيقية هنا. أي عملة في المحفظة دي قيمتها صفر ومفيش لها سوق.<br>بتتبني على شبكة اختبار عامة (Stellar Testnet).</p>`,
    };
  },

  unlock() {
    return {
      html: `
      <div class="topbar"><h2>أهلاً تاني${state.user ? ' يا ' + esc(state.user.displayName) : ''}</h2>
        <button class="btn btn-sm" data-act="logout">خروج</button></div>
      <div class="card">
        <p class="muted">المفاتيح محفوظة مشفّرة على الجهاز. اكتب كلمة السر لفكّها وفتح المحفظة.</p>
        <label class="label">كلمة السر</label>
        <input class="input" id="unlockPassword" type="password" autocomplete="current-password" placeholder="••••••••">
        <div class="stack" style="margin-top:16px">
          <button class="btn btn-primary btn-wide" data-act="unlock">فتح المحفظة</button>
          <button class="btn btn-ghost btn-wide" data-act="restore-any">عندي كلمات الاستعادة بدل كده</button>
        </div>
        ${state.error ? `<p class="err">${esc(state.error)}</p>` : ''}
      </div>
      <div class="card tight"><div class="addr">${esc(state.user ? state.user.publicKey : '')}</div></div>`,
    };
  },

  seed() {
    const words = (state.pending ? state.pending.mnemonic : '').split(' ');
    return {
      html: `
      <div class="topbar"><h2>كلمات الاستعادة</h2><span class="badge warn">تظهر مرة واحدة</span></div>
      <div class="notice danger">دي الطريقة الوحيدة لاسترجاع المحفظة. اكتبها/نزّلها في مكان آمن. أي حد معاه الكلمات دي يقدر يتحكم في المحفظة، وإحنا مش بنحتفظ بيها.</div>
      <div class="card">
        <div class="words">
          ${words.map((w, i) => `<div class="word"><b>${i + 1}</b>${esc(w)}</div>`).join('')}
        </div>
        <div class="row" style="gap:8px">
          <button class="btn btn-sm btn-ghost" data-act="seed-copy" style="flex:1">نسخ الكلمات</button>
          <button class="btn btn-sm btn-ghost" data-act="seed-download" style="flex:1">تنزيل ملف</button>
        </div>
      </div>
      <div class="card">
        <p class="muted">لازم تطلّع الكلمات من المتصفح مرة واحدة على الأقل — انسخها أو نزّل ملف. من غير كده مفيش طريقة ترجّع المحفظة لو بيانات المتصفح اتمسحت.</p>
        <label class="checkline" style="margin-top:12px"><input type="checkbox" id="savedCheck" ${state.savedAck ? 'checked' : ''}><span>كتبت الكلمات في مكان آمن، وفاهم إن ضياعها = ضياع المحفظة، وإن أي حد معاه الكلمات دي يملك المحفظة.</span></label>
        <p class="muted small" style="margin-top:10px">${state.seedBackedUp ? '✓ الكلمات طلعت من المتصفح' : 'لسه: انسخ أو نزّل الكلمات الأول'}</p>
        <div class="stack" style="margin-top:14px">
          <button class="btn btn-primary btn-wide" data-act="seed-confirm" id="seedConfirm" ${state.savedAck && state.seedBackedUp ? '' : 'disabled'}>تأكيد وإنشاء الحساب</button>
        </div>
        ${state.error ? `<p class="err">${esc(state.error)}</p>` : ''}
      </div>`,
      mount() {
        const chk = document.getElementById('savedCheck');
        const btn = document.getElementById('seedConfirm');
        chk.addEventListener('change', () => {
          state.savedAck = chk.checked;
          btn.disabled = !(state.savedAck && state.seedBackedUp);
        });
      },
    };
  },

  restore() {
    const reason =
      state.restoreReason === 'mismatch'
        ? 'الكلمات دي مش بتطلّع نفس عنوان المحفظة المسجل.'
        : state.restoreReason === 'badpass'
        ? 'مش عارفين نفكّ تشفير المفاتيح بكلمة السر دي.'
        : state.restoreReason === 'newdevice'
        ? 'مفيش مفاتيح محفوظة على الجهاز ده، ومش بنعمل محفظة جديدة من نفسها — اكتب كلمات الاستعادة بتاعة حسابك وهنرجّع نفس العنوان.'
        : '';
    return {
      html: `
      <div class="topbar"><h2>استعادة المحفظة</h2><button class="btn btn-sm" data-act="logout">خروج</button></div>
      <div class="card">
        <p class="muted">اكتب كلمات الاستعادة الـ١٢ (بالترتيب، بينهم مسافة).</p>
        ${reason ? `<div class="notice" style="margin-top:10px">${esc(reason)}</div>` : ''}
        <label class="label">كلمات الاستعادة</label>
        <textarea class="input" id="restoreWords" dir="ltr" placeholder="word1 word2 word3 …"></textarea>
        <label class="label">كلمة السر (لفكّ/إعادة تشفير المفاتيح على الجهاز)</label>
        <input class="input" id="restorePassword" type="password" autocomplete="current-password" placeholder="••••••••">
        <div class="stack" style="margin-top:16px">
          <button class="btn btn-primary btn-wide" data-act="restore-do">استعادة</button>
          <button class="btn btn-ghost btn-wide" data-act="restore-cancel">رجوع</button>
        </div>
        ${state.error ? `<p class="err">${esc(state.error)}</p>` : ''}
      </div>`,
    };
  },

  home() {
    const w = state.wallet;
    const txs = (w && w.history) || [];
    const unfunded = w && !w.funded;
    return {
      html: `
      <div class="topbar">
        <div>
          <div class="muted small">محفظة</div>
          <h2>${esc(state.user.displayName)}</h2>
        </div>
        <div class="row" style="gap:6px">
          <button class="btn btn-sm" data-act="refresh">تحديث</button>
          <button class="btn btn-sm" data-act="go-settings">حسابي</button>
        </div>
      </div>

      <div class="card">
        <div class="row between">
          <span class="muted">الرصيد</span>
          <span class="badge test">شبكة تجريبية</span>
        </div>
        <div class="balance" style="margin-top:6px">${w ? fmt(w.balance) : '—'}<span>XLM</span></div>
        <div class="row between" style="margin-top:10px">
          <div class="addr" style="flex:1">${esc(state.user.publicKey)}</div>
          <button class="btn btn-sm" data-act="copy-address">نسخ</button>
        </div>
        ${unfunded ? `<div class="notice" style="margin-top:12px">المحفظة لسه مش مفتوحة على الشبكة. اضغط «تمويل تجريبي» عشان تاخد رصيد اختبار مجاني.</div>
          <button class="btn btn-wide btn-ghost" style="margin-top:10px" data-act="fund">تمويل تجريبي (Faucet)</button>` : ''}
      </div>

      <div class="actions">
        <button class="btn btn-primary" data-act="go-send">↑ إرسال</button>
        <button class="btn" data-act="go-receive">↓ استقبال</button>
      </div>

      <div class="card">
        <div class="card-head"><h3>آخر العمليات</h3><span class="muted small">من الشبكة</span></div>
        ${txs.length ? txs.map((t) => txRow(t)).join('') : '<p class="muted center" style="padding:14px 0">مفيش عمليات لسه.</p>'}
        ${w && w.explorer ? `<p class="center" style="margin-top:10px"><a href="${w.explorer}" target="_blank" rel="noopener" class="small">شوف المحفظة على المستكشف ↗</a></p>` : ''}
      </div>
      <p class="center" style="margin-top:4px"><button class="link-btn" data-act="recovery-open">🔑 نسخة احتياطية للكلمات</button></p>
      <p class="foot">كل الأرصدة والعمليات مقروءة من شبكة Stellar Testnet مباشرة.<br>العملات تجريبية وقيمتها صفر.</p>`,
    };
  },

  receive() {
    return {
      html: `
      <div class="topbar"><h2>استقبال</h2><button class="btn btn-sm" data-act="back">رجوع</button></div>
      <div class="card center">
        <div class="qr-wrap"><canvas id="qr"></canvas></div>
        <div class="addr" style="margin-bottom:12px">${esc(state.user.publicKey)}</div>
        <div class="row" style="gap:8px">
          <button class="btn btn-primary" style="flex:1" data-act="copy-address">نسخ العنوان</button>
          <button class="btn btn-ghost" style="flex:1" data-act="share-address">مشاركة</button>
        </div>
      </div>
      <div class="notice info">ابعت العنوان ده لصاحبك وهو يحوّل عليه من محفظته التجريبية. التحويل بياخد ثواني ويظهر هنا وفي المستكشف.</div>`,
      mount() {
        const canvas = document.getElementById('qr');
        if (canvas) {
          QRCode.toCanvas(canvas, state.user.publicKey, {
            width: 220,
            margin: 1,
            errorCorrectionLevel: 'M',
            color: { dark: '#0b1220', light: '#ffffff' },
          }).catch(() => {});
        }
      },
    };
  },

  send() {
    return {
      html: `
      <div class="topbar"><h2>إرسال</h2><button class="btn btn-sm" data-act="back">رجوع</button></div>
      <div class="card">
        <label class="label">عنوان المستلم</label>
        <input class="input" id="to" dir="ltr" placeholder="G…" autocomplete="off" spellcheck="false">
        <div class="row" style="gap:8px;margin-top:8px">
          <button class="btn btn-sm btn-ghost" data-act="scan" style="flex:1">مسح QR</button>
          <button class="btn btn-sm btn-ghost" data-act="paste" style="flex:1">لصق</button>
        </div>

        <label class="label">أو ابحث بالإيميل</label>
        <div class="row" style="gap:8px">
          <input class="input" id="lookupEmail" dir="ltr" placeholder="friend@example.com" style="flex:1">
          <button class="btn btn-sm" data-act="lookup">بحث</button>
        </div>

        <label class="label">المبلغ (XLM تجريبي)</label>
        <div class="row" style="gap:8px">
          <input class="input" id="amount" dir="ltr" inputmode="decimal" placeholder="0.0" style="flex:1">
          <button class="btn btn-sm" data-act="max">الأقصى</button>
        </div>

        <label class="label">ملاحظة (اختياري، ٢٨ حرف)</label>
        <input class="input" id="memo" maxlength="28" placeholder="مثال: شكراً">

        <div class="stack" style="margin-top:16px">
          <button class="btn btn-primary btn-wide" data-act="review">مراجعة التحويل</button>
        </div>
        ${state.error ? `<p class="err">${esc(state.error)}</p>` : ''}
      </div>
      <p class="muted center small">الرسوم: ${FEE} XLM لكل تحويل. لازم تسيب ١ XLM على الأقل في المحفظة.</p>`,
    };
  },

  review() {
    const d = state.draft || {};
    return {
      html: `
      <div class="topbar"><h2>مراجعة</h2><button class="btn btn-sm" data-act="back">رجوع</button></div>
      <div class="card">
        <div class="kv"><span>إلى</span><span>${esc(d.to)}</span></div>
        <div class="kv"><span>المبلغ</span><span>${fmt(d.amount)} XLM</span></div>
        <div class="kv"><span>الرسوم</span><span>${FEE} XLM</span></div>
        ${d.memo ? `<div class="kv"><span>ملاحظة</span><span>${esc(d.memo)}</span></div>` : ''}
        <div class="kv"><span>الشبكة</span><span>Stellar Testnet</span></div>
        <hr class="hr">
        <div class="notice">التوقيع بيحصل على جهازك. السيرفر بيستلم المعاملة موقّعة وبس، ومش بيشوف المفتاح الخاص.</div>
        <div class="stack" style="margin-top:16px">
          <button class="btn btn-primary btn-wide" data-act="confirm-send" ${state.busy ? 'disabled' : ''}>${state.busy ? 'جاري الإرسال…' : 'توقيع وإرسال'}</button>
        </div>
        ${state.error ? `<p class="err">${esc(state.error)}</p>` : ''}
      </div>`,
    };
  },

  sent() {
    const r = state.result || {};
    return {
      html: `
      <div class="topbar"><h2>تم الإرسال ✓</h2></div>
      <div class="card">
        <div class="kv"><span>المبلغ</span><span>${fmt(r.amount)} XLM</span></div>
        <div class="kv"><span>إلى</span><span>${esc(r.to)}</span></div>
        <div class="kv"><span>رقم العملية</span><span>${esc(r.hash)}</span></div>
        <div class="stack" style="margin-top:16px">
          <a class="btn btn-ghost btn-wide" href="${esc(r.explorer)}" target="_blank" rel="noopener">افتحها على المستكشف ↗</a>
          <button class="btn btn-primary btn-wide" data-act="back-home">رجوع للرئيسية</button>
        </div>
      </div>
      <p class="muted center small">التحويل اتحفظ على الشبكة، ورقم العملية ده دليل دائم عليه.</p>`,
    };
  },

  recovery() {
    const words = state.recoveryWords;
    return {
      html: `
      <div class="topbar"><h2>نسخة احتياطية للكلمات</h2><button class="btn btn-sm" data-act="back">رجوع</button></div>
      ${
        words
          ? `<div class="notice danger">أي حد معاه الكلمات دي يملك المحفظة بالكامل. متبعتهاش لحد، ومتحفظهاش في مكان مش أمين.</div>
             <div class="card">
               <div class="words">${words
                 .split(' ')
                 .map((w, i) => `<div class="word"><b>${i + 1}</b>${esc(w)}</div>`)
                 .join('')}</div>
               <div class="row" style="gap:8px">
                 <button class="btn btn-sm btn-ghost" data-act="recovery-copy" style="flex:1">نسخ الكلمات</button>
                 <button class="btn btn-sm btn-ghost" data-act="recovery-download" style="flex:1">تنزيل ملف</button>
               </div>
             </div>
             <p class="muted center small">دي نفس الكلمات اللي ظهرت وقت إنشاء المحفظة. العنوان: <span dir="ltr">${esc(shortAddr(state.user.publicKey))}</span></p>`
          : `<div class="card">
               <p class="muted">هنسألك كلمة السر الأول، وبعدها هتظهر كلمات الاستعادة الـ١٢ بتاعة المحفظة دي. الكلمات بتتفك من النسخة المشفّرة على الجهاز — السيرفر معاه العنوان بس.</p>
               <label class="label">كلمة السر</label>
               <input class="input" id="recoveryPassword" type="password" autocomplete="current-password" placeholder="••••••••">
               <div class="stack" style="margin-top:16px">
                 <button class="btn btn-primary btn-wide" data-act="recovery-unlock">عرض الكلمات</button>
               </div>
               ${state.recoveryError ? `<p class="err">${esc(state.recoveryError)}</p>` : ''}
               <p class="muted small" style="margin-top:12px">لو الكلمات مش موجودة على الجهاز (مسحت بيانات المتصفح مثلًا)، استخدم «عندي كلمات الاستعادة» من شاشة الدخول.</p>
             </div>`
      }`,
    };
  },

  settings() {
    return {
      html: `
      <div class="topbar"><h2>حسابي</h2><button class="btn btn-sm" data-act="back">رجوع</button></div>
      <div class="card">
        <div class="kv"><span>الاسم</span><span>${esc(state.user.displayName)}</span></div>
        <div class="kv"><span>البريد</span><span>${esc(state.user.email)}</span></div>
        <div class="kv"><span>العنوان</span><span>${esc(state.user.publicKey)}</span></div>
        <div class="kv"><span>الشبكة</span><span>Stellar Testnet</span></div>
      </div>
      <div class="card">
        <h3>المفاتيح</h3>
        <p class="muted" style="margin-top:6px">مفتاحك الخاص متولّد على جهازك ومحفوظ مشفّر بكلمة السر. السيرفر معاه العنوان العام بس.</p>
        <div class="stack" style="margin-top:12px">
          <button class="btn btn-ghost btn-wide" data-act="recovery-open">عرض كلمات الاستعادة</button>
          <button class="btn btn-ghost btn-wide" data-act="recovery-open">تنزيل نسخة من الكلمات</button>
        </div>
      </div>
      <div class="card">
        <h3>خطر</h3>
        <p class="muted" style="margin-top:6px">لو نسيت كلمة السر، المفاتيح على الجهاز مش هتفتح — بس تقدر تسترجعها بكلمات الاستعادة. لو ضيّعت الاتنين، المحفظة بتروح.</p>
        <div class="stack" style="margin-top:12px">
          <button class="btn btn-danger btn-wide" data-act="logout">تسجيل خروج</button>
        </div>
      </div>
      <p class="foot">نَقلة — محفظة تجريبية. مفيش فلوس حقيقية، ومفيش بيع/شراء عملات.</p>`,
    };
  },
};

function txRow(t) {
  const inbound = t.direction === 'in';
  const title = inbound ? 'استلمت' : 'بعتت';
  const who = t.kind === 'create' ? 'فتح المحفظة' : shortAddr(t.counterparty);
  return `<a class="tx" href="${esc(t.explorer)}" target="_blank" rel="noopener" style="text-decoration:none;color:inherit">
    <div class="tx-icon ${inbound ? 'in' : 'out'}">${inbound ? '↓' : '↑'}</div>
    <div class="tx-main">
      <div class="tx-title">${title} <span class="muted small">· ${esc(who)}</span></div>
      <div class="tx-sub">${esc(timeAgo(t.createdAt))} · ${esc(t.hash.slice(0, 12))}…</div>
    </div>
    <div class="tx-amt ${inbound ? 'in' : ''}">${inbound ? '+' : '−'}${fmt(t.amount)} ${esc(t.asset)}</div>
  </a>`;
}

function render() {
  const view = views[state.view] || views.loading;
  const out = view();
  app.innerHTML = out.html;
  if (out.mount) out.mount();
  window.scrollTo({ top: 0, behavior: 'instant' in window ? 'instant' : 'auto' });
}

function setView(view, patch = {}) {
  state.view = view;
  state.error = '';
  Object.assign(state, patch);
  render();
}

// ---------- flows ----------

async function doLogin() {
  const email = document.getElementById('email').value.trim();
  const password = document.getElementById('password').value;
  state.error = '';
  if (!email || !password) {
    state.error = 'اكتب البريد وكلمة السر.';
    return render();
  }
  state.busy = true;
  render();
  try {
    const { user } = await api('/login', { method: 'POST', body: JSON.stringify({ email, password }) });
    state.user = user;
    state.unlockPassword = password;
    const vault = loadVault(user.email);
    if (!vault) {
      setView('restore', { busy: false, restoreReason: 'newdevice' });
      return;
    }
    let mnemonic = null;
    try {
      mnemonic = await decryptMnemonic(vault, password);
    } catch (_) {
      setView('restore', { busy: false, restoreReason: 'badpass' });
      return;
    }
    const kp = await keypairFromMnemonic(mnemonic);
    if (kp.publicKey() !== user.publicKey) {
      setView('restore', { busy: false, restoreReason: 'mismatch' });
      return;
    }
    state.keypair = kp;
    await refreshWallet();
    setView('home', { busy: false });
  } catch (err) {
    setView('auth', { busy: false, error: err.message });
  }
}

async function startSignup() {
  const displayName = document.getElementById('displayName').value.trim();
  const email = document.getElementById('email').value.trim();
  const password = document.getElementById('password').value;
  state.error = '';
  if (!displayName) return setView('auth', { tab: 'signup', error: 'اكتب اسمك.' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) return setView('auth', { tab: 'signup', error: 'البريد مش صح.' });
  if (password.length < 8) return setView('auth', { tab: 'signup', error: 'كلمة السر لازم ٨ حروف على الأقل.' });
  state.busy = true;
  render();
  try {
    const mnemonic = await generateMnemonic(128);
    state.seedBackedUp = false;
    state.savedAck = false;
    setView('seed', { busy: false, pending: { mnemonic, email, password, displayName } });
  } catch (err) {
    setView('auth', { tab: 'signup', busy: false, error: 'مش قادر أولّد المفاتيح على المتصفح ده.' });
  }
}

async function confirmSignup() {
  const p = state.pending;
  if (!p) return setView('auth');
  state.busy = true;
  state.error = '';
  render();
  try {
    const kp = await keypairFromMnemonic(p.mnemonic);
    const { user, funded } = await api('/signup', {
      method: 'POST',
      body: JSON.stringify({
        email: p.email,
        password: p.password,
        displayName: p.displayName,
        publicKey: kp.publicKey(),
      }),
    });
    const vault = await encryptMnemonic(p.mnemonic, p.password);
    saveVault(user.email, vault);
    state.user = user;
    state.keypair = kp;
    state.pending = null;
    state.unlockPassword = p.password;
    await refreshWallet().catch(() => {});
    setView('home', { busy: false });
    toast(funded ? 'المحفظة جاهزة وفيها رصيد تجريبي ✓' : 'المحفظة جاهزة — استخدم «تمويل تجريبي»', funded ? 'ok' : 'info');
  } catch (err) {
    state.busy = false;
    state.error = err.message;
    render();
  }
}

async function unlockWithPassword() {
  const password = document.getElementById('unlockPassword').value;
  state.error = '';
  const vault = loadVault(state.user.email);
  if (!vault) return setView('restore', { restoreReason: 'newdevice' });
  state.busy = true;
  render();
  try {
    const mnemonic = await decryptMnemonic(vault, password);
    const kp = await keypairFromMnemonic(mnemonic);
    if (kp.publicKey() !== state.user.publicKey) {
      return setView('restore', { busy: false, restoreReason: 'mismatch' });
    }
    state.keypair = kp;
    state.unlockPassword = password;
    await refreshWallet();
    setView('home', { busy: false });
  } catch (_) {
    setView('unlock', { busy: false, error: 'كلمة السر مش صح (أو المفاتيح مش على الجهاز).' });
  }
}

async function doRestore() {
  const words = normalizeMnemonic(document.getElementById('restoreWords').value);
  const password = document.getElementById('restorePassword').value;
  state.error = '';
  if (!(await validateMnemonic(words))) {
    state.error = 'الكلمات مش صحيحة. اتأكد إنها ١٢ كلمة من قائمة BIP-39.';
    return render();
  }
  if (password.length < 8) {
    state.error = 'اكتب كلمة السر (٨ حروف على الأقل).';
    return render();
  }
  state.busy = true;
  render();
  try {
    const kp = await keypairFromMnemonic(words);
    if (state.user && kp.publicKey() !== state.user.publicKey) {
      return setView('restore', { busy: false, error: 'الكلمات دي بتطلّع عنوان تاني غير عنوان الحساب ده.', restoreReason: 'mismatch' });
    }
    // Verify the password really belongs to this account before storing an encrypted copy.
    const { user } = await api('/login', { method: 'POST', body: JSON.stringify({ email: state.user.email, password }) });
    state.user = user;
    const vault = await encryptMnemonic(words, password);
    saveVault(user.email, vault);
    state.keypair = kp;
    state.unlockPassword = password;
    await refreshWallet();
    setView('home', { busy: false });
    toast('المحفظة اترجعت ✓', 'ok');
  } catch (err) {
    setView('restore', { busy: false, error: err.message });
  }
}

async function sendPayment() {
  const d = state.draft;
  if (!d || !state.keypair) return;
  state.busy = true;
  state.error = '';
  render();
  try {
    const prepared = await api('/tx/prepare', {
      method: 'POST',
      body: JSON.stringify({ to: d.to, amount: d.amount, memo: d.memo }),
    });
    const tx = Stellar.TransactionBuilder.fromXDR(prepared.xdr, prepared.networkPassphrase);
    tx.sign(state.keypair);
    const signed = tx.toXDR();
    const res = await api('/tx/submit', { method: 'POST', body: JSON.stringify({ xdr: signed }) });
    state.result = { ...res, amount: d.amount, to: d.to };
    state.draft = null;
    await refreshWallet().catch(() => {});
    setView('sent', { busy: false });
  } catch (err) {
    setView('review', { busy: false, error: err.message });
  }
}

async function openScanner() {
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    return toast('الكاميرا مش متاحة على الجهاز ده — الصق العنوان بدل كده.', 'error');
  }
  const sheet = document.createElement('div');
  sheet.className = 'sheet';
  sheet.innerHTML = `<div class="sheet-card">
      <h3 style="margin-bottom:10px">امسح كود QR</h3>
      <video id="scanner" playsinline muted></video>
      <div class="stack" style="margin-top:12px"><button class="btn btn-ghost btn-wide" data-cancel>إلغاء</button></div>
    </div>`;
  document.body.appendChild(sheet);
  const video = sheet.querySelector('#scanner');
  const canvas = document.createElement('canvas');
  const ctx = canvas.getContext('2d');
  let stream = null;
  let raf = 0;
  const stop = () => {
    cancelAnimationFrame(raf);
    if (stream) stream.getTracks().forEach((t) => t.stop());
    sheet.remove();
    state.scanner = null;
  };
  sheet.querySelector('[data-cancel]').addEventListener('click', stop);
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
    state.scanner = { stop };
    video.srcObject = stream;
    await video.play();
    const tick = () => {
      if (video.readyState === video.HAVE_ENOUGH_DATA) {
        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
        const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = jsQR(img.data, img.width, img.height);
        if (code && code.data) {
          const value = String(code.data).trim();
          const field = document.getElementById('to');
          if (field && /^G[A-Z2-7]{55}$/.test(value)) {
            field.value = value;
            stop();
            toast('العنوان اتقرأ ✓', 'ok');
            return;
          }
        }
      }
      raf = requestAnimationFrame(tick);
    };
    tick();
  } catch (err) {
    stop();
    toast('مش قادر أفتح الكاميرا. الصق العنوان يدوي.', 'error');
  }
}

function downloadText(filename, text) {
  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 4000);
}

function seedFile() {
  const p = state.pending;
  return `محفظة نَقلة — شبكة تجريبية (Stellar Testnet)
الحساب: ${p ? p.email : state.user ? state.user.email : ''}
العنوان العام: ${state.user ? state.user.publicKey : ''}

كلمات الاستعادة (١٢ كلمة، بالترتيب):
${(p ? p.mnemonic : state.recoveryWords || state._mnemonic || '').split(' ').join(' ')}

احتفظ بالورقة دي في مكان آمن. أي حد معاه الكلمات دي يقدر يتحكم في المحفظة.
العملات على الشبكة دي تجريبية وقيمتها صفر.
`;
}

// ---------- events ----------

document.addEventListener('click', async (ev) => {
  const el = ev.target.closest('[data-act]');
  if (!el) return;
  const act = el.dataset.act;

  try {
    switch (act) {
      case 'tab':
        setView('auth', { tab: el.dataset.tab, error: '' });
        break;
      case 'login':
        await doLogin();
        break;
      case 'signup-start':
        await startSignup();
        break;
      case 'seed-copy': {
        await copyText(state.pending.mnemonic, 'الكلمات اتنسخت ✓');
        state.seedBackedUp = true;
        render();
        break;
      }
      case 'seed-download': {
        downloadText('naqla-recovery.txt', seedFile());
        state.seedBackedUp = true;
        render();
        toast('الملف اتنزّل — احفظه في مكان آمن', 'ok');
        break;
      }
      case 'recovery-open':
        setView('recovery', { recoveryWords: null, recoveryError: '' });
        break;
      case 'recovery-unlock': {
        const password = document.getElementById('recoveryPassword').value;
        const vault = loadVault(state.user.email);
        if (!vault) {
          return setView('recovery', { recoveryError: 'مفيش نسخة محفوظة على الجهاز ده — استخدم «عندي كلمات الاستعادة».' });
        }
        try {
          const mnemonic = await decryptMnemonic(vault, password);
          const kp = await keypairFromMnemonic(mnemonic);
          if (kp.publicKey() !== state.user.publicKey) {
            return setView('recovery', { recoveryError: 'الكلمات دي مش بتطلّع عنوان المحفظة ده.' });
          }
          setView('recovery', { recoveryWords: mnemonic, recoveryError: '' });
        } catch (_) {
          setView('recovery', { recoveryError: 'كلمة السر مش صح.' });
        }
        break;
      }
      case 'recovery-copy':
        await copyText(state.recoveryWords, 'الكلمات اتنسخت ✓');
        break;
      case 'recovery-download':
        downloadText('naqla-recovery.txt', seedFile());
        toast('الملف اتنزّل', 'ok');
        break;
      case 'seed-confirm':
        await confirmSignup();
        break;
      case 'unlock':
        await unlockWithPassword();
        break;
      case 'restore-any':
        setView('restore', { restoreReason: 'newdevice' });
        break;
      case 'restore-do':
        await doRestore();
        break;
      case 'restore-cancel':
        setView(state.user ? 'unlock' : 'auth', { error: '' });
        break;
      case 'refresh': {
        el.disabled = true;
        try {
          await refreshWallet();
          render();
          toast('اتحدّث ✓', 'ok');
        } catch (err) {
          toast(err.message, 'error');
        }
        break;
      }
      case 'fund': {
        el.disabled = true;
        try {
          await api('/wallet/fund', { method: 'POST', body: JSON.stringify({ address: state.user.publicKey }) });
          await new Promise((r) => setTimeout(r, 1500));
          await refreshWallet();
          render();
          toast('التمويل التجريبي وصل ✓', 'ok');
        } catch (err) {
          toast(err.message, 'error');
          render();
        }
        break;
      }
      case 'copy-address':
        await copyText(state.user.publicKey, 'العنوان اتنسخ ✓');
        break;
      case 'share-address':
        if (navigator.share) {
          navigator.share({ title: 'محفظة نَقلة (تجريبية)', text: state.user.publicKey }).catch(() => {});
        } else {
          await copyText(state.user.publicKey, 'العنوان اتنسخ ✓');
        }
        break;
      case 'go-send':
        setView('send');
        break;
      case 'go-receive':
        setView('receive');
        break;
      case 'go-settings':
        setView('settings');
        break;
      case 'back':
        setView('home');
        break;
      case 'back-home':
        setView('home');
        break;
      case 'paste': {
        try {
          const text = await navigator.clipboard.readText();
          document.getElementById('to').value = text.trim();
        } catch (_) {
          toast('الصق يدوي (المتصفح مش سامح بالقراءة).', 'error');
        }
        break;
      }
      case 'scan':
        await openScanner();
        break;
      case 'lookup': {
        const email = document.getElementById('lookupEmail').value.trim();
        try {
          const found = await api(`/lookup?email=${encodeURIComponent(email)}`);
          document.getElementById('to').value = found.publicKey;
          toast(`لقيت ${found.displayName} ✓`, 'ok');
        } catch (err) {
          toast(err.message, 'error');
        }
        break;
      }
      case 'max': {
        const w = state.wallet;
        if (!w) break;
        const max = Math.max(0, Number(w.balance) - (w.minReserve || 1) - FEE);
        document.getElementById('amount').value = String(Math.floor(max * 1e7) / 1e7);
        break;
      }
      case 'review': {
        const to = document.getElementById('to').value.trim();
        const amount = document.getElementById('amount').value.trim();
        const memo = document.getElementById('memo').value.trim();
        if (!/^G[A-Z2-7]{55}$/.test(to)) return toast('العنوان مش صح — لازم يبدأ بـ G وطوله ٥٦ حرف.', 'error');
        const value = Number(amount);
        if (!Number.isFinite(value) || value <= 0) return toast('اكتب مبلغ صح.', 'error');
        if (state.wallet && state.wallet.funded) {
          const max = Number(state.wallet.balance) - (state.wallet.minReserve || 1) - FEE;
          if (value > max) return toast(`المبلغ أكبر من المتاح. أقصى مبلغ ${fmt(Math.max(0, max))} XLM.`, 'error');
        }
        state.draft = { to, amount: value, memo };
        setView('review');
        break;
      }
      case 'confirm-send':
        await sendPayment();
        break;
      case 'reveal-seed': {
        const vault = loadVault(state.user.email);
        if (!vault) return toast('مفيش نسخة محلية من المفاتيح على الجهاز ده.', 'error');
        const password = window.prompt('اكتب كلمة السر لعرض كلمات الاستعادة:');
        if (!password) return;
        try {
          const mnemonic = await decryptMnemonic(vault, password);
          state._mnemonic = mnemonic;
          const sheet = document.createElement('div');
          sheet.className = 'sheet';
          sheet.innerHTML = `<div class="sheet-card">
              <h3>كلمات الاستعادة</h3>
              <div class="words">${mnemonic
                .split(' ')
                .map((w, i) => `<div class="word"><b>${i + 1}</b>${esc(w)}</div>`)
                .join('')}</div>
              <div class="stack">
                <button class="btn btn-ghost btn-wide" data-close>تم</button>
              </div>
            </div>`;
          document.body.appendChild(sheet);
          sheet.querySelector('[data-close]').addEventListener('click', () => sheet.remove());
        } catch (_) {
          toast('كلمة السر مش صح.', 'error');
        }
        break;
      }
      case 'download-seed': {
        if (!state._mnemonic) return toast('اعرض الكلمات الأول.', 'error');
        downloadText('naqla-recovery.txt', seedFile());
        break;
      }
      case 'logout': {
        try {
          await api('/logout', { method: 'POST' });
        } catch (_) {
          /* ignore */
        }
        state.user = null;
        state.keypair = null;
        state.wallet = null;
        state._mnemonic = '';
        state.recoveryWords = null;
        state.seedBackedUp = false;
        state.savedAck = false;
        setView('auth', { tab: 'login' });
        break;
      }
      default:
        break;
    }
  } catch (err) {
    toast(err.message || 'حصل خطأ', 'error');
  }
});

// ---------- boot ----------

(async function boot() {
  try {
    const { user } = await api('/me');
    state.user = user;
    if (loadVault(user.email)) {
      setView('unlock');
    } else {
      setView('restore', { restoreReason: 'newdevice' });
    }
  } catch (_) {
    setView('auth');
  }
})();
