'use strict';
// ABLE Heat Engineering – Accounts and Bookkeeping backend. No npm dependencies (Node 22.13+).
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const { q, one, run, tx, now, today, audit, seedTenantDefaults } = require('./lib/db');
const {
  GST_STATES, BASE_ACCOUNTS, validateGSTIN, validatePAN, validateTAN, validatePIN, stateFromGSTIN,
  inr, dmy, fyRange
} = require('./lib/india');
const { E, bad, R, TITLE, ROLE_DESCRIPTIONS, NAV, can, need } = require('./lib/roles');
const { VT, dOk, toMinor, lockedReason, mkVoucher, myVoucher, balances, report, dashboard } = require('./lib/ledger');
const {
  parseOFX, validateImport, commitImport, undoImport,
  tableToCSV, toExcelWorkbook, tableToPDF, fullBooksWorkbook, createExportJob
} = require('./lib/import_export');

const PORT = (process.env.PORT && process.env.PORT !== '8080') ? process.env.PORT : 3000;

/* ---------- auth & crypto helpers ---------- */
const MAX_PW_LEN = 128;
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const hash = pw => {
  const s = crypto.randomBytes(16);
  return s.toString('hex') + ':' + crypto.scryptSync(String(pw).slice(0, MAX_PW_LEN), s, 32).toString('hex');
};
const verify = (pw, st) => {
  const p = String(pw || '');
  if (!p || p.length > MAX_PW_LEN) return false;
  const [s, h] = String(st || '').split(':');
  if (!s || !h) return false;
  return crypto.timingSafeEqual(crypto.scryptSync(p, Buffer.from(s, 'hex'), 32), Buffer.from(h, 'hex'));
};

const mfaKey = () => process.env.MFA_ENCRYPTION_KEY
  ? crypto.createHash('sha256').update(process.env.MFA_ENCRYPTION_KEY).digest()
  : null;
function encryptMfaSecret(secret) {
  const key = mfaKey();
  if (!key) return secret;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `enc:v1:${iv.toString('hex')}:${tag.toString('hex')}:${ct.toString('hex')}`;
}
function decryptMfaSecret(stored) {
  const s = String(stored || '');
  if (!s.startsWith('enc:v1:')) return s;
  const key = mfaKey();
  if (!key) throw new E(500, 'MFA encryption key is not configured.');
  const parts = s.split(':');
  if (parts.length !== 5) throw new E(500, 'Invalid stored MFA secret.');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(parts[2], 'hex'));
  decipher.setAuthTag(Buffer.from(parts[3], 'hex'));
  return Buffer.concat([decipher.update(Buffer.from(parts[4], 'hex')), decipher.final()]).toString('utf8');
}

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function toBase32(buf) {
  let bits = 0, val = 0, out = '';
  for (const byte of buf) {
    val = (val << 8) | byte;
    bits += 8;
    while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}
function fromBase32(str) {
  let bits = 0, val = 0;
  const bytes = [];
  for (const ch of String(str || '').toUpperCase().replace(/[^A-Z2-7]/g, '')) {
    const idx = B32.indexOf(ch);
    if (idx < 0) continue;
    val = (val << 5) | idx;
    bits += 5;
    if (bits >= 8) { bytes.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(bytes);
}
function verifyTOTPStep(storedSecret, code, lastStep = null) {
  const clean = String(code || '').trim();
  if (!/^\d{6}$/.test(clean)) return null;
  const secret = decryptMfaSecret(storedSecret);
  const key = fromBase32(secret);
  const step = Math.floor(Date.now() / 30000);
  for (const offset of [-1, 0, 1]) {
    const candidateStep = step + offset;
    if (lastStep !== null && candidateStep <= Number(lastStep)) continue;
    const buf = Buffer.alloc(8);
    buf.writeBigUInt64BE(BigInt(candidateStep));
    const hmac = crypto.createHmac('sha1', key).update(buf).digest();
    const pos = hmac[hmac.length - 1] & 0x0f;
    const num = ((hmac[pos] & 0x7f) << 24) | ((hmac[pos + 1] & 0xff) << 16) | ((hmac[pos + 2] & 0xff) << 8) | (hmac[pos + 3] & 0xff);
    if (String(num % 1000000).padStart(6, '0') === clean) return candidateStep;
  }
  return null;
}

const isHttps = req => Boolean(req && (req.headers['x-forwarded-proto'] === 'https' || /^https:/i.test(req.headers.origin || '') || /^https:/i.test(req.headers.referer || '')));
const cookieAttrs = (req, maxAge) => isHttps(req)
  ? `HttpOnly; SameSite=None; Secure; Partitioned; Path=/; Max-Age=${maxAge}`
  : `HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
const sessionToken = uid => {
  const t = crypto.randomBytes(32).toString('hex');
  run('INSERT INTO sessions VALUES(?,?,?)', sha(t), uid, Date.now() + 6048e5);
  return t;
};
const session = (uid, req, t = sessionToken(uid)) => ({ 'Set-Cookie': `sid=${t}; ${cookieAttrs(req, 604800)}` });
const bearerToken = req => {
  const bm = /^Bearer\s+([a-f0-9]+)$/i.exec(req.headers.authorization || '');
  return bm ? bm[1] : null;
};
const cookieToken = req => {
  const cm = /(?:^|; )sid=([a-f0-9]+)/.exec(req.headers.cookie || '');
  return cm ? cm[1] : null;
};
const extractToken = req => bearerToken(req) || cookieToken(req);
const sameHostOrigin = req => {
  const origin = req.headers.origin;
  if (!origin) return false;
  try {
    const oHost = new URL(origin).host.toLowerCase();
    const rawHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim().toLowerCase();
    return Boolean(rawHost && oHost === rawHost);
  } catch {
    return false;
  }
};
const verifyCsrf = req => {
  if (bearerToken(req) || !cookieToken(req)) return;
  if (req.headers.origin) {
    if (!sameHostOrigin(req)) throw new E(403, 'Cross-origin request blocked.');
    return;
  }
  if (req.headers['x-requested-with']) return;
  throw new E(403, 'Missing request verification header.');
};
const UNVERIFIED_EMAIL_MSG = 'Your email address is not verified. Please verify your email before continuing.';
const authUser = req => {
  const t = extractToken(req);
  if (!t) return null;
  const s = one('SELECT * FROM sessions WHERE token=?', sha(t));
  if (!s || s.expires < Date.now()) return null;
  const u = one('SELECT * FROM users WHERE id=? AND active=1', s.user_id) || null;
  if (u && u.firebase_uid && !u.email_verified) throw new E(403, UNVERIFIED_EMAIL_MSG);
  return u;
};

if (process.env.PLATFORM_ADMIN_EMAIL && process.env.PLATFORM_ADMIN_PASSWORD && !one('SELECT 1 x FROM users WHERE role=?', 'platform')) {
  run('INSERT INTO users(tenant_id,email,name,role,pw) VALUES(NULL,?,?,?,?)',
    process.env.PLATFORM_ADMIN_EMAIL.toLowerCase(), 'Platform Admin', 'platform', hash(process.env.PLATFORM_ADMIN_PASSWORD));
}

function nextMonthIso(iso) {
  const d = new Date(iso + 'T00:00:00Z');
  d.setUTCMonth(d.getUTCMonth() + 1);
  return d.toISOString().slice(0, 10);
}

/* ---------- OTP security & email delivery helpers ---------- */
const DUPLICATE_EMAIL_MSG = 'This email address is already registered. Please log in or use another email address.';
const OTP_TTL_MS = 5 * 60 * 1000;
const OTP_RESEND_COOLDOWN_MS = 60 * 1000;
const OTP_MAX_ATTEMPTS = 5;
const VERIFIED_TOKEN_TTL_MS = 15 * 60 * 1000;

const hashOtp = (otp, salt) => crypto.createHmac('sha256', salt).update(String(otp)).digest('hex');
function verifyOtpHash(otp, salt, expectedHex) {
  if (!expectedHex || !/^[a-f0-9]{64}$/i.test(expectedHex)) return false;
  const actual = Buffer.from(hashOtp(otp, salt), 'hex');
  const expected = Buffer.from(expectedHex, 'hex');
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}
const getClientIp = req => {
  const fwd = String(req?.headers?.['x-forwarded-for'] || '').split(',').map(s => s.trim()).filter(Boolean);
  return (fwd.length ? fwd[fwd.length - 1] : null) || req?.socket?.remoteAddress || 'unknown';
};
function enforceRateLimit(key, maxCount, windowMs, msg) {
  const nowMs = Date.now();
  tx(() => {
    const row = one('SELECT count,window_start FROM otp_rate_limits WHERE key=?', key);
    if (!row || nowMs - row.window_start >= windowMs) {
      run(
        'INSERT INTO otp_rate_limits(key,count,window_start) VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET count=1, window_start=excluded.window_start',
        key, nowMs
      );
      return;
    }
    if (row.count >= maxCount) {
      const retryAfter = Math.max(1, Math.ceil((row.window_start + windowMs - nowMs) / 1000));
      const err = new E(429, msg || 'Too many verification requests. Please try again later.');
      err.retryAfter = retryAfter;
      throw err;
    }
    run('UPDATE otp_rate_limits SET count=count+1 WHERE key=?', key);
  });
}
function parseSender(raw, fallback) {
  const src = String(raw || fallback || '').trim();
  const m = /^(.*?)\s*<([^<>]+)>$/.exec(src);
  if (m) return { name: m[1].trim().replace(/^"|"$/g, '') || 'ABLE Heat Engineering', email: m[2].trim(), full: src };
  return { name: 'ABLE Heat Engineering', email: src, full: src };
}
const cleanEnv = v => String(v || '').replace(/[\u200B-\u200D\uFEFF]/g, '').trim().replace(/^["']|["']$/g, '').trim();
function cleanApiKey(v, envName) {
  let s = cleanEnv(v);
  if (envName && s.toUpperCase().startsWith(envName + '=')) {
    s = cleanEnv(s.slice(envName.length + 1));
  }
  if (/^bearer\s+/i.test(s)) s = s.replace(/^bearer\s+/i, '').trim();
  return s;
}
function isInvalidKeyError(status, rawDetail) {
  return status === 401 || /invalid.*api.?key|api.?key.*invalid|key not found|authorization grant.*invalid|unauthorized/i.test(String(rawDetail || ''));
}
function explainEmailError(provider, status, rawDetail) {
  const detail = String(rawDetail || '');
  if (/only send testing emails|verify a domain/i.test(detail)) {
    return `${provider} is in testing mode and can only send to your verified account email. Verify a domain in ${provider} and set EMAIL_FROM to an address on that domain.`;
  }
  if (isInvalidKeyError(status, detail)) {
    const hints = { Resend: ' (starts with "re_")', Brevo: ' (starts with "xkeysib-")', SendGrid: ' (starts with "SG.")' };
    return `${provider} rejected the API key. Update the API key in your app Secrets with an active key${hints[provider] || ''}.`;
  }
  if (/from.*field|invalid.*from|sender.*not.*verified|verified.*sender|domain.*not.*verified/i.test(detail)) {
    return `EMAIL_FROM is invalid or not verified with ${provider}. Use a verified sender address like "ABLE Heat Engineering <noreply@yourdomain.com>".`;
  }
  return `Unable to send email right now (${provider} HTTP ${status}). Please verify your email settings and try again.`;
}
async function sendEmail(email, subject, text, html) {
  const resendKey = cleanApiKey(process.env.RESEND_API_KEY, 'RESEND_API_KEY');
  const brevoKey = cleanApiKey(process.env.BREVO_API_KEY, 'BREVO_API_KEY');
  const sendgridKey = cleanApiKey(process.env.SENDGRID_API_KEY, 'SENDGRID_API_KEY');
  const rawFrom = cleanEnv(process.env.EMAIL_FROM);
  const failures = [];
  const formatFailures = () => {
    if (failures.length === 1) return failures[0].err;
    const allInvalid = failures.every(f => f.invalidKey);
    if (allInvalid) {
      const names = failures.map(f => f.provider);
      const list = names.length === 2 ? `${names[0]} and ${names[1]}` : `${names.slice(0, -1).join(', ')}, and ${names[names.length - 1]}`;
      return new E(502, `${list} rejected their configured API keys. Update at least one active key in your app Secrets (Resend: "re_...", Brevo: "xkeysib-...", SendGrid: "SG....") and remove any unused or placeholder keys.`);
    }
    return failures[failures.length - 1].err;
  };

  if (resendKey) {
    const sender = parseSender(rawFrom, 'ABLE Heat Engineering <onboarding@resend.dev>');
    const defaultEndpoint = 'https://api.resend.com/emails';
    const endpoint = (process.env.NODE_ENV === 'test' && process.env.RESEND_API_URL)
      ? process.env.RESEND_API_URL
      : defaultEndpoint;
    let resp;
    try {
      resp = await fetch(endpoint, {
        method: 'POST',
        headers: { Authorization: `Bearer ${resendKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ from: sender.full, to: [email], subject, html, text }),
        signal: AbortSignal.timeout(10000)
      });
    } catch (e) {
      console.error('Email delivery error (Resend):', e.message);
      failures.push({ provider: 'Resend', invalidKey: false, err: new E(502, 'Could not connect to Resend email service. Please try again.') });
    }
    if (resp) {
      if (resp.ok) return;
      const detail = await resp.text().catch(() => '');
      console.error('Email delivery failed (Resend):', resp.status, detail.slice(0, 200));
      const invalidKey = isInvalidKeyError(resp.status, detail);
      const err = new E(502, explainEmailError('Resend', resp.status, detail));
      failures.push({ provider: 'Resend', invalidKey, err });
      if (!invalidKey) throw err;
    }
  }

  if (brevoKey) {
    if (!rawFrom || !rawFrom.includes('@')) {
      if (!failures.length) failures.push({ provider: 'Brevo', invalidKey: false, err: new E(503, 'Email sender address (EMAIL_FROM) is not configured.') });
    } else {
      const sender = parseSender(rawFrom);
      let resp;
      try {
        resp = await fetch('https://api.brevo.com/v3/smtp/email', {
          method: 'POST',
          headers: { 'api-key': brevoKey, 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({
            sender: { name: sender.name, email: sender.email },
            to: [{ email }],
            subject,
            htmlContent: html,
            textContent: text
          }),
          signal: AbortSignal.timeout(10000)
        });
      } catch (e) {
        console.error('Email delivery error (Brevo):', e.message);
        failures.push({ provider: 'Brevo', invalidKey: false, err: new E(502, 'Could not connect to Brevo email service. Please try again.') });
      }
      if (resp) {
        if (resp.ok) return;
        const detail = await resp.text().catch(() => '');
        console.error('Email delivery failed (Brevo):', resp.status, detail.slice(0, 200));
        const invalidKey = isInvalidKeyError(resp.status, detail);
        const err = new E(502, explainEmailError('Brevo', resp.status, detail));
        failures.push({ provider: 'Brevo', invalidKey, err });
        if (!invalidKey) throw err;
      }
    }
  }

  if (sendgridKey) {
    if (!rawFrom || !rawFrom.includes('@')) {
      if (!failures.length) failures.push({ provider: 'SendGrid', invalidKey: false, err: new E(503, 'Email sender address (EMAIL_FROM) is not configured.') });
    } else {
      const sender = parseSender(rawFrom);
      let resp;
      try {
        resp = await fetch('https://api.sendgrid.com/v3/mail/send', {
          method: 'POST',
          headers: { Authorization: `Bearer ${sendgridKey}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            personalizations: [{ to: [{ email }] }],
            from: { email: sender.email, name: sender.name },
            subject,
            content: [{ type: 'text/plain', value: text }, { type: 'text/html', value: html }]
          }),
          signal: AbortSignal.timeout(10000)
        });
      } catch (e) {
        console.error('Email delivery error (SendGrid):', e.message);
        failures.push({ provider: 'SendGrid', invalidKey: false, err: new E(502, 'Could not connect to SendGrid email service. Please try again.') });
      }
      if (resp) {
        if (resp.ok) return;
        const detail = await resp.text().catch(() => '');
        console.error('Email delivery failed (SendGrid):', resp.status, detail.slice(0, 200));
        const invalidKey = isInvalidKeyError(resp.status, detail);
        failures.push({ provider: 'SendGrid', invalidKey, err: new E(502, explainEmailError('SendGrid', resp.status, detail)) });
      }
    }
  }

  if (failures.length) throw formatFailures();
  throw new E(503, 'Email delivery service is not configured. Please set RESEND_API_KEY (or BREVO_API_KEY / SENDGRID_API_KEY) and EMAIL_FROM.');
}

const isEmailConfigured = () => Boolean(
  cleanApiKey(process.env.RESEND_API_KEY, 'RESEND_API_KEY') ||
  (cleanApiKey(process.env.BREVO_API_KEY, 'BREVO_API_KEY') && cleanEnv(process.env.EMAIL_FROM).includes('@')) ||
  (cleanApiKey(process.env.SENDGRID_API_KEY, 'SENDGRID_API_KEY') && cleanEnv(process.env.EMAIL_FROM).includes('@'))
);

async function sendOtpEmail(email, otp) {
  const subject = 'Your ABLE Heat Engineering verification code';
  const text = `Your ABLE Heat Engineering verification code is ${otp}. This code expires in 5 minutes. If you did not request this code, you can safely ignore this email.`;
  const html = `<div style="font-family:Inter,Arial,sans-serif;max-width:480px;margin:0 auto;padding:24px;background:#050b1f;color:#f4f7ff;border:1px solid #15244f;border-radius:16px">
    <p style="margin:0 0 8px;font-size:12px;letter-spacing:.14em;text-transform:uppercase;color:#7aa2ff">ABLE Heat Engineering</p>
    <h2 style="margin:0 0 12px;font-size:20px;color:#ffffff">Verify your email address</h2>
    <p style="margin:0 0 20px;font-size:14px;line-height:1.5;color:#c7d4f2">Use the 6-digit verification code below to continue creating your workspace. This code expires in <strong>5 minutes</strong>.</p>
    <div style="background:#0a1230;border:1px solid #2563ff;border-radius:12px;padding:16px;text-align:center;font-size:32px;font-weight:700;letter-spacing:.28em;color:#ffffff;margin-bottom:20px">${otp}</div>
    <p style="margin:0;font-size:12px;line-height:1.5;color:#8fa0c8">If you did not request this verification code, you can safely ignore this email.</p>
  </div>`;
  return sendEmail(email, subject, text, html);
}

async function sendPasswordResetEmail(email, resetUrl, token) {
  const subject = 'Reset your ABLE Heat Engineering password';
  const text = `A password reset was requested for your ABLE Heat Engineering account. Use this link within 30 minutes: ${resetUrl}\n\nReset token: ${token}\n\nIf you did not request this, you can safely ignore this email.`;
  const html = `<div style="font-family:Inter,Arial,sans-serif;max-width:480px;margin:0 auto;padding:24px;background:#050b1f;color:#f4f7ff;border:1px solid #15244f;border-radius:16px">
    <p style="margin:0 0 8px;font-size:12px;letter-spacing:.14em;text-transform:uppercase;color:#7aa2ff">ABLE Heat Engineering</p>
    <h2 style="margin:0 0 12px;font-size:20px;color:#ffffff">Reset your password</h2>
    <p style="margin:0 0 20px;font-size:14px;line-height:1.5;color:#c7d4f2">Click the button below to choose a new password. This link expires in <strong>30 minutes</strong> and can only be used once.</p>
    <p style="margin:0 0 20px;text-align:center"><a href="${resetUrl}" style="display:inline-block;background:#ffffff;color:#000000;text-decoration:none;font-weight:600;padding:12px 24px;border-radius:99px">Reset Password</a></p>
    <p style="margin:0;font-size:12px;line-height:1.5;color:#8fa0c8">If you did not request a password reset, you can safely ignore this email.</p>
  </div>`;
  return sendEmail(email, subject, text, html);
}

const FIREBASE_PROJECT_ID = cleanEnv(process.env.FIREBASE_PROJECT_ID) || 'workflow-11ffd';
let fbCertsCache = { certs: {}, expiresAt: 0 };
async function getFirebaseCerts(force = false) {
  if (!force && Date.now() < fbCertsCache.expiresAt && Object.keys(fbCertsCache.certs).length) {
    return fbCertsCache.certs;
  }
  const resp = await fetch('https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com', {
    signal: AbortSignal.timeout(8000)
  });
  if (!resp.ok) throw new E(502, 'Unable to verify Firebase credentials right now.');
  const certs = await resp.json();
  const cc = resp.headers.get('cache-control') || '';
  const m = /max-age=(\d+)/i.exec(cc);
  const ttlMs = (m ? Math.max(60, Math.min(86400, Number(m[1]))) : 3600) * 1000;
  fbCertsCache = { certs, expiresAt: Date.now() + ttlMs };
  return certs;
}
function decodeB64Url(str) {
  const s = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(s + '='.repeat((4 - (s.length % 4)) % 4), 'base64');
}
async function verifyFirebaseIdToken(idToken, { requireEmailVerified = true } = {}) {
  const tok = String(idToken || '').trim();
  const parts = tok.split('.');
  if (parts.length !== 3) throw new E(401, 'Invalid Firebase sign-in token.');
  let header, payload;
  try {
    header = JSON.parse(decodeB64Url(parts[0]).toString('utf8'));
    payload = JSON.parse(decodeB64Url(parts[1]).toString('utf8'));
  } catch {
    throw new E(401, 'Invalid Firebase sign-in token.');
  }
  if (header.alg !== 'RS256' || !header.kid) throw new E(401, 'Unsupported Firebase token algorithm.');
  let certs = await getFirebaseCerts(false);
  let pem = certs[header.kid];
  if (!pem) {
    certs = await getFirebaseCerts(true);
    pem = certs[header.kid];
  }
  if (!pem) throw new E(401, 'Unable to match Firebase token signing key.');
  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(`${parts[0]}.${parts[1]}`);
  verifier.end();
  if (!verifier.verify(pem, decodeB64Url(parts[2]))) throw new E(401, 'Invalid Firebase token signature.');

  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.aud !== FIREBASE_PROJECT_ID) throw new E(401, 'Firebase token project mismatch.');
  if (payload.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`) throw new E(401, 'Invalid Firebase token issuer.');
  if (!Number.isFinite(payload.exp) || payload.exp <= nowSec) throw new E(401, 'Firebase sign-in token has expired. Please sign in again.');
  if (!Number.isFinite(payload.iat) || payload.iat > nowSec + 300) throw new E(401, 'Invalid Firebase token timestamp.');
  const uid = String(payload.sub || '').trim();
  const email = String(payload.email || '').trim().toLowerCase();
  if (!uid || !email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new E(401, 'Firebase token missing valid account identity.');
  const emailVerified = payload.email_verified === true;
  if (requireEmailVerified && !emailVerified) throw new E(403, 'Please verify your email address with Google/Firebase before signing in.');
  return { uid, email, name: String(payload.name || '').trim(), emailVerified };
}

function pruneExpiredSecurityRows() {
  const nowMs = Date.now();
  try {
    run('DELETE FROM sessions WHERE expires < ?', nowMs);
    run('DELETE FROM email_otps WHERE (consumed=1 AND created_at < ?) OR (expires_at < ? AND verified=0) OR (verified_expires_at IS NOT NULL AND verified_expires_at < ?)', nowMs - 86400000, nowMs - 3600000, nowMs - 3600000);
    run('DELETE FROM password_resets WHERE (used=1 AND created_at < ?) OR expires_at < ?', nowMs - 86400000, nowMs - 3600000);
    run('DELETE FROM otp_rate_limits WHERE window_start < ?', nowMs - 2 * 3600000);
    run('DELETE FROM export_jobs WHERE expires < ?', nowMs);
  } catch (e) {
    console.error('Security table cleanup failed:', e.message);
  }
}

/* ---------- routes: [method, pattern, PUB|null, handler] ---------- */
const PUB = Symbol();
const routes = [
  ['GET', /^\/api\/health$/, PUB, () => ({ ok: true })],
  ['GET', /^\/api\/templates$/, PUB, () => q('SELECT name FROM templates ORDER BY id').map(x => x.name)],
  ['GET', /^\/api\/templates\/details$/, PUB, () => q('SELECT id,name,description,version FROM templates ORDER BY id').map(t => ({
    ...t,
    accounts: q('SELECT code,name,type,gst_treatment,tds_section,schedule_iii FROM template_accounts WHERE template_id=? ORDER BY code', t.id)
  }))],
  ['GET', /^\/api\/templates\/preview$/, PUB, () => ({
    base_accounts: BASE_ACCOUNTS.map(([code, name, type, sys, gst_treatment, tds_section, schedule_iii]) => ({
      code, name, type, sys, gst_treatment, tds_section, schedule_iii
    })),
    templates: q('SELECT id,name,description,version FROM templates ORDER BY id').map(t => ({
      ...t,
      accounts: q('SELECT code,name,type,sys,gst_treatment,tds_section,schedule_iii FROM template_accounts WHERE template_id=? ORDER BY code', t.id)
    }))
  })],
  ['GET', /^\/api\/india\/states$/, PUB, () => GST_STATES],

  ['POST', /^\/api\/signup\/check-email$/, PUB, (_, b, __, ___, req) => {
    enforceRateLimit('ip-check:' + getClientIp(req), 30, 15 * 60 * 1000, 'Too many requests. Please try again later.');
    const email = String(b.email || '').trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) bad('Enter a valid email address.');
    if (one('SELECT 1 x FROM users WHERE email=?', email)) throw new E(409, DUPLICATE_EMAIL_MSG);
    return { ok: true, available: true };
  }],

  ['POST', /^\/api\/signup$/, PUB, async (_, b, __, ___, req) => {
    enforceRateLimit('ip-signup:' + getClientIp(req), 20, 15 * 60 * 1000, 'Too many sign-up attempts. Please try again later.');
    const email = String(b.email || '').trim().toLowerCase();
    const name = `${String(b.first || '').trim()} ${String(b.last || '').trim()}`.trim();
    const gst = String(b.gstin || '').trim().toUpperCase();
    if (!String(b.first || '').trim() || !String(b.last || '').trim()) bad('Enter your first and last name.');
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) bad('Enter a valid email address.');
    if (String(b.password || '').length < 8) bad('Password must be at least 8 characters.');
    if (String(b.password || '').length > MAX_PW_LEN) bad(`Password must be at most ${MAX_PW_LEN} characters.`);
    if (!String(b.business || '').trim()) bad('Enter your business name.');
    if (gst && !validateGSTIN(gst)) bad('Enter a valid 15-character GSTIN.');
    if (!one('SELECT 1 x FROM templates WHERE name=?', b.template)) bad('Choose a chart of accounts template.');
    if (!['Accrual', 'Cash'].includes(b.basis)) bad('Choose Accrual or Cash.');
    if (b.consent !== true) bad('Consent is required to create your workspace.');
    if (one('SELECT 1 x FROM users WHERE email=?', email)) throw new E(409, DUPLICATE_EMAIL_MSG);

    let fb = null;
    if (b.firebase_id_token) {
      fb = await verifyFirebaseIdToken(b.firebase_id_token, { requireEmailVerified: false });
      if (fb.email !== email) bad('Firebase account email does not match registration email.');
    }

    return tx(() => {
      if (one('SELECT 1 x FROM users WHERE email=?', email)) throw new E(409, DUPLICATE_EMAIL_MSG);
      if (fb && one('SELECT 1 x FROM users WHERE firebase_uid=?', fb.uid)) throw new E(409, DUPLICATE_EMAIL_MSG);

      const stateCode = gst ? stateFromGSTIN(gst).code : '33';
      const pan = gst ? gst.slice(2, 12) : null;
      const tid = Number(run(
        'INSERT INTO tenants(name,gstin,pan,state_code,template,basis,created) VALUES(?,?,?,?,?,?,?)',
        String(b.business).trim(), gst || null, pan, stateCode, b.template, b.basis, now()
      ).lastInsertRowid);
      const isVerified = fb && fb.emailVerified ? 1 : 0;
      const uid = Number(run(
        'INSERT INTO users(tenant_id,email,name,role,pw,email_verified,email_verified_at,firebase_uid) VALUES(?,?,?,?,?,?,?,?)',
        tid, email, name, 'owner', hash(b.password), isVerified, isVerified ? now() : null, fb ? fb.uid : null
      ).lastInsertRowid);
      seedTenantDefaults(tid, b.template, gst || null, uid);
      audit({ id: uid, tenant_id: tid }, 'tenant.create', `${b.business} (${b.template})${fb ? ' [Firebase linked]' : ''}`);
      if (fb && !fb.emailVerified) {
        return {
          status: 201,
          body: { ok: true, requires_email_verification: true, email }
        };
      }
      const tok = sessionToken(uid);
      return { status: 201, headers: session(uid, req, tok), body: { ok: true, token: tok } };
    });
  }],

  ['POST', /^\/api\/login$/, PUB, async (_, b, __, ___, req) => {
    const email = String(b.email || '').trim().toLowerCase();
    enforceRateLimit('ip-login:' + getClientIp(req), 25, 15 * 60 * 1000, 'Too many sign-in attempts. Please wait before trying again.');
    if (email) enforceRateLimit('email-login:' + email, 10, 15 * 60 * 1000, 'Too many sign-in attempts for this account. Please wait before trying again.');

    const u = one('SELECT * FROM users WHERE email=? AND active=1', email);
    if (!u || !verify(String(b.password || ''), u.pw)) throw new E(401, 'Incorrect email or password.');

    let fb = null;
    if (b.firebase_id_token) {
      fb = await verifyFirebaseIdToken(b.firebase_id_token, { requireEmailVerified: false });
      if (fb.email !== email) throw new E(401, 'Incorrect email or password.');
      if (fb.emailVerified) {
        run(
          'UPDATE users SET email_verified=1, email_verified_at=COALESCE(email_verified_at,?), firebase_uid=COALESCE(firebase_uid,?) WHERE id=?',
          now(),
          one('SELECT 1 x FROM users WHERE firebase_uid=? AND id<>?', fb.uid, u.id) ? null : fb.uid,
          u.id
        );
        u.email_verified = 1;
      } else if (u.firebase_uid || !u.email_verified) {
        throw new E(403, UNVERIFIED_EMAIL_MSG);
      }
    } else if (u.firebase_uid && !u.email_verified) {
      throw new E(403, UNVERIFIED_EMAIL_MSG);
    }

    if (u.mfa_enabled) {
      if (!b.totp) return { status: 200, body: { mfa_required: true } };
      enforceRateLimit('mfa-login:' + u.id, 5, 5 * 60 * 1000, 'Too many authenticator attempts. Please wait before trying again.');
      const matchedStep = verifyTOTPStep(u.mfa_secret, b.totp, u.last_totp_step);
      if (matchedStep === null) throw new E(401, 'Invalid authenticator code.');
      run('UPDATE users SET last_totp_step=? WHERE id=?', matchedStep, u.id);
    }
    run('UPDATE users SET last_login=? WHERE id=?', now(), u.id);
    const tok = sessionToken(u.id);
    return { headers: session(u.id, req, tok), body: { ok: true, token: tok } };
  }],

  ['POST', /^\/api\/logout$/, PUB, (_, __, ___, ____, req) => {
    const tok = extractToken(req);
    if (tok) run('DELETE FROM sessions WHERE token=?', sha(tok));
    return { headers: { 'Set-Cookie': `sid=; ${cookieAttrs(req, 0)}` }, body: { ok: true } };
  }],

  ['POST', /^\/api\/auth\/firebase$/, PUB, async (_, b, __, ___, req) => {
    enforceRateLimit('ip-fb:' + getClientIp(req), 25, 15 * 60 * 1000, 'Too many sign-in attempts. Please wait before trying again.');
    const fb = await verifyFirebaseIdToken(b.id_token, { requireEmailVerified: true });

    let u = one('SELECT * FROM users WHERE firebase_uid=? AND active=1', fb.uid);
    if (u && !u.email_verified) {
      run('UPDATE users SET email_verified=1, email_verified_at=COALESCE(email_verified_at,?) WHERE id=?', now(), u.id);
      u = one('SELECT * FROM users WHERE id=?', u.id);
    }
    if (!u) {
      const byEmail = one('SELECT * FROM users WHERE email=? AND active=1', fb.email);
      if (byEmail) {
        if (byEmail.firebase_uid && byEmail.firebase_uid !== fb.uid) {
          throw new E(409, 'This email address is already linked to a different Firebase account.');
        }
        run('UPDATE users SET firebase_uid=?, email_verified=1, email_verified_at=COALESCE(email_verified_at,?) WHERE id=?', fb.uid, now(), byEmail.id);
        u = one('SELECT * FROM users WHERE id=?', byEmail.id);
      }
    }
    if (!u) {
      if (one('SELECT 1 x FROM users WHERE email=? AND active=0', fb.email) || one('SELECT 1 x FROM users WHERE firebase_uid=? AND active=0', fb.uid)) {
        throw new E(403, 'This account is inactive. Contact your administrator.');
      }
      return { ok: false, needs_onboarding: true, email: fb.email, name: fb.name || fb.email.split('@')[0] };
    }
    if (u.mfa_enabled) {
      if (!b.totp) return { status: 200, body: { mfa_required: true } };
      enforceRateLimit('mfa-login:' + u.id, 5, 5 * 60 * 1000, 'Too many authenticator attempts. Please wait before trying again.');
      const matchedStep = verifyTOTPStep(u.mfa_secret, b.totp, u.last_totp_step);
      if (matchedStep === null) throw new E(401, 'Invalid authenticator code.');
      run('UPDATE users SET last_totp_step=? WHERE id=?', matchedStep, u.id);
    }
    run('UPDATE users SET last_login=? WHERE id=?', now(), u.id);
    const tok = sessionToken(u.id);
    return { headers: session(u.id, req, tok), body: { ok: true, token: tok } };
  }],

  ['POST', /^\/api\/auth\/firebase\/signup$/, PUB, async (_, b, __, ___, req) => {
    enforceRateLimit('ip-fb-signup:' + getClientIp(req), 15, 15 * 60 * 1000, 'Too many registration attempts. Please try again later.');
    const fb = await verifyFirebaseIdToken(b.id_token);
    const name = String(b.name || fb.name || fb.email.split('@')[0]).trim();
    const business = String(b.business || '').trim();
    const gst = String(b.gstin || '').trim().toUpperCase();
    if (!name) bad('Enter your name.');
    if (!business) bad('Enter your business name.');
    if (gst && !validateGSTIN(gst)) bad('Enter a valid 15-character GSTIN.');
    if (!one('SELECT 1 x FROM templates WHERE name=?', b.template)) bad('Choose a chart of accounts template.');
    if (!['Accrual', 'Cash'].includes(b.basis)) bad('Choose Accrual or Cash.');
    if (b.consent !== true) bad('Consent is required to create your workspace.');

    return tx(() => {
      if (one('SELECT 1 x FROM users WHERE email=? OR firebase_uid=?', fb.email, fb.uid)) {
        throw new E(409, DUPLICATE_EMAIL_MSG);
      }
      const stateCode = gst ? stateFromGSTIN(gst).code : '33';
      const pan = gst ? gst.slice(2, 12) : null;
      const tid = Number(run(
        'INSERT INTO tenants(name,gstin,pan,state_code,template,basis,created) VALUES(?,?,?,?,?,?,?)',
        business, gst || null, pan, stateCode, b.template, b.basis, now()
      ).lastInsertRowid);
      const randomPw = crypto.randomBytes(32).toString('hex');
      const uid = Number(run(
        'INSERT INTO users(tenant_id,email,name,role,pw,email_verified,email_verified_at,firebase_uid) VALUES(?,?,?,?,?,1,?,?)',
        tid, fb.email, name, 'owner', hash(randomPw), now(), fb.uid
      ).lastInsertRowid);
      seedTenantDefaults(tid, b.template, gst || null, uid);
      audit({ id: uid, tenant_id: tid }, 'tenant.create', `${business} (${b.template}) via Firebase`);
      const tok = sessionToken(uid);
      return { status: 201, headers: session(uid, req, tok), body: { ok: true, token: tok } };
    });
  }],

  ['POST', /^\/api\/auth\/forgot-password$/, PUB, async (_, b, __, ___, req) => {
    enforceRateLimit('ip-forgot:' + getClientIp(req), 10, 15 * 60 * 1000, 'Too many password reset requests. Please try again later.');
    const email = String(b.email || '').trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) bad('Enter a valid email address.');
    enforceRateLimit('email-forgot:' + email, 3, 60 * 60 * 1000, 'Too many password reset requests for this email. Please try again later.');

    const genericResp = { ok: true, message: 'If an account exists for that email, a password reset link has been sent.' };
    if (!isEmailConfigured()) return genericResp;

    const u = one('SELECT id,email FROM users WHERE email=? AND active=1', email);
    if (!u) return genericResp;

    const token = crypto.randomBytes(32).toString('hex');
    const appBase = (process.env.APP_URL || '').trim().replace(/\/+$/, '');
    const rawHost = String(req.headers.host || 'localhost:3000').split(',')[0].trim();
    const safeHost = /^[a-z0-9.-]+(:\d+)?$/i.test(rawHost) ? rawHost : 'localhost:3000';
    const proto = isHttps(req) ? 'https' : 'http';
    const resetUrl = `${appBase || `${proto}://${safeHost}`}/app?reset=${token}`;
    await sendPasswordResetEmail(u.email, resetUrl, token);

    const nowMs = Date.now();
    tx(() => {
      run('UPDATE password_resets SET used=1 WHERE user_id=? AND used=0', u.id);
      run(
        'INSERT INTO password_resets(user_id,email,token_hash,expires_at,used,created_at) VALUES(?,?,?,?,0,?)',
        u.id, u.email, sha(token), nowMs + 30 * 60 * 1000, nowMs
      );
    });
    return genericResp;
  }],

  ['POST', /^\/api\/auth\/reset-password$/, PUB, (_, b, __, ___, req) => {
    enforceRateLimit('ip-reset:' + getClientIp(req), 15, 15 * 60 * 1000, 'Too many reset attempts. Please try again later.');
    const token = String(b.token || '').trim();
    const pw = String(b.password || '');
    if (!/^[a-f0-9]{64}$/i.test(token)) bad('Invalid or expired password reset token.');
    if (pw.length < 8) bad('Password must be at least 8 characters.');
    if (pw.length > MAX_PW_LEN) bad(`Password must be at most ${MAX_PW_LEN} characters.`);

    return tx(() => {
      const row = one('SELECT * FROM password_resets WHERE token_hash=? AND used=0', sha(token));
      if (!row || Date.now() > row.expires_at) bad('Invalid or expired password reset token.');
      const used = run('UPDATE password_resets SET used=1 WHERE id=? AND used=0', row.id);
      if (used.changes !== 1) bad('Reset token has already been used.');
      run('UPDATE users SET pw=? WHERE id=?', hash(pw), row.user_id);
      run('DELETE FROM sessions WHERE user_id=?', row.user_id);
      const user = one('SELECT id,tenant_id,email FROM users WHERE id=?', row.user_id);
      if (user) audit(user, 'user.password_reset', user.email);
      return { ok: true, message: 'Password updated successfully. Please sign in.' };
    });
  }],

  ['POST', /^\/api\/invitations\/accept$/, PUB, (_, b, __, ___, req) => {
    enforceRateLimit('ip-invite:' + getClientIp(req), 20, 15 * 60 * 1000, 'Too many invitation attempts. Please try again later.');
    const tok = String(b.token || '').trim();
    if (!/^[a-f0-9]{40}$/i.test(tok)) bad('Invalid or expired invitation.');
    const inv = one("SELECT * FROM invitations WHERE token=? AND status='Pending'", sha(tok));
    if (!inv || inv.expires < Date.now()) bad('Invalid or expired invitation.');
    if (String(b.password || '').length < 8) bad('Password must be at least 8 characters.');
    if (String(b.password || '').length > MAX_PW_LEN) bad(`Password must be at most ${MAX_PW_LEN} characters.`);
    if (one('SELECT 1 x FROM users WHERE email=?', inv.email)) throw new E(409, 'A user with this email already exists.');
    return tx(() => {
      const uid = Number(run(
        'INSERT INTO users(tenant_id,email,name,role,pw,invited_by,invited_at,email_verified,email_verified_at) VALUES(?,?,?,?,?,?,?,1,?)',
        inv.tenant_id, inv.email, inv.name, inv.role, hash(b.password), inv.invited_by, inv.created, now()
      ).lastInsertRowid);
      run("UPDATE invitations SET status='Accepted' WHERE id=?", inv.id);
      audit({ id: uid, tenant_id: inv.tenant_id }, 'user.invite_accept', `${inv.email} (${inv.role})`);
      const st = sessionToken(uid);
      return { status: 201, headers: session(uid, req, st), body: { ok: true, token: st } };
    });
  }],

  ['GET', /^\/api\/me$/, null, u => ({
    id: u.id,
    name: u.name,
    email: u.email,
    email_verified: Boolean(u.email_verified),
    role: u.role,
    title: TITLE[u.role],
    roleDescription: ROLE_DESCRIPTIONS[u.role],
    nav: NAV[u.role],
    perms: R[u.role],
    mfa_enabled: Boolean(u.mfa_enabled),
    tenant: u.tenant_id ? one('SELECT id,name,gstin,pan,tan,state_code,template,basis,plan,sub_status FROM tenants WHERE id=?', u.tenant_id) : null
  })],

  ['POST', /^\/api\/auth\/mfa\/setup$/, null, (u, b) => {
    enforceRateLimit('mfa-setup:' + u.id, 10, 15 * 60 * 1000, 'Too many MFA setup requests. Please wait.');
    if (!verify(String(b.current_password || ''), u.pw)) throw new E(401, 'Enter your current password to configure MFA.');
    if (u.mfa_enabled) {
      const matchedStep = verifyTOTPStep(u.mfa_secret, b.totp, u.last_totp_step);
      if (matchedStep === null) throw new E(401, 'Enter a valid current authenticator code to rotate MFA.');
      run('UPDATE users SET last_totp_step=? WHERE id=?', matchedStep, u.id);
    }
    const secret = toBase32(crypto.randomBytes(20));
    run('UPDATE users SET mfa_pending_secret=? WHERE id=?', encryptMfaSecret(secret), u.id);
    const label = encodeURIComponent(`ABLE:${u.email}`);
    return { secret, otpauth: `otpauth://totp/${label}?secret=${secret}&issuer=ABLE%20Heat%20Engineering` };
  }],

  ['POST', /^\/api\/auth\/mfa\/verify$/, null, (u, b, __, ___, req) => {
    enforceRateLimit('mfa-verify:' + u.id, 5, 5 * 60 * 1000, 'Too many authenticator attempts. Please wait.');
    const cur = one('SELECT mfa_pending_secret FROM users WHERE id=?', u.id);
    if (!cur || !cur.mfa_pending_secret) bad('Start MFA setup first.');
    const matchedStep = verifyTOTPStep(cur.mfa_pending_secret, b.code, null);
    if (matchedStep === null) bad('Invalid 6-digit authenticator code.');
    const curTok = extractToken(req);
    tx(() => {
      run('UPDATE users SET mfa_secret=?, mfa_pending_secret=NULL, mfa_enabled=1, last_totp_step=? WHERE id=?', cur.mfa_pending_secret, matchedStep, u.id);
      if (curTok) run('DELETE FROM sessions WHERE user_id=? AND token<>?', u.id, sha(curTok));
      else run('DELETE FROM sessions WHERE user_id=?', u.id);
    });
    audit(u, 'user.mfa_enable', u.email);
    return { ok: true };
  }],

  ['GET', /^\/api\/dashboard$/, null, (u, _, __, url) => dashboard(u, url.searchParams)],

  ['POST', /^\/api\/dashboard\/layout$/, null, (u, b) => {
    if (u.role === 'platform' || u.role === 'bookkeeper') throw new E(403, 'Not available for this role.');
    const cleanArr = arr => Array.isArray(arr) ? arr.slice(0, 50).map(x => String(x || '').slice(0, 64)) : [];
    const hidden = cleanArr(b.hidden);
    const order = cleanArr(b.order);
    run('INSERT INTO dashboard_layouts(user_id,hidden_json,order_json) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET hidden_json=excluded.hidden_json, order_json=excluded.order_json',
      u.id, JSON.stringify(hidden), JSON.stringify(order));
    return { ok: true };
  }],

  ['POST', /^\/api\/dashboard\/alerts$/, null, (u, b) => {
    need(u, 'dashboard_config');
    const minCash = toMinor(b.min_cash || 0);
    const maxOverdue = Math.max(1, Math.min(365, parseInt(b.max_overdue_days || 30, 10) || 30));
    const spike = Math.max(5, Math.min(500, parseInt(b.expense_spike_pct || 50, 10) || 50));
    run('INSERT INTO alert_rules(tenant_id,min_cash,max_overdue_days,expense_spike_pct,updated_by,updated) VALUES(?,?,?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET min_cash=excluded.min_cash, max_overdue_days=excluded.max_overdue_days, expense_spike_pct=excluded.expense_spike_pct, updated_by=excluded.updated_by, updated=excluded.updated',
      u.tenant_id, minCash, maxOverdue, spike, u.id, now());
    if (b.weekly_summary_email !== undefined) {
      run('UPDATE tenants SET weekly_summary_email=? WHERE id=?', b.weekly_summary_email ? 1 : 0, u.tenant_id);
    }
    audit(u, 'dashboard.alerts', `minCash=${inr(minCash)}`);
    return { ok: true };
  }],

  /* ---------- Chart of accounts ---------- */
  ['GET', /^\/api\/accounts$/, null, u => {
    if (!can(u, 'books') && !can(u, 'reports')) need(u, 'books');
    return q(
      `SELECT a.id,a.code,a.name,a.type,a.sys,a.active,a.gst_treatment,a.tds_section,a.schedule_iii,
        COALESCE(SUM(CASE WHEN v.status='Posted' THEN l.debit - l.credit ELSE 0 END),0) net
       FROM accounts a
       LEFT JOIN lines l ON l.account_id=a.id
       LEFT JOIN vouchers v ON v.id=l.voucher_id
       WHERE a.tenant_id=? GROUP BY a.id ORDER BY a.code`,
      u.tenant_id
    );
  }],

  ['POST', /^\/api\/accounts$/, null, (u, b) => {
    need(u, 'coa');
    const code = String(b.code || '').trim();
    const name = String(b.name || '').trim();
    if (!/^[0-9A-Za-z-]{2,12}$/.test(code) || !name) bad('Enter an account code and name.');
    if (!['asset', 'liability', 'equity', 'income', 'expense'].includes(b.type)) bad('Choose an account type.');
    if (one('SELECT 1 x FROM accounts WHERE tenant_id=? AND code=?', u.tenant_id, code)) throw new E(409, 'That account code already exists.');
    run('INSERT INTO accounts(tenant_id,code,name,type,gst_treatment,tds_section,schedule_iii) VALUES(?,?,?,?,?,?,?)',
      u.tenant_id, code, name, b.type, b.gst_treatment || 'taxable', b.tds_section || null, b.schedule_iii || null);
    audit(u, 'account.create', `${code} ${name}`);
    return { status: 201, body: { ok: true } };
  }],

  ['POST', /^\/api\/accounts\/(\d+)\/update$/, null, (u, b, m) => {
    need(u, 'coa');
    const acc = one('SELECT * FROM accounts WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!acc) throw new E(404, 'Account not found.');
    const newName = String(b.name ?? acc.name).trim();
    if (!newName) bad('Account name cannot be empty.');
    const nextActive = b.active !== undefined ? (b.active ? 1 : 0) : acc.active;
    if (acc.sys && !nextActive) bad('System accounts cannot be deactivated.');
    run('UPDATE accounts SET name=?, active=?, gst_treatment=?, tds_section=? WHERE id=?',
      newName, nextActive, b.gst_treatment ?? acc.gst_treatment, b.tds_section !== undefined ? (b.tds_section || null) : acc.tds_section, acc.id);
    audit(u, 'account.update', `${acc.code}: ${acc.name} -> ${newName} (active=${nextActive})`);
    return { ok: true };
  }],

  ['GET', /^\/api\/coa\/private-templates$/, null, u => {
    if (!can(u, 'coa') && !can(u, 'books')) need(u, 'coa');
    return q('SELECT id,name,description,created FROM tenant_templates WHERE tenant_id=? ORDER BY id DESC', u.tenant_id);
  }],

  ['POST', /^\/api\/coa\/private-templates$/, null, (u, b) => {
    need(u, 'coa');
    const name = String(b.name || '').trim();
    if (!name) bad('Enter a template name.');
    const accts = q('SELECT code,name,type,sys,gst_treatment,tds_section,schedule_iii FROM accounts WHERE tenant_id=? ORDER BY code', u.tenant_id);
    run('INSERT INTO tenant_templates(tenant_id,name,description,accounts_json,created_by,created) VALUES(?,?,?,?,?,?)',
      u.tenant_id, name, String(b.description || '').slice(0, 300), JSON.stringify(accts), u.id, now());
    audit(u, 'coa.private_template', name);
    return { status: 201, body: { ok: true } };
  }],

  /* ---------- Vouchers & Recurring Journals ---------- */
  ['GET', /^\/api\/vouchers$/, null, u => {
    need(u, 'books');
    return q(
      `SELECT v.id,v.no,v.date,v.type,v.party,v.party_gstin,v.invoice_no,v.status,v.reversal_of,v.reversed_by,
        v.taxable_value,v.cgst,v.sgst,v.igst,v.irn,v.eway_no,v.attachment_name,
        (SELECT SUM(debit) FROM lines WHERE voucher_id=v.id) amount
       FROM vouchers v WHERE tenant_id=? ORDER BY v.date DESC,v.id DESC LIMIT 500`, u.tenant_id
    );
  }],

  ['POST', /^\/api\/vouchers$/, null, (u, b) => {
    need(u, 'entry');
    return { status: 201, body: mkVoucher(u, b) };
  }],

  ['GET', /^\/api\/vouchers\/(\d+)$/, null, (u, _, m) => {
    need(u, 'books');
    const v = myVoucher(u, m[1]);
    return { ...v, lines: q('SELECT a.code,a.name,l.debit,l.credit FROM lines l JOIN accounts a ON a.id=l.account_id WHERE l.voucher_id=?', v.id) };
  }],

  ['POST', /^\/api\/vouchers\/(\d+)\/post$/, null, (u, _, m) => {
    need(u, 'entry');
    const v = myVoucher(u, m[1]);
    if (v.status !== 'Draft') bad('Only draft vouchers can be posted.');
    const lk = lockedReason(u.tenant_id, v.date);
    if (lk) bad(lk);
    run(`UPDATE vouchers SET status='Posted' WHERE id=?`, v.id);
    audit(u, 'voucher.post', v.no);
    return { ok: true };
  }],

  ['POST', /^\/api\/vouchers\/(\d+)\/reverse$/, null, (u, b, m) => {
    need(u, 'entry');
    const v = myVoucher(u, m[1]);
    if (v.status !== 'Posted' || v.reversed_by || v.reversal_of) bad('Only a posted, not-yet-reversed voucher can be reversed.');
    const f = x => (x / 100).toFixed(2);
    const date = b.date || today();
    const r = mkVoucher(u, {
      type: v.type, date, party: v.party, party_id: v.party_id, party_gstin: v.party_gstin,
      narration: 'Reversal of ' + v.no, post: true,
      lines: q('SELECT account_id,debit,credit FROM lines WHERE voucher_id=?', v.id)
        .map(l => ({ account_id: l.account_id, debit: f(l.credit), credit: f(l.debit) }))
    }, { reversal_of: v.id });
    run('UPDATE vouchers SET reversed_by=? WHERE id=?', r.id, v.id);
    audit(u, 'voucher.reverse', `${v.no} by ${r.no}`);
    return { status: 201, body: r };
  }],

  ['GET', /^\/api\/recurring-journals$/, null, u => {
    need(u, 'books');
    return q('SELECT * FROM recurring_journals WHERE tenant_id=? ORDER BY id DESC', u.tenant_id);
  }],

  ['POST', /^\/api\/recurring-journals$/, null, (u, b) => {
    need(u, 'entry');
    const name = String(b.name || '').trim();
    if (!name) bad('Enter a recurring template name.');
    if (!dOk(b.next_date)) bad('Enter a valid next run date.');
    if (!Array.isArray(b.lines) || b.lines.length < 2) bad('Provide at least two balanced lines.');
    let D = 0, C = 0;
    b.lines.forEach(l => {
      const d = toMinor(l.debit), c = toMinor(l.credit);
      if ((d > 0) === (c > 0)) bad('Each line needs debit or credit.');
      if (!one('SELECT 1 x FROM accounts WHERE id=? AND tenant_id=? AND active=1', +l.account_id, u.tenant_id)) bad('Invalid account.');
      D += d; C += c;
    });
    if (D !== C) bad('Recurring journal template must balance.');
    const id = Number(run(
      'INSERT INTO recurring_journals(tenant_id,name,type,frequency,next_date,party,narration,lines_json,created_by,created) VALUES(?,?,?,?,?,?,?,?,?,?)',
      u.tenant_id, name, b.type || 'journal', b.frequency || 'monthly', b.next_date, String(b.party || ''), String(b.narration || ''), JSON.stringify(b.lines), u.id, now()
    ).lastInsertRowid);
    audit(u, 'recurring.create', name);
    return { status: 201, body: { id } };
  }],

  ['POST', /^\/api\/recurring-journals\/(\d+)\/run$/, null, (u, b, m) => {
    need(u, 'entry');
    const rj = one('SELECT * FROM recurring_journals WHERE id=? AND tenant_id=? AND active=1', +m[1], u.tenant_id);
    if (!rj) throw new E(404, 'Recurring journal not found.');
    const dt = dOk(b.date) ? b.date : rj.next_date;
    const v = mkVoucher(u, {
      type: rj.type, date: dt, party: rj.party, narration: rj.narration || rj.name,
      post: b.post !== false, lines: JSON.parse(rj.lines_json)
    }, { recurring_id: rj.id });
    run('UPDATE recurring_journals SET next_date=? WHERE id=?', nextMonthIso(dt), rj.id);
    return { status: 201, body: v };
  }],

  /* ---------- Customers & Vendors (Parties) ---------- */
  ['GET', /^\/api\/parties$/, null, (u, _, __, url) => {
    if (!can(u, 'parties') && !can(u, 'books')) need(u, 'parties');
    const kind = url.searchParams.get('kind');
    const list = kind ? q('SELECT * FROM parties WHERE tenant_id=? AND kind=? ORDER BY name', u.tenant_id, kind) : q('SELECT * FROM parties WHERE tenant_id=? ORDER BY kind,name', u.tenant_id);
    return list;
  }],

  ['POST', /^\/api\/parties$/, null, (u, b) => {
    need(u, 'parties');
    const kind = b.kind;
    if (!['customer', 'vendor'].includes(kind)) bad('Party kind must be customer or vendor.');
    const name = String(b.name || '').trim();
    if (!name) bad('Party name is required.');
    const gst = b.gstin ? validateGSTIN(b.gstin) : null;
    if (b.gstin && !gst) bad('Enter a valid 15-character GSTIN.');
    const pan = b.pan ? validatePAN(b.pan) : (gst ? gst.slice(2, 12) : null);
    if (b.pan && !pan) bad('Enter a valid 10-character PAN.');
    const pin = b.pin ? validatePIN(b.pin) : null;
    if (b.pin && !pin) bad('Enter a valid 6-digit Indian PIN code.');
    const stateCode = gst ? stateFromGSTIN(gst).code : (String(b.state_code || '33'));
    const id = Number(run(
      'INSERT INTO parties(tenant_id,kind,name,gstin,pan,state_code,phone,email,address,pin,credit_days,tds_section,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
      u.tenant_id, kind, name, gst, pan, stateCode, String(b.phone || ''), String(b.email || ''), String(b.address || ''), pin,
      Math.max(0, parseInt(b.credit_days || 30, 10) || 30), b.tds_section || null, now()
    ).lastInsertRowid);
    audit(u, 'party.create', `${kind}: ${name}`);
    return { status: 201, body: { id, name, kind } };
  }],

  ['GET', /^\/api\/parties\/(\d+)\/statement$/, null, (u, _, m) => {
    if (!can(u, 'parties') && !can(u, 'books')) need(u, 'parties');
    const p = one('SELECT * FROM parties WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!p) throw new E(404, 'Party not found.');
    const rows = q(
      `SELECT v.date,v.no,v.type,v.narration,
        (SELECT SUM(debit) FROM lines WHERE voucher_id=v.id) amount
       FROM vouchers v WHERE v.tenant_id=? AND v.status='Posted' AND (v.party_id=? OR LOWER(v.party)=LOWER(?))
       ORDER BY v.date,v.id`, u.tenant_id, p.id, p.name
    );
    return { party: p, rows };
  }],

  /* ---------- Expenses & Vendor Bills ---------- */
  ['GET', /^\/api\/expenses$/, null, u => {
    need(u, 'books');
    return q(
      `SELECT e.*, ca.name category_name, pa.name pay_account_name, v.no voucher_no
       FROM expenses e
       LEFT JOIN accounts ca ON ca.id=e.category_account_id
       LEFT JOIN accounts pa ON pa.id=e.pay_account_id
       LEFT JOIN vouchers v ON v.id=e.voucher_id
       WHERE e.tenant_id=? ORDER BY e.date DESC, e.id DESC`, u.tenant_id
    );
  }],

  ['POST', /^\/api\/expenses$/, null, (u, b) => {
    need(u, 'entry');
    if (!dOk(b.date)) bad('Enter a valid expense date.');
    const amt = toMinor(b.amount);
    if (amt <= 0) bad('Expense amount must be greater than zero.');
    const gstAmt = toMinor(b.gst_amount || 0);
    const tdsAmt = toMinor(b.tds_amount || 0);
    const cat = one('SELECT * FROM accounts WHERE id=? AND tenant_id=? AND active=1', +b.category_account_id, u.tenant_id);
    const pay = one('SELECT * FROM accounts WHERE id=? AND tenant_id=? AND active=1', +b.pay_account_id, u.tenant_id);
    if (!cat || !pay) bad('Choose valid category and payment accounts.');

    return tx(() => {
      const lines = [{ account_id: cat.id, debit: (amt / 100).toFixed(2), credit: '' }];
      if (gstAmt > 0) {
        const gstIn = one("SELECT id FROM accounts WHERE tenant_id=? AND code='1200'", u.tenant_id);
        lines.push({ account_id: gstIn.id, debit: (gstAmt / 100).toFixed(2), credit: '' });
      }
      const totalCredit = amt + gstAmt;
      if (tdsAmt > 0) {
        if (tdsAmt >= totalCredit) bad('TDS cannot exceed total expense.');
        const tdsPay = one("SELECT id FROM accounts WHERE tenant_id=? AND code='2120'", u.tenant_id);
        lines.push({ account_id: tdsPay.id, debit: '', credit: (tdsAmt / 100).toFixed(2) });
        lines.push({ account_id: pay.id, debit: '', credit: ((totalCredit - tdsAmt) / 100).toFixed(2) });
      } else {
        lines.push({ account_id: pay.id, debit: '', credit: (totalCredit / 100).toFixed(2) });
      }
      const v = mkVoucher(u, {
        type: 'payment', date: b.date, party: b.vendor_name || '', party_id: b.vendor_id || null,
        narration: b.narration || `Expense: ${cat.name}`, post: true,
        attachment_name: b.receipt_name || null, tds_amount: b.tds_amount || 0, lines
      });
      const id = Number(run(
        'INSERT INTO expenses(tenant_id,date,vendor_id,vendor_name,category_account_id,pay_account_id,amount,gst_amount,tds_amount,narration,receipt_name,voucher_id,created_by,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
        u.tenant_id, b.date, b.vendor_id || null, String(b.vendor_name || ''), cat.id, pay.id, amt, gstAmt, tdsAmt,
        String(b.narration || ''), b.receipt_name || null, v.id, u.id, now()
      ).lastInsertRowid);
      if (tdsAmt > 0) {
        run('INSERT INTO tds_entries(tenant_id,section,party_name,date,gross_amount,tds_amount,voucher_id,kind) VALUES(?,?,?,?,?,?,?,?)',
          u.tenant_id, b.tds_section || '194C', String(b.vendor_name || 'Vendor'), b.date, amt, tdsAmt, v.id, 'payable');
      }
      return { status: 201, body: { id, voucher_no: v.no } };
    });
  }],

  ['GET', /^\/api\/bills$/, null, u => {
    need(u, 'books');
    return q('SELECT b.*, v.no voucher_no FROM bills b LEFT JOIN vouchers v ON v.id=b.voucher_id WHERE b.tenant_id=? ORDER BY b.due_date, b.id DESC', u.tenant_id);
  }],

  ['POST', /^\/api\/bills$/, null, (u, b) => {
    need(u, 'entry');
    if (!dOk(b.bill_date) || !dOk(b.due_date)) bad('Enter valid bill and due dates.');
    const vendorName = String(b.vendor_name || '').trim();
    if (!vendorName) bad('Vendor name is required.');
    const amt = toMinor(b.amount);
    if (amt <= 0) bad('Bill amount must be positive.');
    const gstAmt = toMinor(b.gst_amount || 0);
    const tdsAmt = toMinor(b.tds_amount || 0);
    const expAcc = one('SELECT * FROM accounts WHERE id=? AND tenant_id=? AND active=1', +b.expense_account_id, u.tenant_id) ||
                   one("SELECT * FROM accounts WHERE tenant_id=? AND code='5900'", u.tenant_id);
    const ap = one("SELECT * FROM accounts WHERE tenant_id=? AND code='2001'", u.tenant_id);
    if (!expAcc || !ap) bad('Expense or Payables account not found.');

    return tx(() => {
      const total = amt + gstAmt;
      const lines = [{ account_id: expAcc.id, debit: (amt / 100).toFixed(2), credit: '' }];
      if (gstAmt > 0) {
        const gstIn = one("SELECT id FROM accounts WHERE tenant_id=? AND code='1200'", u.tenant_id);
        lines.push({ account_id: gstIn.id, debit: (gstAmt / 100).toFixed(2), credit: '' });
      }
      if (tdsAmt > 0) {
        if (tdsAmt >= total) bad('TDS cannot exceed bill total.');
        const tdsPay = one("SELECT id FROM accounts WHERE tenant_id=? AND code='2120'", u.tenant_id);
        lines.push({ account_id: tdsPay.id, debit: '', credit: (tdsAmt / 100).toFixed(2) });
        lines.push({ account_id: ap.id, debit: '', credit: ((total - tdsAmt) / 100).toFixed(2) });
      } else {
        lines.push({ account_id: ap.id, debit: '', credit: (total / 100).toFixed(2) });
      }
      const billNo = String(b.bill_no || ('BILL-' + Date.now().toString().slice(-5))).trim();
      const v = mkVoucher(u, {
        type: 'purchase', date: b.bill_date, party: vendorName, party_id: b.vendor_id || null,
        invoice_no: billNo, invoice_date: b.bill_date, narration: `Vendor bill ${billNo}`, post: true, lines
      });
      const netPayable = total - tdsAmt;
      const id = Number(run(
        'INSERT INTO bills(tenant_id,bill_no,bill_date,due_date,vendor_id,vendor_name,amount,gst_amount,tds_section,tds_amount,voucher_id,created_by,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
        u.tenant_id, billNo, b.bill_date, b.due_date, b.vendor_id || null, vendorName, netPayable, gstAmt, b.tds_section || null, tdsAmt, v.id, u.id, now()
      ).lastInsertRowid);
      if (tdsAmt > 0) {
        run('INSERT INTO tds_entries(tenant_id,section,party_name,date,gross_amount,tds_amount,voucher_id,kind) VALUES(?,?,?,?,?,?,?,?)',
          u.tenant_id, b.tds_section || '194C', vendorName, b.bill_date, amt, tdsAmt, v.id, 'payable');
      }
      return { status: 201, body: { id, bill_no: billNo, voucher_no: v.no } };
    });
  }],

  ['POST', /^\/api\/bills\/(\d+)\/pay$/, null, (u, b, m) => {
    need(u, 'entry');
    const bill = one('SELECT * FROM bills WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!bill) throw new E(404, 'Bill not found.');
    if (bill.status === 'Paid') bad('Bill is already paid.');
    const dt = dOk(b.date) ? b.date : today();
    const amt = toMinor(b.amount || ((bill.amount - bill.paid_amount) / 100).toFixed(2));
    const rem = bill.amount - bill.paid_amount;
    if (amt <= 0 || amt > rem) bad(`Payment must be between ₹0.01 and ${inr(rem)}.`);
    const payAcc = one('SELECT * FROM accounts WHERE id=? AND tenant_id=? AND active=1', +b.pay_account_id, u.tenant_id) ||
                   one("SELECT * FROM accounts WHERE tenant_id=? AND code='1002'", u.tenant_id);
    const ap = one("SELECT * FROM accounts WHERE tenant_id=? AND code='2001'", u.tenant_id);
    return tx(() => {
      const aStr = (amt / 100).toFixed(2);
      const v = mkVoucher(u, {
        type: 'payment', date: dt, party: bill.vendor_name, party_id: bill.vendor_id,
        narration: `Bill payment: ${bill.bill_no}`, post: true,
        lines: [{ account_id: ap.id, debit: aStr, credit: '' }, { account_id: payAcc.id, debit: '', credit: aStr }]
      });
      run('INSERT INTO bill_payments(tenant_id,bill_id,date,pay_account_id,amount,voucher_id,created_by,created) VALUES(?,?,?,?,?,?,?,?)',
        u.tenant_id, bill.id, dt, payAcc.id, amt, v.id, u.id, now());
      const newPaid = bill.paid_amount + amt;
      const newStatus = newPaid >= bill.amount ? 'Paid' : 'Partial';
      run('UPDATE bills SET paid_amount=?, status=? WHERE id=?', newPaid, newStatus, bill.id);
      return { ok: true, status: newStatus, voucher_no: v.no };
    });
  }],

  /* ---------- Bank Reconciliation ---------- */
  ['GET', /^\/api\/banking$/, null, u => {
    need(u, 'banking');
    return {
      bankAccounts: q('SELECT b.*, a.code, a.name account_name FROM bank_accounts b JOIN accounts a ON a.id=b.account_id WHERE b.tenant_id=?', u.tenant_id),
      transactions: q('SELECT bt.*, v.no matched_voucher_no FROM bank_transactions bt LEFT JOIN vouchers v ON v.id=bt.matched_voucher_id WHERE bt.tenant_id=? ORDER BY bt.date DESC, bt.id DESC LIMIT 300', u.tenant_id),
      rules: q('SELECT r.*, a.code, a.name account_name FROM bank_rules r JOIN accounts a ON a.id=r.account_id WHERE r.tenant_id=? ORDER BY r.id DESC', u.tenant_id)
    };
  }],

  ['POST', /^\/api\/banking\/accounts$/, null, (u, b) => {
    need(u, 'banking');
    const name = String(b.bank_name || '').trim();
    if (!name) bad('Enter a bank name.');
    const acct = one('SELECT id FROM accounts WHERE id=? AND tenant_id=? AND active=1', +b.account_id, u.tenant_id) ||
                 one("SELECT id FROM accounts WHERE tenant_id=? AND code='1002'", u.tenant_id);
    const id = Number(run('INSERT INTO bank_accounts(tenant_id,account_id,bank_name,account_no,ifsc,created) VALUES(?,?,?,?,?,?)',
      u.tenant_id, acct.id, name, String(b.account_no || ''), String(b.ifsc || '').toUpperCase(), now()).lastInsertRowid);
    audit(u, 'bank.account_add', name);
    return { status: 201, body: { id } };
  }],

  ['POST', /^\/api\/banking\/import$/, null, (u, b) => {
    need(u, 'banking');
    if (typeof b.ofx === 'string' && b.ofx.trim()) {
      const parsed = parseOFX(b.ofx);
      if (!parsed.length) bad('No valid OFX transactions found.');
      let ba = b.bank_account_id ? one('SELECT id FROM bank_accounts WHERE id=? AND tenant_id=?', +b.bank_account_id, u.tenant_id) : one('SELECT id FROM bank_accounts WHERE tenant_id=? LIMIT 1', u.tenant_id);
      if (!ba) {
        const acct = one("SELECT id FROM accounts WHERE tenant_id=? AND code='1002'", u.tenant_id);
        ba = { id: Number(run('INSERT INTO bank_accounts(tenant_id,account_id,bank_name,created) VALUES(?,?,?,?)', u.tenant_id, acct.id, 'Primary Bank', now()).lastInsertRowid) };
      }
      parsed.forEach(t => {
        run('INSERT INTO bank_transactions(tenant_id,bank_account_id,date,description,reference,debit,credit,created) VALUES(?,?,?,?,?,?,?,?)',
          u.tenant_id, ba.id, t.date, t.description, t.reference, t.debit, t.credit, now());
      });
      audit(u, 'bank.ofx_import', `${parsed.length} transaction(s)`);
      return { status: 201, body: { ok: true, count: parsed.length } };
    }
    return { status: 201, body: commitImport(u, { ...b, data_type: 'bank_statements' }) };
  }],

  ['POST', /^\/api\/banking\/match$/, null, (u, b) => {
    need(u, 'banking');
    const bt = one('SELECT * FROM bank_transactions WHERE id=? AND tenant_id=?', +b.transaction_id, u.tenant_id);
    if (!bt) throw new E(404, 'Bank transaction not found.');
    if (bt.status === 'Matched') bad('Transaction is already matched.');
    let vid = b.voucher_id ? +b.voucher_id : null;
    if (vid) {
      myVoucher(u, vid);
    } else if (b.account_id) {
      need(u, 'entry');
      const ba = one('SELECT account_id FROM bank_accounts WHERE id=? AND tenant_id=?', bt.bank_account_id, u.tenant_id);
      const bankAccId = ba ? ba.account_id : one("SELECT id FROM accounts WHERE tenant_id=? AND code='1002'", u.tenant_id).id;
      const amt = bt.debit || bt.credit;
      const aStr = (amt / 100).toFixed(2);
      const lines = bt.debit > 0
        ? [{ account_id: bankAccId, debit: aStr, credit: '' }, { account_id: +b.account_id, debit: '', credit: aStr }]
        : [{ account_id: +b.account_id, debit: aStr, credit: '' }, { account_id: bankAccId, debit: '', credit: aStr }];
      const v = mkVoucher(u, { type: bt.debit > 0 ? 'receipt' : 'payment', date: bt.date, narration: bt.description, post: true, lines });
      vid = v.id;
    } else {
      bad('Choose an existing voucher or a ledger account to match.');
    }
    run("UPDATE bank_transactions SET matched_voucher_id=?, status='Matched' WHERE id=?", vid, bt.id);
    audit(u, 'bank.match', `BankTxn #${bt.id} -> Voucher #${vid}`);
    return { ok: true, voucher_id: vid };
  }],

  ['POST', /^\/api\/banking\/rules$/, null, (u, b) => {
    need(u, 'banking');
    const kw = String(b.keyword || '').trim();
    if (!kw) bad('Enter a matching keyword.');
    if (!one('SELECT 1 x FROM accounts WHERE id=? AND tenant_id=? AND active=1', +b.account_id, u.tenant_id)) bad('Choose a valid account.');
    const vtype = VT[b.voucher_type] ? b.voucher_type : 'payment';
    run('INSERT INTO bank_rules(tenant_id,keyword,account_id,voucher_type,created_by) VALUES(?,?,?,?,?)',
      u.tenant_id, kw, +b.account_id, vtype, u.id);
    audit(u, 'bank.rule_add', kw);
    return { status: 201, body: { ok: true } };
  }],

  /* ---------- Imports & Exports ---------- */
  ['GET', /^\/api\/imports$/, null, u => {
    if (!can(u, 'import') && !can(u, 'books')) need(u, 'import');
    return q('SELECT id,data_type,filename,row_count,status,summary_json,created FROM import_batches WHERE tenant_id=? ORDER BY id DESC LIMIT 100', u.tenant_id);
  }],

  ['GET', /^\/api\/imports\/google-sheets-status$/, null, u => {
    need(u, 'import');
    const configured = Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_API_KEY);
    return {
      configured,
      message: configured
        ? 'Google Picker is configured.'
        : 'Google Sheets Picker is not configured in this environment (missing GOOGLE_CLIENT_ID / GOOGLE_API_KEY). Use CSV, Tally XML, or GSTR-2B upload.'
    };
  }],

  ['POST', /^\/api\/imports\/preview$/, null, (u, b) => {
    need(u, 'import');
    const res = validateImport(u, b);
    delete res._valid;
    return res;
  }],

  ['POST', /^\/api\/imports\/commit$/, null, (u, b) => {
    need(u, 'import');
    return { status: 201, body: commitImport(u, b) };
  }],

  ['POST', /^\/api\/imports\/(\d+)\/undo$/, null, (u, _, m) => {
    need(u, 'import');
    return undoImport(u, m[1]);
  }],

  ['GET', /^\/api\/exports\/report\/([a-z-]+)$/, null, (u, _, m, url) => {
    if (m[1] === 'daily-summary') {
      if (!can(u, 'daily_reports') && !can(u, 'reports')) need(u, 'reports');
    } else {
      need(u, 'reports');
    }
    const fmt = (url.searchParams.get('format') || 'csv').toLowerCase();
    const rep = report(u, m[1], url.searchParams);
    if (fmt === 'csv') {
      return { raw: tableToCSV(rep), contentType: 'text/csv; charset=utf-8', filename: `${m[1]}.csv` };
    }
    if (fmt === 'excel' || fmt === 'xls') {
      return { raw: toExcelWorkbook([{ name: rep.title, rep }]), contentType: 'application/vnd.ms-excel; charset=utf-8', filename: `${m[1]}.xls` };
    }
    if (fmt === 'pdf') {
      return { raw: tableToPDF(rep), contentType: 'application/pdf', filename: `${m[1]}.pdf` };
    }
    bad('Supported export formats are csv, excel, and pdf.');
  }],

  ['POST', /^\/api\/exports\/full-books$/, null, (u, b) => {
    need(u, 'export');
    const wb = fullBooksWorkbook(u);
    const job = createExportJob(u, 'full-books', 'excel', wb, 'application/vnd.ms-excel; charset=utf-8', `full-books-${today()}.xls`);
    return { status: 201, body: job };
  }],

  ['GET', /^\/api\/export-jobs\/([a-f0-9]+)$/, null, (u, _, m) => {
    if (!can(u, 'export') && !can(u, 'reports')) need(u, 'export');
    // Tenant-scoped signed download: Tenant A cannot access Tenant B export jobs
    const job = one('SELECT * FROM export_jobs WHERE token=? AND tenant_id=?', m[1], u.tenant_id);
    if (!job || job.expires < Date.now()) throw new E(404, 'Export link not found or expired.');
    return { raw: job.payload_text, contentType: job.content_type, filename: job.filename };
  }],

  /* ---------- India Compliance: GST, TDS, Tamil Nadu ---------- */
  ['GET', /^\/api\/compliance$/, null, u => {
    need(u, 'compliance');
    const tid = u.tenant_id;
    const sales = q(`SELECT no,date,party,party_gstin,invoice_no,place_of_supply,supply_type,taxable_value,cgst,sgst,igst,cess,irn,eway_no FROM vouchers WHERE tenant_id=? AND status='Posted' AND type IN ('sales','credit_note') ORDER BY date DESC`, tid);
    const purchases = q(`SELECT no,date,party,party_gstin,invoice_no,supply_type,taxable_value,cgst,sgst,igst,cess,reverse_charge,itc_eligibility FROM vouchers WHERE tenant_id=? AND status='Posted' AND type IN ('purchase','debit_note') ORDER BY date DESC`, tid);
    const outSum = sales.reduce((a, v) => ({ taxable: a.taxable + v.taxable_value, cgst: a.cgst + v.cgst, sgst: a.sgst + v.sgst, igst: a.igst + v.igst, cess: a.cess + v.cess }), { taxable: 0, cgst: 0, sgst: 0, igst: 0, cess: 0 });
    const inSum = purchases.filter(p => p.itc_eligibility === 'eligible').reduce((a, v) => ({ taxable: a.taxable + v.taxable_value, cgst: a.cgst + v.cgst, sgst: a.sgst + v.sgst, igst: a.igst + v.igst, cess: a.cess + v.cess }), { taxable: 0, cgst: 0, sgst: 0, igst: 0, cess: 0 });

    return {
      gstins: q('SELECT * FROM gstins WHERE tenant_id=? ORDER BY is_primary DESC, id', tid),
      rates: q('SELECT * FROM gst_rates WHERE tenant_id=? ORDER BY rate_bps, effective_from DESC', tid),
      hsnSac: q('SELECT * FROM hsn_sac_codes WHERE tenant_id=? ORDER BY code', tid),
      tdsSections: q('SELECT * FROM tds_sections WHERE tenant_id=? ORDER BY section', tid),
      tdsEntries: q('SELECT * FROM tds_entries WHERE tenant_id=? ORDER BY date DESC, id DESC', tid),
      challans: q('SELECT * FROM tax_challans WHERE tenant_id=? ORDER BY date DESC, id DESC', tid),
      calendar: q('SELECT * FROM compliance_calendar WHERE tenant_id=? ORDER BY due_date', tid),
      gstr2bImports: q('SELECT * FROM gstr2b_imports WHERE tenant_id=? ORDER BY id DESC', tid),
      gstr2bMatches: q('SELECT * FROM gstr2b_matches WHERE tenant_id=? ORDER BY id DESC LIMIT 200', tid),
      gstr1: sales,
      gstr3b: {
        outward: outSum,
        eligibleItc: inSum,
        netPayable: {
          cgst: Math.max(0, outSum.cgst - inSum.cgst),
          sgst: Math.max(0, outSum.sgst - inSum.sgst),
          igst: Math.max(0, outSum.igst - inSum.igst),
          cess: Math.max(0, outSum.cess - inSum.cess)
        }
      }
    };
  }],

  ['POST', /^\/api\/compliance\/gstins$/, null, (u, b) => {
    need(u, 'compliance');
    const gst = validateGSTIN(b.gstin);
    if (!gst) bad('Enter a valid 15-character GSTIN.');
    const reg = ['regular', 'composition', 'qrmp'].includes(b.reg_type) ? b.reg_type : 'regular';
    const st = stateFromGSTIN(gst);
    if (one('SELECT 1 x FROM gstins WHERE tenant_id=? AND gstin=?', u.tenant_id, gst)) throw new E(409, 'GSTIN already added.');
    run('INSERT INTO gstins(tenant_id,gstin,state_code,reg_type,is_primary) VALUES(?,?,?,?,?)', u.tenant_id, gst, st.code, reg, b.is_primary ? 1 : 0);
    audit(u, 'compliance.gstin_add', `${gst} (${reg})`);
    return { status: 201, body: { ok: true, state: st } };
  }],

  ['POST', /^\/api\/compliance\/rates$/, null, (u, b) => {
    need(u, 'compliance');
    const label = String(b.label || '').trim();
    const rateBps = Math.round(parseFloat(b.rate_pct ?? 0) * 100);
    if (!label || isNaN(rateBps) || rateBps < 0 || rateBps > 10000) bad('Enter a valid rate label and percentage.');
    if (!dOk(b.effective_from)) bad('Enter a valid effective-from date.');
    run('INSERT INTO gst_rates(tenant_id,label,rate_bps,effective_from) VALUES(?,?,?,?)', u.tenant_id, label, rateBps, b.effective_from);
    audit(u, 'compliance.rate_add', `${label} (${rateBps / 100}%)`);
    return { status: 201, body: { ok: true } };
  }],

  ['POST', /^\/api\/compliance\/hsn$/, null, (u, b) => {
    need(u, 'compliance');
    const code = String(b.code || '').trim();
    const desc = String(b.description || '').trim();
    const kind = b.kind === 'SAC' ? 'SAC' : 'HSN';
    const rateBps = Math.round(parseFloat(b.rate_pct ?? 0) * 100);
    if (!/^\d{4,8}$/.test(code) || !desc || isNaN(rateBps)) bad('Enter valid 4-8 digit HSN/SAC code, description, and rate.');
    run('INSERT INTO hsn_sac_codes(tenant_id,code,kind,description,rate_bps) VALUES(?,?,?,?,?)', u.tenant_id, code, kind, desc, rateBps);
    audit(u, 'compliance.hsn_add', `${kind} ${code}`);
    return { status: 201, body: { ok: true } };
  }],

  ['POST', /^\/api\/compliance\/tds-sections$/, null, (u, b) => {
    need(u, 'compliance');
    const sec = String(b.section || '').trim().toUpperCase();
    const desc = String(b.description || '').trim();
    const rateBps = Math.round(parseFloat(b.rate_pct ?? 0) * 100);
    const thr = toMinor(b.threshold || 0);
    if (!sec || !desc || isNaN(rateBps) || rateBps < 0) bad('Enter valid TDS section, description, and rate.');
    run('INSERT INTO tds_sections(tenant_id,section,description,rate_bps,threshold) VALUES(?,?,?,?,?) ON CONFLICT(tenant_id,section) DO UPDATE SET description=excluded.description, rate_bps=excluded.rate_bps, threshold=excluded.threshold',
      u.tenant_id, sec, desc, rateBps, thr);
    audit(u, 'compliance.tds_section', `${sec} ${rateBps / 100}%`);
    return { status: 201, body: { ok: true } };
  }],

  ['POST', /^\/api\/compliance\/challans$/, null, (u, b) => {
    need(u, 'compliance');
    need(u, 'entry');
    if (!dOk(b.date)) bad('Enter a valid challan date.');
    const challanNo = String(b.challan_no || '').trim();
    if (!challanNo) bad('Challan number is required.');
    const cashPaid = toMinor(b.cash_paid || 0);
    const creditUtil = toMinor(b.credit_utilised || 0);
    const interest = toMinor(b.interest || 0);
    const lateFee = toMinor(b.late_fee || 0);
    const total = cashPaid + creditUtil + interest + lateFee;
    if (total <= 0) bad('Challan total must be positive.');

    return tx(() => {
      const taxType = String(b.tax_type || 'GST');
      const bank = one("SELECT id FROM accounts WHERE tenant_id=? AND code='1002'", u.tenant_id);
      const liabCode = taxType === 'TDS' ? '2120' : taxType === 'PT' ? '2130' : taxType === 'LWF' ? '2135' : '2100';
      const liab = one('SELECT id FROM accounts WHERE tenant_id=? AND code=?', u.tenant_id, liabCode);
      const lines = [];
      if (cashPaid + creditUtil > 0) lines.push({ account_id: liab.id, debit: ((cashPaid + creditUtil) / 100).toFixed(2), credit: '' });
      if (interest + lateFee > 0) {
        const exp = one("SELECT id FROM accounts WHERE tenant_id=? AND code='5900'", u.tenant_id);
        lines.push({ account_id: exp.id, debit: ((interest + lateFee) / 100).toFixed(2), credit: '' });
      }
      if (creditUtil > 0) {
        const itc = one("SELECT id FROM accounts WHERE tenant_id=? AND code='1200'", u.tenant_id);
        lines.push({ account_id: itc.id, debit: '', credit: (creditUtil / 100).toFixed(2) });
      }
      if (cashPaid + interest + lateFee > 0) {
        lines.push({ account_id: bank.id, debit: '', credit: ((cashPaid + interest + lateFee) / 100).toFixed(2) });
      }
      const v = mkVoucher(u, { type: 'payment', date: b.date, narration: `${taxType} Challan ${challanNo} (${b.period || ''})`, post: true, lines });
      run('INSERT INTO tax_challans(tenant_id,tax_type,period,challan_no,date,cash_paid,credit_utilised,interest,late_fee,voucher_id,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
        u.tenant_id, taxType, String(b.period || ''), challanNo, b.date, cashPaid, creditUtil, interest, lateFee, v.id, u.id);
      if (taxType === 'TDS') {
        run("UPDATE tds_entries SET status='Paid', challan_no=? WHERE tenant_id=? AND status='Deducted'", challanNo, u.tenant_id);
      }
      return { status: 201, body: { ok: true, voucher_no: v.no } };
    });
  }],

  ['POST', /^\/api\/compliance\/gstr2b$/, null, (u, b) => {
    need(u, 'compliance');
    return { status: 201, body: commitImport(u, { ...b, data_type: 'gstr2b' }) };
  }],

  ['POST', /^\/api\/compliance\/calendar\/(\d+)$/, null, (u, b, m) => {
    need(u, 'compliance');
    const item = one('SELECT * FROM compliance_calendar WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!item) throw new E(404, 'Calendar item not found.');
    const st = ['Pending', 'Filed', 'Not Applicable'].includes(b.status) ? b.status : item.status;
    run('UPDATE compliance_calendar SET status=?, notes=? WHERE id=?', st, String(b.notes ?? item.notes ?? ''), item.id);
    audit(u, 'compliance.calendar_update', `${item.title} -> ${st}`);
    return { ok: true };
  }],

  ['GET', /^\/api\/compliance\/gstr1-json$/, null, u => {
    need(u, 'compliance');
    const t = one('SELECT gstin FROM tenants WHERE id=?', u.tenant_id);
    const sales = q(`SELECT no,date,party,party_gstin,invoice_no,place_of_supply,taxable_value,cgst,sgst,igst,cess FROM vouchers WHERE tenant_id=? AND status='Posted' AND type='sales'`, u.tenant_id);
    return {
      gstin: t.gstin || '',
      fp: new Date().toISOString().slice(5, 7) + new Date().toISOString().slice(0, 4),
      b2b: sales.filter(s => s.party_gstin).map(s => ({
        ctin: s.party_gstin,
        inv: [{ inum: s.invoice_no || s.no, idt: dmy(s.date), val: (s.taxable_value + s.cgst + s.sgst + s.igst + s.cess) / 100, pos: s.place_of_supply || '33', txval: s.taxable_value / 100, camt: s.cgst / 100, samt: s.sgst / 100, iamt: s.igst / 100 }]
      })),
      b2cs: sales.filter(s => !s.party_gstin).map(s => ({
        pos: s.place_of_supply || '33', txval: s.taxable_value / 100, camt: s.cgst / 100, samt: s.sgst / 100, iamt: s.igst / 100
      }))
    };
  }],

  /* ---------- Reports ---------- */
  ['GET', /^\/api\/reports\/([a-z-]+)$/, null, (u, _, m, url) => {
    if (m[1] === 'daily-summary') {
      if (!can(u, 'daily_reports') && !can(u, 'reports')) need(u, 'reports');
    } else {
      need(u, 'reports');
    }
    return report(u, m[1], url.searchParams);
  }],

  /* ---------- Users & Invitations ---------- */
  ['GET', /^\/api\/users$/, null, u => {
    need(u, 'users');
    return q('SELECT id,name,email,role,active,mfa_enabled,last_login FROM users WHERE tenant_id=? ORDER BY id', u.tenant_id);
  }],

  ['POST', /^\/api\/users$/, null, (u, b) => {
    need(u, 'users');
    const email = String(b.email || '').trim().toLowerCase();
    if (!['admin', 'bookkeeper', 'ca', 'viewer'].includes(b.role)) bad('Choose a valid role.');
    if (b.role === 'admin' && u.role !== 'owner') throw new E(403, 'Only the Owner can add an Admin.');
    if (!String(b.name || '').trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) bad('Enter a name and a valid email address.');
    if (String(b.password || '').length < 8) bad('Initial password must be at least 8 characters.');
    if (String(b.password || '').length > MAX_PW_LEN) bad(`Initial password must be at most ${MAX_PW_LEN} characters.`);
    if (one('SELECT 1 x FROM users WHERE email=?', email)) throw new E(409, 'A user with this email already exists.');
    run('INSERT INTO users(tenant_id,email,name,role,pw,invited_by,invited_at) VALUES(?,?,?,?,?,?,?)',
      u.tenant_id, email, String(b.name).trim(), b.role, hash(b.password), u.id, now());
    audit(u, 'user.create', `${email} as ${b.role}`);
    return { status: 201, body: { ok: true } };
  }],

  ['POST', /^\/api\/users\/(\d+)\/role$/, null, (u, b, m) => {
    need(u, 'users');
    const target = one('SELECT * FROM users WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!target) throw new E(404, 'User not found.');
    if (target.role === 'owner') throw new E(403, 'Owner role cannot be reassigned.');
    if (target.role === 'admin' && u.role !== 'owner') throw new E(403, 'Only the Owner can modify an Admin.');
    if (!['admin', 'bookkeeper', 'ca', 'viewer'].includes(b.role)) bad('Choose a valid role.');
    if (b.role === 'admin' && u.role !== 'owner') throw new E(403, 'Only the Owner can assign Admin.');
    run('UPDATE users SET role=? WHERE id=?', b.role, target.id);
    audit(u, 'user.role_change', `${target.email}: ${target.role} -> ${b.role}`);
    return { ok: true };
  }],

  ['POST', /^\/api\/users\/(\d+)\/status$/, null, (u, b, m) => {
    need(u, 'users');
    const target = one('SELECT * FROM users WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!target) throw new E(404, 'User not found.');
    if (target.id === u.id) bad('You cannot deactivate your own account.');
    if (target.role === 'owner') throw new E(403, 'Owner account cannot be deactivated.');
    if (target.role === 'admin' && u.role !== 'owner') throw new E(403, 'Only the Owner can deactivate an Admin.');
    const next = b.active ? 1 : 0;
    run('UPDATE users SET active=? WHERE id=?', next, target.id);
    if (!next) run('DELETE FROM sessions WHERE user_id=?', target.id);
    audit(u, 'user.status', `${target.email} active=${next}`);
    return { ok: true };
  }],

  ['GET', /^\/api\/invitations$/, null, u => {
    need(u, 'users');
    return q('SELECT id,email,name,role,status,created,expires FROM invitations WHERE tenant_id=? ORDER BY id DESC', u.tenant_id);
  }],

  ['POST', /^\/api\/invitations$/, null, (u, b) => {
    need(u, 'users');
    const email = String(b.email || '').trim().toLowerCase();
    if (!['admin', 'bookkeeper', 'ca', 'viewer'].includes(b.role)) bad('Choose a valid role.');
    if (b.role === 'admin' && u.role !== 'owner') throw new E(403, 'Only the Owner can invite an Admin.');
    if (!String(b.name || '').trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) bad('Enter a name and valid email.');
    if (one('SELECT 1 x FROM users WHERE email=?', email)) throw new E(409, 'A user with this email already exists.');
    const token = crypto.randomBytes(20).toString('hex');
    run('INSERT INTO invitations(tenant_id,email,name,role,token,invited_by,created,expires) VALUES(?,?,?,?,?,?,?,?)',
      u.tenant_id, email, String(b.name).trim(), b.role, sha(token), u.id, now(), Date.now() + 7 * 86400000);
    audit(u, 'user.invite', `${email} as ${b.role}`);
    return { status: 201, body: { token, email, role: b.role } };
  }],

  /* ---------- Settings & Periods ---------- */
  ['GET', /^\/api\/settings$/, null, u => {
    need(u, 'lock');
    const t = one('SELECT name,gstin,pan,tan,state_code,template,basis,lock_date,pt_applicable,lwf_applicable,weekly_summary_email FROM tenants WHERE id=?', u.tenant_id);
    const periods = q('SELECT * FROM fiscal_periods WHERE tenant_id=? ORDER BY start_date DESC', u.tenant_id);
    return { ...t, periods };
  }],

  ['POST', /^\/api\/settings$/, null, (u, b) => {
    need(u, 'settings');
    const cur = one('SELECT * FROM tenants WHERE id=?', u.tenant_id);
    const name = String(b.name ?? cur.name).trim();
    if (!name) bad('Business name cannot be empty.');
    const gst = b.gstin !== undefined ? (b.gstin ? validateGSTIN(b.gstin) : null) : cur.gstin;
    if (b.gstin && !gst) bad('Enter a valid 15-character GSTIN.');
    const pan = b.pan !== undefined ? (b.pan ? validatePAN(b.pan) : null) : cur.pan;
    if (b.pan && !pan) bad('Enter a valid 10-character PAN.');
    const tan = b.tan !== undefined ? (b.tan ? validateTAN(b.tan) : null) : cur.tan;
    if (b.tan && !tan) bad('Enter a valid 10-character TAN.');
    const basis = ['Accrual', 'Cash'].includes(b.basis) ? b.basis : cur.basis;
    const ptApp = b.pt_applicable === undefined ? cur.pt_applicable : (b.pt_applicable ? 1 : 0);
    const lwfApp = b.lwf_applicable === undefined ? cur.lwf_applicable : (b.lwf_applicable ? 1 : 0);
    run('UPDATE tenants SET name=?, gstin=?, pan=?, tan=?, basis=?, pt_applicable=?, lwf_applicable=? WHERE id=?',
      name, gst, pan, tan, basis, ptApp, lwfApp, u.tenant_id);
    audit(u, 'settings.update', `${name} (${basis})`);
    return { ok: true };
  }],

  ['POST', /^\/api\/lock$/, null, (u, b) => {
    need(u, 'lock');
    if (!dOk(b.date)) bad('Enter a valid date.');
    const o = one('SELECT lock_date FROM tenants WHERE id=?', u.tenant_id).lock_date;
    run('UPDATE tenants SET lock_date=? WHERE id=?', b.date, u.tenant_id);
    audit(u, 'period.lock', `${o || 'none'} -> ${b.date}`);
    return { ok: true };
  }],

  ['POST', /^\/api\/periods$/, null, (u, b) => {
    need(u, 'lock');
    if (!dOk(b.start_date) || !dOk(b.end_date) || b.start_date >= b.end_date) bad('Enter valid start and end dates.');
    const label = String(b.label || fyRange(b.start_date).label).trim();
    run('INSERT OR IGNORE INTO fiscal_periods(tenant_id,label,start_date,end_date) VALUES(?,?,?,?)',
      u.tenant_id, label, b.start_date, b.end_date);
    audit(u, 'period.create', label);
    return { status: 201, body: { ok: true } };
  }],

  ['POST', /^\/api\/periods\/(\d+)\/lock$/, null, (u, b, m) => {
    need(u, 'lock');
    const fp = one('SELECT * FROM fiscal_periods WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!fp) throw new E(404, 'Period not found.');
    const locked = b.locked ? 1 : 0;
    run('UPDATE fiscal_periods SET locked=?, locked_by=?, locked_at=? WHERE id=?', locked, u.id, now(), fp.id);
    audit(u, locked ? 'period.lock' : 'period.unlock', fp.label);
    return { ok: true };
  }],

  /* ---------- Billing (Owner only) ---------- */
  ['GET', /^\/api\/billing$/, null, u => {
    need(u, 'billing');
    const sub = one('SELECT * FROM subscriptions WHERE tenant_id=?', u.tenant_id);
    const plans = q('SELECT code,name,price_inr,max_users,features_json FROM platform_plans WHERE active=1 ORDER BY price_inr');
    const rz = Boolean(process.env.RAZORPAY_KEY_ID);
    const st = Boolean(process.env.STRIPE_SECRET_KEY);
    return {
      configured: rz || st,
      providers: { razorpay: rz, stripe: st },
      subscription: sub,
      plans: plans.map(p => ({ ...p, features: JSON.parse(p.features_json) })),
      message: (rz || st)
        ? 'Payment gateway connected.'
        : 'Subscription billing gateway (Razorpay for India / Stripe for international) is not configured yet.'
    };
  }],

  ['POST', /^\/api\/billing\/plan$/, null, (u, b) => {
    need(u, 'billing');
    const plan = one('SELECT * FROM platform_plans WHERE code=? AND active=1', String(b.plan_code || ''));
    if (!plan) bad('Select a valid subscription plan.');
    const provider = b.provider === 'stripe' ? 'stripe' : 'razorpay';
    run('UPDATE tenants SET plan=? WHERE id=?', plan.code, u.tenant_id);
    run('INSERT INTO subscriptions(tenant_id,plan_code,status,provider) VALUES(?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET plan_code=excluded.plan_code, provider=excluded.provider',
      u.tenant_id, plan.code, 'trial', provider);
    audit(u, 'billing.plan_select', `${plan.code} (${provider})`);
    return { ok: true, plan: plan.code };
  }],

  /* ---------- Audit ---------- */
  ['GET', /^\/api\/audit$/, null, u => {
    need(u, 'audit');
    return q('SELECT a.ts,a.action,a.detail,u.name actor FROM audit a LEFT JOIN users u ON u.id=a.actor WHERE a.tenant_id=? ORDER BY a.id DESC LIMIT 200', u.tenant_id);
  }],

  /* ---------- Platform Admin Console ---------- */
  ['GET', /^\/api\/platform\/overview$/, null, u => {
    need(u, 'platform');
    return dashboard(u);
  }],

  ['GET', /^\/api\/platform\/tenants$/, null, u => {
    need(u, 'platform');
    return q(
      `SELECT t.id,t.name,t.template,t.state_code,t.plan,t.sub_status,t.created,
        (SELECT COUNT(*) FROM users WHERE tenant_id=t.id) users
       FROM tenants t ORDER BY t.id`
    );
  }],

  ['GET', /^\/api\/platform\/plans$/, null, u => {
    need(u, 'platform');
    return q('SELECT id,code,name,price_inr,max_users,features_json,active FROM platform_plans ORDER BY price_inr');
  }],

  ['POST', /^\/api\/platform\/plans$/, null, (u, b) => {
    need(u, 'platform');
    const code = String(b.code || '').trim().toLowerCase();
    const name = String(b.name || '').trim();
    const price = toMinor(b.price_inr || 0);
    const maxUsers = Math.max(1, parseInt(b.max_users || 5, 10) || 5);
    if (!code || !name) bad('Enter plan code and name.');
    const feat = Array.isArray(b.features) ? b.features : String(b.features || '').split(',').map(s => s.trim()).filter(Boolean);
    run('INSERT INTO platform_plans(code,name,price_inr,max_users,features_json) VALUES(?,?,?,?,?) ON CONFLICT(code) DO UPDATE SET name=excluded.name, price_inr=excluded.price_inr, max_users=excluded.max_users, features_json=excluded.features_json',
      code, name, price, maxUsers, JSON.stringify(feat));
    audit(u, 'platform.plan_save', `${code} (${inr(price)})`, null);
    return { status: 201, body: { ok: true } };
  }],

  ['GET', /^\/api\/platform\/templates$/, null, u => {
    need(u, 'platform');
    return q('SELECT id,name,description,version FROM templates ORDER BY id').map(t => ({
      ...t,
      account_count: one('SELECT COUNT(*) n FROM template_accounts WHERE template_id=?', t.id).n
    }));
  }],

  ['POST', /^\/api\/platform\/templates$/, null, (u, b) => {
    need(u, 'platform');
    const n = String(b.name || '').trim();
    const d = String(b.description || '').trim();
    if (!n || !d) bad('Enter a template name and description.');
    const x = one('SELECT id,version FROM templates WHERE name=?', n);
    if (x) run('UPDATE templates SET description=?,version=version+1 WHERE name=?', d, n);
    else run('INSERT INTO templates(name,description) VALUES(?,?)', n, d);
    audit(u, 'template.save', n, null);
    return { status: 201, body: { ok: true } };
  }],

  ['GET', /^\/api\/platform\/settings$/, null, u => {
    need(u, 'platform');
    return q('SELECT key,value FROM platform_settings ORDER BY key');
  }],

  ['POST', /^\/api\/platform\/settings$/, null, (u, b) => {
    need(u, 'platform');
    const k = String(b.key || '').trim();
    const v = String(b.value ?? '').trim();
    if (!k) bad('Setting key is required.');
    run('INSERT INTO platform_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', k, v);
    audit(u, 'platform.setting_save', `${k}=${v}`, null);
    return { ok: true };
  }],

  ['GET', /^\/api\/platform\/audit$/, null, u => {
    need(u, 'platform');
    return q('SELECT a.ts,a.action,a.detail,u.name actor FROM audit a LEFT JOIN users u ON u.id=a.actor WHERE a.tenant_id IS NULL ORDER BY a.id DESC LIMIT 200');
  }],

  /* ---------- Permanent Delete Endpoints (Mutable Records Only) ---------- */
  ['DELETE', /^\/api\/platform\/tenants\/(\d+)$/, null, (u, _, m) => {
    need(u, 'platform');
    const tid = +m[1];
    const t = one('SELECT * FROM tenants WHERE id=?', tid);
    if (!t) throw new E(404, 'Tenant not found.');
    if (one("SELECT 1 x FROM vouchers WHERE tenant_id=? AND status='Posted'", tid)) {
      throw new E(409, 'This tenant has posted ledger entries that cannot be permanently deleted.');
    }
    tx(() => {
      const uids = q('SELECT id FROM users WHERE tenant_id=?', tid).map(r => r.id);
      uids.forEach(uid => {
        run('DELETE FROM sessions WHERE user_id=?', uid);
        run('DELETE FROM dashboard_layouts WHERE user_id=?', uid);
        run('DELETE FROM password_resets WHERE user_id=?', uid);
      });
      const draftIds = q("SELECT id FROM vouchers WHERE tenant_id=? AND status<>'Posted'", tid).map(r => r.id);
      draftIds.forEach(vid => run('DELETE FROM lines WHERE voucher_id=?', vid));
      run("DELETE FROM vouchers WHERE tenant_id=? AND status<>'Posted'", tid);
      [
        'accounts', 'tenant_templates', 'invitations', 'fiscal_periods', 'parties',
        'recurring_journals', 'expenses', 'bill_payments', 'bills', 'bank_transactions',
        'bank_rules', 'bank_accounts', 'gstr2b_matches', 'gstr2b_imports', 'gst_rates',
        'hsn_sac_codes', 'gstins', 'tax_challans', 'tds_entries', 'tds_sections',
        'compliance_calendar', 'import_batches', 'export_jobs', 'alert_rules', 'subscriptions',
        'users'
      ].forEach(tbl => run(`DELETE FROM ${tbl} WHERE tenant_id=?`, tid));
      run('DELETE FROM tenants WHERE id=?', tid);
      audit(u, 'platform.tenant_delete', `${t.name} (#${tid})`, null);
    });
    return { ok: true };
  }],

  ['DELETE', /^\/api\/platform\/plans\/(\d+)$/, null, (u, _, m) => {
    need(u, 'platform');
    const row = one('SELECT * FROM platform_plans WHERE id=?', +m[1]);
    if (!row) throw new E(404, 'Plan not found.');
    run('DELETE FROM platform_plans WHERE id=?', row.id);
    audit(u, 'platform.plan_delete', row.code, null);
    return { ok: true };
  }],

  ['DELETE', /^\/api\/platform\/templates\/(\d+)$/, null, (u, _, m) => {
    need(u, 'platform');
    const row = one('SELECT * FROM templates WHERE id=?', +m[1]);
    if (!row) throw new E(404, 'Template not found.');
    run('DELETE FROM templates WHERE id=?', row.id);
    audit(u, 'platform.template_delete', row.name, null);
    return { ok: true };
  }],

  ['DELETE', /^\/api\/platform\/settings\/([^/]+)$/, null, (u, _, m) => {
    need(u, 'platform');
    let key = '';
    try { key = decodeURIComponent(m[1]).trim(); } catch { bad('Invalid setting key.'); }
    const row = one('SELECT * FROM platform_settings WHERE key=?', key);
    if (!row) throw new E(404, 'Setting not found.');
    run('DELETE FROM platform_settings WHERE key=?', key);
    audit(u, 'platform.setting_delete', key, null);
    return { ok: true };
  }],

  ['DELETE', /^\/api\/accounts\/(\d+)$/, null, (u, _, m) => {
    need(u, 'coa');
    const acc = one('SELECT * FROM accounts WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!acc) throw new E(404, 'Account not found.');
    if (acc.sys) throw new E(400, 'System locked accounts cannot be removed.');
    if (one('SELECT 1 x FROM lines WHERE account_id=?', acc.id)) throw new E(409, 'Accounts with ledger postings cannot be removed. Deactivate it instead.');
    if (one('SELECT 1 x FROM expenses WHERE (category_account_id=? OR pay_account_id=?) AND tenant_id=?', acc.id, acc.id, u.tenant_id)) throw new E(409, 'Account is used by recorded expenses and cannot be removed.');
    if (one('SELECT 1 x FROM bank_rules WHERE account_id=? AND tenant_id=?', acc.id, u.tenant_id)) throw new E(409, 'Account is used by a bank rule and cannot be removed.');
    if (one('SELECT 1 x FROM bank_accounts WHERE account_id=? AND tenant_id=?', acc.id, u.tenant_id)) throw new E(409, 'Account is linked to a bank account and cannot be removed.');
    if (one('SELECT 1 x FROM bill_payments WHERE pay_account_id=? AND tenant_id=?', acc.id, u.tenant_id)) throw new E(409, 'Account is used by bill payments and cannot be removed.');
    run('DELETE FROM accounts WHERE id=? AND tenant_id=?', acc.id, u.tenant_id);
    audit(u, 'account.delete', `${acc.code} ${acc.name}`);
    return { ok: true };
  }],

  ['DELETE', /^\/api\/coa\/private-templates\/(\d+)$/, null, (u, _, m) => {
    need(u, 'coa');
    const row = one('SELECT * FROM tenant_templates WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!row) throw new E(404, 'Private template not found.');
    run('DELETE FROM tenant_templates WHERE id=? AND tenant_id=?', row.id, u.tenant_id);
    audit(u, 'coa.private_template_delete', row.name);
    return { ok: true };
  }],

  ['DELETE', /^\/api\/recurring-journals\/(\d+)$/, null, (u, _, m) => {
    need(u, 'entry');
    const row = one('SELECT * FROM recurring_journals WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!row) throw new E(404, 'Recurring journal not found.');
    run('DELETE FROM recurring_journals WHERE id=? AND tenant_id=?', row.id, u.tenant_id);
    audit(u, 'recurring.delete', row.name);
    return { ok: true };
  }],

  ['DELETE', /^\/api\/parties\/(\d+)$/, null, (u, _, m) => {
    need(u, 'parties');
    const row = one('SELECT * FROM parties WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!row) throw new E(404, 'Customer or vendor not found.');
    run('DELETE FROM parties WHERE id=? AND tenant_id=?', row.id, u.tenant_id);
    audit(u, 'party.delete', `${row.kind}: ${row.name}`);
    return { ok: true };
  }],

  ['DELETE', /^\/api\/expenses\/(\d+)$/, null, (u, _, m) => {
    need(u, 'entry');
    const row = one('SELECT * FROM expenses WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!row) throw new E(404, 'Expense not found.');
    run('DELETE FROM expenses WHERE id=? AND tenant_id=?', row.id, u.tenant_id);
    audit(u, 'expense.delete', `${row.vendor_name || 'Expense'} (${inr(row.amount)})`);
    return { ok: true };
  }],

  ['DELETE', /^\/api\/bills\/(\d+)$/, null, (u, _, m) => {
    need(u, 'entry');
    const row = one('SELECT * FROM bills WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!row) throw new E(404, 'Vendor bill not found.');
    tx(() => {
      run('DELETE FROM bill_payments WHERE bill_id=? AND tenant_id=?', row.id, u.tenant_id);
      run('DELETE FROM bills WHERE id=? AND tenant_id=?', row.id, u.tenant_id);
      audit(u, 'bill.delete', `${row.bill_no} (${row.vendor_name})`);
    });
    return { ok: true };
  }],

  ['DELETE', /^\/api\/banking\/transactions\/(\d+)$/, null, (u, _, m) => {
    need(u, 'banking');
    const row = one('SELECT * FROM bank_transactions WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!row) throw new E(404, 'Bank transaction not found.');
    run('DELETE FROM bank_transactions WHERE id=? AND tenant_id=?', row.id, u.tenant_id);
    audit(u, 'banking.txn_delete', `${row.date} ${row.description}`);
    return { ok: true };
  }],

  ['DELETE', /^\/api\/banking\/rules\/(\d+)$/, null, (u, _, m) => {
    need(u, 'banking');
    const row = one('SELECT * FROM bank_rules WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!row) throw new E(404, 'Bank rule not found.');
    run('DELETE FROM bank_rules WHERE id=? AND tenant_id=?', row.id, u.tenant_id);
    audit(u, 'banking.rule_delete', row.keyword);
    return { ok: true };
  }],

  ['DELETE', /^\/api\/imports\/(\d+)$/, null, (u, _, m) => {
    need(u, 'import');
    const row = one('SELECT * FROM import_batches WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!row) throw new E(404, 'Import batch not found.');
    run('DELETE FROM import_batches WHERE id=? AND tenant_id=?', row.id, u.tenant_id);
    audit(u, 'import.delete', `${row.filename} (#${row.id})`);
    return { ok: true };
  }],

  ['DELETE', /^\/api\/compliance\/calendar\/(\d+)$/, null, (u, _, m) => {
    need(u, 'compliance');
    const row = one('SELECT * FROM compliance_calendar WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!row) throw new E(404, 'Compliance item not found.');
    run('DELETE FROM compliance_calendar WHERE id=? AND tenant_id=?', row.id, u.tenant_id);
    audit(u, 'compliance.calendar_delete', row.title);
    return { ok: true };
  }],

  ['DELETE', /^\/api\/compliance\/tds-sections\/(\d+)$/, null, (u, _, m) => {
    need(u, 'compliance');
    const row = one('SELECT * FROM tds_sections WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!row) throw new E(404, 'TDS section not found.');
    run('DELETE FROM tds_sections WHERE id=? AND tenant_id=?', row.id, u.tenant_id);
    audit(u, 'compliance.tds_delete', row.section);
    return { ok: true };
  }],

  ['DELETE', /^\/api\/compliance\/gstr2b-matches\/(\d+)$/, null, (u, _, m) => {
    need(u, 'compliance');
    const row = one('SELECT * FROM gstr2b_matches WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!row) throw new E(404, 'GSTR-2B match not found.');
    run('DELETE FROM gstr2b_matches WHERE id=? AND tenant_id=?', row.id, u.tenant_id);
    audit(u, 'compliance.gstr2b_delete', `${row.supplier_gstin} ${row.invoice_no}`);
    return { ok: true };
  }],

  ['DELETE', /^\/api\/compliance\/gstins\/(\d+)$/, null, (u, _, m) => {
    need(u, 'compliance');
    const row = one('SELECT * FROM gstins WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!row) throw new E(404, 'GSTIN not found.');
    run('DELETE FROM gstins WHERE id=? AND tenant_id=?', row.id, u.tenant_id);
    audit(u, 'compliance.gstin_delete', row.gstin);
    return { ok: true };
  }],

  ['DELETE', /^\/api\/users\/(\d+)$/, null, (u, _, m) => {
    need(u, 'users');
    const target = one('SELECT * FROM users WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!target) throw new E(404, 'User not found.');
    if (target.role === 'owner') throw new E(400, 'The workspace Owner cannot be removed.');
    if (target.id === u.id) throw new E(400, 'You cannot remove your own account.');
    if (target.role === 'admin' && u.role !== 'owner') throw new E(403, 'Only the Owner can remove a Business Admin.');
    if (one('SELECT 1 x FROM vouchers WHERE created_by=? AND tenant_id=?', target.id, u.tenant_id)) {
      throw new E(409, 'This user created ledger vouchers and cannot be permanently deleted. Deactivate them instead.');
    }
    tx(() => {
      run('DELETE FROM sessions WHERE user_id=?', target.id);
      run('DELETE FROM dashboard_layouts WHERE user_id=?', target.id);
      run('DELETE FROM password_resets WHERE user_id=?', target.id);
      run('DELETE FROM users WHERE id=? AND tenant_id=?', target.id, u.tenant_id);
      audit(u, 'user.delete', target.email);
    });
    return { ok: true };
  }],

  ['DELETE', /^\/api\/invitations\/(\d+)$/, null, (u, _, m) => {
    need(u, 'users');
    const row = one('SELECT * FROM invitations WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!row) throw new E(404, 'Invitation not found.');
    run('DELETE FROM invitations WHERE id=? AND tenant_id=?', row.id, u.tenant_id);
    audit(u, 'invitation.delete', row.email);
    return { ok: true };
  }],

  ['DELETE', /^\/api\/periods\/(\d+)$/, null, (u, _, m) => {
    need(u, 'lock');
    const row = one('SELECT * FROM fiscal_periods WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!row) throw new E(404, 'Fiscal period not found.');
    if (row.locked) throw new E(400, 'Unlock the fiscal period before removing it.');
    run('DELETE FROM fiscal_periods WHERE id=? AND tenant_id=?', row.id, u.tenant_id);
    audit(u, 'period.delete', row.label);
    return { ok: true };
  }]
];

const readBody = req => new Promise((ok, no) => {
  let s = '';
  req.on('data', c => {
    s += c;
    if (s.length > 2e6) { no(new E(413, 'Too large.')); req.destroy(); }
  });
  req.on('end', () => ok(s));
});

const BASE_SEC_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()'
};
const HTML_CSP = `default-src 'self'; script-src 'self' 'unsafe-inline' https://www.gstatic.com https://apis.google.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob: https://*.googleusercontent.com; connect-src 'self' https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://www.googleapis.com https://firebase.googleapis.com https://firebaseinstallations.googleapis.com https://*.firebaseio.com https://www.gstatic.com; frame-src 'self' https://${FIREBASE_PROJECT_ID}.firebaseapp.com https://accounts.google.com; base-uri 'self'; form-action 'self'; object-src 'none'`;
const secHeaders = (req, extra = {}, isHtml = false) => ({
  ...BASE_SEC_HEADERS,
  ...(isHttps(req) ? { 'Strict-Transport-Security': 'max-age=31536000; includeSubDomains' } : {}),
  ...(isHtml ? { 'Content-Security-Policy': HTML_CSP } : {}),
  ...extra
});

const send = (res, req, code, obj, h = {}) => {
  res.writeHead(code, secHeaders(req, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...h }));
  res.end(JSON.stringify(obj));
};

const PAGES = { '/': 'index.html', '/app': 'app.html' };
const STATIC_ASSETS = {
  '/firebase.js': ['firebase.js', 'text/javascript; charset=utf-8'],
  '/loading.js': ['loading.js', 'text/javascript; charset=utf-8'],
  '/loading.css': ['loading.css', 'text/css; charset=utf-8']
};

pruneExpiredSecurityRows();
setInterval(pruneExpiredSecurityRows, 10 * 60 * 1000).unref();

const srv = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    const p = url.pathname.replace(/(.)\/$/, '$1');
    if (!p.startsWith('/api/')) {
      if ((req.method === 'GET' || req.method === 'HEAD') && STATIC_ASSETS[p]) {
        const [fileName, contentType] = STATIC_ASSETS[p];
        const asset = fs.readFileSync(path.join(__dirname, 'public', fileName));
        res.writeHead(200, secHeaders(req, { 'Content-Type': contentType, 'Content-Length': asset.length, 'Cache-Control': 'no-cache' }));
        return res.end(req.method === 'HEAD' ? undefined : asset);
      }
      if ((req.method === 'GET' || req.method === 'HEAD') && PAGES[p]) {
        const html = fs.readFileSync(path.join(__dirname, 'public', PAGES[p]));
        res.writeHead(200, secHeaders(req, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': html.length }, true));
        return res.end(req.method === 'HEAD' ? undefined : html);
      }
      return send(res, req, 404, { error: 'Not found.' });
    }

    const hit = routes.find(r => (r[0] === req.method || (req.method === 'HEAD' && r[0] === 'GET' && p === '/api/health')) && r[1].test(p));
    if (!hit) return send(res, req, routes.some(r => r[1].test(p)) ? 405 : 404, { error: 'Not found.' });

    let body = {};
    if (req.method === 'POST') {
      if (!/application\/json/.test(req.headers['content-type'] || '')) throw new E(415, 'JSON required.');
      try { body = JSON.parse((await readBody(req)) || '{}'); }
      catch (e) { if (e instanceof E) throw e; bad('Invalid JSON.'); }
    }

    const pub = hit[2] === PUB;
    if (!pub && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) verifyCsrf(req);
    const u = pub ? null : authUser(req);
    if (!pub && !u) throw new E(401, 'Please sign in.');

    const r = await hit[3](u, body, hit[1].exec(p), url, req);
    if (r && r.raw !== undefined) {
      res.writeHead(r.status || 200, secHeaders(req, {
        'Content-Type': r.contentType || 'application/octet-stream',
        'Content-Disposition': `attachment; filename="${String(r.filename || 'export').replace(/["\r\n]/g, '')}"`,
        'Cache-Control': 'no-store'
      }));
      return res.end(r.raw);
    }
    if (req.method === 'HEAD') {
      res.writeHead(200, secHeaders(req, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }));
      return res.end();
    }
    if (r && r.body !== undefined) send(res, req, r.status || 200, r.body, r.headers);
    else send(res, req, 200, r);
  } catch (e) {
    if (e instanceof E) send(res, req, e.s, e.retryAfter ? { error: e.message, retry_after: e.retryAfter } : { error: e.message });
    else { console.error(e); send(res, req, 500, { error: 'Something went wrong.' }); }
  }
}).listen(PORT, '0.0.0.0', () => console.log('ABLE Heat Engineering running on http://localhost:' + PORT));

const shutdown = () => {
  srv.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 200).unref();
};
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
