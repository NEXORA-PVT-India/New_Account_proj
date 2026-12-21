'use strict';
// ABLE Heat Engineering – Accounts and Bookkeeping backend. No npm dependencies (Node 22.13+).
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const { db, q, one, run, tx, now, today, audit, seedTenantDefaults, cleanupExpired } = require('./lib/db');
const {
  GST_STATES, validateGSTIN, validateIFSC, validatePAN, validateTAN, validatePIN, stateFromGSTIN,
  inr, dmy, fyRange
} = require('./lib/india');
const { E, bad, R, TITLE, ROLE_DESCRIPTIONS, NAV, can, need } = require('./lib/roles');
const { VT, dOk, toMinor, lockedReason, mkVoucher, myVoucher, balances, report, dashboard, nextRunDate } = require('./lib/ledger');
const {
  parseOFX, validateImport, commitImport, undoImport,
  tableToCSV, toExcelWorkbook, tableToPDF, fullBooksWorkbook, createExportJob, sha
} = require('./lib/import_export');

const PORT = process.env.PORT || 3000;
const HOST = process.env.HOST || undefined;
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const TRUST_PROXY = process.env.TRUST_PROXY === '1' || process.env.TRUST_PROXY === 'true';

const isSecureReq = req => Boolean(
  process.env.COOKIE_SECURE === '1' ||
  (req && req.socket && req.socket.encrypted) ||
  (TRUST_PROXY && req && String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https')
);

const securityHeaders = req => {
  const h = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
  };
  if (isSecureReq(req)) {
    h['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
  }
  return h;
};

/* ---------- simple sliding-window rate limiter ---------- */
const rateBuckets = new Map();
function clientIp(req) {
  if (TRUST_PROXY && req.headers['x-forwarded-for']) {
    return String(req.headers['x-forwarded-for']).split(',')[0].trim();
  }
  return req.socket?.remoteAddress || 'unknown';
}
function checkRateLimit(bucket, maxHits, windowMs) {
  const ts = Date.now();
  if (rateBuckets.size > 5000) {
    for (const [k, arr] of rateBuckets) {
      const kept = arr.filter(t => ts - t < windowMs);
      if (kept.length) rateBuckets.set(k, kept);
      else rateBuckets.delete(k);
    }
  }
  const arr = (rateBuckets.get(bucket) || []).filter(t => ts - t < windowMs);
  if (arr.length >= maxHits) {
    throw new E(429, 'Too many attempts. Please wait a minute and try again.');
  }
  arr.push(ts);
  rateBuckets.set(bucket, arr);
}

/* ---------- auth & crypto helpers ---------- */
const hash = pw => {
  const s = crypto.randomBytes(16);
  return s.toString('hex') + ':' + crypto.scryptSync(pw, s, 32).toString('hex');
};
const DUMMY_HASH = hash('dummy-timing-equalizer-value');
const verify = (pw, st) => {
  if (typeof st !== 'string' || !st.includes(':')) return false;
  const [s, h] = st.split(':');
  if (!/^[a-f0-9]+$/i.test(s) || !/^[a-f0-9]+$/i.test(h)) return false;
  const expected = Buffer.from(h, 'hex');
  const actual = crypto.scryptSync(pw, Buffer.from(s, 'hex'), 32);
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(actual, expected);
};
const checkPasswordPolicy = pw => {
  const s = String(pw || '');
  if (s.length < 8) bad('Password must be at least 8 characters.');
  if (s.length > 128) bad('Password must be at most 128 characters.');
  return s;
};
const validEmail = e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) && e.length <= 160;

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
function verifyTOTP(secret, code, lastStep = null) {
  const clean = String(code || '').trim();
  if (!/^\d{6}$/.test(clean) || !secret) return { ok: false, step: null };
  const key = fromBase32(secret);
  if (!key.length) return { ok: false, step: null };
  const curStep = Math.floor(Date.now() / 30000);
  const cleanBuf = Buffer.from(clean);
  for (const offset of [-1, 0, 1]) {
    const step = curStep + offset;
    if (lastStep !== null && step <= lastStep) continue;
    const buf = Buffer.alloc(8);
    buf.writeBigUInt64BE(BigInt(step));
    const hmac = crypto.createHmac('sha1', key).update(buf).digest();
    const pos = hmac[hmac.length - 1] & 0x0f;
    const num = ((hmac[pos] & 0x7f) << 24) | ((hmac[pos + 1] & 0xff) << 16) | ((hmac[pos + 2] & 0xff) << 8) | (hmac[pos + 3] & 0xff);
    const cand = Buffer.from(String(num % 1000000).padStart(6, '0'));
    if (crypto.timingSafeEqual(cand, cleanBuf)) return { ok: true, step };
  }
  return { ok: false, step: null };
}

const sessionCookie = (val, maxAge, req) =>
  `sid=${val}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${isSecureReq(req) ? '; Secure' : ''}`;

const session = (uid, req) => {
  const t = crypto.randomBytes(32).toString('hex');
  run('INSERT INTO sessions VALUES(?,?,?)', sha(t), uid, Date.now() + 6048e5);
  return { 'Set-Cookie': sessionCookie(t, 604800, req) };
};
const readSid = req => {
  const m = /(?:^|;\s*)sid=([a-f0-9]+)(?:;|$)/.exec(req.headers.cookie || '');
  return m ? m[1] : null;
};
const authUser = req => {
  const sid = readSid(req);
  if (!sid) return null;
  const s = one('SELECT * FROM sessions WHERE token=?', sha(sid));
  if (!s || s.expires < Date.now()) return null;
  const u = one('SELECT * FROM users WHERE id=? AND active=1', s.user_id) || null;
  if (u && u.role !== 'platform' && !u.tenant_id) return null;
  return u;
};

function enforceUserSeatLimit(tid, role) {
  // CA seats do not count toward paid plan limits
  if (role === 'ca') return;
  const t = one('SELECT plan FROM tenants WHERE id=?', tid);
  const plan = one('SELECT max_users FROM platform_plans WHERE code=?', t?.plan || 'starter');
  const maxUsers = plan ? plan.max_users : 5;
  const activeCount = one("SELECT COUNT(*) n FROM users WHERE tenant_id=? AND active=1 AND role<>'ca'", tid).n;
  const pendingInv = one("SELECT COUNT(*) n FROM invitations WHERE tenant_id=? AND status='Pending' AND expires>=? AND role<>'ca'", tid, Date.now()).n;
  if (activeCount + pendingInv >= maxUsers) {
    throw new E(403, `Your current plan allows up to ${maxUsers} active/invited users (CA seat free). Upgrade your plan to add more users.`);
  }
}

function checkSameOrigin(req) {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return;
  const origin = req.headers.origin;
  if (!origin) return;
  try {
    const oHost = new URL(origin).host.toLowerCase();
    const reqHost = String((TRUST_PROXY && req.headers['x-forwarded-host']) || req.headers.host || '').split(',')[0].trim().toLowerCase();
    const allowed = String(process.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
    if (allowed.length && allowed.includes(origin.toLowerCase())) return;
    if (reqHost && oHost === reqHost) return;
  } catch {}
  throw new E(403, 'Cross-origin request blocked.');
}

// Bootstrap Platform Admin from env if configured (never log credentials)
if (process.env.PLATFORM_ADMIN_EMAIL || process.env.PLATFORM_ADMIN_PASSWORD) {
  const pe = String(process.env.PLATFORM_ADMIN_EMAIL || '').trim().toLowerCase();
  const pp = String(process.env.PLATFORM_ADMIN_PASSWORD || '');
  if (!one('SELECT 1 x FROM users WHERE role=?', 'platform')) {
    if (!validEmail(pe) || pp.length < 8) {
      console.warn('Warning: PLATFORM_ADMIN_EMAIL or PLATFORM_ADMIN_PASSWORD is invalid (password must be at least 8 characters); Platform Admin was not created.');
    } else if (one('SELECT 1 x FROM users WHERE email=?', pe)) {
      console.warn('Warning: PLATFORM_ADMIN_EMAIL already belongs to an existing account; Platform Admin was not created.');
    } else {
      run('INSERT INTO users(tenant_id,email,name,role,pw) VALUES(NULL,?,?,?,?)', pe, 'Platform Admin', 'platform', hash(pp));
    }
  }
}

const VALID_GST_TREATMENTS = new Set(['taxable', 'exempt', 'nil', 'non_gst', 'input_gst', 'output_gst', 'capital_goods']);
const VALID_FREQUENCIES = new Set(['daily', 'weekly', 'monthly', 'quarterly', 'yearly']);
const VALID_TAX_TYPES = new Set(['GST', 'TDS', 'PT', 'LWF']);

/* ---------- routes: [method, pattern, PUB|null, handler] ---------- */
const PUB = Symbol();
const routes = [
  ['GET', /^\/api\/health$/, PUB, () => {
    one('SELECT 1 ok');
    return { ok: true, db: true };
  }],
  ['GET', /^\/api\/templates$/, PUB, () => q('SELECT name FROM templates ORDER BY id').map(x => x.name)],
  ['GET', /^\/api\/templates\/details$/, PUB, () => q('SELECT id,name,description,version FROM templates ORDER BY id').map(t => ({
    ...t,
    accounts: q('SELECT code,name,type,gst_treatment,tds_section,schedule_iii FROM template_accounts WHERE template_id=? ORDER BY code', t.id)
  }))],
  ['GET', /^\/api\/india\/states$/, PUB, () => GST_STATES],

  ['POST', /^\/api\/signup$/, PUB, (_, b, __, ___, req) => {
    checkRateLimit(`signup:${clientIp(req)}`, 15, 60000);
    const first = String(b.first || '').trim().slice(0, 80);
    const last = String(b.last || '').trim().slice(0, 80);
    const email = String(b.email || '').trim().toLowerCase();
    const name = `${first} ${last}`.trim();
    const business = String(b.business || '').trim().slice(0, 160);
    const gst = String(b.gstin || '').trim().toUpperCase();
    if (!first || !last) bad('Enter your first and last name.');
    if (!validEmail(email)) bad('Enter a valid email address.');
    const pw = checkPasswordPolicy(b.password);
    if (!business) bad('Enter your business name.');
    if (gst && !validateGSTIN(gst)) bad('Enter a valid 15-character GSTIN.');
    if (!one('SELECT 1 x FROM templates WHERE name=?', b.template)) bad('Choose a chart of accounts template.');
    if (!['Accrual', 'Cash'].includes(b.basis)) bad('Choose Accrual or Cash.');
    if (b.consent !== true) bad('Consent is required to create your workspace.');
    if (one('SELECT 1 x FROM users WHERE email=?', email)) throw new E(409, 'An account with this email already exists.');

    return tx(() => {
      const stateCode = gst ? stateFromGSTIN(gst).code : '33';
      const pan = gst ? gst.slice(2, 12) : null;
      const tid = Number(run(
        'INSERT INTO tenants(name,gstin,pan,state_code,template,basis,created) VALUES(?,?,?,?,?,?,?)',
        business, gst || null, pan, stateCode, b.template, b.basis, now()
      ).lastInsertRowid);
      const uid = Number(run(
        'INSERT INTO users(tenant_id,email,name,role,pw) VALUES(?,?,?,?,?)',
        tid, email, name, 'owner', hash(pw)
      ).lastInsertRowid);
      seedTenantDefaults(tid, b.template, gst || null, uid);
      audit({ id: uid, tenant_id: tid }, 'tenant.create', `${business} (${b.template})`);
      return { status: 201, headers: session(uid, req), body: { ok: true } };
    });
  }],

  ['POST', /^\/api\/login$/, PUB, (_, b, __, ___, req) => {
    const email = String(b.email || '').trim().toLowerCase();
    checkRateLimit(`login:${clientIp(req)}`, 30, 60000);
    if (email) checkRateLimit(`login_u:${email}`, 12, 60000);
    const pw = String(b.password || '');
    if (pw.length > 128) throw new E(401, 'Incorrect email or password.');
    const u = one('SELECT * FROM users WHERE email=? AND active=1', email);
    const okPw = verify(pw, u ? u.pw : DUMMY_HASH);
    if (!u || !okPw) throw new E(401, 'Incorrect email or password.');
    if (u.mfa_enabled) {
      if (!b.totp) return { status: 200, body: { mfa_required: true } };
      const res = verifyTOTP(u.mfa_secret, b.totp, u.mfa_last_step ?? null);
      if (!res.ok) throw new E(401, 'Invalid authenticator code.');
      run('UPDATE users SET mfa_last_step=? WHERE id=?', res.step, u.id);
    }
    run('UPDATE users SET last_login=? WHERE id=?', now(), u.id);
    const oldSid = readSid(req);
    if (oldSid) run('DELETE FROM sessions WHERE token=?', sha(oldSid));
    return { headers: session(u.id, req), body: { ok: true } };
  }],

  ['POST', /^\/api\/logout$/, PUB, (_, __, ___, ____, req) => {
    const sid = readSid(req);
    if (sid) run('DELETE FROM sessions WHERE token=?', sha(sid));
    return { headers: { 'Set-Cookie': sessionCookie('', 0, req) }, body: { ok: true } };
  }],

  ['POST', /^\/api\/invitations\/accept$/, PUB, (_, b, __, ___, req) => {
    checkRateLimit(`invite:${clientIp(req)}`, 20, 60000);
    const tok = String(b.token || '').trim();
    if (!tok) bad('Invitation token is required.');
    const inv = one("SELECT * FROM invitations WHERE (token=? OR token=?) AND status='Pending'", sha(tok), tok);
    if (!inv || inv.expires < Date.now()) bad('Invalid or expired invitation.');
    if (!['admin', 'bookkeeper', 'ca', 'viewer'].includes(inv.role)) bad('Invalid invitation role.');
    const pw = checkPasswordPolicy(b.password);
    if (one('SELECT 1 x FROM users WHERE email=?', inv.email)) throw new E(409, 'A user with this email already exists.');
    return tx(() => {
      const uid = Number(run(
        'INSERT INTO users(tenant_id,email,name,role,pw,invited_by,invited_at) VALUES(?,?,?,?,?,?,?)',
        inv.tenant_id, inv.email, inv.name, inv.role, hash(pw), inv.invited_by, inv.created
      ).lastInsertRowid);
      run("UPDATE invitations SET status='Accepted' WHERE id=?", inv.id);
      audit({ id: uid, tenant_id: inv.tenant_id }, 'user.invite_accept', `${inv.email} (${inv.role})`);
      return { status: 201, headers: session(uid, req), body: { ok: true } };
    });
  }],

  ['GET', /^\/api\/me$/, null, u => ({
    id: u.id,
    name: u.name,
    email: u.email,
    role: u.role,
    title: TITLE[u.role],
    roleDescription: ROLE_DESCRIPTIONS[u.role],
    nav: NAV[u.role],
    perms: R[u.role],
    mfa_enabled: Boolean(u.mfa_enabled),
    tenant: u.tenant_id ? one('SELECT id,name,gstin,pan,tan,state_code,template,basis,plan,sub_status FROM tenants WHERE id=?', u.tenant_id) : null
  })],

  ['POST', /^\/api\/auth\/mfa\/setup$/, null, (u, b) => {
    const cur = one('SELECT pw,mfa_enabled,mfa_secret,mfa_last_step FROM users WHERE id=?', u.id);
    if (cur.mfa_enabled) {
      const hasPw = Boolean(b.current_password && verify(String(b.current_password), cur.pw));
      const hasTotp = Boolean(b.current_code && verifyTOTP(cur.mfa_secret, b.current_code, cur.mfa_last_step ?? null).ok);
      if (!hasPw && !hasTotp) throw new E(401, 'Enter your current password or authenticator code to rotate MFA.');
    }
    const secret = toBase32(crypto.randomBytes(20));
    run('UPDATE users SET mfa_pending_secret=? WHERE id=?', secret, u.id);
    const label = encodeURIComponent(`ABLE:${u.email}`);
    return { secret, otpauth: `otpauth://totp/${label}?secret=${secret}&issuer=ABLE%20Heat%20Engineering` };
  }],

  ['POST', /^\/api\/auth\/mfa\/verify$/, null, (u, b, __, ___, req) => {
    checkRateLimit(`mfa:${u.id}:${clientIp(req)}`, 15, 60000);
    const cur = one('SELECT mfa_pending_secret,mfa_last_step FROM users WHERE id=?', u.id);
    if (!cur || !cur.mfa_pending_secret) bad('Start MFA setup first.');
    const res = verifyTOTP(cur.mfa_pending_secret, b.code, cur.mfa_last_step ?? null);
    if (!res.ok) bad('Invalid 6-digit authenticator code.');
    run('UPDATE users SET mfa_secret=mfa_pending_secret, mfa_pending_secret=NULL, mfa_enabled=1, mfa_last_step=? WHERE id=?', res.step, u.id);
    audit(u, 'user.mfa_enable', u.email);
    return { ok: true };
  }],

  ['POST', /^\/api\/auth\/mfa\/disable$/, null, (u, b) => {
    const cur = one('SELECT pw,mfa_enabled,mfa_secret,mfa_last_step FROM users WHERE id=?', u.id);
    if (!cur || !cur.mfa_enabled) bad('MFA is not enabled on this account.');
    if (!b.password || !verify(String(b.password), cur.pw)) throw new E(401, 'Incorrect password.');
    const res = verifyTOTP(cur.mfa_secret, b.code, cur.mfa_last_step ?? null);
    if (!res.ok) throw new E(401, 'Invalid 6-digit authenticator code.');
    run('UPDATE users SET mfa_enabled=0, mfa_secret=NULL, mfa_pending_secret=NULL, mfa_last_step=? WHERE id=?', res.step, u.id);
    audit(u, 'user.mfa_disable', u.email);
    return { ok: true };
  }],

  ['GET', /^\/api\/dashboard$/, null, (u, _, __, url) => dashboard(u, url.searchParams)],

  ['POST', /^\/api\/dashboard\/layout$/, null, (u, b) => {
    if (u.role === 'platform' || u.role === 'bookkeeper') throw new E(403, 'Not available for this role.');
    const hidden = Array.isArray(b.hidden) ? b.hidden.slice(0, 30).map(x => String(x).slice(0, 80)) : [];
    const order = Array.isArray(b.order) ? b.order.slice(0, 30).map(x => String(x).slice(0, 80)) : [];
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
    const name = String(b.name || '').trim().slice(0, 120);
    if (!/^[0-9A-Za-z-]{2,12}$/.test(code) || !name) bad('Enter an account code and name.');
    if (!['asset', 'liability', 'equity', 'income', 'expense'].includes(b.type)) bad('Choose an account type.');
    const gstTreatment = b.gst_treatment ? String(b.gst_treatment).trim() : 'taxable';
    if (!VALID_GST_TREATMENTS.has(gstTreatment)) bad('Choose a valid GST treatment.');
    if (one('SELECT 1 x FROM accounts WHERE tenant_id=? AND code=?', u.tenant_id, code)) throw new E(409, 'That account code already exists.');
    run('INSERT INTO accounts(tenant_id,code,name,type,gst_treatment,tds_section,schedule_iii) VALUES(?,?,?,?,?,?,?)',
      u.tenant_id, code, name, b.type, gstTreatment, b.tds_section ? String(b.tds_section).slice(0, 16) : null, b.schedule_iii ? String(b.schedule_iii).slice(0, 120) : null);
    audit(u, 'account.create', `${code} ${name}`);
    return { status: 201, body: { ok: true } };
  }],

  ['POST', /^\/api\/accounts\/(\d+)\/update$/, null, (u, b, m) => {
    need(u, 'coa');
    const acc = one('SELECT * FROM accounts WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!acc) throw new E(404, 'Account not found.');
    const newName = String(b.name ?? acc.name).trim().slice(0, 120);
    if (!newName) bad('Account name cannot be empty.');
    const nextActive = b.active !== undefined ? (b.active ? 1 : 0) : acc.active;
    if (acc.sys && !nextActive) bad('System accounts cannot be deactivated.');
    const nextGst = b.gst_treatment !== undefined ? String(b.gst_treatment).trim() : acc.gst_treatment;
    if (nextGst && !VALID_GST_TREATMENTS.has(nextGst)) bad('Choose a valid GST treatment.');
    run('UPDATE accounts SET name=?, active=?, gst_treatment=?, tds_section=? WHERE id=?',
      newName, nextActive, nextGst, b.tds_section !== undefined ? (String(b.tds_section || '').slice(0, 16) || null) : acc.tds_section, acc.id);
    audit(u, 'account.update', `${acc.code}: ${acc.name} -> ${newName} (active=${nextActive})`);
    return { ok: true };
  }],

  ['GET', /^\/api\/coa\/private-templates$/, null, u => {
    if (!can(u, 'coa') && !can(u, 'books')) need(u, 'coa');
    return q('SELECT id,name,description,created FROM tenant_templates WHERE tenant_id=? ORDER BY id DESC', u.tenant_id);
  }],

  ['POST', /^\/api\/coa\/private-templates$/, null, (u, b) => {
    need(u, 'coa');
    const name = String(b.name || '').trim().slice(0, 120);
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
    // Never allow client input to forge internal linkage columns
    const safeBody = { ...b, reversal_of: null, import_batch_id: null, recurring_id: null };
    return { status: 201, body: mkVoucher(u, safeBody) };
  }],

  ['GET', /^\/api\/vouchers\/(\d+)$/, null, (u, _, m) => {
    need(u, 'books');
    const v = myVoucher(u, m[1]);
    return { ...v, lines: q('SELECT a.code,a.name,l.debit,l.credit FROM lines l JOIN accounts a ON a.id=l.account_id WHERE l.voucher_id=?', v.id) };
  }],

  ['POST', /^\/api\/vouchers\/(\d+)\/post$/, null, (u, _, m) => {
    need(u, 'entry');
    return tx(() => {
      const v = myVoucher(u, m[1]);
      if (v.status !== 'Draft') bad('Only draft vouchers can be posted.');
      const lk = lockedReason(u.tenant_id, v.date);
      if (lk) bad(lk);
      run(`UPDATE vouchers SET status='Posted' WHERE id=?`, v.id);
      audit(u, 'voucher.post', v.no);
      return { ok: true };
    });
  }],

  ['POST', /^\/api\/vouchers\/(\d+)\/reverse$/, null, (u, b, m) => {
    need(u, 'entry');
    return tx(() => {
      const v = myVoucher(u, m[1]);
      if (v.status !== 'Posted' || v.reversed_by || v.reversal_of) bad('Only a posted, not-yet-reversed voucher can be reversed.');
      const f = x => (x / 100).toFixed(2);
      const date = b.date || today();
      const r = mkVoucher(u, {
        type: v.type, date, party: v.party, party_id: v.party_id, party_gstin: v.party_gstin,
        narration: 'Reversal of ' + v.no, post: true, reversal_of: v.id,
        lines: q('SELECT account_id,debit,credit FROM lines WHERE voucher_id=?', v.id)
          .map(l => ({ account_id: l.account_id, debit: f(l.credit), credit: f(l.debit) }))
      });
      run('UPDATE vouchers SET reversed_by=? WHERE id=?', r.id, v.id);
      audit(u, 'voucher.reverse', `${v.no} by ${r.no}`);
      return { status: 201, body: r };
    });
  }],

  ['GET', /^\/api\/recurring-journals$/, null, u => {
    need(u, 'books');
    return q('SELECT * FROM recurring_journals WHERE tenant_id=? ORDER BY id DESC', u.tenant_id);
  }],

  ['POST', /^\/api\/recurring-journals$/, null, (u, b) => {
    need(u, 'entry');
    const name = String(b.name || '').trim().slice(0, 120);
    if (!name) bad('Enter a recurring template name.');
    if (!dOk(b.next_date)) bad('Enter a valid next run date.');
    const vtype = b.type ? String(b.type) : 'journal';
    if (!VT[vtype]) bad('Choose a valid voucher type.');
    const frequency = b.frequency ? String(b.frequency) : 'monthly';
    if (!VALID_FREQUENCIES.has(frequency)) bad('Frequency must be daily, weekly, monthly, quarterly, or yearly.');
    if (!Array.isArray(b.lines) || b.lines.length < 2 || b.lines.length > 200) bad('Provide at least two balanced lines.');
    let D = 0, C = 0;
    const cleanLines = b.lines.map(l => {
      const d = toMinor(l.debit), c = toMinor(l.credit);
      if ((d > 0) === (c > 0)) bad('Each line needs debit or credit.');
      if (!one('SELECT 1 x FROM accounts WHERE id=? AND tenant_id=? AND active=1', +l.account_id, u.tenant_id)) bad('Invalid account.');
      D += d; C += c;
      return { account_id: +l.account_id, debit: d ? (d / 100).toFixed(2) : '', credit: c ? (c / 100).toFixed(2) : '' };
    });
    if (D !== C) bad('Recurring journal template must balance.');
    const id = Number(run(
      'INSERT INTO recurring_journals(tenant_id,name,type,frequency,next_date,party,narration,lines_json,created_by,created) VALUES(?,?,?,?,?,?,?,?,?,?)',
      u.tenant_id, name, vtype, frequency, b.next_date, String(b.party || '').slice(0, 120), String(b.narration || '').slice(0, 500), JSON.stringify(cleanLines), u.id, now()
    ).lastInsertRowid);
    audit(u, 'recurring.create', `${name} (${frequency})`);
    return { status: 201, body: { id } };
  }],

  ['POST', /^\/api\/recurring-journals\/(\d+)\/run$/, null, (u, b, m) => {
    need(u, 'entry');
    return tx(() => {
      const rj = one('SELECT * FROM recurring_journals WHERE id=? AND tenant_id=? AND active=1', +m[1], u.tenant_id);
      if (!rj) throw new E(404, 'Recurring journal not found.');
      if (b.date && !dOk(b.date)) bad('Enter a valid run date.');
      const dt = b.date || rj.next_date;
      const v = mkVoucher(u, {
        type: rj.type, date: dt, party: rj.party, narration: rj.narration || rj.name,
        post: b.post !== false, recurring_id: rj.id, lines: JSON.parse(rj.lines_json)
      });
      run('UPDATE recurring_journals SET next_date=? WHERE id=?', nextRunDate(dt, rj.frequency), rj.id);
      return { status: 201, body: v };
    });
  }],

  /* ---------- Customers & Vendors (Parties) ---------- */
  ['GET', /^\/api\/parties$/, null, (u, _, __, url) => {
    if (!can(u, 'parties') && !can(u, 'books')) need(u, 'parties');
    const kind = url.searchParams.get('kind');
    if (kind && !['customer', 'vendor'].includes(kind)) bad('Party kind must be customer or vendor.');
    return kind
      ? q('SELECT * FROM parties WHERE tenant_id=? AND kind=? ORDER BY name', u.tenant_id, kind)
      : q('SELECT * FROM parties WHERE tenant_id=? ORDER BY kind,name', u.tenant_id);
  }],

  ['POST', /^\/api\/parties$/, null, (u, b) => {
    need(u, 'parties');
    const kind = b.kind;
    if (!['customer', 'vendor'].includes(kind)) bad('Party kind must be customer or vendor.');
    const name = String(b.name || '').trim().slice(0, 140);
    if (!name) bad('Party name is required.');
    const gst = b.gstin ? validateGSTIN(b.gstin) : null;
    if (b.gstin && !gst) bad('Enter a valid 15-character GSTIN.');
    const pan = b.pan ? validatePAN(b.pan) : (gst ? gst.slice(2, 12) : null);
    if (b.pan && !pan) bad('Enter a valid 10-character PAN.');
    const pin = b.pin ? validatePIN(b.pin) : null;
    if (b.pin && !pin) bad('Enter a valid 6-digit Indian PIN code.');
    const email = String(b.email || '').trim();
    if (email && !validEmail(email)) bad('Enter a valid email address.');
    const rawState = String(b.state_code || '').trim();
    if (!gst && rawState && !GST_STATES[rawState]) bad('Choose a valid GST state code.');
    const stateCode = gst ? stateFromGSTIN(gst).code : (rawState || '33');
    const creditDays = Math.max(0, Math.min(365, parseInt(b.credit_days ?? 30, 10) || 0));
    const id = Number(run(
      'INSERT INTO parties(tenant_id,kind,name,gstin,pan,state_code,phone,email,address,pin,credit_days,tds_section,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
      u.tenant_id, kind, name, gst, pan, stateCode, String(b.phone || '').slice(0, 30), email, String(b.address || '').slice(0, 400), pin,
      creditDays, b.tds_section ? String(b.tds_section).slice(0, 16) : null, now()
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
        const gstIn = one("SELECT id FROM accounts WHERE tenant_id=? AND code='1200' AND active=1", u.tenant_id);
        if (!gstIn) bad('Active GST input credit account (1200) is required to record GST.');
        lines.push({ account_id: gstIn.id, debit: (gstAmt / 100).toFixed(2), credit: '' });
      }
      const totalCredit = amt + gstAmt;
      if (tdsAmt > 0) {
        if (tdsAmt >= totalCredit) bad('TDS cannot exceed total expense.');
        const tdsPay = one("SELECT id FROM accounts WHERE tenant_id=? AND code='2120' AND active=1", u.tenant_id);
        if (!tdsPay) bad('Active TDS payable account (2120) is required to deduct TDS.');
        lines.push({ account_id: tdsPay.id, debit: '', credit: (tdsAmt / 100).toFixed(2) });
        lines.push({ account_id: pay.id, debit: '', credit: ((totalCredit - tdsAmt) / 100).toFixed(2) });
      } else {
        lines.push({ account_id: pay.id, debit: '', credit: (totalCredit / 100).toFixed(2) });
      }
      const v = mkVoucher(u, {
        type: 'payment', date: b.date, party: b.vendor_name || '', party_id: b.vendor_id || null,
        narration: b.narration || `Expense: ${cat.name}`, post: true,
        attachment_name: b.receipt_name || null,
        taxable_value: amt > 0 ? (amt / 100).toFixed(2) : 0,
        tds_section: tdsAmt > 0 ? (b.tds_section || '194C') : null,
        tds_amount: b.tds_amount || 0, lines
      });
      const id = Number(run(
        'INSERT INTO expenses(tenant_id,date,vendor_id,vendor_name,category_account_id,pay_account_id,amount,gst_amount,tds_amount,narration,receipt_name,voucher_id,created_by,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
        u.tenant_id, b.date, b.vendor_id || null, String(b.vendor_name || '').slice(0, 140), cat.id, pay.id, amt, gstAmt, tdsAmt,
        String(b.narration || '').slice(0, 500), b.receipt_name ? String(b.receipt_name).slice(0, 140) : null, v.id, u.id, now()
      ).lastInsertRowid);
      if (tdsAmt > 0) {
        run('INSERT INTO tds_entries(tenant_id,section,party_name,date,gross_amount,tds_amount,voucher_id,kind) VALUES(?,?,?,?,?,?,?,?)',
          u.tenant_id, String(b.tds_section || '194C').slice(0, 16), String(b.vendor_name || 'Vendor').slice(0, 140), b.date, amt, tdsAmt, v.id, 'payable');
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
    if (b.due_date < b.bill_date) bad('Due date cannot be earlier than the bill date.');
    const vendorName = String(b.vendor_name || '').trim().slice(0, 140);
    if (!vendorName) bad('Vendor name is required.');
    const amt = toMinor(b.amount);
    if (amt <= 0) bad('Bill amount must be positive.');
    const gstAmt = toMinor(b.gst_amount || 0);
    const tdsAmt = toMinor(b.tds_amount || 0);
    const expAcc = b.expense_account_id
      ? one('SELECT * FROM accounts WHERE id=? AND tenant_id=? AND active=1', +b.expense_account_id, u.tenant_id)
      : one("SELECT * FROM accounts WHERE tenant_id=? AND code='5900' AND active=1", u.tenant_id);
    const ap = one("SELECT * FROM accounts WHERE tenant_id=? AND code='2001' AND active=1", u.tenant_id);
    if (!expAcc || !ap) bad('Choose a valid active expense account (and ensure Trade Payables 2001 is active).');

    const billNo = String(b.bill_no || ('BILL-' + Date.now().toString().slice(-6))).trim().slice(0, 60);
    if (one('SELECT 1 x FROM bills WHERE tenant_id=? AND LOWER(vendor_name)=LOWER(?) AND LOWER(bill_no)=LOWER(?)', u.tenant_id, vendorName, billNo)) {
      throw new E(409, `Bill ${billNo} already exists for ${vendorName}.`);
    }

    return tx(() => {
      const total = amt + gstAmt;
      const lines = [{ account_id: expAcc.id, debit: (amt / 100).toFixed(2), credit: '' }];
      if (gstAmt > 0) {
        const gstIn = one("SELECT id FROM accounts WHERE tenant_id=? AND code='1200' AND active=1", u.tenant_id);
        if (!gstIn) bad('Active GST input credit account (1200) is required to record GST.');
        lines.push({ account_id: gstIn.id, debit: (gstAmt / 100).toFixed(2), credit: '' });
      }
      if (tdsAmt > 0) {
        if (tdsAmt >= total) bad('TDS cannot exceed bill total.');
        const tdsPay = one("SELECT id FROM accounts WHERE tenant_id=? AND code='2120' AND active=1", u.tenant_id);
        if (!tdsPay) bad('Active TDS payable account (2120) is required to deduct TDS.');
        lines.push({ account_id: tdsPay.id, debit: '', credit: (tdsAmt / 100).toFixed(2) });
        lines.push({ account_id: ap.id, debit: '', credit: ((total - tdsAmt) / 100).toFixed(2) });
      } else {
        lines.push({ account_id: ap.id, debit: '', credit: (total / 100).toFixed(2) });
      }
      const v = mkVoucher(u, {
        type: 'purchase', date: b.bill_date, party: vendorName, party_id: b.vendor_id || null,
        invoice_no: billNo, invoice_date: b.bill_date, narration: `Vendor bill ${billNo}`, post: true,
        taxable_value: (amt / 100).toFixed(2), tds_section: tdsAmt > 0 ? (b.tds_section || '194C') : null,
        tds_amount: b.tds_amount || 0, lines
      });
      const netPayable = total - tdsAmt;
      const id = Number(run(
        'INSERT INTO bills(tenant_id,bill_no,bill_date,due_date,vendor_id,vendor_name,amount,gst_amount,tds_section,tds_amount,voucher_id,created_by,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
        u.tenant_id, billNo, b.bill_date, b.due_date, b.vendor_id || null, vendorName, netPayable, gstAmt, b.tds_section ? String(b.tds_section).slice(0, 16) : null, tdsAmt, v.id, u.id, now()
      ).lastInsertRowid);
      if (tdsAmt > 0) {
        run('INSERT INTO tds_entries(tenant_id,section,party_name,date,gross_amount,tds_amount,voucher_id,kind) VALUES(?,?,?,?,?,?,?,?)',
          u.tenant_id, String(b.tds_section || '194C').slice(0, 16), vendorName, b.bill_date, amt, tdsAmt, v.id, 'payable');
      }
      return { status: 201, body: { id, bill_no: billNo, voucher_no: v.no } };
    });
  }],

  ['POST', /^\/api\/bills\/(\d+)\/pay$/, null, (u, b, m) => {
    need(u, 'entry');
    return tx(() => {
      const bill = one('SELECT * FROM bills WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
      if (!bill) throw new E(404, 'Bill not found.');
      if (bill.status === 'Paid') bad('Bill is already paid.');
      if (b.date && !dOk(b.date)) bad('Enter a valid payment date.');
      const dt = b.date || today();
      const rem = bill.amount - bill.paid_amount;
      const amt = toMinor(b.amount !== undefined && b.amount !== '' ? b.amount : (rem / 100).toFixed(2));
      if (amt <= 0 || amt > rem) bad(`Payment must be between ₹0.01 and ${inr(rem)}.`);
      const payAcc = b.pay_account_id
        ? one('SELECT * FROM accounts WHERE id=? AND tenant_id=? AND active=1', +b.pay_account_id, u.tenant_id)
        : one("SELECT * FROM accounts WHERE tenant_id=? AND code='1002' AND active=1", u.tenant_id);
      const ap = one("SELECT * FROM accounts WHERE tenant_id=? AND code='2001' AND active=1", u.tenant_id);
      if (!payAcc || !ap) bad('Choose a valid active payment account.');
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
    const name = String(b.bank_name || '').trim().slice(0, 120);
    if (!name) bad('Enter a bank name.');
    const ifsc = b.ifsc ? validateIFSC(b.ifsc) : '';
    if (b.ifsc && !ifsc) bad('Enter a valid 11-character IFSC code.');
    const acct = b.account_id
      ? one('SELECT id FROM accounts WHERE id=? AND tenant_id=? AND active=1', +b.account_id, u.tenant_id)
      : one("SELECT id FROM accounts WHERE tenant_id=? AND code='1002' AND active=1", u.tenant_id);
    if (!acct) bad('Choose a valid active ledger account for the bank account.');
    const id = Number(run('INSERT INTO bank_accounts(tenant_id,account_id,bank_name,account_no,ifsc,created) VALUES(?,?,?,?,?,?)',
      u.tenant_id, acct.id, name, String(b.account_no || '').slice(0, 40), ifsc, now()).lastInsertRowid);
    audit(u, 'bank.account_add', name);
    return { status: 201, body: { id } };
  }],

  ['POST', /^\/api\/banking\/import$/, null, (u, b) => {
    need(u, 'banking');
    if (typeof b.ofx === 'string' && b.ofx.trim()) {
      const parsed = parseOFX(b.ofx);
      if (!parsed.length) bad('No valid OFX transactions found.');
      const fingerprint = sha(JSON.stringify({ type: 'bank_ofx', ofx: b.ofx }));
      if (one("SELECT 1 x FROM import_batches WHERE tenant_id=? AND data_type='bank_statements' AND file_hash=? AND status='Completed'", u.tenant_id, fingerprint)) {
        bad('This OFX statement was already imported. Re-uploading does not create duplicates.');
      }
      return tx(() => {
        let ba;
        if (b.bank_account_id) {
          ba = one('SELECT id FROM bank_accounts WHERE id=? AND tenant_id=?', +b.bank_account_id, u.tenant_id);
          if (!ba) bad('Selected bank account not found.');
        } else {
          ba = one('SELECT id FROM bank_accounts WHERE tenant_id=? ORDER BY id LIMIT 1', u.tenant_id);
          if (!ba) {
            const acct = one("SELECT id FROM accounts WHERE tenant_id=? AND code='1002' AND active=1", u.tenant_id);
            if (!acct) bad('Active Bank account (1002) not found.');
            ba = { id: Number(run('INSERT INTO bank_accounts(tenant_id,account_id,bank_name,created) VALUES(?,?,?,?)', u.tenant_id, acct.id, 'Primary Bank', now()).lastInsertRowid) };
          }
        }
        const batchId = Number(run(
          "INSERT INTO import_batches(tenant_id,data_type,filename,file_hash,row_count,status,created_vouchers_json,summary_json,created_by,created) VALUES(?,'bank_statements',?,?,?,'Completed','[]',?,?,?)",
          u.tenant_id, String(b.filename || 'statement.ofx').slice(0, 120), fingerprint, parsed.length, JSON.stringify({ records: parsed.length, vouchers: 0 }), u.id, now()
        ).lastInsertRowid);
        parsed.forEach(t => {
          run('INSERT INTO bank_transactions(tenant_id,bank_account_id,date,description,reference,debit,credit,import_batch_id,created) VALUES(?,?,?,?,?,?,?,?,?)',
            u.tenant_id, ba.id, t.date, t.description.slice(0, 200), t.reference.slice(0, 80), t.debit, t.credit, batchId, now());
        });
        audit(u, 'bank.ofx_import', `${parsed.length} transaction(s)`);
        return { status: 201, body: { ok: true, count: parsed.length, batch_id: batchId } };
      });
    }
    return { status: 201, body: commitImport(u, { ...b, data_type: 'bank_statements' }) };
  }],

  ['POST', /^\/api\/banking\/match$/, null, (u, b) => {
    need(u, 'banking');
    return tx(() => {
      const bt = one('SELECT * FROM bank_transactions WHERE id=? AND tenant_id=?', +b.transaction_id, u.tenant_id);
      if (!bt) throw new E(404, 'Bank transaction not found.');
      if (bt.status === 'Matched') bad('Transaction is already matched.');
      let vid = b.voucher_id ? +b.voucher_id : null;
      if (vid) {
        const v = myVoucher(u, vid);
        if (v.status !== 'Posted') bad('Only posted vouchers can be matched to bank transactions.');
        if (one('SELECT 1 x FROM bank_transactions WHERE tenant_id=? AND matched_voucher_id=?', u.tenant_id, vid)) {
          bad('That voucher is already matched to another bank transaction.');
        }
      } else if (b.account_id) {
        need(u, 'entry');
        const ba = one('SELECT account_id FROM bank_accounts WHERE id=? AND tenant_id=?', bt.bank_account_id, u.tenant_id);
        const bankAcc = ba
          ? one('SELECT id FROM accounts WHERE id=? AND tenant_id=? AND active=1', ba.account_id, u.tenant_id)
          : one("SELECT id FROM accounts WHERE tenant_id=? AND code='1002' AND active=1", u.tenant_id);
        if (!bankAcc) bad('Active Bank account not found.');
        if (+b.account_id === bankAcc.id) bad('Cannot match a bank transaction to the same bank ledger account.');
        const amt = bt.debit || bt.credit;
        const aStr = (amt / 100).toFixed(2);
        const lines = bt.debit > 0
          ? [{ account_id: bankAcc.id, debit: aStr, credit: '' }, { account_id: +b.account_id, debit: '', credit: aStr }]
          : [{ account_id: +b.account_id, debit: aStr, credit: '' }, { account_id: bankAcc.id, debit: '', credit: aStr }];
        const v = mkVoucher(u, { type: bt.debit > 0 ? 'receipt' : 'payment', date: bt.date, narration: bt.description, post: true, lines });
        vid = v.id;
      } else {
        bad('Choose an existing voucher or a ledger account to match.');
      }
      run("UPDATE bank_transactions SET matched_voucher_id=?, status='Matched' WHERE id=?", vid, bt.id);
      audit(u, 'bank.match', `BankTxn #${bt.id} -> Voucher #${vid}`);
      return { ok: true, voucher_id: vid };
    });
  }],

  ['POST', /^\/api\/banking\/rules$/, null, (u, b) => {
    need(u, 'banking');
    const kw = String(b.keyword || '').trim().slice(0, 80);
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
    const sales = q(`SELECT no,type,date,party,party_gstin,invoice_no,place_of_supply,supply_type,taxable_value,cgst,sgst,igst,cess,irn,eway_no FROM vouchers WHERE tenant_id=? AND status='Posted' AND reversed_by IS NULL AND reversal_of IS NULL AND type IN ('sales','credit_note') ORDER BY date DESC`, tid);
    const purchases = q(`SELECT no,type,date,party,party_gstin,invoice_no,supply_type,taxable_value,cgst,sgst,igst,cess,reverse_charge,itc_eligibility FROM vouchers WHERE tenant_id=? AND status='Posted' AND reversed_by IS NULL AND reversal_of IS NULL AND type IN ('purchase','debit_note') ORDER BY date DESC`, tid);
    const signOut = v => v.type === 'credit_note' ? -1 : 1;
    const signIn = v => v.type === 'debit_note' ? -1 : 1;
    const outSum = sales.reduce((a, v) => {
      const s = signOut(v);
      return { taxable: a.taxable + s * v.taxable_value, cgst: a.cgst + s * v.cgst, sgst: a.sgst + s * v.sgst, igst: a.igst + s * v.igst, cess: a.cess + s * v.cess };
    }, { taxable: 0, cgst: 0, sgst: 0, igst: 0, cess: 0 });
    const inSum = purchases.filter(p => p.itc_eligibility === 'eligible').reduce((a, v) => {
      const s = signIn(v);
      return { taxable: a.taxable + s * v.taxable_value, cgst: a.cgst + s * v.cgst, sgst: a.sgst + s * v.sgst, igst: a.igst + s * v.igst, cess: a.cess + s * v.cess };
    }, { taxable: 0, cgst: 0, sgst: 0, igst: 0, cess: 0 });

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
    tx(() => {
      if (b.is_primary) run('UPDATE gstins SET is_primary=0 WHERE tenant_id=?', u.tenant_id);
      run('INSERT INTO gstins(tenant_id,gstin,state_code,reg_type,is_primary) VALUES(?,?,?,?,?)', u.tenant_id, gst, st.code, reg, b.is_primary ? 1 : 0);
      audit(u, 'compliance.gstin_add', `${gst} (${reg})`);
    });
    return { status: 201, body: { ok: true, state: st } };
  }],

  ['POST', /^\/api\/compliance\/rates$/, null, (u, b) => {
    need(u, 'compliance');
    const label = String(b.label || '').trim().slice(0, 80);
    const pct = parseFloat(b.rate_pct ?? 0);
    const rateBps = Math.round(pct * 100);
    if (!label || !Number.isFinite(pct) || rateBps < 0 || rateBps > 10000) bad('Enter a valid rate label and percentage (0–100).');
    if (!dOk(b.effective_from)) bad('Enter a valid effective-from date.');
    run('INSERT INTO gst_rates(tenant_id,label,rate_bps,effective_from) VALUES(?,?,?,?)', u.tenant_id, label, rateBps, b.effective_from);
    audit(u, 'compliance.rate_add', `${label} (${rateBps / 100}%)`);
    return { status: 201, body: { ok: true } };
  }],

  ['POST', /^\/api\/compliance\/hsn$/, null, (u, b) => {
    need(u, 'compliance');
    const code = String(b.code || '').trim();
    const desc = String(b.description || '').trim().slice(0, 200);
    const kind = b.kind === 'SAC' ? 'SAC' : 'HSN';
    const pct = parseFloat(b.rate_pct ?? 0);
    const rateBps = Math.round(pct * 100);
    if (!/^\d{4,8}$/.test(code) || !desc || !Number.isFinite(pct) || rateBps < 0 || rateBps > 10000) {
      bad('Enter valid 4-8 digit HSN/SAC code, description, and rate (0–100).');
    }
    run('INSERT INTO hsn_sac_codes(tenant_id,code,kind,description,rate_bps) VALUES(?,?,?,?,?)', u.tenant_id, code, kind, desc, rateBps);
    audit(u, 'compliance.hsn_add', `${kind} ${code}`);
    return { status: 201, body: { ok: true } };
  }],

  ['POST', /^\/api\/compliance\/tds-sections$/, null, (u, b) => {
    need(u, 'compliance');
    const sec = String(b.section || '').trim().toUpperCase().slice(0, 16);
    const desc = String(b.description || '').trim().slice(0, 200);
    const pct = parseFloat(b.rate_pct ?? 0);
    const rateBps = Math.round(pct * 100);
    const thr = toMinor(b.threshold || 0);
    if (!sec || !desc || !Number.isFinite(pct) || rateBps < 0 || rateBps > 10000) {
      bad('Enter valid TDS section, description, and rate (0–100).');
    }
    run('INSERT INTO tds_sections(tenant_id,section,description,rate_bps,threshold) VALUES(?,?,?,?,?) ON CONFLICT(tenant_id,section) DO UPDATE SET description=excluded.description, rate_bps=excluded.rate_bps, threshold=excluded.threshold',
      u.tenant_id, sec, desc, rateBps, thr);
    audit(u, 'compliance.tds_section', `${sec} ${rateBps / 100}%`);
    return { status: 201, body: { ok: true } };
  }],

  ['POST', /^\/api\/compliance\/challans$/, null, (u, b) => {
    need(u, 'compliance');
    need(u, 'entry');
    if (!dOk(b.date)) bad('Enter a valid challan date.');
    const taxType = String(b.tax_type || 'GST').trim().toUpperCase();
    if (!VALID_TAX_TYPES.has(taxType)) bad('Tax type must be GST, TDS, PT, or LWF.');
    const challanNo = String(b.challan_no || '').trim().slice(0, 60);
    if (!challanNo) bad('Challan number is required.');
    const cashPaid = toMinor(b.cash_paid || 0);
    const creditUtil = toMinor(b.credit_utilised || 0);
    const interest = toMinor(b.interest || 0);
    const lateFee = toMinor(b.late_fee || 0);
    if (taxType !== 'GST' && creditUtil > 0) bad('ITC credit utilisation applies only to GST challans.');
    const total = cashPaid + creditUtil + interest + lateFee;
    if (total <= 0) bad('Challan total must be positive.');

    return tx(() => {
      const bank = one("SELECT id FROM accounts WHERE tenant_id=? AND code='1002' AND active=1", u.tenant_id);
      const liabCode = taxType === 'TDS' ? '2120' : taxType === 'PT' ? '2130' : taxType === 'LWF' ? '2135' : '2100';
      const liab = one('SELECT id FROM accounts WHERE tenant_id=? AND code=? AND active=1', u.tenant_id, liabCode);
      if (!liab || (cashPaid + interest + lateFee > 0 && !bank)) {
        bad('Required active bank or tax liability account is missing.');
      }
      const lines = [];
      if (cashPaid + creditUtil > 0) lines.push({ account_id: liab.id, debit: ((cashPaid + creditUtil) / 100).toFixed(2), credit: '' });
      if (interest + lateFee > 0) {
        const exp = one("SELECT id FROM accounts WHERE tenant_id=? AND code='5900' AND active=1", u.tenant_id);
        if (!exp) bad('Active Other Expenses account (5900) is required for interest/late fees.');
        lines.push({ account_id: exp.id, debit: ((interest + lateFee) / 100).toFixed(2), credit: '' });
      }
      if (creditUtil > 0) {
        const itc = one("SELECT id FROM accounts WHERE tenant_id=? AND code='1200' AND active=1", u.tenant_id);
        if (!itc) bad('Active GST Input Credit account (1200) is required to utilise ITC.');
        lines.push({ account_id: itc.id, debit: '', credit: (creditUtil / 100).toFixed(2) });
      }
      if (cashPaid + interest + lateFee > 0) {
        lines.push({ account_id: bank.id, debit: '', credit: ((cashPaid + interest + lateFee) / 100).toFixed(2) });
      }
      const v = mkVoucher(u, { type: 'payment', date: b.date, narration: `${taxType} Challan ${challanNo} (${String(b.period || '').slice(0, 30)})`, post: true, lines });
      run('INSERT INTO tax_challans(tenant_id,tax_type,period,challan_no,date,cash_paid,credit_utilised,interest,late_fee,voucher_id,created_by) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
        u.tenant_id, taxType, String(b.period || '').slice(0, 30), challanNo, b.date, cashPaid, creditUtil, interest, lateFee, v.id, u.id);
      if (taxType === 'TDS' && cashPaid > 0) {
        // Settle deducted TDS entries up to the challan cash amount (FIFO) or explicit entry IDs
        let budget = cashPaid;
        const ids = Array.isArray(b.tds_entry_ids) ? b.tds_entry_ids.map(Number).filter(Number.isInteger) : null;
        const candidates = ids && ids.length
          ? q(`SELECT id,tds_amount FROM tds_entries WHERE tenant_id=? AND status='Deducted' AND id IN (${ids.map(() => '?').join(',')}) ORDER BY date,id`, u.tenant_id, ...ids)
          : q("SELECT id,tds_amount FROM tds_entries WHERE tenant_id=? AND status='Deducted' ORDER BY date,id", u.tenant_id);
        for (const e of candidates) {
          if (e.tds_amount <= budget) {
            run("UPDATE tds_entries SET status='Paid', challan_no=? WHERE id=? AND tenant_id=?", challanNo, e.id, u.tenant_id);
            budget -= e.tds_amount;
          }
        }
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
    run('UPDATE compliance_calendar SET status=?, notes=? WHERE id=?', st, String(b.notes ?? item.notes ?? '').slice(0, 500), item.id);
    audit(u, 'compliance.calendar_update', `${item.title} -> ${st}`);
    return { ok: true };
  }],

  ['GET', /^\/api\/compliance\/gstr1-json$/, null, (u, _, __, url) => {
    need(u, 'compliance');
    const primGstin = one('SELECT gstin FROM gstins WHERE tenant_id=? AND is_primary=1 LIMIT 1', u.tenant_id);
    const t = one('SELECT gstin,state_code FROM tenants WHERE id=?', u.tenant_id);
    const period = url.searchParams.get('period') || '';
    let cond = "tenant_id=? AND status='Posted' AND reversed_by IS NULL AND reversal_of IS NULL AND type IN ('sales','credit_note')";
    const params = [u.tenant_id];
    if (/^\d{4}-\d{2}$/.test(period)) { cond += ' AND substr(date,1,7)=?'; params.push(period); }
    const docs = q(`SELECT no,type,date,party,party_gstin,invoice_no,place_of_supply,taxable_value,cgst,sgst,igst,cess FROM vouchers WHERE ${cond} ORDER BY date,id`, ...params);
    const sales = docs.filter(d => d.type === 'sales');
    const cnotes = docs.filter(d => d.type === 'credit_note');
    const fp = /^\d{4}-\d{2}$/.test(period) ? period.slice(5, 7) + period.slice(0, 4) : today().slice(5, 7) + today().slice(0, 4);
    const defPos = t?.state_code || '33';
    const payload = {
      gstin: primGstin?.gstin || t?.gstin || '',
      fp,
      b2b: sales.filter(s => s.party_gstin).map(s => ({
        ctin: s.party_gstin,
        inv: [{ inum: s.invoice_no || s.no, idt: dmy(s.date), val: (s.taxable_value + s.cgst + s.sgst + s.igst + s.cess) / 100, pos: s.place_of_supply || defPos, txval: s.taxable_value / 100, camt: s.cgst / 100, samt: s.sgst / 100, iamt: s.igst / 100, csamt: s.cess / 100 }]
      })),
      b2cs: sales.filter(s => !s.party_gstin).map(s => ({
        pos: s.place_of_supply || defPos, txval: s.taxable_value / 100, camt: s.cgst / 100, samt: s.sgst / 100, iamt: s.igst / 100, csamt: s.cess / 100
      })),
      cdnr: cnotes.filter(s => s.party_gstin).map(s => ({
        ctin: s.party_gstin,
        nt: [{ ntnum: s.invoice_no || s.no, nt_dt: dmy(s.date), ntty: 'C', val: (s.taxable_value + s.cgst + s.sgst + s.igst + s.cess) / 100, pos: s.place_of_supply || defPos, txval: s.taxable_value / 100, camt: s.cgst / 100, samt: s.sgst / 100, iamt: s.igst / 100, csamt: s.cess / 100 }]
      }))
    };
    return { raw: JSON.stringify(payload, null, 2), contentType: 'application/json; charset=utf-8', filename: `gstr1-${fp}.json` };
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
    const name = String(b.name || '').trim().slice(0, 120);
    const email = String(b.email || '').trim().toLowerCase();
    if (!['admin', 'bookkeeper', 'ca', 'viewer'].includes(b.role)) bad('Choose a valid role.');
    if (b.role === 'admin' && u.role !== 'owner') throw new E(403, 'Only the Owner can add an Admin.');
    if (!name || !validEmail(email)) bad('Enter a name and a valid email address.');
    const pw = checkPasswordPolicy(b.password);
    if (one('SELECT 1 x FROM users WHERE email=?', email)) throw new E(409, 'A user with this email already exists.');
    enforceUserSeatLimit(u.tenant_id, b.role);
    run('INSERT INTO users(tenant_id,email,name,role,pw,invited_by,invited_at) VALUES(?,?,?,?,?,?,?)',
      u.tenant_id, email, name, b.role, hash(pw), u.id, now());
    audit(u, 'user.create', `${email} as ${b.role}`);
    return { status: 201, body: { ok: true } };
  }],

  ['POST', /^\/api\/users\/(\d+)\/role$/, null, (u, b, m) => {
    need(u, 'users');
    const target = one('SELECT * FROM users WHERE id=? AND tenant_id=?', +m[1], u.tenant_id);
    if (!target) throw new E(404, 'User not found.');
    if (target.id === u.id) bad('You cannot change your own role.');
    if (target.role === 'owner') throw new E(403, 'Owner role cannot be reassigned.');
    if (target.role === 'admin' && u.role !== 'owner') throw new E(403, 'Only the Owner can modify an Admin.');
    if (!['admin', 'bookkeeper', 'ca', 'viewer'].includes(b.role)) bad('Choose a valid role.');
    if (b.role === 'admin' && u.role !== 'owner') throw new E(403, 'Only the Owner can assign Admin.');
    if (target.role === 'ca' && b.role !== 'ca' && target.active) enforceUserSeatLimit(u.tenant_id, b.role);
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
    if (next && !target.active) enforceUserSeatLimit(u.tenant_id, target.role);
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
    const name = String(b.name || '').trim().slice(0, 120);
    const email = String(b.email || '').trim().toLowerCase();
    if (!['admin', 'bookkeeper', 'ca', 'viewer'].includes(b.role)) bad('Choose a valid role.');
    if (b.role === 'admin' && u.role !== 'owner') throw new E(403, 'Only the Owner can invite an Admin.');
    if (!name || !validEmail(email)) bad('Enter a name and valid email.');
    if (one('SELECT 1 x FROM users WHERE email=?', email)) throw new E(409, 'A user with this email already exists.');
    const token = crypto.randomBytes(24).toString('hex');
    tx(() => {
      // Replace any existing pending invite for this email in the same tenant before checking seat limit
      run("UPDATE invitations SET status='Revoked' WHERE tenant_id=? AND email=? AND status='Pending'", u.tenant_id, email);
      enforceUserSeatLimit(u.tenant_id, b.role);
      run('INSERT INTO invitations(tenant_id,email,name,role,token,invited_by,created,expires) VALUES(?,?,?,?,?,?,?,?)',
        u.tenant_id, email, name, b.role, sha(token), u.id, now(), Date.now() + 7 * 86400000);
      audit(u, 'user.invite', `${email} as ${b.role}`);
    });
    return { status: 201, body: { token, acceptUrl: `/app?invite=${token}`, email, role: b.role } };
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
    const name = String(b.name ?? cur.name).trim().slice(0, 160);
    if (!name) bad('Business name cannot be empty.');
    const gst = b.gstin !== undefined ? (b.gstin ? validateGSTIN(b.gstin) : null) : cur.gstin;
    if (b.gstin && !gst) bad('Enter a valid 15-character GSTIN.');
    const pan = b.pan !== undefined ? (b.pan ? validatePAN(b.pan) : null) : cur.pan;
    if (b.pan && !pan) bad('Enter a valid 10-character PAN.');
    const tan = b.tan !== undefined ? (b.tan ? validateTAN(b.tan) : null) : cur.tan;
    if (b.tan && !tan) bad('Enter a valid 10-character TAN.');
    const basis = ['Accrual', 'Cash'].includes(b.basis) ? b.basis : cur.basis;
    const stateCode = b.gstin !== undefined && gst ? stateFromGSTIN(gst).code : cur.state_code;
    const pt = b.pt_applicable !== undefined ? (b.pt_applicable ? 1 : 0) : cur.pt_applicable;
    const lwf = b.lwf_applicable !== undefined ? (b.lwf_applicable ? 1 : 0) : cur.lwf_applicable;
    const weekly = b.weekly_summary_email !== undefined ? (b.weekly_summary_email ? 1 : 0) : cur.weekly_summary_email;
    run('UPDATE tenants SET name=?, gstin=?, pan=?, tan=?, state_code=?, basis=?, pt_applicable=?, lwf_applicable=?, weekly_summary_email=? WHERE id=?',
      name, gst, pan, tan, stateCode, basis, pt, lwf, weekly, u.tenant_id);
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
    const label = String(b.label || fyRange(b.start_date).label).trim().slice(0, 40);
    if (one('SELECT 1 x FROM fiscal_periods WHERE tenant_id=? AND label=?', u.tenant_id, label)) {
      throw new E(409, `Fiscal period ${label} already exists.`);
    }
    run('INSERT INTO fiscal_periods(tenant_id,label,start_date,end_date) VALUES(?,?,?,?)',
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
    tx(() => {
      run('UPDATE tenants SET plan=? WHERE id=?', plan.code, u.tenant_id);
      run('INSERT INTO subscriptions(tenant_id,plan_code,status,provider) VALUES(?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET plan_code=excluded.plan_code, provider=excluded.provider',
        u.tenant_id, plan.code, 'trial', provider);
      audit(u, 'billing.plan_select', `${plan.code} (${provider})`);
    });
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
    const name = String(b.name || '').trim().slice(0, 120);
    const price = toMinor(b.price_inr || 0);
    const maxUsers = Math.max(1, Math.min(10000, parseInt(b.max_users || 5, 10) || 5));
    if (!/^[a-z0-9_-]{2,32}$/.test(code) || !name) bad('Enter a valid plan code (letters/numbers/-/_) and name.');
    const feat = (Array.isArray(b.features) ? b.features : String(b.features || '').split(',')).map(s => String(s).trim().slice(0, 120)).filter(Boolean).slice(0, 20);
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
    const n = String(b.name || '').trim().slice(0, 120);
    const d = String(b.description || '').trim().slice(0, 400);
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
    const v = String(b.value ?? '').trim().slice(0, 500);
    if (!/^[a-zA-Z0-9_.-]{2,64}$/.test(k)) bad('Enter a valid setting key (2-64 alphanumeric/underscore/dot/hyphen chars).');
    run('INSERT INTO platform_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', k, v);
    audit(u, 'platform.setting_save', `${k}=${v}`, null);
    return { ok: true };
  }],

  ['GET', /^\/api\/platform\/audit$/, null, u => {
    need(u, 'platform');
    return q('SELECT a.ts,a.action,a.detail,u.name actor FROM audit a LEFT JOIN users u ON u.id=a.actor WHERE a.tenant_id IS NULL ORDER BY a.id DESC LIMIT 200');
  }]
];

const readBody = req => new Promise((ok, no) => {
  const chunks = [];
  let bytes = 0;
  let done = false;
  req.on('data', c => {
    if (done) return;
    bytes += c.length;
    if (bytes > MAX_BODY_BYTES) {
      done = true;
      no(new E(413, 'Request body is too large (max 2 MB).'));
      req.destroy();
      return;
    }
    chunks.push(c);
  });
  req.on('end', () => {
    if (!done) { done = true; ok(Buffer.concat(chunks).toString('utf8')); }
  });
  req.on('error', err => {
    if (!done) { done = true; no(err); }
  });
});

const sanitizeFilename = name => String(name || 'export').replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 120) || 'export';

const send = (req, res, code, obj, h = {}) => {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...securityHeaders(req), ...h });
  res.end(JSON.stringify(obj));
};

const PAGES = { '/': 'index.html', '/app': 'app.html' };
const PAGE_CACHE = Object.fromEntries(Object.entries(PAGES).map(([k, f]) => [k, fs.readFileSync(path.join(__dirname, 'public', f))]));

const server = http.createServer(async (req, res) => {
  try {
    let url;
    try { url = new URL(req.url || '/', 'http://localhost'); }
    catch { return send(req, res, 400, { error: 'Malformed request URL.' }); }

    const p = url.pathname.replace(/(.)\/$/, '$1');
    if (!p.startsWith('/api/')) {
      if (req.method === 'GET' && PAGE_CACHE[p]) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache', ...securityHeaders(req) });
        return res.end(PAGE_CACHE[p]);
      }
      return send(req, res, 404, { error: 'Not found.' });
    }

    const hit = routes.find(r => r[0] === req.method && r[1].test(p));
    if (!hit) return send(req, res, routes.some(r => r[1].test(p)) ? 405 : 404, { error: 'Not found.' });

    checkSameOrigin(req);

    let body = {};
    if (req.method === 'POST') {
      if (!/^application\/json\b/i.test(req.headers['content-type'] || '')) throw new E(415, 'JSON required.');
      try {
        const parsed = JSON.parse((await readBody(req)) || '{}');
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) bad('JSON body must be an object.');
        body = parsed;
      } catch (e) { if (e instanceof E) throw e; bad('Invalid JSON.'); }
    }

    const pub = hit[2] === PUB;
    const u = pub ? null : authUser(req);
    if (!pub && !u) throw new E(401, 'Please sign in.');

    const r = hit[3](u, body, hit[1].exec(p), url, req);
    if (r && r.raw !== undefined) {
      res.writeHead(r.status || 200, {
        'Content-Type': r.contentType || 'application/octet-stream',
        'Content-Disposition': `attachment; filename="${sanitizeFilename(r.filename)}"`,
        'Cache-Control': 'no-store',
        ...securityHeaders(req)
      });
      return res.end(r.raw);
    }
    if (r && r.body !== undefined) send(req, res, r.status || 200, r.body, r.headers);
    else send(req, res, 200, r);
  } catch (e) {
    if (e instanceof E) send(req, res, e.s, { error: e.message });
    else { console.error(e); send(req, res, 500, { error: 'Something went wrong.' }); }
  }
});

server.headersTimeout = 15000;
server.requestTimeout = 30000;

const cleanupTimer = setInterval(cleanupExpired, 3600 * 1000);
cleanupTimer.unref();

const shutdown = () => {
  clearInterval(cleanupTimer);
  server.close(() => {
    try { db.close(); } catch {}
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 5000).unref();
};
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

const onListen = () => console.log(`ABLE Heat Engineering running on http://${HOST || 'localhost'}:${PORT}`);
if (HOST) server.listen(PORT, HOST, onListen);
else server.listen(PORT, onListen);
