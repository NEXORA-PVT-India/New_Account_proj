// End-to-end test of the backend: starts the real server on a temporary database and exercises it over HTTP.
const { spawn } = require('child_process'), assert = require('assert'), fs = require('fs'), http = require('http'), os = require('os'), path = require('path');
const { DatabaseSync } = require('node:sqlite');
const crypto = require('crypto');
const PORT = 3900 + Math.floor(Math.random() * 90), BASE = 'http://localhost:' + PORT;
const DBF = path.join(os.tmpdir(), 'able-test-' + Date.now() + '.db');
let n = 0; const ok = (c, m) => { assert.ok(c, m); console.log('PASS ' + (++n) + '. ' + m); };
const client = () => { let cookie = ''; const c = async (m, p, b, extraHeaders = {}) => { const hdrs = { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch', ...(cookie ? { Cookie: cookie } : {}), ...extraHeaders }; for (const k of Object.keys(hdrs)) if (hdrs[k] === undefined) delete hdrs[k]; const r = await fetch(BASE + p, { method: m, headers: hdrs, body: b && m !== 'GET' && m !== 'DELETE' ? JSON.stringify(b) : undefined }); const sc = r.headers.get('set-cookie'); if (sc) cookie = sc.split(';')[0]; const t = await r.text(); let j; try { j = JSON.parse(t); } catch { j = t; } return { s: r.status, j, h: r.headers }; }; c.get = (p, h) => c('GET', p, undefined, h); c.post = (p, b, h) => c('POST', p, b || {}, h); c.cookie = () => cookie; return c; };
const fromBase32 = s => { const a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = 0, val = 0; const out = []; for (const ch of s.toUpperCase()) { const i = a.indexOf(ch); if (i < 0) continue; val = (val << 5) | i; bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } } return Buffer.from(out); };
const genTOTP = secret => { const step = Math.floor(Date.now() / 30000); const buf = Buffer.alloc(8); buf.writeBigUInt64BE(BigInt(step)); const hm = crypto.createHmac('sha1', fromBase32(secret)).update(buf).digest(); const off = hm[hm.length - 1] & 0x0f; const code = (((hm[off] & 0x7f) << 24) | ((hm[off + 1] & 0xff) << 16) | ((hm[off + 2] & 0xff) << 8) | (hm[off + 3] & 0xff)) % 1000000; return String(code).padStart(6, '0'); };
const sentEmails = [];
const mailSink = http.createServer((req, res) => {
  let buf = '';
  req.on('data', d => { buf += d; });
  req.on('end', () => {
    try {
      const payload = JSON.parse(buf || '{}');
      const m = /\b(\d{6})\b/.exec(payload.text || '');
      const rm = /reset=([a-f0-9]{64})/i.exec(payload.text || '');
      sentEmails.push({ to: payload.to?.[0], subject: payload.subject, text: payload.text, html: payload.html, otp: m ? m[1] : null, resetToken: rm ? rm[1] : null });
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: 'mock-email-' + sentEmails.length }));
    } catch {
      res.writeHead(400); res.end();
    }
  });
});
let server;
const wait = async () => { for (let i = 0; i < 50; i++) { try { if ((await fetch(BASE + '/api/health')).ok) return; } catch {} await new Promise(r => setTimeout(r, 100)); } throw new Error('server did not start'); };
const signup = (o = {}) => ({ first: 'Asha', last: 'Kumar', email: 'owner@a.test', password: 'owner-pass-1', business: 'Alpha Traders', gstin: '', template: 'Retail', basis: 'Accrual', consent: true, ...o });
const lastOtpFor = email => { const hit = [...sentEmails].reverse().find(e => e.to === email.toLowerCase() && e.otp); return hit ? hit.otp : null; };
const lastResetFor = email => { const hit = [...sentEmails].reverse().find(e => e.to === email.toLowerCase() && e.resetToken); return hit ? hit.resetToken : null; };
async function verifyEmailToken(c, email) {
  const s = await c.post('/api/signup/send-otp', { email });
  assert.strictEqual(s.s, 200, 'OTP send succeeds for ' + email);
  const otp = lastOtpFor(email);
  assert.ok(/^\d{6}$/.test(otp || ''), 'Email service received 6-digit OTP');
  const v = await c.post('/api/signup/verify-otp', { email, otp });
  assert.strictEqual(v.s, 200, 'OTP verify succeeds for ' + email);
  return v.j.verification_token;
}

const fbTestCfg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'firebase-applet-config.json'), 'utf8'));
const fbKeys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const b64u = x => Buffer.from(typeof x === 'string' ? x : JSON.stringify(x)).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
function makeFbToken(overrides = {}, kid = 'test-kid') {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT', kid };
  const payload = {
    iss: `https://securetoken.google.com/${fbTestCfg.projectId}`,
    aud: fbTestCfg.projectId,
    auth_time: nowSec - 10,
    iat: nowSec - 10,
    exp: nowSec + 3600,
    sub: 'fb-uid-12345',
    email: 'google-user@a.test',
    email_verified: true,
    name: 'Priya Nair',
    firebase: { sign_in_provider: 'google.com' },
    ...overrides
  };
  const body = `${b64u(header)}.${b64u(payload)}`;
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(body);
  signer.end();
  const sig = signer.sign(fbKeys.privateKey).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
  return `${body}.${sig}`;
}

(async () => {
  await new Promise(resolve => mailSink.listen(0, '127.0.0.1', resolve));
  const mailPort = mailSink.address().port;
  server = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: {
      ...process.env,
      NODE_ENV: 'test',
      PORT,
      DB_FILE: DBF,
      MFA_ENCRYPTION_KEY: 'test-mfa-secret-key-for-aes-gcm',
      FIREBASE_TEST_PUBLIC_KEY: fbKeys.publicKey.export({ type: 'spki', format: 'pem' }),
      PLATFORM_ADMIN_EMAIL: 'platform@able.test',
      PLATFORM_ADMIN_PASSWORD: 'platform-pass-1',
      RESEND_API_KEY: 'test-resend-key',
      RESEND_API_URL: `http://127.0.0.1:${mailPort}/emails`,
      EMAIL_FROM: 'ABLE Heat Engineering <noreply@able.test>'
    },
    stdio: 'inherit'
  });
  await wait();
  const anon = client();
  ok((await anon.get('/api/health')).s === 200, 'Server is running');
  ok((await anon.get('/')).j.includes('ABLE Heat Engineering') && (await anon.get('/app')).j.includes('Sign in'), 'Website and /app workspace are served');
  ok((await anon.get('/api/me')).s === 401, 'Unauthenticated requests are rejected');
  ok((await anon.get('/api/templates')).j.length === 18, 'Platform library holds the 18 industry templates');
  const tprev = await anon.get('/api/templates/preview');
  ok(tprev.s === 200 && tprev.j.base_accounts.length > 25 && tprev.j.templates.length === 18 && tprev.j.templates.find(t => t.name === 'Manufacturing').accounts.length > 0, 'Template preview returns base accounts and all 18 industry templates');

  // Sign-up validation & OTP security
  for (const [o, m] of [[{ gstin: 'BAD' }, 'bad GSTIN'], [{ password: 'short' }, 'short password'], [{ template: 'Nope' }, 'unknown template'], [{ consent: false }, 'missing consent'], [{ email: 'x' }, 'bad email']])
    ok((await client().post('/api/signup', signup(o))).s === 400, 'Sign-up rejects ' + m);
  ok((await client().post('/api/signup', signup())).s === 403 && (await client().post('/api/signup', signup({ verification_token: 'f'.repeat(64) }))).s === 403, 'Direct signup without email OTP verification is blocked');
  ok((await client().post('/api/signup/send-otp', { email: 'not-an-email' })).s === 400, 'OTP send rejects invalid email format');

  const owner = client();
  const otpSend1 = await owner.post('/api/signup/send-otp', { email: 'owner@a.test' });
  const realOtp1 = lastOtpFor('owner@a.test');
  ok(otpSend1.s === 200 && !('otp' in otpSend1.j) && /^\d{6}$/.test(realOtp1 || ''), 'OTP is generated securely on backend, sent via email service, and omitted from API response');
  const cooldownRes = await owner.post('/api/signup/send-otp', { email: 'owner@a.test' });
  ok(cooldownRes.s === 429 && cooldownRes.j.retry_after > 0, 'Resend OTP enforces 60-second cooldown');
  ok((await owner.post('/api/signup/verify-otp', { email: 'owner@a.test', otp: '12AB' })).s === 400, 'Non-6-digit OTP format is rejected');

  // 5 incorrect OTP attempts lockout
  for (let i = 0; i < 4; i++) {
    const wrongOtp = realOtp1 === '999999' ? '000001' : '999999';
    ok((await owner.post('/api/signup/verify-otp', { email: 'owner@a.test', otp: wrongOtp })).s === 400, `Incorrect OTP attempt ${i + 1} fails`);
  }
  const wrong5 = realOtp1 === '999999' ? '000001' : '999999';
  ok((await owner.post('/api/signup/verify-otp', { email: 'owner@a.test', otp: wrong5 })).s === 429, '5th incorrect OTP attempt locks verification session');
  ok((await owner.post('/api/signup/verify-otp', { email: 'owner@a.test', otp: realOtp1 })).s === 400, 'Locked OTP cannot be used even with correct code');

  // Expiration check
  const otpDb = new DatabaseSync(DBF);
  otpDb.exec("UPDATE email_otps SET resend_available_at = 0 WHERE email='owner@a.test'");
  ok((await owner.post('/api/signup/send-otp', { email: 'owner@a.test' })).s === 200, 'New OTP can be requested after cooldown');
  const expiredOtp = lastOtpFor('owner@a.test');
  otpDb.exec("UPDATE email_otps SET expires_at = 1, resend_available_at = 0 WHERE email='owner@a.test' AND consumed=0");
  const expCheck = await owner.post('/api/signup/verify-otp', { email: 'owner@a.test', otp: expiredOtp });
  ok(expCheck.s === 400 && /expired/i.test(expCheck.j.error), 'Expired OTP is rejected');

  // Successful verification & single-use invalidation
  ok((await owner.post('/api/signup/send-otp', { email: 'owner@a.test' })).s === 200, 'Resend issues fresh OTP');
  const validOtp = lastOtpFor('owner@a.test');
  const verifyOk = await owner.post('/api/signup/verify-otp', { email: 'owner@a.test', otp: validOtp });
  ok(verifyOk.s === 200 && verifyOk.j.message === 'Email verified successfully!' && typeof verifyOk.j.verification_token === 'string', 'Valid OTP returns exact success message and verification token');
  ok((await owner.post('/api/signup/verify-otp', { email: 'owner@a.test', otp: validOtp })).s === 400, 'Verified OTP is invalidated immediately and cannot be reused');
  otpDb.close();

  // Owner tenant (new tenant starts empty)
  ok((await owner.post('/api/signup', signup({ gstin: '33AAAAA0000A1Z5', verification_token: verifyOk.j.verification_token }))).s === 201, 'Owner signs up with verified email and a tenant is created');
  ok((await client().post('/api/signup', signup({ verification_token: verifyOk.j.verification_token }))).s === 409, 'Duplicate email is rejected on signup');
  const dupOtp = await client().post('/api/signup/send-otp', { email: 'owner@a.test' });
  ok(dupOtp.s === 409 && dupOtp.j.error === 'This email address is already registered. Please log in or use another email address.', 'Duplicate email check on send-otp returns exact prompt message');
  let me = (await owner.get('/api/me')).j;
  ok(me.role === 'owner' && me.email_verified === true && me.title === 'Owner Dashboard' && me.tenant.name === 'Alpha Traders', 'Owner lands on the Owner Dashboard with email_verified status saved');
  const accts = (await owner.get('/api/accounts')).j, A = c => accts.find(a => a.code === c).id;
  ok(accts.length > 15 && accts.find(a => a.name === 'Bank').sys === 1 && accts.find(a => a.name === 'Retained earnings').sys === 1, 'Chart of accounts is seeded and system accounts are locked');
  ok((await owner.get('/api/vouchers')).j.length === 0, 'New tenant has no transactions');
  const d0 = (await owner.get('/api/dashboard')).j;
  ok(d0.widgets.every(w => w.v === 0), 'New tenant dashboard shows only zeros (no fake figures)');

  // Team: one member per role
  const team = { admin: 'admin@a.test', bookkeeper: 'bk@a.test', ca: 'ca@a.test', viewer: 'viewer@a.test' };
  for (const [role, email] of Object.entries(team)) ok((await owner.post('/api/users', { name: role, email, role, password: role + '-pass-1' })).s === 201, 'Owner adds a ' + role);
  ok((await owner.post('/api/users', { name: 'x', email: 'o2@a.test', role: 'owner', password: 'abcdefgh1' })).s === 400, 'Owner role cannot be assigned');
  ok((await owner.post('/api/users', { name: 'x', email: 'p@a.test', role: 'platform', password: 'abcdefgh1' })).s === 400, 'Platform role cannot be assigned to a tenant user');
  const C = { owner };
  for (const [role, email] of Object.entries(team)) { C[role] = client(); ok((await C[role].post('/api/login', { email, password: role + '-pass-1' })).s === 200, role + ' signs in'); }
  ok((await anon.post('/api/login', { email: 'bk@a.test', password: 'wrong-password' })).s === 401, 'Wrong password is rejected');
  ok((await C.admin.post('/api/users', { name: 'x', email: 'a2@a.test', role: 'admin', password: 'abcdefgh1' })).s === 403, 'Admin cannot add another Admin');

  // Different workspace per role
  const mes = {}; for (const r of Object.keys(C)) mes[r] = (await C[r].get('/api/me')).j;
  ok(new Set(Object.values(mes).map(m => m.title)).size === 5, 'Each role lands on a different home page');
  ok(new Set(Object.values(mes).map(m => JSON.stringify(m.nav))).size === 5, 'Each role has different navigation');
  ok(mes.bookkeeper.nav[0][1] === 'Daily Dashboard' && mes.viewer.nav.length === 2 && !mes.ca.nav.some(n => /user|billing/i.test(n[1])), 'Bookkeeper, Viewer and CA menus match the specification');
  const dash = {}; for (const r of Object.keys(C)) dash[r] = (await C[r].get('/api/dashboard')).j;
  ok(dash.bookkeeper.quick.length === 8 && dash.bookkeeper.widgets.some(w => w.k === 'Draft entries') && !dash.viewer.quick, 'Bookkeeper gets the daily workspace with quick actions; Viewer does not');
  ok(dash.owner.activity && dash.admin.activity && !dash.viewer.activity && !dash.bookkeeper.activity && !dash.ca.activity, 'Recent activity is visible to Owner and Admin only');

  // Permission matrix enforced by the server
  const matrix = [['GET', '/api/users', { owner: 200, admin: 200, bookkeeper: 403, ca: 403, viewer: 403 }], ['GET', '/api/billing', { owner: 200, admin: 403, bookkeeper: 403, ca: 403, viewer: 403 }], ['GET', '/api/audit', { owner: 200, admin: 200, bookkeeper: 403, ca: 403, viewer: 403 }],
    ['GET', '/api/reports/trial-balance', { owner: 200, admin: 200, bookkeeper: 403, ca: 200, viewer: 200 }], ['GET', '/api/vouchers', { owner: 200, admin: 200, bookkeeper: 200, ca: 200, viewer: 403 }], ['GET', '/api/platform/tenants', { owner: 403, admin: 403, bookkeeper: 403, ca: 403, viewer: 403 }],
    ['POST', '/api/lock', { owner: 400, admin: 400, bookkeeper: 403, ca: 400, viewer: 403 }], ['POST', '/api/accounts', { owner: 400, admin: 400, bookkeeper: 403, ca: 400, viewer: 403 }]];
  for (const [m, p, exp] of matrix) for (const r of Object.keys(exp)) { const got = (await C[r](m, p, {})).s; ok(got === exp[r], `${r} ${m} ${p} -> ${got}`); }

  // Bookkeeper daily entry
  const bk = C.bookkeeper, line = (a, d, c) => ({ account_id: a, debit: d, credit: c });
  const V = (lines, o = {}) => ({ type: 'sales', date: '2026-12-17', party: 'Customer', narration: 'Test', post: false, lines, ...o });
  const un = await bk.post('/api/vouchers', V([line(A('1002'), '1000', ''), line(A('4001'), '', '900')], { post: true }));
  ok(un.s === 400 && /unbalanced/i.test(un.j.error), 'Unbalanced voucher is rejected with a clear message');
  ok((await bk.post('/api/vouchers', V([line(A('1002'), '1000', ''), line(A('4001'), '1000', '')]))).s === 400, 'Two debit-only lines cannot masquerade as a balanced voucher');
  const dr = await bk.post('/api/vouchers', V([line(A('1002'), '1000.50', ''), line(A('4001'), '', '1000.50')]));
  ok(dr.s === 201 && dr.j.status === 'Draft' && dr.j.no === 'SV-0001', 'Balanced voucher is saved as a draft with a generated number');
  ok((await owner.get('/api/reports/trial-balance')).j.rows.length === 0, 'Drafts do not touch the ledger');
  ok((await bk.post('/api/vouchers/' + dr.j.id + '/post')).s === 200, 'Draft is posted');
  ok((await bk.post('/api/vouchers/' + dr.j.id + '/post')).s === 400, 'A posted voucher cannot be posted again');
  const p2 = await bk.post('/api/vouchers', V([line(A('5200'), '400', ''), line(A('1001'), '', '400')], { type: 'payment', post: true }));
  ok(p2.s === 201 && p2.j.no === 'PY-0001', 'Payment voucher gets its own number sequence');
  ok((await bk.post('/api/vouchers', V([line(A('1002'), '1', ''), line(A('4001'), '', '1')], { date: '31-12-2026', post: true }))).s === 400, 'Invalid date format is rejected');

  // Reports come from posted ledger entries
  const tb = (await C.viewer.get('/api/reports/trial-balance')).j;
  ok(tb.foot[2] === tb.foot[3] && tb.foot[2] === 100050 + 40000, 'Trial balance balances and uses integer minor units');
  const pl = (await C.viewer.get('/api/reports/profit-loss')).j; ok(pl.foot[2] === 100050 - 40000, 'Profit and Loss = income minus expenses');
  ok((await C.viewer.get('/api/reports/balance-sheet')).j.foot[2] === 0, 'Balance Sheet balances');
  ok((await C.viewer.get('/api/reports/day-book')).j.rows.length === 2, 'Day Book lists posted vouchers');
  ok((await C.viewer.get('/api/reports/ledger?account=' + A('1002'))).j.rows[0][5] === 100050, 'General Ledger shows running balance');
  const dOw = (await owner.get('/api/dashboard')).j; ok(dOw.widgets.find(w => w.k === 'Net profit').v === 60050 && dOw.widgets.find(w => w.k === 'Cash and bank').v === 100050 - 40000 + 0, 'Owner dashboard figures come from posted entries');
  const dBk = (await bk.get('/api/dashboard')).j; ok(dBk.widgets.find(w => w.k === 'Posted entries today').v >= 0 && dBk.recent.length === 2, 'Bookkeeper daily dashboard shows recent transactions');

  // Posted entries are never edited or deleted
  ok([(await bk('PUT', '/api/vouchers/' + dr.j.id, {})).s, (await bk('DELETE', '/api/vouchers/' + dr.j.id)).s].every(s => s === 405), 'No edit or delete endpoints exist for vouchers');
  const raw = new DatabaseSync(DBF); const fails = sql => { try { raw.exec(sql); return false; } catch { return true; } };
  ok(fails(`UPDATE vouchers SET narration='x' WHERE id=${dr.j.id}`) && fails(`DELETE FROM vouchers WHERE id=${dr.j.id}`) && fails(`UPDATE lines SET debit=1 WHERE voucher_id=${dr.j.id}`) && fails(`DELETE FROM lines WHERE voucher_id=${dr.j.id}`), 'Database itself refuses to edit or delete posted entries');
  ok(fails(`UPDATE audit SET action='x'`) && fails(`DELETE FROM audit`), 'Audit log is immutable');
  raw.close();
  const rv = await bk.post('/api/vouchers/' + dr.j.id + '/reverse', { date: '2026-12-17' });
  ok(rv.s === 201 && (await bk.post('/api/vouchers/' + dr.j.id + '/reverse')).s === 400, 'Posted entry is corrected by one reversal, never twice');
  ok((await owner.get('/api/reports/ledger?account=' + A('4001'))).j.rows.at(-1)[5] === 0, 'Reversal cancels the original posting in the ledger');
  const aud = (await owner.get('/api/audit')).j; ok(aud.some(a => a.action === 'voucher.reverse') && aud.some(a => a.action === 'voucher.post' && a.actor === 'bookkeeper'), 'Postings and reversals are audited with the actor');

  // Period lock
  ok((await C.ca.post('/api/lock', { date: '2026-12-31' })).s === 200, 'CA can lock a period');
  ok((await bk.post('/api/vouchers', V([line(A('1002'), '5', ''), line(A('4001'), '', '5')], { post: true }))).s === 400, 'Posting into a locked period is rejected');
  ok((await bk.post('/api/vouchers', V([line(A('1002'), '5', ''), line(A('4001'), '', '5')], { post: true, date: '2027-01-02' }))).s === 201, 'Posting after the lock date still works');

  // Tenant isolation
  const other = client();
  const otherTok = await verifyEmailToken(other, 'owner@b.test');
  ok((await other.post('/api/signup', signup({ email: 'owner@b.test', business: 'Beta Foods', verification_token: otherTok }))).s === 201, 'Tenant B verifies email and signs up');
  ok((await other.get('/api/vouchers')).j.length === 0 && (await other.get('/api/vouchers/' + dr.j.id)).s === 404, 'Tenant B cannot see or open Tenant A vouchers');
  ok((await other.post('/api/vouchers', { ...V([line(A('1002'), '5', ''), line(A('4001'), '', '5')]), tenant_id: 1 })).s === 400, 'Tenant B cannot post to Tenant A accounts or choose a tenant');
  ok((await other.get('/api/users')).j.length === 1 && (await other.get('/api/reports/trial-balance')).j.rows.length === 0, 'Tenant B sees only its own users and books');

  // Platform admin
  const pl_ = client(); ok((await pl_.post('/api/login', { email: 'platform@able.test', password: 'platform-pass-1' })).s === 200, 'Platform Admin signs in');
  const pm = (await pl_.get('/api/me')).j; ok(pm.role === 'platform' && pm.title === 'Platform Admin Console' && pm.nav.length === 3, 'Platform Admin has a separate console');
  const tn = (await pl_.get('/api/platform/tenants')).j; ok(tn.length === 2 && !('lines' in tn[0]) && (await pl_.get('/api/vouchers')).s === 403 && (await pl_.get('/api/reports/trial-balance')).s === 403, 'Platform Admin sees tenants but not their books');
  ok((await pl_.post('/api/platform/templates', { name: 'Retail', description: 'Updated' })).s === 201 && (await pl_.get('/api/platform/templates')).j.find(t => t.name === 'Retail').version === 2, 'Platform Admin versions the template library');
  ok((await C.owner.get('/api/platform/templates')).s === 403, 'Tenant Owner cannot reach platform administration');
  ok((await pl_.get('/api/platform/plans')).j.length >= 3 && (await pl_.get('/api/platform/settings')).j.length >= 5, 'Platform Admin manages plans and platform settings');

  // Extended role-based workflows & India compliance
  ok(accts.some(a => a.code === '1010' && /POS/i.test(a.name)), 'Industry template specialist accounts are seeded on signup');
  const cust = await bk.post('/api/parties', { kind: 'customer', name: 'Chennai Steel', gstin: '33BBBBB0000B1Z6', pin: '600001' });
  ok(cust.s === 201, 'Bookkeeper adds a customer with GSTIN & PIN validation');
  ok((await bk.post('/api/parties', { kind: 'vendor', name: 'Bad Pin', pin: '000001' })).s === 400, 'Invalid PIN code is rejected');

  // Expenses, Bills & Bank reconciliation
  ok((await bk.post('/api/expenses', { date: '2027-01-05', category_account_id: A('5200'), pay_account_id: A('1002'), amount: '250', gst_amount: '45', vendor_name: 'Kovai Rentals' })).s === 201, 'Bookkeeper records an expense into the ledger');
  const bill = await bk.post('/api/bills', { vendor_name: 'Madurai Motors', bill_no: 'MM-101', bill_date: '2027-01-06', due_date: '2027-02-05', expense_account_id: A('5900'), amount: '500', gst_amount: '90', tds_section: '194C', tds_amount: '10' });
  ok(bill.s === 201, 'Bookkeeper records a vendor bill with GST and TDS');
  ok((await bk.post('/api/bills/' + bill.j.id + '/pay', { date: '2027-01-10', pay_account_id: A('1002') })).s === 200, 'Bookkeeper pays a vendor bill');
  ok((await bk.post('/api/banking/import', { csv: 'date,description,reference,debit,credit\n08-01-2027,NEFT TANGEDCO,REF1,0,150.00' })).s === 201, 'Bookkeeper imports a bank statement CSV');
  const bdata = (await bk.get('/api/banking')).j;
  ok(bdata.transactions.length === 1 && (await bk.post('/api/banking/match', { transaction_id: bdata.transactions[0].id, account_id: A('5900') })).s === 200, 'Bookkeeper reconciles a bank statement line');

  // Imports: preview, duplicate check, locked period rejection, and undo
  const csvImp = { data_type: 'journal_entries', filename: 'jan.csv', csv: 'reference,date,account_code,debit,credit,narration\nJ1,12-01-2027,1001,100,0,Cash in\nJ1,12-01-2027,4001,0,100,Sales' };
  const prev = await bk.post('/api/imports/preview', csvImp);
  ok(prev.s === 200 && prev.j.valid_count === 1 && prev.j.errors.length === 0, 'Import preview validates balanced journal entries');
  ok((await bk.post('/api/imports/commit', csvImp)).s === 201, 'Import commit posts balanced entries');
  ok((await bk.post('/api/imports/commit', csvImp)).s === 400, 'Re-uploading the same import file does not post duplicates');
  const impList = (await bk.get('/api/imports')).j;
  const janBatch = impList.find(x => x.filename === 'jan.csv');
  ok(janBatch && (await bk.post('/api/imports/' + janBatch.id + '/undo')).s === 200, 'Import batch can be undone while period is open');

  // Compliance (CA / Admin / Owner) & Viewer read-only enforcement
  ok((await C.ca.post('/api/compliance/gstins', { gstin: '27CCCCC0000C1Z5', reg_type: 'regular' })).s === 201, 'CA can add an additional GSTIN registration');
  ok((await C.ca.get('/api/compliance')).j.gstins.length >= 2, 'Compliance view returns multi-GSTIN & GSTR working papers');
  ok((await C.ca.get('/api/reports/cash-flow')).s === 200 && (await C.viewer.get('/api/reports/receivables-ageing')).s === 200 && (await C.viewer.get('/api/reports/tax-report')).s === 200, 'CA and Viewer can read Cash Flow, Ageing and Tax reports');
  ok((await C.viewer.post('/api/parties', { kind: 'customer', name: 'X' })).s === 403 && (await C.viewer.post('/api/expenses', {})).s === 403 && (await C.viewer.post('/api/imports/commit', {})).s === 403, 'Viewer cannot mutate records or call write endpoints');

  // Export jobs tenant isolation
  const expJob = await owner.post('/api/exports/full-books', {});
  ok(expJob.s === 201 && (await owner.get(expJob.j.downloadUrl)).s === 200 && (await other.get(expJob.j.downloadUrl)).s === 404, 'Tenant B cannot access Tenant A signed export link');

  // Business Admin vs Owner boundaries
  ok((await C.admin.post('/api/settings', { name: 'Alpha Traders Pvt Ltd' })).s === 200, 'Business Admin can update business settings');
  ok((await C.admin.post('/api/billing/plan', { plan_code: 'growth' })).s === 403 && (await owner.post('/api/billing/plan', { plan_code: 'growth' })).s === 200, 'Owner controls subscription plan while Business Admin is blocked');

  // Bearer token auth fallback (iframe compatibility)
  const tokRes = await (await fetch(BASE + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ email: 'owner@a.test', password: 'owner-pass-1' }) })).json();
  const meTok = await fetch(BASE + '/api/me', { headers: { Authorization: 'Bearer ' + tokRes.token } });
  ok(Boolean(tokRes.token) && meTok.status === 200, 'Bearer token login and session lookup work without cookies');
  await fetch(BASE + '/api/logout', { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + tokRes.token }, body: '{}' });
  ok((await fetch(BASE + '/api/me', { headers: { Authorization: 'Bearer ' + tokRes.token } })).status === 401, 'Bearer token logout ends the session');

  // Security hardening verification
  const homeRes = await anon.get('/');
  ok(
    homeRes.h.get('x-content-type-options') === 'nosniff' &&
    homeRes.h.get('referrer-policy') === 'strict-origin-when-cross-origin' &&
    Boolean(homeRes.h.get('permissions-policy')) &&
    Boolean(homeRes.h.get('content-security-policy')) &&
    !homeRes.h.get('x-frame-options'),
    'HTTP security headers and CSP are set without blocking iframe embedding'
  );

  // CSRF checks on cookie-authenticated mutations
  const csrfNoHdr = await fetch(BASE + '/api/settings', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: owner.cookie() },
    body: JSON.stringify({ name: 'Should Fail' })
  });
  ok(csrfNoHdr.status === 403, 'Cookie-auth mutation without Origin or X-Requested-With is blocked');
  const csrfBadOrigin = await fetch(BASE + '/api/settings', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: owner.cookie(), Origin: 'https://evil.example', 'X-Requested-With': 'fetch' },
    body: JSON.stringify({ name: 'Should Fail' })
  });
  ok(csrfBadOrigin.status === 403, 'Cookie-auth mutation with cross-origin Origin is blocked');

  // Oversized password rejected cleanly
  ok((await anon.post('/api/login', { email: 'owner@a.test', password: 'x'.repeat(200) })).s === 401, 'Oversized login password is rejected cleanly');
  ok((await client().post('/api/signup', signup({ password: 'x'.repeat(200) }))).s === 400, 'Oversized signup password is rejected cleanly');

  // Settings preserve pt_applicable/lwf_applicable when omitted
  ok((await owner.post('/api/settings', { pt_applicable: true, lwf_applicable: true })).s === 200, 'Settings flags enabled');
  ok((await owner.post('/api/settings', { name: 'Alpha Traders Updated' })).s === 200, 'Partial settings update succeeds');
  const curSettings = (await owner.get('/api/settings')).j;
  ok(curSettings.pt_applicable === 1 && curSettings.lwf_applicable === 1, 'Omitted pt_applicable and lwf_applicable flags are preserved');

  // Unvalidated attachment data & internal mkVoucher fields
  const badAtt = await bk.post('/api/vouchers', V([line(A('1002'), '10', ''), line(A('4001'), '', '10')], {
    date: '2027-01-15', attachment_name: 'evil.svg', attachment_data: 'data:image/svg+xml;base64,PHN2Zz48L3N2Zz4='
  }));
  ok(badAtt.s === 400, 'Unsafe SVG attachment data URI is rejected');
  const spoofV = await bk.post('/api/vouchers', V([line(A('1002'), '10', ''), line(A('4001'), '', '10')], {
    date: '2027-01-15', reversal_of: 1, import_batch_id: 99, recurring_id: 99, narration: "=cmd|' /C calc'!A0"
  }));
  ok(spoofV.s === 201, 'Voucher with formula narration saved as draft');
  const secDb = new DatabaseSync(DBF);
  const vRow = secDb.prepare('SELECT reversal_of, import_batch_id, recurring_id FROM vouchers WHERE id=?').get(spoofV.j.id);
  ok(vRow.reversal_of === null && vRow.import_batch_id === null && vRow.recurring_id === null, 'Client-supplied internal voucher lineage fields are ignored');
  ok((await bk.post('/api/vouchers/' + spoofV.j.id + '/post')).s === 200, 'Formula-test voucher posted');

  // CSV formula neutralization
  const csvDay = await owner.get('/api/exports/report/day-book?format=csv');
  ok(csvDay.s === 200 && !String(csvDay.j).includes('"=cmd|') && (String(csvDay.j).includes("'=cmd|") || !String(csvDay.j).includes('calc')), 'CSV export neutralizes spreadsheet formulas');

  // Invitation token hashed at rest + sets email_verified=1 on accept
  const invRes = await owner.post('/api/invitations', { name: 'Invited User', email: 'invitee@a.test', role: 'viewer' });
  ok(invRes.s === 201 && /^[a-f0-9]{40}$/.test(invRes.j.token), 'Owner creates invitation token');
  const invDbRow = secDb.prepare('SELECT token FROM invitations WHERE email=?').get('invitee@a.test');
  ok(invDbRow && invDbRow.token !== invRes.j.token && invDbRow.token.length === 64, 'Invitation token is stored hashed in SQLite');
  const invClient = client();
  ok((await invClient.post('/api/invitations/accept', { token: invRes.j.token, password: 'invitee-pass-1' })).s === 201, 'Invited user accepts invitation');
  ok((await invClient.get('/api/me')).j.email_verified === true, 'Accepted invited user is marked email_verified');

  // MFA setup requires password, encrypts secret at rest, blocks TOTP replay, revokes other sessions
  const mfaUser = client();
  const mfaExtra = client();
  ok((await mfaUser.post('/api/login', { email: 'invitee@a.test', password: 'invitee-pass-1' })).s === 200, 'MFA test user logs in');
  ok((await mfaExtra.post('/api/login', { email: 'invitee@a.test', password: 'invitee-pass-1' })).s === 200, 'Second session logs in');
  ok((await mfaUser.post('/api/auth/mfa/setup', {})).s === 401, 'MFA setup without current password is rejected');
  const mfaSetup = await mfaUser.post('/api/auth/mfa/setup', { current_password: 'invitee-pass-1' });
  ok(mfaSetup.s === 200 && Boolean(mfaSetup.j.secret), 'MFA setup succeeds with current password');
  const mfaPendRow = secDb.prepare('SELECT mfa_pending_secret, mfa_secret FROM users WHERE email=?').get('invitee@a.test');
  ok(mfaPendRow.mfa_pending_secret.startsWith('enc:v1:') && !mfaPendRow.mfa_secret, 'Pending MFA secret is encrypted at rest before activation');
  const totpNow = genTOTP(mfaSetup.j.secret);
  ok((await mfaUser.post('/api/auth/mfa/verify', { code: totpNow })).s === 200, 'MFA verification enables MFA');
  const mfaActiveRow = secDb.prepare('SELECT mfa_secret, mfa_pending_secret FROM users WHERE email=?').get('invitee@a.test');
  ok(mfaActiveRow.mfa_secret.startsWith('enc:v1:') && mfaActiveRow.mfa_pending_secret === null, 'Active MFA secret is encrypted at rest');
  ok((await mfaExtra.get('/api/me')).s === 401, 'Other sessions are revoked upon MFA activation');
  ok((await mfaUser.post('/api/auth/mfa/setup', { current_password: 'invitee-pass-1' })).s === 401, 'Rotating active MFA requires current TOTP code');
  const mfaReplay = await client().post('/api/login', { email: 'invitee@a.test', password: 'invitee-pass-1', totp: totpNow });
  ok(mfaReplay.s === 401, 'Replaying an already-used TOTP code is blocked');
  secDb.close();

  // Forgot / Reset password flow (uniform non-enumerating response, hashed single-use token, revokes sessions)
  const fpMissing = await anon.post('/api/auth/forgot-password', { email: 'nobody@a.test' });
  const fpReal = await anon.post('/api/auth/forgot-password', { email: 'ca@a.test' });
  ok(fpMissing.s === 200 && fpReal.s === 200 && fpMissing.j.message === fpReal.j.message, 'Forgot-password returns uniform response for missing and existing emails');
  const resetTok = lastResetFor('ca@a.test');
  ok(/^[a-f0-9]{64}$/.test(resetTok || ''), 'Password reset email contains 64-hex reset token');
  const resetDb = new DatabaseSync(DBF);
  const prRow = resetDb.prepare('SELECT token_hash FROM password_resets WHERE email=?').get('ca@a.test');
  ok(prRow && prRow.token_hash !== resetTok && prRow.token_hash.length === 64, 'Password reset token is stored hashed in SQLite');
  resetDb.close();
  ok((await anon.post('/api/auth/reset-password', { token: resetTok, password: 'ca-new-pass-2' })).s === 200, 'Password reset succeeds with valid token');
  ok((await anon.post('/api/auth/reset-password', { token: resetTok, password: 'ca-new-pass-3' })).s === 400, 'Password reset token cannot be reused');
  ok((await C.ca.get('/api/me')).s === 401, 'Password reset revokes existing sessions');
  ok((await client().post('/api/login', { email: 'ca@a.test', password: 'ca-new-pass-2' })).s === 200, 'New password works for login after reset');

  // Firebase Authentication integration tests
  const fbCfgRes = await anon.get('/firebase-applet-config.json');
  ok(fbCfgRes.s === 200 && fbCfgRes.j.projectId === fbTestCfg.projectId && Boolean(fbCfgRes.j.authDomain), 'Public Firebase config endpoint serves provisioned project config');
  const appHtmlRes = await anon.get('/app');
  ok(appHtmlRes.j.includes('Continue with Google') && /gstatic\.com/.test(appHtmlRes.h.get('content-security-policy') || ''), '/app renders Google Sign-In and CSP allows Firebase Auth SDK');
  ok((await anon.post('/api/auth/firebase', { idToken: 'not.a.jwt' })).s === 401, 'Malformed Firebase token is rejected');
  ok((await anon.post('/api/auth/firebase', { idToken: makeFbToken({ aud: 'other-project' }) })).s === 401, 'Firebase token with wrong audience is rejected');
  ok((await anon.post('/api/auth/firebase', { idToken: makeFbToken({ iss: 'https://securetoken.google.com/other' }) })).s === 401, 'Firebase token with wrong issuer is rejected');
  ok((await anon.post('/api/auth/firebase', { idToken: makeFbToken({ exp: Math.floor(Date.now() / 1000) - 60 }) })).s === 401, 'Expired Firebase token is rejected');
  ok((await anon.post('/api/auth/firebase', { idToken: makeFbToken({ email_verified: false }) })).s === 403, 'Unverified Firebase email is rejected');
  const tamperedParts = makeFbToken().split('.');
  tamperedParts[1] = b64u({ iss: `https://securetoken.google.com/${fbTestCfg.projectId}`, aud: fbTestCfg.projectId, sub: 'evil', email: 'platform@able.test', email_verified: true, exp: Math.floor(Date.now() / 1000) + 3600, iat: Math.floor(Date.now() / 1000) });
  ok((await anon.post('/api/auth/firebase', { idToken: tamperedParts.join('.') })).s === 401, 'Tampered Firebase token signature is rejected');

  const newFbTok = makeFbToken({ sub: 'fb-new-owner-1', email: 'fbowner@a.test', name: 'Priya Nair' });
  const fbCheckNew = await anon.post('/api/auth/firebase', { idToken: newFbTok });
  ok(fbCheckNew.s === 200 && fbCheckNew.j.needs_onboarding === true && fbCheckNew.j.email === 'fbowner@a.test', 'New Google user is prompted for workspace onboarding');
  const fbClient = client();
  const fbSignup = await fbClient.post('/api/signup/firebase', { idToken: newFbTok, business: 'Gamma Engineering', template: 'Manufacturing', basis: 'Accrual', consent: true });
  ok(fbSignup.s === 201 && Boolean(fbSignup.j.token), 'Firebase onboarding creates tenant and owner account');
  const fbMe = (await fbClient.get('/api/me')).j;
  ok(fbMe.role === 'owner' && fbMe.email_verified === true && fbMe.firebase_linked === true && fbMe.tenant.name === 'Gamma Engineering', 'Firebase owner lands in isolated workspace with firebase_linked=true');
  ok((await anon.post('/api/signup/firebase', { idToken: newFbTok, business: 'Dup', template: 'Retail', basis: 'Accrual', consent: true })).s === 409, 'Duplicate Firebase signup is rejected');
  const fbRelogin = client();
  ok((await fbRelogin.post('/api/auth/firebase', { idToken: newFbTok })).s === 200 && (await fbRelogin.get('/api/me')).j.email === 'fbowner@a.test', 'Existing Firebase user signs in seamlessly');

  // Linking existing email account & blocking conflicting UID
  const linkTok = makeFbToken({ sub: 'fb-link-ca-1', email: 'ca@a.test', name: 'CA User' });
  const fbCa = client();
  ok((await fbCa.post('/api/auth/firebase', { idToken: linkTok })).s === 200 && (await fbCa.get('/api/me')).j.role === 'ca', 'Verified Google email links to existing account preserving role');
  const conflictTok = makeFbToken({ sub: 'fb-different-uid', email: 'ca@a.test', name: 'Imposter' });
  ok((await anon.post('/api/auth/firebase', { idToken: conflictTok })).s === 409, 'Different Firebase UID cannot hijack an already-linked email');

  // Firebase sign-in still enforces MFA when enabled on account
  const mfaFbTok = makeFbToken({ sub: 'fb-mfa-invitee', email: 'invitee@a.test', name: 'Invited User' });
  const mfaFbRes = await anon.post('/api/auth/firebase', { idToken: mfaFbTok });
  ok(mfaFbRes.s === 200 && mfaFbRes.j.mfa_required === true, 'Firebase sign-in enforces MFA when enabled on account');

  // Login rate limiting (same account lockout at end of suite)
  const rlStatuses = [];
  for (let i = 0; i < 12; i++) rlStatuses.push((await client().post('/api/login', { email: 'ratelimit-target@a.test', password: 'wrong-password' })).s);
  ok(rlStatuses.includes(429), 'Repeated login attempts are rate-limited with HTTP 429');

  // Sessions
  await bk.post('/api/logout'); ok((await bk.get('/api/me')).s === 401, 'Signing out ends the session');
  console.log('\nAll ' + n + ' checks passed.');
})().then(() => { mailSink.close(); server.once('exit', () => { try { fs.rmSync(DBF, { force: true, maxRetries: 10, retryDelay: 50 }); } catch {} }); server.kill(); }).catch(e => { console.error('FAIL:', e.message); mailSink.close(); if (server) server.kill(); process.exit(1); });
