// End-to-end test of the backend: starts the real server on a temporary database and exercises it over HTTP.
const { spawn } = require('child_process'), assert = require('assert'), fs = require('fs'), os = require('os'), path = require('path');
const { DatabaseSync } = require('node:sqlite');
const PORT = 3900 + Math.floor(Math.random() * 90), BASE = 'http://localhost:' + PORT;
const DBF = path.join(os.tmpdir(), 'able-test-' + Date.now() + '.db');
let n = 0; const ok = (c, m) => { assert.ok(c, m); console.log('PASS ' + (++n) + '. ' + m); };
const client = () => { let cookie = ''; const c = async (m, p, b) => { const r = await fetch(BASE + p, { method: m, headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) }, body: b && m !== 'GET' && m !== 'DELETE' ? JSON.stringify(b) : undefined }); const sc = r.headers.get('set-cookie'); if (sc) cookie = sc.split(';')[0]; const t = await r.text(); let j; try { j = JSON.parse(t); } catch { j = t; } return { s: r.status, j }; }; c.get = p => c('GET', p); c.post = (p, b) => c('POST', p, b || {}); return c; };
const server = spawn(process.execPath, [path.join(__dirname, '..', 'server.js')], { env: { ...process.env, PORT, DB_FILE: DBF, PLATFORM_ADMIN_EMAIL: 'platform@able.test', PLATFORM_ADMIN_PASSWORD: 'platform-pass-1' }, stdio: 'inherit' });
const wait = async () => { for (let i = 0; i < 50; i++) { try { if ((await fetch(BASE + '/api/health')).ok) return; } catch {} await new Promise(r => setTimeout(r, 100)); } throw new Error('server did not start'); };
const signup = (o = {}) => ({ first: 'Asha', last: 'Kumar', email: 'owner@a.test', password: 'owner-pass-1', business: 'Alpha Traders', gstin: '', template: 'Retail', basis: 'Accrual', consent: true, ...o });

(async () => {
  await wait();
  const anon = client();
  ok((await anon.get('/api/health')).s === 200, 'Server is running');
  ok((await anon.get('/')).j.includes('ABLE Heat Engineering') && (await anon.get('/app')).j.includes('Sign in'), 'Website and /app workspace are served');
  ok((await anon.get('/api/me')).s === 401, 'Unauthenticated requests are rejected');
  ok((await anon.get('/api/templates')).j.length === 18, 'Platform library holds the 18 industry templates');

  // Sign-up validation
  for (const [o, m] of [[{ gstin: 'BAD' }, 'bad GSTIN'], [{ password: 'short' }, 'short password'], [{ template: 'Nope' }, 'unknown template'], [{ consent: false }, 'missing consent'], [{ email: 'x' }, 'bad email']])
    ok((await client().post('/api/signup', signup(o))).s === 400, 'Sign-up rejects ' + m);

  // Owner tenant (new tenant starts empty)
  const owner = client();
  ok((await owner.post('/api/signup', signup({ gstin: '33AAAAA0000A1Z5' }))).s === 201, 'Owner signs up and a tenant is created');
  ok((await client().post('/api/signup', signup())).s === 409, 'Duplicate email is rejected');
  let me = (await owner.get('/api/me')).j;
  ok(me.role === 'owner' && me.title === 'Owner Dashboard' && me.tenant.name === 'Alpha Traders', 'Owner lands on the Owner Dashboard');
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
  const other = client(); await other.post('/api/signup', signup({ email: 'owner@b.test', business: 'Beta Foods' }));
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

  // Security & workflow regression tests
  const hr = await fetch(BASE + '/api/health');
  ok(hr.headers.get('x-content-type-options') === 'nosniff' && hr.headers.get('x-frame-options') === 'DENY' && hr.headers.get('content-security-policy')?.includes("frame-ancestors 'none'"), 'Security headers are returned on responses');
  ok((await hr.json()).db === true, 'Health endpoint checks database connectivity');

  // Cross-origin POST blocked
  const coRes = await fetch(BASE + '/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: 'https://evil.test' }, body: '{}' });
  ok(coRes.status === 403, 'Cross-origin POST requests are blocked');

  // Internal voucher fields cannot be forged by client
  const forged = await bk.post('/api/vouchers', V([line(A('1002'), '10', ''), line(A('4001'), '', '10')], { date: '2027-01-15', reversal_of: 999, import_batch_id: 999, recurring_id: 999, post: true }));
  ok(forged.s === 201 && (await bk.get('/api/vouchers/' + forged.j.id)).j.reversal_of === null && (await bk.get('/api/vouchers/' + forged.j.id)).j.import_batch_id === null, 'Client cannot forge internal voucher linkage fields');

  // Extended immutability triggers: tax columns and inserting lines into posted vouchers
  const raw2 = new DatabaseSync(DBF);
  const fails2 = sql => { try { raw2.exec(sql); return false; } catch { return true; } };
  ok(fails2(`UPDATE vouchers SET taxable_value=999999 WHERE id=${dr.j.id}`) && fails2(`UPDATE vouchers SET cgst=500 WHERE id=${dr.j.id}`) && fails2(`INSERT INTO lines(voucher_id,account_id,debit,credit) VALUES(${dr.j.id},${A('1002')},100,0)`), 'Database triggers block editing tax fields or inserting lines on posted vouchers');
  raw2.close();

  // GSTR-1 excludes reversed sales vouchers
  const taxSale = await bk.post('/api/vouchers', V([line(A('1100'), '1180', ''), line(A('4001'), '', '1000'), line(A('2111'), '', '90'), line(A('2112'), '', '90')], { date: '2027-01-20', party_gstin: '33BBBBB0000B1Z6', invoice_no: 'INV-REV-1', taxable_value: '1000', cgst: '90', sgst: '90', post: true }));
  ok(taxSale.s === 201 && (await C.ca.get('/api/compliance')).j.gstr1.some(x => x.invoice_no === 'INV-REV-1'), 'Posted GST sale appears in GSTR-1 working paper');
  ok((await bk.post('/api/vouchers/' + taxSale.j.id + '/reverse', { date: '2027-01-21' })).s === 201 && !(await C.ca.get('/api/compliance')).j.gstr1.some(x => x.invoice_no === 'INV-REV-1'), 'Reversed GST sale is excluded from GSTR-1 working paper');
  const g1j = await C.ca.get('/api/compliance/gstr1-json?period=2027-01');
  ok(g1j.s === 200 && g1j.j.fp === '012027' && !JSON.stringify(g1j.j).includes('INV-REV-1'), 'GSTR-1 JSON filters by period and excludes reversed sales');

  // Place of supply validation & CSV formula injection neutralization
  ok((await bk.post('/api/vouchers', V([line(A('1002'), '10', ''), line(A('4001'), '', '10')], { date: '2027-01-22', place_of_supply: '99', post: true }))).s === 400, 'Invalid Place of Supply state code is rejected');
  await bk.post('/api/vouchers', V([line(A('1002'), '25', ''), line(A('4001'), '', '25')], { date: '2027-01-23', party: '=CMD|calc', narration: '+1+1', post: true }));
  const dayCsv = (await C.viewer.get('/api/exports/report/day-book?format=csv')).j;
  ok(dayCsv.includes("'=CMD|calc") && dayCsv.includes("'+1+1"), 'CSV exports neutralize formula injection');

  // PDF renders Rs. instead of blank currency symbol & supports multi-page cleanly
  const pdfOut = (await C.viewer.get('/api/exports/report/trial-balance?format=pdf')).j;
  ok(pdfOut.startsWith('%PDF-1.4') && pdfOut.includes('Rs. '), 'PDF export renders currency with Rs. prefix');

  // Balance sheet ignores `from` (remains cumulative as of `to`)
  const bsFiltered = (await C.viewer.get('/api/reports/balance-sheet?from=2027-01-22&to=2027-01-31')).j;
  ok(bsFiltered.foot[2] === 0 && bsFiltered.rows.some(r => r[1] === 'Cash in hand' || r[1] === 'Bank'), 'Balance sheet stays cumulative when filtered with from/to');

  // Settings preserve pt_applicable / lwf_applicable when omitted
  ok((await owner.post('/api/settings', { pt_applicable: false, lwf_applicable: false })).s === 200, 'Owner can turn off PT and LWF flags');
  ok((await owner.post('/api/settings', { name: 'Alpha Traders Updated' })).s === 200, 'Updating business name succeeds');
  const stAfter = (await owner.get('/api/settings')).j;
  ok(stAfter.pt_applicable === 0 && stAfter.lwf_applicable === 0, 'Omitting PT/LWF flags on settings update preserves existing values');

  // Bank self-match blocked & OFX dedup works
  const ofxBody = { ofx: '<OFX><STMTTRN><DTPOSTED>20270125<TRNAMT>-75.00<FITID>OFX-1<NAME>Vendor A</STMTTRN></OFX>' };
  ok((await bk.post('/api/banking/import', ofxBody)).s === 201 && (await bk.post('/api/banking/import', ofxBody)).s === 400, 'Duplicate OFX statement import is rejected');
  const ofxTxn = (await bk.get('/api/banking')).j.transactions.find(t => t.reference === 'OFX-1');
  ok(ofxTxn && (await bk.post('/api/banking/match', { transaction_id: ofxTxn.id, account_id: A('1002') })).s === 400, 'Bank transaction cannot match to its own bank ledger account');

  // Recurring journal month-end clamping
  const rjRes = await bk.post('/api/recurring-journals', { name: 'Jan End Rent', frequency: 'monthly', next_date: '2027-01-31', lines: [line(A('5200'), '100', ''), line(A('1002'), '', '100')] });
  ok(rjRes.s === 201 && (await bk.post('/api/recurring-journals/' + rjRes.j.id + '/run')).s === 201, 'Recurring journal can be created and executed');
  ok((await bk.get('/api/recurring-journals')).j.find(r => r.id === rjRes.j.id).next_date === '2027-02-28', 'Recurring journal clamps Jan 31 next date to Feb 28');

  // Invitation token hashing + accept flow + MFA pending secret safety + replay protection
  const invRes = await owner.post('/api/invitations', { name: 'Inv User', email: 'inv@a.test', role: 'viewer' });
  ok(invRes.s === 201 && invRes.j.acceptUrl && invRes.j.token, 'Invitation returns one-time acceptance URL');
  const rawInv = new DatabaseSync(DBF);
  const storedInv = rawInv.prepare("SELECT token FROM invitations WHERE email='inv@a.test'").get();
  rawInv.close();
  ok(storedInv && storedInv.token !== invRes.j.token && storedInv.token.length === 64, 'Invitation token is stored hashed in the database');
  const invCli = client();
  ok((await invCli.post('/api/invitations/accept', { token: invRes.j.token, password: 'invite-pass-1' })).s === 201 && (await invCli.get('/api/me')).j.role === 'viewer', 'Invited user can accept invite and land on Viewer workspace');

  // Self role change blocked
  ok((await C.admin.post('/api/users/' + mes.admin.id + '/role', { role: 'viewer' })).s === 400, 'Admin cannot change their own role');

  // MFA setup stores pending secret without breaking login before verification
  const mfaSetup = await owner.post('/api/auth/mfa/setup', {});
  ok(mfaSetup.s === 200 && mfaSetup.j.secret && !(await owner.get('/api/me')).j.mfa_enabled, 'MFA setup keeps MFA inactive until verified');
  const crypto = require('crypto');
  const totpAt = (sec, step) => {
    const B = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = 0, val = 0; const bytes = [];
    for (const ch of sec) { const i = B.indexOf(ch); val = (val << 5) | i; bits += 5; if (bits >= 8) { bytes.push((val >>> (bits - 8)) & 255); bits -= 8; } }
    const buf = Buffer.alloc(8); buf.writeBigUInt64BE(BigInt(step));
    const h = crypto.createHmac('sha1', Buffer.from(bytes)).update(buf).digest(); const p = h[h.length - 1] & 0xf;
    return String((((h[p] & 0x7f) << 24) | ((h[p + 1] & 0xff) << 16) | ((h[p + 2] & 0xff) << 8) | (h[p + 3] & 0xff)) % 1000000).padStart(6, '0');
  };
  const stepNow = Math.floor(Date.now() / 30000);
  const codeNow = totpAt(mfaSetup.j.secret, stepNow);
  ok((await owner.post('/api/auth/mfa/verify', { code: codeNow })).s === 200 && (await owner.get('/api/me')).j.mfa_enabled === true, 'MFA activates after verifying pending secret');
  ok((await owner.post('/api/auth/mfa/setup', {})).s === 401, 'Rotating active MFA requires current password or TOTP code');
  ok((await client().post('/api/login', { email: 'owner@a.test', password: 'owner-pass-1', totp: codeNow })).s === 401, 'Replaying an already-used TOTP code is rejected');

  // TDS FIFO challan only marks matching deducted entries Paid (earlier MM-101 bill had ₹10 TDS)
  await bk.post('/api/expenses', { date: '2027-01-26', category_account_id: A('5200'), pay_account_id: A('1002'), amount: '1000', tds_amount: '100', tds_section: '194I', vendor_name: 'Landlord 1' });
  await bk.post('/api/expenses', { date: '2027-01-27', category_account_id: A('5200'), pay_account_id: A('1002'), amount: '2000', tds_amount: '200', tds_section: '194I', vendor_name: 'Landlord 2' });
  ok((await C.ca.post('/api/compliance/challans', { tax_type: 'TDS', challan_no: 'CH-1', date: '2027-01-28', cash_paid: '110' })).s === 201, 'Partial TDS challan posts cleanly');
  const tdsRows = (await C.ca.get('/api/compliance')).j.tdsEntries;
  ok(tdsRows.some(r => r.party_name === 'Landlord 1' && r.status === 'Paid') && tdsRows.some(r => r.party_name === 'Landlord 2' && r.status === 'Deducted'), 'Partial TDS challan settles only entries covered by cash paid');

  // Plan seat limit enforcement (CA seat free; 5 non-CA users already active: owner, admin, bookkeeper, viewer, inv@a.test)
  ok((await owner.post('/api/billing/plan', { plan_code: 'starter' })).s === 200, 'Owner switches back to Starter (max 5 active non-CA users)');
  ok((await owner.post('/api/users', { name: 'U6', email: 'u6@a.test', role: 'viewer', password: 'user-pass-6' })).s === 403, '6th non-CA user is blocked by Starter plan limit');
  ok((await owner.post('/api/users', { name: 'CA2', email: 'ca2@a.test', role: 'ca', password: 'user-pass-7' })).s === 201, 'Additional CA seat remains free above non-CA plan cap');

  // Duplicate bill prevention & bill due date check
  ok((await bk.post('/api/bills', { vendor_name: 'Madurai Motors', bill_no: 'MM-101', bill_date: '2027-01-06', due_date: '2027-02-05', expense_account_id: A('5900'), amount: '100' })).s === 409, 'Duplicate vendor bill number is rejected');
  ok((await bk.post('/api/bills', { vendor_name: 'Madurai Motors', bill_no: 'MM-102', bill_date: '2027-02-10', due_date: '2027-02-01', expense_account_id: A('5900'), amount: '100' })).s === 400, 'Bill due date earlier than bill date is rejected');

  // Sessions
  await bk.post('/api/logout'); ok((await bk.get('/api/me')).s === 401, 'Signing out ends the session');
  console.log('\nAll ' + n + ' checks passed.');
})().then(() => { server.once('exit', () => { for (const suf of ['', '-wal', '-shm']) { try { fs.rmSync(DBF + suf, { force: true, maxRetries: 10, retryDelay: 50 }); } catch {} } }); server.kill(); }).catch(e => { console.error('FAIL:', e.message); server.kill(); process.exit(1); });
