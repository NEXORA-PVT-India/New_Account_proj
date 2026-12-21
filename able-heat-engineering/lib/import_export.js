'use strict';

const crypto = require('crypto');
const { q, one, run, tx, now, audit } = require('./db');
const { inr, dmy, validateGSTIN, stateFromGSTIN } = require('./india');
const { dOk, toMinor, lockedReason, mkVoucher, report, balances } = require('./ledger');
const { E, bad } = require('./roles');

const sha = s => crypto.createHash('sha256').update(String(s || '')).digest('hex');

/** Parse RFC-4180 CSV text into array of rows (values only; strips leading formula markers safely). */
function parseCSV(text) {
  const rows = [];
  let row = [], cell = '', inQ = false;
  const s = String(text || '').replace(/^\uFEFF/, '');
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (inQ) {
      if (ch === '"' && s[i + 1] === '"') { cell += '"'; i++; }
      else if (ch === '"') inQ = false;
      else cell += ch;
    } else {
      if (ch === '"') inQ = true;
      else if (ch === ',') { row.push(cell.trim()); cell = ''; }
      else if (ch === '\r' && s[i + 1] === '\n') { row.push(cell.trim()); rows.push(row); row = []; cell = ''; i++; }
      else if (ch === '\n' || ch === '\r') { row.push(cell.trim()); rows.push(row); row = []; cell = ''; }
      else cell += ch;
    }
  }
  if (cell.length || row.length) { row.push(cell.trim()); rows.push(row); }
  return rows.filter(r => r.some(c => c !== ''));
}

const MAX_IMPORT_ROWS = 5000;

/** Decode common XML entities safely (without executing anything). */
function decodeXmlEntities(s) {
  return String(s ?? '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

/** Reject or neutralize formula strings; read cell values only. */
function safeVal(v) {
  const s = String(v ?? '').trim();
  if (/^[\t\r]*[=+\-@]/.test(s) && !/^-\d+(\.\d+)?$/.test(s) && !/^\+\d{6,15}$/.test(s)) {
    return s.replace(/^[\t\r]*[=+]+/, '');
  }
  return s;
}

/** Convert DD-MM-YYYY or YYYY-MM-DD to YYYY-MM-DD. */
function normDate(s) {
  const v = safeVal(s);
  if (dOk(v)) return v;
  const m = /^(\d{2})[-/](\d{2})[-/](\d{4})$/.exec(v);
  if (m) {
    const iso = `${m[3]}-${m[2]}-${m[1]}`;
    if (dOk(iso)) return iso;
  }
  return null;
}

/** Parse OFX bank statement text into transactions. */
function parseOFX(text) {
  const out = [];
  const blocks = String(text || '').split(/<STMTTRN>/i).slice(1);
  for (const b of blocks) {
    const get = tag => {
      const m = new RegExp(`<${tag}>([^<\\r\\n]+)`, 'i').exec(b);
      return m ? decodeXmlEntities(m[1].trim()) : '';
    };
    const dtRaw = get('DTPOSTED').slice(0, 8);
    const iso = /^\d{8}$/.test(dtRaw) ? `${dtRaw.slice(0, 4)}-${dtRaw.slice(4, 6)}-${dtRaw.slice(6, 8)}` : null;
    const amtNum = parseFloat(get('TRNAMT') || '0');
    if (!iso || !dOk(iso) || isNaN(amtNum) || amtNum === 0) continue;
    out.push({
      date: iso,
      description: get('NAME') || get('MEMO') || 'Bank transaction',
      reference: get('FITID') || get('CHECKNUM') || '',
      debit: amtNum > 0 ? Math.round(amtNum * 100) : 0,
      credit: amtNum < 0 ? Math.round(Math.abs(amtNum) * 100) : 0
    });
  }
  return out;
}

/** Parse simple Tally XML export (Ledgers and Vouchers). */
function parseTallyXML(xml) {
  const text = String(xml || '');
  const ledgers = [];
  const vouchers = [];
  const lRe = /<LEDGER\s+NAME="([^"]+)"[^>]*>([\s\S]*?)<\/LEDGER>/gi;
  let m;
  while ((m = lRe.exec(text)) !== null) {
    const parent = decodeXmlEntities((/<PARENT>([^<]+)<\/PARENT>/i.exec(m[2]) || [])[1] || '');
    const ob = parseFloat((/<OPENINGBALANCE>([^<]+)<\/OPENINGBALANCE>/i.exec(m[2]) || [])[1] || '0');
    ledgers.push({ name: decodeXmlEntities(m[1].trim()), parent: parent.trim(), opening_balance: isNaN(ob) ? 0 : ob });
  }
  const vRe = /<VOUCHER[^>]*>([\s\S]*?)<\/VOUCHER>/gi;
  while ((m = vRe.exec(text)) !== null) {
    const body = m[1];
    const dt = (/<DATE>(\d{8})<\/DATE>/i.exec(body) || [])[1];
    const iso = dt ? `${dt.slice(0, 4)}-${dt.slice(4, 6)}-${dt.slice(6, 8)}` : '';
    const vtype = decodeXmlEntities((/<VOUCHERTYPENAME>([^<]+)<\/VOUCHERTYPENAME>/i.exec(body) || [])[1] || 'Journal').toLowerCase();
    const narr = decodeXmlEntities((/<NARRATION>([^<]*)<\/NARRATION>/i.exec(body) || [])[1] || '').trim();
    const ref = decodeXmlEntities((/<VOUCHERNUMBER>([^<]*)<\/VOUCHERNUMBER>/i.exec(body) || [])[1] || '').trim();
    const entries = [];
    const eRe = /<ALLLEDGERENTRIES\.LIST>([\s\S]*?)<\/ALLLEDGERENTRIES\.LIST>/gi;
    let em;
    while ((em = eRe.exec(body)) !== null) {
      const lname = decodeXmlEntities((/<LEDGERNAME>([^<]+)<\/LEDGERNAME>/i.exec(em[1]) || [])[1] || '').trim();
      const amt = parseFloat((/<AMOUNT>([^<]+)<\/AMOUNT>/i.exec(em[1]) || [])[1] || '0');
      if (lname && !isNaN(amt) && amt !== 0) {
        // In Tally XML, negative is Debit and positive is Credit
        entries.push({ account: lname, debit: amt < 0 ? Math.abs(amt) : 0, credit: amt > 0 ? amt : 0 });
      }
    }
    if (iso && entries.length >= 2) {
      vouchers.push({
        date: iso,
        type: vtype.includes('sale') ? 'sales' : vtype.includes('purch') ? 'purchase' : vtype.includes('receip') ? 'receipt' : vtype.includes('pay') ? 'payment' : vtype.includes('contra') ? 'contra' : 'journal',
        reference: ref,
        narration: narr,
        lines: entries
      });
    }
  }
  return { ledgers, vouchers };
}

function findAccount(tid, codeOrName) {
  const s = safeVal(codeOrName);
  if (!s) return null;
  return one('SELECT * FROM accounts WHERE tenant_id=? AND code=? AND active=1', tid, s) ||
         one('SELECT * FROM accounts WHERE tenant_id=? AND LOWER(name)=LOWER(?) AND active=1', tid, s);
}

function rowsFromInput(b) {
  if (Array.isArray(b.rows)) return b.rows;
  if (typeof b.csv === 'string' && b.csv.trim()) {
    const parsed = parseCSV(b.csv);
    if (parsed.length < 2) return [];
    const headers = parsed[0].map(h => safeVal(h));
    const map = b.mapping || {};
    return parsed.slice(1).map((r, idx) => {
      const obj = { _row: idx + 2 };
      headers.forEach((h, i) => { obj[h] = safeVal(r[i] ?? ''); });
      for (const [target, srcCol] of Object.entries(map)) {
        if (srcCol && obj[srcCol] !== undefined) obj[target] = obj[srcCol];
      }
      return obj;
    });
  }
  return [];
}

function validateImport(u, b) {
  const type = String(b.data_type || '').trim();
  const allowed = ['chart_of_accounts', 'opening_balances', 'journal_entries', 'customers', 'vendors', 'expenses', 'bank_statements', 'tally', 'gstr2b'];
  if (!allowed.includes(type)) bad('Choose a valid import data type.');

  // Always compute fingerprint server-side so callers cannot bypass duplicate detection
  const rawFingerprint = sha(JSON.stringify({ type, csv: b.csv || '', rows: b.rows || [], xml: b.xml || '', ofx: b.ofx || '' }));
  const dup = one("SELECT id,created FROM import_batches WHERE tenant_id=? AND data_type=? AND file_hash=? AND status='Completed'", u.tenant_id, type, rawFingerprint);

  const errors = [];
  const valid = [];

  if (type === 'tally' && typeof b.xml === 'string' && b.xml.trim()) {
    const parsed = parseTallyXML(b.xml);
    if (parsed.vouchers.length + parsed.ledgers.length > MAX_IMPORT_ROWS) bad(`Import exceeds the maximum of ${MAX_IMPORT_ROWS} items per batch.`);
    if (!parsed.ledgers.length && !parsed.vouchers.length) {
      errors.push({ row: 1, error: 'No Tally ledgers or vouchers found in XML.' });
    }
    parsed.vouchers.forEach((v, i) => {
      if (!dOk(v.date)) return errors.push({ row: i + 1, error: `Invalid Tally voucher date: ${v.date}` });
      const lk = lockedReason(u.tenant_id, v.date);
      if (lk) return errors.push({ row: i + 1, error: lk });
      const d = v.lines.reduce((s, l) => s + Math.round(l.debit * 100), 0);
      const c = v.lines.reduce((s, l) => s + Math.round(l.credit * 100), 0);
      if (d !== c) return errors.push({ row: i + 1, error: `Tally voucher ${v.reference || i + 1} is unbalanced (${inr(d)} vs ${inr(c)}).` });
      valid.push(v);
    });
    return { data_type: type, file_hash: rawFingerprint, duplicate: Boolean(dup), duplicate_batch_id: dup ? dup.id : null, total: parsed.vouchers.length + parsed.ledgers.length, valid_count: valid.length + parsed.ledgers.length, errors, preview: valid.slice(0, 20), tally: { ledgers: parsed.ledgers, vouchers: valid } };
  }

  const rows = rowsFromInput(b);
  if (!rows.length) bad('Provide at least one data row to import.');
  if (rows.length > MAX_IMPORT_ROWS) bad(`Import exceeds the maximum of ${MAX_IMPORT_ROWS} rows per batch.`);

  if (type === 'chart_of_accounts') {
    rows.forEach((r, idx) => {
      const rowNo = r._row || idx + 1;
      const code = safeVal(r.code), name = safeVal(r.name), atype = safeVal(r.type).toLowerCase();
      if (!/^[0-9A-Za-z-]{2,12}$/.test(code) || !name) errors.push({ row: rowNo, error: 'Invalid account code or name.' });
      else if (!['asset', 'liability', 'equity', 'income', 'expense'].includes(atype)) errors.push({ row: rowNo, error: 'Type must be asset, liability, equity, income or expense.' });
      else valid.push({ code, name: name.slice(0, 120), type: atype });
    });
  } else if (type === 'customers' || type === 'vendors') {
    rows.forEach((r, idx) => {
      const rowNo = r._row || idx + 1;
      const name = safeVal(r.name), gstin = safeVal(r.gstin).toUpperCase();
      const email = safeVal(r.email);
      if (!name) errors.push({ row: rowNo, error: 'Party name is required.' });
      else if (gstin && !validateGSTIN(gstin)) errors.push({ row: rowNo, error: 'Invalid GSTIN format.' });
      else if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) errors.push({ row: rowNo, error: 'Invalid email address.' });
      else valid.push({ name: name.slice(0, 140), gstin: gstin || null, phone: safeVal(r.phone).slice(0, 30), email: email.slice(0, 120), state_code: gstin ? stateFromGSTIN(gstin)?.code : (safeVal(r.state_code) || '33') });
    });
  } else if (type === 'opening_balances') {
    let totalD = 0, totalC = 0;
    const dt = b.date ? normDate(b.date) : new Date().toISOString().slice(0, 10);
    if (!dt) return { data_type: type, file_hash: rawFingerprint, duplicate: Boolean(dup), duplicate_batch_id: dup ? dup.id : null, total: rows.length, valid_count: 0, errors: [{ row: 1, error: 'Invalid opening balance date.' }], preview: [], _valid: [] };
    const lk = lockedReason(u.tenant_id, dt);
    if (lk) errors.push({ row: 1, error: lk });
    rows.forEach((r, idx) => {
      const rowNo = r._row || idx + 1;
      const acc = findAccount(u.tenant_id, r.account_code || r.code || r.account_name || r.account);
      if (!acc) return errors.push({ row: rowNo, error: `Account not found: ${r.account_code || r.account_name || ''}` });
      try {
        const d = toMinor(r.debit || 0), c = toMinor(r.credit || 0);
        if ((d > 0) === (c > 0)) return errors.push({ row: rowNo, error: 'Provide either debit or credit.' });
        totalD += d; totalC += c;
        valid.push({ account_id: acc.id, account_name: acc.name, debit: d, credit: c, date: dt });
      } catch (e) { errors.push({ row: rowNo, error: e.message }); }
    });
    if (valid.length && totalD !== totalC) {
      errors.push({ row: 0, error: `Opening balances must balance: debit ${inr(totalD)} vs credit ${inr(totalC)}.` });
    }
  } else if (type === 'journal_entries') {
    const groups = new Map();
    rows.forEach((r, idx) => {
      const rowNo = r._row || idx + 1;
      const ref = safeVal(r.reference || r.ref) || `ROW-${rowNo}`;
      const dt = normDate(r.date);
      if (!dt) return errors.push({ row: rowNo, error: 'Invalid date (use DD-MM-YYYY or YYYY-MM-DD).' });
      const lk = lockedReason(u.tenant_id, dt);
      if (lk) return errors.push({ row: rowNo, error: lk });
      const acc = findAccount(u.tenant_id, r.account_code || r.code || r.account_name || r.account);
      if (!acc) return errors.push({ row: rowNo, error: `Account not found: ${r.account_code || r.account_name || ''}` });
      try {
        const d = toMinor(r.debit || 0), c = toMinor(r.credit || 0);
        if ((d > 0) === (c > 0)) return errors.push({ row: rowNo, error: 'Provide either debit or credit.' });
        if (!groups.has(ref)) groups.set(ref, { ref, date: dt, party: safeVal(r.party), narration: safeVal(r.narration), lines: [], d: 0, c: 0, rows: [] });
        const g = groups.get(ref);
        if (g.date !== dt) return errors.push({ row: rowNo, error: `Reference ${ref} has mixed dates (${g.date} vs ${dt}).` });
        g.lines.push({ account_id: acc.id, debit: (d / 100).toFixed(2), credit: (c / 100).toFixed(2) });
        g.d += d; g.c += c; g.rows.push(rowNo);
      } catch (e) { errors.push({ row: rowNo, error: e.message }); }
    });
    for (const g of groups.values()) {
      if (g.lines.length < 2) errors.push({ row: g.rows[0], error: `Reference ${g.ref} needs at least 2 lines.` });
      else if (g.d !== g.c) errors.push({ row: g.rows[0], error: `Reference ${g.ref} is unbalanced (${inr(g.d)} vs ${inr(g.c)}).` });
      else valid.push(g);
    }
  } else if (type === 'expenses') {
    rows.forEach((r, idx) => {
      const rowNo = r._row || idx + 1;
      const dt = normDate(r.date);
      if (!dt) return errors.push({ row: rowNo, error: 'Invalid date.' });
      const lk = lockedReason(u.tenant_id, dt);
      if (lk) return errors.push({ row: rowNo, error: lk });
      const cat = findAccount(u.tenant_id, r.category || r.expense_account || '5900');
      const pay = findAccount(u.tenant_id, r.payment_account || '1002');
      if (!cat || !pay) return errors.push({ row: rowNo, error: 'Category or payment account not found.' });
      try {
        const amt = toMinor(r.amount);
        if (amt <= 0) return errors.push({ row: rowNo, error: 'Amount must be positive.' });
        valid.push({ date: dt, vendor: safeVal(r.vendor || r.party), catId: cat.id, payId: pay.id, amt, narration: safeVal(r.narration) });
      } catch (e) { errors.push({ row: rowNo, error: e.message }); }
    });
  } else if (type === 'bank_statements') {
    rows.forEach((r, idx) => {
      const rowNo = r._row || idx + 1;
      const dt = normDate(r.date);
      if (!dt) return errors.push({ row: rowNo, error: 'Invalid date.' });
      try {
        const d = toMinor(r.debit || r.deposit || 0), c = toMinor(r.credit || r.withdrawal || 0);
        if ((d > 0) === (c > 0)) return errors.push({ row: rowNo, error: 'Provide deposit/debit or withdrawal/credit.' });
        valid.push({ date: dt, description: safeVal(r.description || r.narration || 'Bank entry'), reference: safeVal(r.reference), debit: d, credit: c });
      } catch (e) { errors.push({ row: rowNo, error: e.message }); }
    });
  } else if (type === 'gstr2b') {
    rows.forEach((r, idx) => {
      const rowNo = r._row || idx + 1;
      const gstin = safeVal(r.supplier_gstin || r.gstin).toUpperCase();
      const inv = safeVal(r.invoice_no || r.inum);
      const dt = normDate(r.invoice_date || r.idt || new Date().toISOString().slice(0, 10));
      if (!validateGSTIN(gstin) || !inv || !dt) return errors.push({ row: rowNo, error: 'Valid supplier GSTIN, invoice number and date required.' });
      try {
        valid.push({ supplier_gstin: gstin, invoice_no: inv, invoice_date: dt, taxable_value: toMinor(r.taxable_value || 0), tax_amount: toMinor(r.tax_amount || 0) });
      } catch (e) { errors.push({ row: rowNo, error: e.message }); }
    });
  }

  return {
    data_type: type,
    file_hash: rawFingerprint,
    duplicate: Boolean(dup),
    duplicate_batch_id: dup ? dup.id : null,
    total: rows.length,
    valid_count: valid.length,
    errors,
    preview: valid.slice(0, 20),
    _valid: valid
  };
}

function commitImport(u, b) {
  const res = validateImport(u, b);
  if (res.duplicate) bad('This file was already imported. Re-uploading the same file does not post duplicates.');
  if (res.errors.length) bad(`Import validation failed with ${res.errors.length} error(s): ${res.errors[0].error}`);

  const filename = safeVal(b.filename || `${res.data_type}-${new Date().toISOString().slice(0, 10)}`);
  const createdVouchers = [];
  let createdRecords = 0;

  tx(() => {
    const batchId = Number(run(
      `INSERT INTO import_batches(tenant_id,data_type,filename,file_hash,row_count,status,created_by,created)
       VALUES(?,?,?,?,?,'Completed',?,?)`,
      u.tenant_id, res.data_type, filename, res.file_hash, res.valid_count, u.id, now()
    ).lastInsertRowid);

    if (res.data_type === 'chart_of_accounts') {
      res._valid.forEach(a => {
        const ex = one('SELECT 1 x FROM accounts WHERE tenant_id=? AND code=?', u.tenant_id, a.code);
        if (!ex) {
          run('INSERT INTO accounts(tenant_id,code,name,type) VALUES(?,?,?,?)', u.tenant_id, a.code, a.name, a.type);
          createdRecords++;
        }
      });
    } else if (res.data_type === 'customers' || res.data_type === 'vendors') {
      const kind = res.data_type === 'customers' ? 'customer' : 'vendor';
      res._valid.forEach(p => {
        run('INSERT INTO parties(tenant_id,kind,name,gstin,state_code,phone,email,created) VALUES(?,?,?,?,?,?,?,?)',
          u.tenant_id, kind, p.name, p.gstin, p.state_code, p.phone, p.email, now());
        createdRecords++;
      });
    } else if (res.data_type === 'opening_balances') {
      const lines = res._valid.map(x => ({ account_id: x.account_id, debit: (x.debit / 100).toFixed(2), credit: (x.credit / 100).toFixed(2) }));
      const v = mkVoucher(u, { type: 'journal', date: res._valid[0].date, narration: `Opening balances import (${filename})`, post: true, import_batch_id: batchId, lines });
      createdVouchers.push(v.id);
      createdRecords++;
    } else if (res.data_type === 'journal_entries') {
      res._valid.forEach(g => {
        const v = mkVoucher(u, { type: 'journal', date: g.date, party: g.party, narration: g.narration || `Imported ${g.ref}`, post: true, import_batch_id: batchId, lines: g.lines });
        createdVouchers.push(v.id);
        createdRecords++;
      });
    } else if (res.data_type === 'expenses') {
      res._valid.forEach(e => {
        const amtStr = (e.amt / 100).toFixed(2);
        const v = mkVoucher(u, { type: 'payment', date: e.date, party: e.vendor, narration: e.narration || 'Imported expense', post: true, import_batch_id: batchId, lines: [{ account_id: e.catId, debit: amtStr, credit: '' }, { account_id: e.payId, debit: '', credit: amtStr }] });
        run('INSERT INTO expenses(tenant_id,date,vendor_name,category_account_id,pay_account_id,amount,narration,voucher_id,created_by,created) VALUES(?,?,?,?,?,?,?,?,?,?)',
          u.tenant_id, e.date, e.vendor, e.catId, e.payId, e.amt, e.narration, v.id, u.id, now());
        createdVouchers.push(v.id);
        createdRecords++;
      });
    } else if (res.data_type === 'bank_statements') {
      let ba = one('SELECT id FROM bank_accounts WHERE tenant_id=? ORDER BY id LIMIT 1', u.tenant_id);
      if (!ba) {
        const acct = one("SELECT id FROM accounts WHERE tenant_id=? AND code='1002'", u.tenant_id);
        const baId = Number(run('INSERT INTO bank_accounts(tenant_id,account_id,bank_name,created) VALUES(?,?,?,?)', u.tenant_id, acct.id, 'Primary Bank', now()).lastInsertRowid);
        ba = { id: baId };
      }
      res._valid.forEach(t => {
        run('INSERT INTO bank_transactions(tenant_id,bank_account_id,date,description,reference,debit,credit,import_batch_id,created) VALUES(?,?,?,?,?,?,?,?,?)',
          u.tenant_id, ba.id, t.date, t.description, t.reference, t.debit, t.credit, batchId, now());
        createdRecords++;
      });
    } else if (res.data_type === 'tally' && res.tally) {
      let seq = 1;
      const nextTallyCode = () => {
        while (one('SELECT 1 x FROM accounts WHERE tenant_id=? AND code=?', u.tenant_id, 'T' + String(seq).padStart(4, '0'))) seq++;
        return 'T' + String(seq++).padStart(4, '0');
      };
      res.tally.ledgers.forEach(l => {
        if (!findAccount(u.tenant_id, l.name)) {
          const code = nextTallyCode();
          const type = /bank|cash|receivable|debtor|asset/i.test(l.parent) ? 'asset' : /payable|creditor|duty|tax|loan|liabilit/i.test(l.parent) ? 'liability' : /capital|reserve/i.test(l.parent) ? 'equity' : /sale|income|revenue/i.test(l.parent) ? 'income' : 'expense';
          run('INSERT INTO accounts(tenant_id,code,name,type) VALUES(?,?,?,?)', u.tenant_id, code, l.name.slice(0, 120), type);
          createdRecords++;
        }
      });
      res.tally.vouchers.forEach(v => {
        const lines = v.lines.map(l => {
          const a = findAccount(u.tenant_id, l.account);
          if (!a) bad(`Tally ledger account not mapped: ${l.account}`);
          return { account_id: a.id, debit: l.debit ? l.debit.toFixed(2) : '', credit: l.credit ? l.credit.toFixed(2) : '' };
        });
        const createdV = mkVoucher(u, { type: v.type, date: v.date, narration: v.narration || `Tally ${v.reference}`, post: true, import_batch_id: batchId, lines });
        createdVouchers.push(createdV.id);
        createdRecords++;
      });
    } else if (res.data_type === 'gstr2b') {
      const period = /^\d{4}-\d{2}$/.test(String(b.period || '')) ? String(b.period) : new Date().toISOString().slice(0, 7);
      const impId = Number(run('INSERT INTO gstr2b_imports(tenant_id,period,imported_by,imported_at,total_rows,import_batch_id) VALUES(?,?,?,?,?,?)',
        u.tenant_id, period, u.id, now(), res._valid.length, batchId).lastInsertRowid);
      let matched = 0, mismatched = 0;
      res._valid.forEach(g => {
        const pv = one(`SELECT id,taxable_value,cgst,sgst,igst FROM vouchers WHERE tenant_id=? AND status='Posted' AND reversed_by IS NULL AND reversal_of IS NULL AND type='purchase' AND party_gstin=? AND invoice_no=?`,
          u.tenant_id, g.supplier_gstin, g.invoice_no);
        let st = 'Missing in Books';
        if (pv) {
          const bookTax = pv.cgst + pv.sgst + pv.igst;
          st = Math.abs(pv.taxable_value - g.taxable_value) <= 100 && Math.abs(bookTax - g.tax_amount) <= 100 ? 'Matched' : 'Mismatch';
        }
        if (st === 'Matched') matched++; else mismatched++;
        run('INSERT INTO gstr2b_matches(tenant_id,import_id,supplier_gstin,invoice_no,invoice_date,taxable_value,tax_amount,matched_voucher_id,match_status) VALUES(?,?,?,?,?,?,?,?,?)',
          u.tenant_id, impId, g.supplier_gstin, g.invoice_no, g.invoice_date, g.taxable_value, g.tax_amount, pv ? pv.id : null, st);
        createdRecords++;
      });
      run('UPDATE gstr2b_imports SET matched_rows=?,mismatched_rows=? WHERE id=?', matched, mismatched, impId);
    }

    const summary = { records: createdRecords, vouchers: createdVouchers.length };
    run('UPDATE import_batches SET row_count=?,created_vouchers_json=?,summary_json=? WHERE id=?', createdRecords, JSON.stringify(createdVouchers), JSON.stringify(summary), batchId);
    audit(u, 'import.commit', `${res.data_type} (${filename}): ${createdRecords} record(s)`);
  });

  return { ok: true, data_type: res.data_type, records: createdRecords, vouchers: createdVouchers.length };
}

function undoImport(u, batchId) {
  const batch = one('SELECT * FROM import_batches WHERE id=? AND tenant_id=?', +batchId, u.tenant_id);
  if (!batch) throw new E(404, 'Import batch not found.');
  if (batch.status !== 'Completed') bad('This import batch has already been undone.');

  const voucherIds = JSON.parse(batch.created_vouchers_json || '[]');
  tx(() => {
    for (const vid of voucherIds) {
      const v = one('SELECT * FROM vouchers WHERE id=? AND tenant_id=?', vid, u.tenant_id);
      if (!v) continue;
      const lk = lockedReason(u.tenant_id, v.date);
      if (lk) bad(`Cannot undo import: ${lk}`);
      if (v.status === 'Posted' && !v.reversed_by) {
        const lines = q('SELECT account_id,debit,credit FROM lines WHERE voucher_id=?', v.id).map(l => ({
          account_id: l.account_id,
          debit: l.credit ? (l.credit / 100).toFixed(2) : '',
          credit: l.debit ? (l.debit / 100).toFixed(2) : ''
        }));
        const rev = mkVoucher(u, { type: v.type, date: v.date, party: v.party, narration: `Undo import #${batch.id} (${v.no})`, post: true, reversal_of: v.id, lines });
        run('UPDATE vouchers SET reversed_by=? WHERE id=?', rev.id, v.id);
      }
      if (batch.data_type === 'expenses') {
        run("UPDATE expenses SET status='Reversed' WHERE voucher_id=? AND tenant_id=?", v.id, u.tenant_id);
      }
    }
    if (batch.data_type === 'bank_statements') {
      run("DELETE FROM bank_transactions WHERE import_batch_id=? AND tenant_id=? AND status='Unmatched'", batch.id, u.tenant_id);
    }
    if (batch.data_type === 'gstr2b') {
      const imps = q('SELECT id FROM gstr2b_imports WHERE import_batch_id=? AND tenant_id=?', batch.id, u.tenant_id);
      imps.forEach(imp => {
        run('DELETE FROM gstr2b_matches WHERE import_id=? AND tenant_id=?', imp.id, u.tenant_id);
        run('DELETE FROM gstr2b_imports WHERE id=? AND tenant_id=?', imp.id, u.tenant_id);
      });
    }
    run("UPDATE import_batches SET status='Undone' WHERE id=?", batch.id);
    audit(u, 'import.undo', `Batch #${batch.id} (${batch.data_type})`);
  });
  return { ok: true };
}

/* ---------- Export formatters (CSV, Excel SpreadsheetML, valid multi-page PDF) ---------- */
const escCsv = v => {
  let s = String(v ?? '');
  // Neutralize CSV formula injection (Excel/Sheets treat leading =, +, -, @, tab, CR as formulas)
  if (typeof v !== 'number' && /^[=+\-@\t\r]/.test(s) && !/^-?\d+(\.\d+)?$/.test(s)) {
    s = "'" + s;
  }
  return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
};
const escXml = s => String(s ?? '')
  .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '')
  .replace(/&/g, '&amp;')
  .replace(/</g, '&lt;')
  .replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;')
  .replace(/'/g, '&apos;');
const safeSheetName = name => String(name || 'Sheet').replace(/[:\\/?*\[\]]/g, ' ').trim().slice(0, 31) || 'Sheet';

function tableToCSV(rep) {
  const moneySet = new Set(rep.money || []);
  const fmtRow = r => r.map((c, i) => (moneySet.has(i) && typeof c === 'number' ? (c / 100).toFixed(2) : c));
  const lines = [rep.cols.map(escCsv).join(',')];
  rep.rows.forEach(r => lines.push(fmtRow(r).map(escCsv).join(',')));
  if (rep.foot) lines.push(fmtRow(rep.foot).map(escCsv).join(','));
  return lines.join('\r\n');
}

function worksheetXml(name, rep) {
  const moneySet = new Set(rep.money || []);
  const rowXml = (cells, isMoney) => '<Row>' + cells.map((c, i) => {
    if (isMoney && moneySet.has(i) && typeof c === 'number') {
      return `<Cell><Data ss:Type="Number">${(c / 100).toFixed(2)}</Data></Cell>`;
    }
    if (typeof c === 'number' && !isNaN(c)) {
      return `<Cell><Data ss:Type="Number">${c}</Data></Cell>`;
    }
    return `<Cell><Data ss:Type="String">${escXml(c)}</Data></Cell>`;
  }).join('') + '</Row>';

  const body = [
    rowXml([rep.title], false),
    rowXml(rep.cols, false),
    ...rep.rows.map(r => rowXml(r, true)),
    ...(rep.foot ? [rowXml(rep.foot, true)] : [])
  ].join('');
  return `<Worksheet ss:Name="${escXml(safeSheetName(name))}"><Table>${body}</Table></Worksheet>`;
}

function toExcelWorkbook(sheets) {
  return `<?xml version="1.0"?>\n<?mso-application progid="Excel.Sheet"?>\n<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">\n${sheets.map(s => worksheetXml(s.name, s.rep)).join('\n')}\n</Workbook>`;
}

/** Generate a valid multi-page PDF document from report data without external deps. */
function tableToPDF(rep) {
  const moneySet = new Set(rep.money || []);
  const fmt = r => r.map((c, i) => (moneySet.has(i) && typeof c === 'number' ? inr(c) : String(c ?? ''))).join(' | ');
  const rawLines = [rep.title, '='.repeat(Math.min(rep.title.length, 60)), rep.cols.join(' | '), ...rep.rows.map(fmt)];
  if (rep.foot) rawLines.push('-'.repeat(40), fmt(rep.foot));

  const safePdf = s => String(s)
    .replace(/₹/g, 'Rs. ')
    .replace(/[^\x20-\x7E]/g, ' ')
    .replace(/([()\\])/g, '\\$1');

  const linesPerPage = 50;
  const pages = [];
  for (let i = 0; i < rawLines.length; i += linesPerPage) pages.push(rawLines.slice(i, i + linesPerPage));
  if (!pages.length) pages.push([rep.title]);

  const fontObjId = 3 + pages.length * 2;
  const kids = pages.map((_, idx) => `${3 + idx * 2} 0 R`).join(' ');
  const objs = [
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
    `2 0 obj << /Type /Pages /Kids [${kids}] /Count ${pages.length} >> endobj`
  ];
  pages.forEach((pgLines, idx) => {
    const pageId = 3 + idx * 2;
    const contentId = pageId + 1;
    const streamLines = ['BT', '/F1 8.5 Tf', '36 800 Td', '14 TL'];
    pgLines.forEach((ln, li) => {
      streamLines.push(`${li === 0 ? '' : 'T* '}(${safePdf(ln.slice(0, 108))}) Tj`);
    });
    streamLines.push('ET');
    const stream = streamLines.join('\n');
    objs.push(`${pageId} 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 842] /Contents ${contentId} 0 R /Resources << /Font << /F1 ${fontObjId} 0 R >> >> >> endobj`);
    objs.push(`${contentId} 0 obj << /Length ${Buffer.byteLength(stream)} >> stream\n${stream}\nendstream endobj`);
  });
  objs.push(`${fontObjId} 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Courier >> endobj`);

  let pdf = '%PDF-1.4\n';
  const offsets = [0];
  for (const o of objs) {
    offsets.push(Buffer.byteLength(pdf));
    pdf += o + '\n';
  }
  const xrefStart = Buffer.byteLength(pdf);
  pdf += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i++) {
    pdf += String(offsets[i]).padStart(10, '0') + ' 00000 n \n';
  }
  pdf += `trailer << /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF`;
  return pdf;
}

function fullBooksWorkbook(u) {
  const qs = new URLSearchParams();
  const accts = balances(u.tenant_id);
  const sheets = [
    { name: 'Chart of Accounts', rep: { title: 'Chart of Accounts', cols: ['Code', 'Name', 'Type', 'Debit', 'Credit'], money: [3, 4], rows: accts.map(a => [a.code, a.name, a.type, a.d, a.c]) } },
    { name: 'Trial Balance', rep: report(u, 'trial-balance', qs) },
    { name: 'Profit and Loss', rep: report(u, 'profit-loss', qs) },
    { name: 'Balance Sheet', rep: report(u, 'balance-sheet', qs) },
    { name: 'Day Book', rep: report(u, 'day-book', qs) },
    { name: 'Tax Report', rep: report(u, 'tax-report', qs) }
  ];
  return toExcelWorkbook(sheets);
}

function createExportJob(u, reportName, format, payloadText, contentType, filename) {
  run('DELETE FROM export_jobs WHERE expires < ?', Date.now());
  const token = crypto.randomBytes(24).toString('hex');
  const expires = Date.now() + 3600 * 1000;
  run(
    'INSERT INTO export_jobs(tenant_id,report_name,format,token,expires,payload_text,content_type,filename,created_by,created) VALUES(?,?,?,?,?,?,?,?,?,?)',
    u.tenant_id, reportName, format, token, expires, payloadText, contentType, filename, u.id, now()
  );
  audit(u, 'export.create', `${reportName} (${format})`);
  return { token, expires, downloadUrl: `/api/export-jobs/${token}`, filename };
}

module.exports = {
  parseCSV, parseOFX, parseTallyXML, validateImport, commitImport, undoImport,
  tableToCSV, toExcelWorkbook, tableToPDF, fullBooksWorkbook, createExportJob, sha
};
