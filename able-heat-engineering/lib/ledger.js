'use strict';

const { q, one, run, tx, now, today, audit } = require('./db');
const { GST_STATES, inr, dmy, fyRange, validateGSTIN, stateFromGSTIN } = require('./india');
const { E, bad, can } = require('./roles');

const VT = {
  sales: 'SV', purchase: 'PV', receipt: 'RV', payment: 'PY',
  contra: 'CV', journal: 'JV', debit_note: 'DN', credit_note: 'CN'
};

const dOk = s => /^\d{4}-\d{2}-\d{2}$/.test(s || '') && !isNaN(Date.parse(s)) && new Date(s).toISOString().slice(0, 10) === s;

const MAX_MINOR = 1e15; // ₹10 trillion max per line/amount
const toMinor = v => {
  const s = String(v ?? '0').trim() || '0';
  if (!/^\d+(\.\d{1,2})?$/.test(s)) bad('Amounts must be positive numbers with at most 2 decimals.');
  const n = Math.round(parseFloat(s) * 100);
  if (!Number.isSafeInteger(n) || n > MAX_MINOR) bad('Amount is too large.');
  return n;
};

function lockedReason(tid, date) {
  const t = one('SELECT lock_date FROM tenants WHERE id=?', tid);
  if (t && t.lock_date && date <= t.lock_date) {
    return `The period up to ${t.lock_date} is locked. Choose a later date.`;
  }
  const fp = one('SELECT label FROM fiscal_periods WHERE tenant_id=? AND locked=1 AND start_date<=? AND end_date>=?', tid, date, date);
  if (fp) return `Fiscal period ${fp.label} is locked. Choose an open period.`;
  return null;
}

function mkVoucher(u, b) {
  if (!VT[b.type]) bad('Choose a valid voucher type.');
  if (!dOk(b.date)) bad('Enter a valid date (DD-MM-YYYY).');
  if (!Array.isArray(b.lines) || b.lines.length < 2 || b.lines.length > 200) bad('Add at least two ledger lines.');

  let D = 0, C = 0;
  const L = b.lines.map(l => {
    const d = toMinor(l.debit), c = toMinor(l.credit);
    if ((d > 0) === (c > 0)) bad('Each line needs either a debit or a credit amount.');
    if (!one('SELECT 1 x FROM accounts WHERE id=? AND tenant_id=? AND active=1', +l.account_id, u.tenant_id)) {
      bad('Choose a valid active account on every line.');
    }
    D += d; C += c;
    return { a: +l.account_id, d, c };
  });

  if (D !== C) bad(`Voucher is unbalanced: debit ${inr(D)} and credit ${inr(C)} must be equal.`);
  if (b.post) {
    const lk = lockedReason(u.tenant_id, b.date);
    if (lk) bad(lk);
  }

  let partyGstin = String(b.party_gstin || '').trim().toUpperCase();
  if (partyGstin) {
    const vg = validateGSTIN(partyGstin);
    if (!vg) bad('Enter a valid 15-character party GSTIN.');
    partyGstin = vg;
  }

  let partyId = b.party_id ? +b.party_id : null;
  let partyName = String(b.party || '').slice(0, 120);
  if (partyId) {
    const p = one('SELECT id,name,gstin,state_code FROM parties WHERE id=? AND tenant_id=?', partyId, u.tenant_id);
    if (!p) bad('Selected party does not belong to your business.');
    if (!partyName) partyName = p.name;
    if (!partyGstin && p.gstin) partyGstin = p.gstin;
  }

  const invDate = b.invoice_date ? String(b.invoice_date).trim() : null;
  if (invDate && !dOk(invDate)) bad('Enter a valid invoice date (DD-MM-YYYY).');

  const ackDate = b.ack_date ? String(b.ack_date).trim() : null;
  if (ackDate && !dOk(ackDate)) bad('Enter a valid IRN acknowledgement date.');

  const rawPos = String(b.place_of_supply || '').trim();
  if (rawPos && !GST_STATES[rawPos]) bad('Enter a valid 2-digit GST state code for Place of Supply.');
  const pos = rawPos || (partyGstin ? stateFromGSTIN(partyGstin)?.code || '33' : '');
  const supplyType = ['intra', 'inter', 'export', 'sez', 'deemed_export'].includes(b.supply_type) ? b.supply_type : 'intra';
  const itc = ['eligible', 'ineligible', 'blocked'].includes(b.itc_eligibility) ? b.itc_eligibility : 'eligible';

  const taxable = toMinor(b.taxable_value || 0);
  const cgst = toMinor(b.cgst || 0);
  const sgst = toMinor(b.sgst || 0);
  const igst = toMinor(b.igst || 0);
  const cess = toMinor(b.cess || 0);
  const tdsAmt = toMinor(b.tds_amount || 0);

  const attName = b.attachment_name ? String(b.attachment_name).slice(0, 140) : null;
  const attData = b.attachment_data ? String(b.attachment_data).slice(0, 200000) : null;

  return tx(() => {
    const n = one('SELECT COUNT(*) n FROM vouchers WHERE tenant_id=? AND type=?', u.tenant_id, b.type).n + 1;
    let seq = n;
    let no = `${VT[b.type]}-${String(seq).padStart(4, '0')}`;
    while (one('SELECT 1 x FROM vouchers WHERE tenant_id=? AND no=?', u.tenant_id, no)) {
      seq += 1;
      no = `${VT[b.type]}-${String(seq).padStart(4, '0')}`;
    }

    const id = Number(run(
      `INSERT INTO vouchers(
        tenant_id,no,type,date,party,party_id,party_gstin,invoice_no,invoice_date,
        place_of_supply,supply_type,taxable_value,cgst,sgst,igst,cess,hsn_sac,
        reverse_charge,itc_eligibility,irn,ack_no,ack_date,qr_data,eway_no,eway_valid_until,
        tds_section,tds_amount,import_batch_id,recurring_id,attachment_name,attachment_data,
        narration,status,reversal_of,created_by,created
      ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      u.tenant_id, no, b.type, b.date, partyName, partyId, partyGstin || null,
      String(b.invoice_no || '').slice(0, 60) || null, invDate,
      pos || null, supplyType, taxable, cgst, sgst, igst, cess,
      String(b.hsn_sac || '').slice(0, 20) || null,
      b.reverse_charge ? 1 : 0, itc,
      String(b.irn || '').slice(0, 120) || null,
      String(b.ack_no || '').slice(0, 60) || null, ackDate,
      String(b.qr_data || '').slice(0, 500) || null,
      String(b.eway_no || '').slice(0, 40) || null,
      b.eway_valid_until ? String(b.eway_valid_until).slice(0, 20) : null,
      String(b.tds_section || '').slice(0, 16) || null, tdsAmt,
      b.import_batch_id || null, b.recurring_id || null,
      attName, attData,
      String(b.narration || '').slice(0, 500),
      'Draft',
      b.reversal_of || null, u.id, now()
    ).lastInsertRowid);

    L.forEach(l => run('INSERT INTO lines(voucher_id,account_id,debit,credit) VALUES(?,?,?,?)', id, l.a, l.d, l.c));
    if (b.post) run("UPDATE vouchers SET status='Posted' WHERE id=?", id);
    audit(u, b.post ? 'voucher.post' : 'voucher.draft', `${no} ${inr(D)}`);
    return { id, no, status: b.post ? 'Posted' : 'Draft' };
  });
}

const myVoucher = (u, id) => one('SELECT * FROM vouchers WHERE id=? AND tenant_id=?', +id, u.tenant_id) || (() => { throw new E(404, 'Not found.'); })();

function balances(tid, from, to) {
  let cond = "v.status='Posted'";
  const params = [];
  if (from && dOk(from)) { cond += ' AND v.date>=?'; params.push(from); }
  if (to && dOk(to)) { cond += ' AND v.date<=?'; params.push(to); }
  params.push(tid);
  return q(
    `SELECT a.id,a.code,a.name,a.type,a.schedule_iii,
      COALESCE(SUM(l.debit),0) d, COALESCE(SUM(l.credit),0) c
     FROM accounts a
     LEFT JOIN (lines l JOIN vouchers v ON v.id=l.voucher_id AND ${cond}) ON l.account_id=a.id
     WHERE a.tenant_id=? GROUP BY a.id ORDER BY a.code`,
    ...params
  );
}

const sum = a => a.reduce((s, x) => s + x, 0);
const dr = x => x.d - x.c;
const cr = x => x.c - x.d;

function ageingReport(tid, kind, asOf) {
  const refDate = asOf && dOk(asOf) ? asOf : today();
  const refMs = Date.parse(refDate);
  const buckets = { '0-30': 0, '31-60': 0, '61-90': 0, '90+': 0 };
  let rows = [];

  if (kind === 'payables') {
    const bills = q(`SELECT * FROM bills WHERE tenant_id=? AND status<>'Paid' ORDER BY due_date,id`, tid);
    rows = bills.map(b => {
      const rem = Math.max(b.amount - b.paid_amount, 0);
      const days = Math.max(0, Math.floor((refMs - Date.parse(b.due_date || b.bill_date)) / 86400000));
      const b0 = days <= 30 ? rem : 0;
      const b1 = days > 30 && days <= 60 ? rem : 0;
      const b2 = days > 60 && days <= 90 ? rem : 0;
      const b3 = days > 90 ? rem : 0;
      buckets['0-30'] += b0; buckets['31-60'] += b1; buckets['61-90'] += b2; buckets['90+'] += b3;
      return [b.vendor_name, b.bill_no, dmy(b.due_date), days, b0, b1, b2, b3, rem];
    });
    // Also include posted purchase vouchers against Trade Payables if no bills were logged for them
    const billVoucherIds = new Set(bills.map(b => b.voucher_id).filter(Boolean));
    const ap = one("SELECT id FROM accounts WHERE tenant_id=? AND code='2001'", tid);
    if (ap) {
      q(`SELECT v.id,v.no,v.date,v.party,COALESCE(SUM(l.credit-l.debit),0) net
         FROM vouchers v JOIN lines l ON l.voucher_id=v.id
         WHERE v.tenant_id=? AND v.status='Posted' AND l.account_id=?
         GROUP BY v.id HAVING net>0`, tid, ap.id).forEach(v => {
        if (billVoucherIds.has(v.id)) return;
        const days = Math.max(0, Math.floor((refMs - Date.parse(v.date)) / 86400000));
        const b0 = days <= 30 ? v.net : 0, b1 = days > 30 && days <= 60 ? v.net : 0, b2 = days > 60 && days <= 90 ? v.net : 0, b3 = days > 90 ? v.net : 0;
        buckets['0-30'] += b0; buckets['31-60'] += b1; buckets['61-90'] += b2; buckets['90+'] += b3;
        rows.push([v.party || 'Unassigned Vendor', v.no, dmy(v.date), days, b0, b1, b2, b3, v.net]);
      });
    }
    return {
      title: 'Payables Ageing',
      cols: ['Vendor', 'Reference', 'Due Date', 'Age (Days)', '0-30 Days', '31-60 Days', '61-90 Days', '90+ Days', 'Outstanding'],
      money: [4, 5, 6, 7, 8],
      rows,
      foot: ['', 'Total Payables', '', '', buckets['0-30'], buckets['31-60'], buckets['61-90'], buckets['90+'], sum(Object.values(buckets))]
    };
  }

  // Receivables ageing from Trade Receivables (1100) net per party/voucher
  const ar = one("SELECT id FROM accounts WHERE tenant_id=? AND code='1100'", tid);
  if (ar) {
    const partyBalances = q(
      `SELECT COALESCE(NULLIF(v.party,''),'Unassigned Customer') party,
              MIN(v.date) first_date, MAX(v.no) ref_no,
              COALESCE(SUM(l.debit - l.credit),0) net
       FROM vouchers v JOIN lines l ON l.voucher_id=v.id
       WHERE v.tenant_id=? AND v.status='Posted' AND l.account_id=?
       GROUP BY COALESCE(NULLIF(v.party,''),'Unassigned Customer')
       HAVING net > 0`, tid, ar.id
    );
    rows = partyBalances.map(p => {
      const days = Math.max(0, Math.floor((refMs - Date.parse(p.first_date)) / 86400000));
      const b0 = days <= 30 ? p.net : 0, b1 = days > 30 && days <= 60 ? p.net : 0, b2 = days > 60 && days <= 90 ? p.net : 0, b3 = days > 90 ? p.net : 0;
      buckets['0-30'] += b0; buckets['31-60'] += b1; buckets['61-90'] += b2; buckets['90+'] += b3;
      return [p.party, p.ref_no, dmy(p.first_date), days, b0, b1, b2, b3, p.net];
    });
  }
  return {
    title: 'Receivables Ageing',
    cols: ['Customer', 'Latest Ref', 'Oldest Date', 'Age (Days)', '0-30 Days', '31-60 Days', '61-90 Days', '90+ Days', 'Outstanding'],
    money: [4, 5, 6, 7, 8],
    rows,
    foot: ['', 'Total Receivables', '', '', buckets['0-30'], buckets['31-60'], buckets['61-90'], buckets['90+'], sum(Object.values(buckets))]
  };
}

function report(u, name, qs) {
  const tid = u.tenant_id;
  const from = qs.get('from') || '';
  const to = qs.get('to') || '';
  // Balance sheet and tax position are cumulative as-of `to`, never restricted by `from`
  const isAsOf = name === 'balance-sheet' || name === 'tax-report';
  const rows = balances(tid, isAsOf ? '' : from, to);
  const T = ty => rows.filter(x => x.type === ty && (x.d || x.c));

  if (name === 'daily-summary') {
    const dt = dOk(qs.get('date')) ? qs.get('date') : today();
    const list = q(
      `SELECT v.date,v.no,v.type,v.party,v.status,
        (SELECT SUM(debit) FROM lines WHERE voucher_id=v.id) amt
       FROM vouchers v WHERE v.tenant_id=? AND (v.date=? OR substr(v.created,1,10)=?)
       ORDER BY v.id DESC`,
      tid, dt, dt
    );
    return {
      title: `Daily Summary (${dmy(dt)})`,
      cols: ['Date', 'Voucher', 'Type', 'Party', 'Status', 'Amount'],
      money: [5],
      rows: list.map(x => [dmy(x.date), x.no, x.type, x.party, x.status, x.amt]),
      foot: ['', 'Total Posted', '', '', '', sum(list.filter(x => x.status === 'Posted').map(x => x.amt))]
    };
  }

  if (name === 'trial-balance') {
    const r = rows.filter(x => x.d || x.c).map(x => [x.code, x.name, Math.max(dr(x), 0), Math.max(cr(x), 0)]);
    return {
      title: 'Trial Balance',
      cols: ['Code', 'Account', 'Debit', 'Credit'],
      money: [2, 3],
      rows: r,
      foot: ['', 'Total', sum(r.map(x => x[2])), sum(r.map(x => x[3]))]
    };
  }

  const ti = sum(T('income').map(cr));
  const te = sum(T('expense').map(dr));

  if (name === 'profit-loss') {
    return {
      title: 'Profit and Loss',
      cols: ['Section', 'Account', 'Amount'],
      money: [2],
      rows: [...T('income').map(x => ['Income', x.name, cr(x)]), ...T('expense').map(x => ['Expense', x.name, dr(x)])],
      foot: ['', 'Net profit', ti - te]
    };
  }

  if (name === 'balance-sheet') {
    const a = T('asset').map(x => ['Assets', x.name, dr(x)]);
    const l = T('liability').map(x => ['Liabilities', x.name, cr(x)]);
    const e = [...T('equity').map(x => ['Equity', x.name, cr(x)]), ['Equity', 'Current year profit', ti - te]];
    return {
      title: 'Balance Sheet',
      cols: ['Section', 'Account', 'Amount'],
      money: [2],
      rows: [...a, ...l, ...e],
      foot: ['', 'Assets minus liabilities and equity', sum(a.map(x => x[2])) - sum(l.map(x => x[2])) - sum(e.map(x => x[2]))]
    };
  }

  if (name === 'cash-flow') {
    const extraBankIds = new Set(q('SELECT account_id FROM bank_accounts WHERE tenant_id=?', tid).map(r => r.account_id));
    const cashIds = rows.filter(x => ['1001', '1002', '1010'].includes(x.code) || extraBankIds.has(x.id)).map(x => x.id);
    if (!cashIds.length) return { title: 'Cash Flow Statement', cols: ['Activity', 'Voucher', 'Date', 'Narration', 'Cash Impact'], money: [4], rows: [], foot: ['', 'Net Cash Movement', '', '', 0] };
    let cond = "v.status='Posted'";
    const params = [];
    if (from && dOk(from)) { cond += ' AND v.date>=?'; params.push(from); }
    if (to && dOk(to)) { cond += ' AND v.date<=?'; params.push(to); }
    params.push(tid);
    const txns = q(
      `SELECT v.type,v.no,v.date,v.narration,
        COALESCE(SUM(CASE WHEN l.account_id IN (${cashIds.join(',')}) THEN l.debit - l.credit ELSE 0 END),0) cash_net
       FROM vouchers v JOIN lines l ON l.voucher_id=v.id
       WHERE ${cond} AND v.tenant_id=? GROUP BY v.id HAVING cash_net <> 0 ORDER BY v.date,v.id`,
      ...params
    );
    const cfRows = txns.map(x => {
      const act = ['contra'].includes(x.type) ? 'Transfers' : (['sales', 'purchase', 'receipt', 'payment'].includes(x.type) ? 'Operating Activities' : 'Financing / Other');
      return [act, x.no, dmy(x.date), x.narration, x.cash_net];
    });
    return {
      title: 'Cash Flow Statement',
      cols: ['Activity', 'Voucher', 'Date', 'Narration', 'Net Cash'],
      money: [4],
      rows: cfRows,
      foot: ['', 'Net Cash Flow', '', '', sum(cfRows.map(x => x[4]))]
    };
  }

  if (name === 'day-book') {
    let cond = "tenant_id=? AND status='Posted'";
    const params = [tid];
    if (from && dOk(from)) { cond += ' AND date>=?'; params.push(from); }
    if (to && dOk(to)) { cond += ' AND date<=?'; params.push(to); }
    const list = q(
      `SELECT v.date,v.no,v.type,v.party,v.narration,
        (SELECT SUM(debit) FROM lines WHERE voucher_id=v.id) amt
       FROM vouchers v WHERE ${cond} ORDER BY v.date,v.id`,
      ...params
    );
    return {
      title: 'Day Book',
      cols: ['Date', 'Voucher', 'Type', 'Party', 'Narration', 'Amount'],
      money: [5],
      rows: list.map(x => [dmy(x.date), x.no, x.type, x.party, x.narration, x.amt]),
      foot: ['', 'Total', '', '', '', sum(list.map(x => x.amt))]
    };
  }

  if (name === 'ledger') {
    const a = one('SELECT * FROM accounts WHERE id=? AND tenant_id=?', +qs.get('account'), tid);
    if (!a) throw new E(404, 'Account not found.');
    let run_ = 0;
    const dn = a.type === 'asset' || a.type === 'expense';
    let cond = "l.account_id=? AND v.tenant_id=? AND v.status='Posted'";
    const params = [a.id, tid];
    if (from && dOk(from)) { cond += ' AND v.date>=?'; params.push(from); }
    if (to && dOk(to)) { cond += ' AND v.date<=?'; params.push(to); }
    return {
      title: 'General Ledger: ' + a.name,
      cols: ['Date', 'Voucher', 'Narration', 'Debit', 'Credit', 'Balance'],
      money: [3, 4, 5],
      rows: q(`SELECT v.date,v.no,v.narration,l.debit,l.credit FROM lines l JOIN vouchers v ON v.id=l.voucher_id WHERE ${cond} ORDER BY v.date,v.id,l.id`, ...params)
        .map(x => {
          run_ += dn ? x.debit - x.credit : x.credit - x.debit;
          return [dmy(x.date), x.no, x.narration, x.debit, x.credit, run_];
        })
    };
  }

  if (name === 'receivables-ageing') return ageingReport(tid, 'receivables', to);
  if (name === 'payables-ageing') return ageingReport(tid, 'payables', to);

  if (name === 'tax-report') {
    const byCode = {};
    rows.forEach(x => { byCode[x.code] = x; });
    const val = (code, side) => byCode[code] ? (side === 'cr' ? cr(byCode[code]) : dr(byCode[code])) : 0;
    const taxRows = [
      ['GST Tax Payable / Challans (2100)', 'Liability', val('2100', 'cr')],
      ['GST Output Tax (2110)', 'Liability', val('2110', 'cr')],
      ['Output CGST (2111)', 'Liability', val('2111', 'cr')],
      ['Output SGST (2112)', 'Liability', val('2112', 'cr')],
      ['Output IGST (2113)', 'Liability', val('2113', 'cr')],
      ['Output Cess (2114)', 'Liability', val('2114', 'cr')],
      ['RCM Liability Payable (2115)', 'Liability', val('2115', 'cr')],
      ['GST Input Credit (1200)', 'Asset', val('1200', 'dr')],
      ['Input CGST (1201)', 'Asset', val('1201', 'dr')],
      ['Input SGST (1202)', 'Asset', val('1202', 'dr')],
      ['Input IGST (1203)', 'Asset', val('1203', 'dr')],
      ['Input Cess (1204)', 'Asset', val('1204', 'dr')],
      ['RCM Input Credit (1205)', 'Asset', val('1205', 'dr')],
      ['TDS Payable (2120)', 'Liability', val('2120', 'cr')],
      ['TCS Payable (2125)', 'Liability', val('2125', 'cr')],
      ['TDS Receivable (1210)', 'Asset', val('1210', 'dr')],
      ['TCS Receivable (1215)', 'Asset', val('1215', 'dr')],
      ['Professional Tax Payable (2130)', 'Tamil Nadu Levy', val('2130', 'cr')],
      ['TN Labour Welfare Fund Payable (2135)', 'Tamil Nadu Levy', val('2135', 'cr')]
    ];
    const totalOut = val('2100', 'cr') + val('2110', 'cr') + val('2111', 'cr') + val('2112', 'cr') + val('2113', 'cr') + val('2114', 'cr') + val('2115', 'cr');
    const totalIn = val('1200', 'dr') + val('1201', 'dr') + val('1202', 'dr') + val('1203', 'dr') + val('1204', 'dr') + val('1205', 'dr');
    return {
      title: 'Tax Report (GST, TDS, TCS & Tamil Nadu Levies)',
      cols: ['Tax Head', 'Classification', 'Balance'],
      money: [2],
      rows: taxRows,
      foot: ['', 'Net GST Payable', totalOut - totalIn]
    };
  }

  throw new E(404, 'Unknown report.');
}

function nextRunDate(iso, frequency) {
  const [y, m, d] = iso.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (frequency === 'daily') {
    dt.setUTCDate(dt.getUTCDate() + 1);
    return dt.toISOString().slice(0, 10);
  }
  if (frequency === 'weekly') {
    dt.setUTCDate(dt.getUTCDate() + 7);
    return dt.toISOString().slice(0, 10);
  }
  const addMonths = frequency === 'quarterly' ? 3 : frequency === 'yearly' ? 12 : 1;
  const targetMonth = (m - 1) + addMonths;
  const ny = y + Math.floor(targetMonth / 12);
  const nm = (targetMonth % 12) + 1;
  const lastDay = new Date(Date.UTC(ny, nm, 0)).getUTCDate();
  return `${ny}-${String(nm).padStart(2, '0')}-${String(Math.min(d, lastDay)).padStart(2, '0')}`;
}

function periodBounds(period, fromQ, toQ) {
  const td = today();
  if (period === 'custom' && dOk(fromQ) && dOk(toQ) && fromQ <= toQ) {
    return { from: fromQ, to: toQ, label: `${dmy(fromQ)} to ${dmy(toQ)}` };
  }
  if (period === 'month') return { from: td.slice(0, 7) + '-01', to: td, label: 'This Month' };
  if (period === 'quarter') {
    const m = Number(td.slice(5, 7)), y = Number(td.slice(0, 4));
    const qStartMonth = m >= 4 && m <= 6 ? 4 : m >= 7 && m <= 9 ? 7 : m >= 10 ? 10 : 1;
    const from = `${y}-${String(qStartMonth).padStart(2, '0')}-01`;
    return { from, to: td, label: 'Current Quarter' };
  }
  if (period === 'fy') {
    const fy = fyRange(td);
    return { from: fy.start, to: fy.end, label: `FY ${fy.label}` };
  }
  return { from: '', to: '', label: 'All Time' };
}

function safeJsonArray(s) {
  try { const a = JSON.parse(s || '[]'); return Array.isArray(a) ? a : []; }
  catch { return []; }
}

function dashboard(u, qs) {
  const w = (k, v, f) => ({ k, v, f });
  const tid = u.tenant_id;
  const cnt = (s, ...p) => one(s, ...p).n;

  if (u.role === 'platform') {
    return {
      widgets: [
        w('Tenants', cnt('SELECT COUNT(*) n FROM tenants'), 'n'),
        w('Users', cnt('SELECT COUNT(*) n FROM users WHERE role<>?', 'platform'), 'n'),
        w('Industry templates', cnt('SELECT COUNT(*) n FROM templates'), 'n'),
        w('Subscription plans', cnt('SELECT COUNT(*) n FROM platform_plans WHERE active=1'), 'n')
      ],
      recentAudit: q('SELECT a.ts,a.action,a.detail,u.name actor FROM audit a LEFT JOIN users u ON u.id=a.actor WHERE a.tenant_id IS NULL ORDER BY a.id DESC LIMIT 10')
    };
  }

  const drafts = cnt(`SELECT COUNT(*) n FROM vouchers WHERE tenant_id=? AND status='Draft'`, tid);
  const td = today();
  const recent = q(
    `SELECT v.id,v.no,v.date,v.type,v.party,v.status,
      (SELECT SUM(debit) FROM lines WHERE voucher_id=v.id) amount
     FROM vouchers v WHERE tenant_id=? ORDER BY v.id DESC LIMIT 15`, tid
  );

  if (u.role === 'bookkeeper') {
    const day = ty => one(`SELECT COALESCE(SUM(l.debit),0) n FROM lines l JOIN vouchers v ON v.id=l.voucher_id WHERE v.tenant_id=? AND v.status='Posted' AND v.date=? AND v.type=?`, tid, td, ty).n;
    const exp = one(`SELECT COALESCE(SUM(l.debit),0) n FROM lines l JOIN vouchers v ON v.id=l.voucher_id JOIN accounts a ON a.id=l.account_id WHERE v.tenant_id=? AND v.status='Posted' AND v.date=? AND a.type='expense'`, tid, td).n;
    return {
      widgets: [
        w('Today’s entries', cnt(`SELECT COUNT(*) n FROM vouchers WHERE tenant_id=? AND substr(created,1,10)=?`, tid, td), 'n'),
        w('Draft entries', drafts, 'n'),
        w('Expenses recorded today', exp, 'inr'),
        w('Posted entries today', cnt(`SELECT COUNT(*) n FROM vouchers WHERE tenant_id=? AND status='Posted' AND date=?`, tid, td), 'n'),
        w('Sales today', day('sales'), 'inr'),
        w('Purchases today', day('purchase'), 'inr'),
        w('Receipts today', day('receipt'), 'inr'),
        w('Payments today', day('payment'), 'inr')
      ],
      recent,
      quick: Object.keys(VT),
      quickActions: [
        { key: 'entry', label: 'New Transaction', arg: 'journal' },
        { key: 'entry', label: 'Sales Voucher', arg: 'sales' },
        { key: 'entry', label: 'Purchase Voucher', arg: 'purchase' },
        { key: 'entry', label: 'Receipt Voucher', arg: 'receipt' },
        { key: 'entry', label: 'Payment Voucher', arg: 'payment' },
        { key: 'entry', label: 'Contra Voucher', arg: 'contra' },
        { key: 'entry', label: 'Journal Voucher', arg: 'journal' },
        { key: 'expenses', label: 'Add Expense' },
        { key: 'expenses', label: 'Create Vendor Bill', arg: 'bill' },
        { key: 'parties', label: 'Add Customer', arg: 'customer' },
        { key: 'parties', label: 'Add Vendor', arg: 'vendor' },
        { key: 'banking', label: 'Bank Reconciliation' },
        { key: 'imports', label: 'Import Excel/CSV/Tally data' }
      ]
    };
  }

  if (u.role === 'ca') {
    const tb = report(u, 'trial-balance', new URLSearchParams()).foot;
    const unmatchedBank = cnt(`SELECT COUNT(*) n FROM bank_transactions WHERE tenant_id=? AND status='Unmatched'`, tid);
    const mismatches = cnt(`SELECT COUNT(*) n FROM gstr2b_matches WHERE tenant_id=? AND match_status<>'Matched'`, tid);
    return {
      widgets: [
        w('Accounts', cnt('SELECT COUNT(*) n FROM accounts WHERE tenant_id=?', tid), 'n'),
        w('Posted vouchers', cnt(`SELECT COUNT(*) n FROM vouchers WHERE tenant_id=? AND status='Posted'`, tid), 'n'),
        w('Draft vouchers', drafts, 'n'),
        w('Period locked through', one('SELECT lock_date FROM tenants WHERE id=?', tid).lock_date || 'Not locked', 't'),
        w('Trial balance difference', tb[2] - tb[3], 'inr'),
        w('Unreconciled bank txns', unmatchedBank, 'n'),
        w('GSTR-2B mismatches', mismatches, 'n')
      ]
    };
  }

  // Owner / Admin / Viewer -> Owner Dashboard (all figures from posted ledger entries)
  const bounds = periodBounds(qs?.get('period'), qs?.get('from'), qs?.get('to'));
  const allBal = balances(tid);
  const perBal = (bounds.from || bounds.to) ? balances(tid, bounds.from, bounds.to) : allBal;
  const B = {};
  allBal.forEach(x => { B[x.code] = x; });

  const extraBankIds = new Set(q('SELECT account_id FROM bank_accounts WHERE tenant_id=?', tid).map(r => r.account_id));
  const netAll = k => B[k] ? dr(B[k]) : 0;
  const cash = sum(allBal.filter(x => ['1001', '1002', '1010'].includes(x.code) || extraBankIds.has(x.id)).map(dr));
  const ti = sum(perBal.filter(x => x.type === 'income').map(cr));
  const te = sum(perBal.filter(x => x.type === 'expense').map(dr));
  const gstOut = -(netAll('2100') + netAll('2110') + netAll('2111') + netAll('2112') + netAll('2113') + netAll('2114') + netAll('2115'));
  const gstIn = netAll('1200') + netAll('1201') + netAll('1202') + netAll('1203') + netAll('1204') + netAll('1205');
  const gstNet = gstOut - gstIn;

  const unreconciledBank = one(`SELECT COUNT(*) n, COALESCE(SUM(debit+credit),0) amt FROM bank_transactions WHERE tenant_id=? AND status='Unmatched'`, tid);
  const gstr2bMismatch = cnt(`SELECT COUNT(*) n FROM gstr2b_matches WHERE tenant_id=? AND match_status<>'Matched'`, tid);
  const overdueBills = cnt(`SELECT COUNT(*) n FROM bills WHERE tenant_id=? AND status<>'Paid' AND due_date<?`, tid, td);
  const rules = one('SELECT * FROM alert_rules WHERE tenant_id=?', tid) || { min_cash: 0, max_overdue_days: 30, expense_spike_pct: 50 };

  const alerts = [];
  if (cash < (rules.min_cash || 0)) alerts.push(`Cash balance ${inr(cash)} is below threshold ${inr(rules.min_cash || 0)}`);
  if (drafts) alerts.push(`${drafts} draft voucher(s) waiting to be posted`);
  if (unreconciledBank.n) alerts.push(`${unreconciledBank.n} unreconciled bank transaction(s)`);
  if (gstr2bMismatch) alerts.push(`${gstr2bMismatch} GSTR-2B mismatch(es) require review`);
  if (overdueBills) alerts.push(`${overdueBills} overdue vendor bill(s)`);

  const topDebtors = ageingReport(tid, 'receivables').rows.slice(0, 10).map(r => ({ name: r[0], amount: r[8], age: r[3] }));
  const topCreditors = ageingReport(tid, 'payables').rows.slice(0, 10).map(r => ({ name: r[0], amount: r[8], age: r[3] }));
  const monthlyTrend = q(
    `SELECT substr(v.date,1,7) ym,
      COALESCE(SUM(CASE WHEN v.type='sales' THEN (SELECT SUM(debit) FROM lines WHERE voucher_id=v.id) ELSE 0 END),0) sales,
      COALESCE(SUM(CASE WHEN v.type='purchase' THEN (SELECT SUM(debit) FROM lines WHERE voucher_id=v.id) ELSE 0 END),0) purchases
     FROM vouchers v WHERE v.tenant_id=? AND v.status='Posted' AND v.type IN ('sales','purchase')
     GROUP BY ym ORDER BY ym DESC LIMIT 6`, tid
  ).reverse();
  const expenseBreakdown = perBal.filter(x => x.type === 'expense' && dr(x) > 0).map(x => ({ name: x.name, amount: dr(x) }));

  const currentAssets = sum(allBal.filter(x => x.type === 'asset' && Number(x.code) < 1500).map(dr));
  const currentLiabilities = sum(allBal.filter(x => x.type === 'liability' && Number(x.code) < 2500).map(cr));
  const netMarginPct = ti > 0 ? Number((((ti - te) / ti) * 100).toFixed(1)) : 0;
  const currentRatio = currentLiabilities > 0 ? Number((currentAssets / currentLiabilities).toFixed(2)) : 0;
  const debtorDays = ti > 0 ? Math.round((Math.max(netAll('1100'), 0) / ti) * 365) : 0;
  const creditorDays = te > 0 ? Math.round((Math.max(-netAll('2001'), 0) / te) * 365) : 0;

  const layout = one('SELECT hidden_json,order_json FROM dashboard_layouts WHERE user_id=?', u.id);
  const dueSoon = q(`SELECT title,category,due_date,status FROM compliance_calendar WHERE tenant_id=? ORDER BY due_date LIMIT 5`, tid);

  const out = {
    period: bounds.label,
    from: bounds.from,
    to: bounds.to,
    widgets: [
      w('Cash and bank', cash, 'inr'),
      w('Income', ti, 'inr'),
      w('Expenses', te, 'inr'),
      w('Net profit', ti - te, 'inr'),
      w('Receivables', netAll('1100'), 'inr'),
      w('Payables', -netAll('2001'), 'inr'),
      w('GST net payable', gstNet, 'inr'),
      w('Draft vouchers', drafts, 'n')
    ],
    alerts,
    details: {
      unreconciledCount: unreconciledBank.n,
      unreconciledAmount: unreconciledBank.amt,
      gst: { output: gstOut, inputCredit: gstIn, netPayable: gstNet, mismatches: gstr2bMismatch },
      tdsAndLevies: {
        tdsPayable: -netAll('2120'),
        tdsReceivable: netAll('1210'),
        professionalTaxPayable: -netAll('2130'),
        tnLwfPayable: -netAll('2135')
      },
      ratios: { netMarginPct, currentRatio, debtorDays, creditorDays },
      topDebtors,
      topCreditors,
      monthlyTrend,
      expenseBreakdown,
      complianceDue: dueSoon
    },
    layout: layout ? { hidden: safeJsonArray(layout.hidden_json), order: safeJsonArray(layout.order_json) } : { hidden: [], order: [] },
    alertRules: can(u, 'dashboard_config') ? rules : undefined
  };

  if (can(u, 'activity')) {
    out.activity = q('SELECT ts,action,detail FROM audit WHERE tenant_id=? ORDER BY id DESC LIMIT 10', tid);
  }
  return out;
}

module.exports = { VT, dOk, toMinor, lockedReason, mkVoucher, myVoucher, balances, report, dashboard, nextRunDate };
