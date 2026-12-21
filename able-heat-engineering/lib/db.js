'use strict';

const path = require('path');
const { DatabaseSync } = require('node:sqlite');
const {
  BASE_ACCOUNTS, INDUSTRY_TEMPLATES, DEFAULT_GST_RATES, DEFAULT_HSN_SAC,
  DEFAULT_TDS_SECTIONS, defaultComplianceCalendar, fyRange, stateFromGSTIN, todayIST
} = require('./india');

const DB_PATH = process.env.DB_FILE || path.join(__dirname, '..', 'data.db');
const db = new DatabaseSync(DB_PATH);
db.exec('PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;');

const q = (s, ...p) => db.prepare(s).all(...p);
const one = (s, ...p) => db.prepare(s).get(...p);
const run = (s, ...p) => db.prepare(s).run(...p);
const now = () => new Date().toISOString();
const today = () => todayIST();

let txDepth = 0;
const tx = f => {
  const depth = txDepth++;
  if (depth === 0) db.exec('BEGIN');
  else db.exec(`SAVEPOINT sp_${depth}`);
  try {
    const r = f();
    if (depth === 0) db.exec('COMMIT');
    else db.exec(`RELEASE SAVEPOINT sp_${depth}`);
    return r;
  } catch (e) {
    try {
      if (depth === 0) db.exec('ROLLBACK');
      else db.exec(`ROLLBACK TO SAVEPOINT sp_${depth}; RELEASE SAVEPOINT sp_${depth}`);
    } catch {}
    throw e;
  } finally {
    txDepth--;
  }
};

function addColumnIfMissing(table, col, def) {
  const cols = q(`PRAGMA table_info(${table})`).map(c => c.name);
  if (!cols.includes(col)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${col} ${def}`);
}

function initSchema() {
  db.exec(`PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS tenants(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, gstin TEXT, template TEXT,
  basis TEXT NOT NULL DEFAULT 'Accrual', lock_date TEXT, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, tenant_id INTEGER REFERENCES tenants(id),
  email TEXT UNIQUE NOT NULL, name TEXT NOT NULL, role TEXT NOT NULL,
  pw TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS accounts(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, code TEXT NOT NULL,
  name TEXT NOT NULL, type TEXT NOT NULL, sys INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1, UNIQUE(tenant_id, code)
);
CREATE TABLE IF NOT EXISTS vouchers(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, no TEXT NOT NULL,
  type TEXT NOT NULL, date TEXT NOT NULL, party TEXT, narration TEXT,
  status TEXT NOT NULL, reversal_of INTEGER, reversed_by INTEGER,
  created_by INTEGER NOT NULL, created TEXT NOT NULL, UNIQUE(tenant_id, no)
);
CREATE TABLE IF NOT EXISTS lines(
  id INTEGER PRIMARY KEY, voucher_id INTEGER NOT NULL REFERENCES vouchers(id),
  account_id INTEGER NOT NULL, debit INTEGER NOT NULL DEFAULT 0, credit INTEGER NOT NULL DEFAULT 0,
  CHECK(debit >= 0 AND credit >= 0)
);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, tenant_id INTEGER, actor INTEGER,
  action TEXT NOT NULL, detail TEXT, ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS templates(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL,
  description TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS template_accounts(
  id INTEGER PRIMARY KEY, template_id INTEGER NOT NULL REFERENCES templates(id) ON DELETE CASCADE,
  code TEXT NOT NULL, name TEXT NOT NULL, type TEXT NOT NULL, sys INTEGER NOT NULL DEFAULT 0,
  gst_treatment TEXT DEFAULT 'taxable', tds_section TEXT, schedule_iii TEXT,
  UNIQUE(template_id, code)
);
CREATE TABLE IF NOT EXISTS tenant_templates(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, name TEXT NOT NULL,
  description TEXT, accounts_json TEXT NOT NULL, created_by INTEGER NOT NULL, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS invitations(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, email TEXT NOT NULL,
  name TEXT NOT NULL, role TEXT NOT NULL, token TEXT UNIQUE NOT NULL,
  status TEXT NOT NULL DEFAULT 'Pending', invited_by INTEGER NOT NULL,
  created TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS fiscal_periods(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, label TEXT NOT NULL,
  start_date TEXT NOT NULL, end_date TEXT NOT NULL, locked INTEGER NOT NULL DEFAULT 0,
  locked_by INTEGER, locked_at TEXT, UNIQUE(tenant_id, label)
);
CREATE TABLE IF NOT EXISTS parties(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('customer','vendor')),
  name TEXT NOT NULL, gstin TEXT, pan TEXT, state_code TEXT,
  phone TEXT, email TEXT, address TEXT, pin TEXT,
  credit_days INTEGER NOT NULL DEFAULT 30, tds_section TEXT,
  active INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS recurring_journals(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, name TEXT NOT NULL,
  type TEXT NOT NULL DEFAULT 'journal', frequency TEXT NOT NULL,
  next_date TEXT NOT NULL, party TEXT, narration TEXT,
  lines_json TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
  created_by INTEGER NOT NULL, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS expenses(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, date TEXT NOT NULL,
  vendor_id INTEGER, vendor_name TEXT, category_account_id INTEGER NOT NULL,
  pay_account_id INTEGER NOT NULL, amount INTEGER NOT NULL,
  gst_amount INTEGER NOT NULL DEFAULT 0, tds_amount INTEGER NOT NULL DEFAULT 0,
  narration TEXT, receipt_name TEXT, voucher_id INTEGER,
  status TEXT NOT NULL DEFAULT 'Posted', created_by INTEGER NOT NULL, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bills(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, bill_no TEXT NOT NULL,
  bill_date TEXT NOT NULL, due_date TEXT NOT NULL, vendor_id INTEGER,
  vendor_name TEXT NOT NULL, amount INTEGER NOT NULL,
  paid_amount INTEGER NOT NULL DEFAULT 0, gst_amount INTEGER NOT NULL DEFAULT 0,
  tds_section TEXT, tds_amount INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'Open', voucher_id INTEGER,
  created_by INTEGER NOT NULL, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bill_payments(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, bill_id INTEGER NOT NULL,
  date TEXT NOT NULL, pay_account_id INTEGER NOT NULL, amount INTEGER NOT NULL,
  voucher_id INTEGER, created_by INTEGER NOT NULL, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bank_accounts(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, account_id INTEGER NOT NULL,
  bank_name TEXT NOT NULL, account_no TEXT, ifsc TEXT, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bank_transactions(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, bank_account_id INTEGER NOT NULL,
  date TEXT NOT NULL, description TEXT NOT NULL, reference TEXT,
  debit INTEGER NOT NULL DEFAULT 0, credit INTEGER NOT NULL DEFAULT 0,
  matched_voucher_id INTEGER, status TEXT NOT NULL DEFAULT 'Unmatched',
  import_batch_id INTEGER, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bank_rules(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, keyword TEXT NOT NULL,
  account_id INTEGER NOT NULL, voucher_type TEXT NOT NULL, created_by INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS gstins(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, gstin TEXT NOT NULL,
  state_code TEXT NOT NULL, reg_type TEXT NOT NULL DEFAULT 'regular',
  is_primary INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1,
  UNIQUE(tenant_id, gstin)
);
CREATE TABLE IF NOT EXISTS gst_rates(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, label TEXT NOT NULL,
  rate_bps INTEGER NOT NULL, effective_from TEXT NOT NULL, effective_to TEXT,
  active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS hsn_sac_codes(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, code TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'HSN', description TEXT NOT NULL, rate_bps INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS gstr2b_imports(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, period TEXT NOT NULL,
  imported_by INTEGER NOT NULL, imported_at TEXT NOT NULL,
  total_rows INTEGER NOT NULL DEFAULT 0, matched_rows INTEGER NOT NULL DEFAULT 0,
  mismatched_rows INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS gstr2b_matches(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, import_id INTEGER NOT NULL,
  supplier_gstin TEXT NOT NULL, invoice_no TEXT NOT NULL, invoice_date TEXT NOT NULL,
  taxable_value INTEGER NOT NULL, tax_amount INTEGER NOT NULL,
  matched_voucher_id INTEGER, match_status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tax_challans(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, tax_type TEXT NOT NULL,
  period TEXT NOT NULL, challan_no TEXT NOT NULL, date TEXT NOT NULL,
  cash_paid INTEGER NOT NULL DEFAULT 0, credit_utilised INTEGER NOT NULL DEFAULT 0,
  interest INTEGER NOT NULL DEFAULT 0, late_fee INTEGER NOT NULL DEFAULT 0,
  voucher_id INTEGER, created_by INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS tds_sections(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, section TEXT NOT NULL,
  description TEXT NOT NULL, rate_bps INTEGER NOT NULL,
  threshold INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1,
  UNIQUE(tenant_id, section)
);
CREATE TABLE IF NOT EXISTS tds_entries(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, section TEXT NOT NULL,
  party_name TEXT NOT NULL, pan TEXT, date TEXT NOT NULL,
  gross_amount INTEGER NOT NULL, tds_amount INTEGER NOT NULL,
  challan_no TEXT, status TEXT NOT NULL DEFAULT 'Deducted',
  voucher_id INTEGER, kind TEXT NOT NULL DEFAULT 'payable'
);
CREATE TABLE IF NOT EXISTS compliance_calendar(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, title TEXT NOT NULL,
  category TEXT NOT NULL, due_date TEXT NOT NULL, period TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'Pending', notes TEXT
);
CREATE TABLE IF NOT EXISTS import_batches(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, data_type TEXT NOT NULL,
  filename TEXT NOT NULL, file_hash TEXT NOT NULL, row_count INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'Completed', created_vouchers_json TEXT,
  summary_json TEXT, created_by INTEGER NOT NULL, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS export_jobs(
  id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, report_name TEXT NOT NULL,
  format TEXT NOT NULL, token TEXT UNIQUE NOT NULL, expires INTEGER NOT NULL,
  payload_text TEXT NOT NULL, content_type TEXT NOT NULL, filename TEXT NOT NULL,
  created_by INTEGER NOT NULL, created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dashboard_layouts(
  user_id INTEGER PRIMARY KEY, hidden_json TEXT NOT NULL DEFAULT '[]',
  order_json TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS alert_rules(
  tenant_id INTEGER PRIMARY KEY, min_cash INTEGER NOT NULL DEFAULT 0,
  max_overdue_days INTEGER NOT NULL DEFAULT 30, expense_spike_pct INTEGER NOT NULL DEFAULT 50,
  updated_by INTEGER, updated TEXT
);
CREATE TABLE IF NOT EXISTS platform_plans(
  id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
  price_inr INTEGER NOT NULL, max_users INTEGER NOT NULL,
  features_json TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS platform_settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS subscriptions(
  tenant_id INTEGER PRIMARY KEY, plan_code TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'trial', provider TEXT NOT NULL DEFAULT 'razorpay',
  current_period_end TEXT, gst_invoice_no TEXT
);`);

  // Safe column migrations for existing databases
  addColumnIfMissing('tenants', 'pan', 'TEXT');
  addColumnIfMissing('tenants', 'tan', 'TEXT');
  addColumnIfMissing('tenants', 'state_code', "TEXT DEFAULT '33'");
  addColumnIfMissing('tenants', 'fy_start_month', 'INTEGER NOT NULL DEFAULT 4');
  addColumnIfMissing('tenants', 'plan', "TEXT NOT NULL DEFAULT 'starter'");
  addColumnIfMissing('tenants', 'sub_status', "TEXT NOT NULL DEFAULT 'trial'");
  addColumnIfMissing('tenants', 'weekly_summary_email', 'INTEGER NOT NULL DEFAULT 0');
  addColumnIfMissing('tenants', 'pt_applicable', 'INTEGER NOT NULL DEFAULT 1');
  addColumnIfMissing('tenants', 'lwf_applicable', 'INTEGER NOT NULL DEFAULT 1');

  addColumnIfMissing('users', 'invited_by', 'INTEGER');
  addColumnIfMissing('users', 'invited_at', 'TEXT');
  addColumnIfMissing('users', 'mfa_secret', 'TEXT');
  addColumnIfMissing('users', 'mfa_pending_secret', 'TEXT');
  addColumnIfMissing('users', 'mfa_last_step', 'INTEGER');
  addColumnIfMissing('users', 'mfa_enabled', 'INTEGER NOT NULL DEFAULT 0');
  addColumnIfMissing('users', 'last_login', 'TEXT');

  addColumnIfMissing('gstr2b_imports', 'import_batch_id', 'INTEGER');

  addColumnIfMissing('accounts', 'gst_treatment', "TEXT DEFAULT 'taxable'");
  addColumnIfMissing('accounts', 'tds_section', 'TEXT');
  addColumnIfMissing('accounts', 'schedule_iii', 'TEXT');

  addColumnIfMissing('vouchers', 'party_id', 'INTEGER');
  addColumnIfMissing('vouchers', 'party_gstin', 'TEXT');
  addColumnIfMissing('vouchers', 'invoice_no', 'TEXT');
  addColumnIfMissing('vouchers', 'invoice_date', 'TEXT');
  addColumnIfMissing('vouchers', 'place_of_supply', 'TEXT');
  addColumnIfMissing('vouchers', 'supply_type', "TEXT DEFAULT 'intra'");
  addColumnIfMissing('vouchers', 'taxable_value', 'INTEGER NOT NULL DEFAULT 0');
  addColumnIfMissing('vouchers', 'cgst', 'INTEGER NOT NULL DEFAULT 0');
  addColumnIfMissing('vouchers', 'sgst', 'INTEGER NOT NULL DEFAULT 0');
  addColumnIfMissing('vouchers', 'igst', 'INTEGER NOT NULL DEFAULT 0');
  addColumnIfMissing('vouchers', 'cess', 'INTEGER NOT NULL DEFAULT 0');
  addColumnIfMissing('vouchers', 'hsn_sac', 'TEXT');
  addColumnIfMissing('vouchers', 'reverse_charge', 'INTEGER NOT NULL DEFAULT 0');
  addColumnIfMissing('vouchers', 'itc_eligibility', "TEXT DEFAULT 'eligible'");
  addColumnIfMissing('vouchers', 'irn', 'TEXT');
  addColumnIfMissing('vouchers', 'ack_no', 'TEXT');
  addColumnIfMissing('vouchers', 'ack_date', 'TEXT');
  addColumnIfMissing('vouchers', 'qr_data', 'TEXT');
  addColumnIfMissing('vouchers', 'eway_no', 'TEXT');
  addColumnIfMissing('vouchers', 'eway_valid_until', 'TEXT');
  addColumnIfMissing('vouchers', 'tds_section', 'TEXT');
  addColumnIfMissing('vouchers', 'tds_amount', 'INTEGER NOT NULL DEFAULT 0');
  addColumnIfMissing('vouchers', 'import_batch_id', 'INTEGER');
  addColumnIfMissing('vouchers', 'recurring_id', 'INTEGER');
  addColumnIfMissing('vouchers', 'attachment_name', 'TEXT');
  addColumnIfMissing('vouchers', 'attachment_data', 'TEXT');

  // Immutability triggers (audit & posted vouchers/lines)
  // Recreate v_u so all financial, tax, and identity columns on posted vouchers are locked;
  // only a one-time transition of reversed_by from NULL to a reversal voucher ID is permitted.
  db.exec(`
DROP TRIGGER IF EXISTS v_u;
CREATE TRIGGER IF NOT EXISTS audit_u BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'audit log is immutable'); END;
CREATE TRIGGER IF NOT EXISTS audit_d BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'audit log is immutable'); END;
CREATE TRIGGER IF NOT EXISTS v_d BEFORE DELETE ON vouchers WHEN OLD.status='Posted' BEGIN SELECT RAISE(ABORT,'posted entries cannot be deleted'); END;
CREATE TRIGGER v_u BEFORE UPDATE ON vouchers WHEN OLD.status='Posted' AND (
  NEW.tenant_id IS NOT OLD.tenant_id OR NEW.no IS NOT OLD.no OR NEW.type IS NOT OLD.type OR
  NEW.date IS NOT OLD.date OR NEW.party IS NOT OLD.party OR NEW.party_id IS NOT OLD.party_id OR
  NEW.party_gstin IS NOT OLD.party_gstin OR NEW.invoice_no IS NOT OLD.invoice_no OR
  NEW.invoice_date IS NOT OLD.invoice_date OR NEW.place_of_supply IS NOT OLD.place_of_supply OR
  NEW.supply_type IS NOT OLD.supply_type OR NEW.taxable_value IS NOT OLD.taxable_value OR
  NEW.cgst IS NOT OLD.cgst OR NEW.sgst IS NOT OLD.sgst OR NEW.igst IS NOT OLD.igst OR
  NEW.cess IS NOT OLD.cess OR NEW.hsn_sac IS NOT OLD.hsn_sac OR
  NEW.reverse_charge IS NOT OLD.reverse_charge OR NEW.itc_eligibility IS NOT OLD.itc_eligibility OR
  NEW.irn IS NOT OLD.irn OR NEW.ack_no IS NOT OLD.ack_no OR NEW.ack_date IS NOT OLD.ack_date OR
  NEW.qr_data IS NOT OLD.qr_data OR NEW.eway_no IS NOT OLD.eway_no OR
  NEW.eway_valid_until IS NOT OLD.eway_valid_until OR NEW.tds_section IS NOT OLD.tds_section OR
  NEW.tds_amount IS NOT OLD.tds_amount OR NEW.import_batch_id IS NOT OLD.import_batch_id OR
  NEW.recurring_id IS NOT OLD.recurring_id OR NEW.attachment_name IS NOT OLD.attachment_name OR
  NEW.attachment_data IS NOT OLD.attachment_data OR NEW.narration IS NOT OLD.narration OR
  NEW.status IS NOT OLD.status OR NEW.reversal_of IS NOT OLD.reversal_of OR
  NEW.created_by IS NOT OLD.created_by OR NEW.created IS NOT OLD.created OR
  (OLD.reversed_by IS NOT NULL AND NEW.reversed_by IS NOT OLD.reversed_by)
) BEGIN SELECT RAISE(ABORT,'posted entries cannot be edited'); END;
CREATE TRIGGER IF NOT EXISTS l_i BEFORE INSERT ON lines WHEN (SELECT status FROM vouchers WHERE id=NEW.voucher_id)='Posted' BEGIN SELECT RAISE(ABORT,'posted entries cannot be edited'); END;
CREATE TRIGGER IF NOT EXISTS l_u BEFORE UPDATE ON lines WHEN (SELECT status FROM vouchers WHERE id=OLD.voucher_id)='Posted' BEGIN SELECT RAISE(ABORT,'posted entries cannot be edited'); END;
CREATE TRIGGER IF NOT EXISTS l_d BEFORE DELETE ON lines WHEN (SELECT status FROM vouchers WHERE id=OLD.voucher_id)='Posted' BEGIN SELECT RAISE(ABORT,'posted entries cannot be deleted'); END;`);

  // Wrap static reference seeding in a single transaction so startup is fast
  tx(() => {
    INDUSTRY_TEMPLATES.forEach(([name, desc, specialist]) => {
      run('INSERT OR IGNORE INTO templates(name,description) VALUES(?,?)', name, desc);
      const tpl = one('SELECT id FROM templates WHERE name=?', name);
      specialist.forEach(([code, accName, type, gst, tds, sch]) => {
        run(
          'INSERT OR IGNORE INTO template_accounts(template_id,code,name,type,sys,gst_treatment,tds_section,schedule_iii) VALUES(?,?,?,?,0,?,?,?)',
          tpl.id, code, accName, type, gst || 'taxable', tds || null, sch || null
        );
      });
    });

    const plans = [
      ['starter', 'Starter (Tamil Nadu SME)', 99900, 5, ['Double-entry ledger', 'GST & TDS working papers', 'Excel/CSV/Tally import']],
      ['growth', 'Growth Business', 249900, 15, ['Everything in Starter', 'Multiple GSTINs', 'Bank reconciliation rules', 'Recurring journals']],
      ['enterprise', 'Enterprise Compliance', 499900, 50, ['Everything in Growth', 'Custom alert thresholds', 'Priority export jobs', 'CA review workflows']]
    ];
    plans.forEach(([code, name, price, maxUsers, feat]) => {
      run('INSERT OR IGNORE INTO platform_plans(code,name,price_inr,max_users,features_json) VALUES(?,?,?,?,?)', code, name, price, maxUsers, JSON.stringify(feat));
    });
    const settings = [
      ['data_region', 'ap-south-1 (AWS Mumbai)'],
      ['default_fy_start_month', '4'],
      ['launch_language', 'English (Tamil & Hindi planned)'],
      ['dpdp_compliance', 'Digital Personal Data Protection Act, 2023'],
      ['google_picker_configured', process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_API_KEY ? 'true' : 'false'],
      ['razorpay_configured', process.env.RAZORPAY_KEY_ID ? 'true' : 'false'],
      ['stripe_configured', process.env.STRIPE_SECRET_KEY ? 'true' : 'false']
    ];
    settings.forEach(([k, v]) => run('INSERT OR IGNORE INTO platform_settings(key,value) VALUES(?,?)', k, v));
  });
}

function seedTenantDefaults(tid, templateName, gstin, actorId) {
  BASE_ACCOUNTS.forEach(a => {
    run(
      'INSERT OR IGNORE INTO accounts(tenant_id,code,name,type,sys,gst_treatment,tds_section,schedule_iii) VALUES(?,?,?,?,?,?,?,?)',
      tid, a[0], a[1], a[2], a[3], a[4], a[5], a[6]
    );
  });
  const tpl = one('SELECT id FROM templates WHERE name=?', templateName);
  if (tpl) {
    q('SELECT * FROM template_accounts WHERE template_id=?', tpl.id).forEach(ta => {
      run(
        'INSERT OR IGNORE INTO accounts(tenant_id,code,name,type,sys,gst_treatment,tds_section,schedule_iii) VALUES(?,?,?,?,?,?,?,?)',
        tid, ta.code, ta.name, ta.type, ta.sys, ta.gst_treatment, ta.tds_section, ta.schedule_iii
      );
    });
  }

  const fy = fyRange(today());
  run('INSERT OR IGNORE INTO fiscal_periods(tenant_id,label,start_date,end_date) VALUES(?,?,?,?)', tid, fy.label, fy.start, fy.end);

  if (gstin) {
    const st = stateFromGSTIN(gstin);
    run('INSERT OR IGNORE INTO gstins(tenant_id,gstin,state_code,reg_type,is_primary) VALUES(?,?,?,?,1)', tid, gstin, st ? st.code : '33', 'regular');
  }
  DEFAULT_GST_RATES.forEach(([label, bps, eff]) => {
    run('INSERT INTO gst_rates(tenant_id,label,rate_bps,effective_from) VALUES(?,?,?,?)', tid, label, bps, eff);
  });
  DEFAULT_HSN_SAC.forEach(([code, kind, desc, bps]) => {
    run('INSERT INTO hsn_sac_codes(tenant_id,code,kind,description,rate_bps) VALUES(?,?,?,?,?)', tid, code, kind, desc, bps);
  });
  DEFAULT_TDS_SECTIONS.forEach(([sec, desc, bps, thr]) => {
    run('INSERT OR IGNORE INTO tds_sections(tenant_id,section,description,rate_bps,threshold) VALUES(?,?,?,?,?)', tid, sec, desc, bps, thr);
  });
  defaultComplianceCalendar(fy.startYear).forEach(([title, cat, due, period]) => {
    run('INSERT INTO compliance_calendar(tenant_id,title,category,due_date,period) VALUES(?,?,?,?,?)', tid, title, cat, due, period);
  });
  run('INSERT OR IGNORE INTO alert_rules(tenant_id,updated_by,updated) VALUES(?,?,?)', tid, actorId, now());
  run('INSERT OR IGNORE INTO subscriptions(tenant_id,plan_code,status,provider) VALUES(?,?,?,?)', tid, 'starter', 'trial', 'razorpay');
}

function cleanupExpired() {
  const ts = Date.now();
  try {
    run('DELETE FROM sessions WHERE expires < ?', ts);
    run('DELETE FROM export_jobs WHERE expires < ?', ts);
    run("UPDATE invitations SET status='Expired' WHERE status='Pending' AND expires < ?", ts);
  } catch {}
}

const audit = (u, action, detail, tenantOverride) => {
  const tid = tenantOverride !== undefined ? tenantOverride : (u.tenant_id ?? null);
  run('INSERT INTO audit(tenant_id,actor,action,detail,ts) VALUES(?,?,?,?,?)', tid, u.id || null, action, detail || '', now());
};

initSchema();
cleanupExpired();

module.exports = { db, q, one, run, tx, now, today, audit, seedTenantDefaults, cleanupExpired };
