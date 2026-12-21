'use strict';

class E extends Error {
  constructor(s, m) {
    super(m);
    this.s = s;
  }
}

const bad = m => { throw new E(400, m); };

// Authoritative server-side role permissions (Section 10)
const R = {
  owner: [
    'books', 'entry', 'reports', 'daily_reports', 'users', 'settings', 'billing',
    'audit', 'coa', 'lock', 'activity', 'parties', 'banking', 'compliance',
    'import', 'export', 'dashboard_config'
  ],
  admin: [
    'books', 'entry', 'reports', 'daily_reports', 'users', 'settings',
    'audit', 'coa', 'lock', 'activity', 'parties', 'banking', 'compliance',
    'import', 'export'
  ],
  bookkeeper: ['books', 'entry', 'daily_reports', 'parties', 'banking', 'import'],
  ca: ['books', 'entry', 'reports', 'daily_reports', 'coa', 'lock', 'parties', 'banking', 'compliance', 'export'],
  viewer: ['reports'],
  platform: ['platform']
};

const TITLE = {
  platform: 'Platform Admin Console',
  owner: 'Owner Dashboard',
  admin: 'Business Admin Dashboard',
  bookkeeper: 'Bookkeeper Daily Workspace',
  ca: 'Accounting Review Workspace',
  viewer: 'Read-only Reports Dashboard'
};

const ROLE_DESCRIPTIONS = {
  platform: 'Platform-level configuration, tenant oversight, subscription plans, and versioned COA templates.',
  owner: 'Full business access including books, team management, business settings, billing, and audit.',
  admin: 'Manages team users, business settings, and full books & compliance without billing ownership.',
  bookkeeper: 'Daily data entry, expenses, bills, parties, bank reconciliation, data imports, and daily summary.',
  ca: 'External Chartered Accountant review: full books, ledgers, period locks, GST/TDS working papers, and reports.',
  viewer: 'Read-only executive overview and financial reports with zero write access.'
};

// Authoritative role-specific navigation (Section 4)
const NAV = {
  platform: [
    ['dash', 'Platform Overview'],
    ['tenants', 'Tenants'],
    ['templates', 'Industry Templates']
  ],
  owner: [
    ['dash', 'Overview'],
    ['accounts', 'Accounts'],
    ['entry', 'New Voucher'],
    ['history', 'Transactions'],
    ['parties', 'Customers & Vendors'],
    ['expenses', 'Expenses & Bills'],
    ['banking', 'Banking'],
    ['compliance', 'GST & TDS'],
    ['reports', 'Reports'],
    ['imports', 'Imports & Exports'],
    ['users', 'Users'],
    ['settings', 'Settings'],
    ['billing', 'Subscription and Billing'],
    ['audit', 'Audit Activity']
  ],
  admin: [
    ['dash', 'Overview'],
    ['users', 'User Management'],
    ['settings', 'Business Settings'],
    ['accounts', 'Chart of Accounts'],
    ['entry', 'New Voucher'],
    ['history', 'Transactions'],
    ['parties', 'Customers & Vendors'],
    ['expenses', 'Expenses & Bills'],
    ['banking', 'Banking'],
    ['compliance', 'GST & TDS'],
    ['reports', 'Reports'],
    ['imports', 'Imports & Exports'],
    ['audit', 'Audit Logs']
  ],
  bookkeeper: [
    ['dash', 'Daily Dashboard'],
    ['entry', 'New Transaction'],
    ['expenses', 'Expenses & Bills'],
    ['parties', 'Customers & Vendors'],
    ['banking', 'Bank Reconciliation'],
    ['imports', 'Import Data'],
    ['history', 'Transaction History'],
    ['daily', 'Daily Summary']
  ],
  ca: [
    ['dash', 'Books Overview'],
    ['accounts', 'Chart of Accounts'],
    ['history', 'Vouchers and Journals'],
    ['entry', 'New Voucher'],
    ['banking', 'Reconciliation Review'],
    ['compliance', 'GST & TDS'],
    ['reports', 'Reports'],
    ['settings', 'Period Lock']
  ],
  viewer: [
    ['dash', 'Dashboard'],
    ['reports', 'Reports']
  ]
};

const can = (u, p) => Boolean(u && R[u.role] && R[u.role].includes(p));
const need = (u, p) => {
  if (!can(u, p)) throw new E(403, 'Your role does not allow this action.');
};

module.exports = { E, bad, R, TITLE, ROLE_DESCRIPTIONS, NAV, can, need };
