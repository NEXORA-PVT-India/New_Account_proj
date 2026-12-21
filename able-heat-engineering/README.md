# ABLE Heat Engineering – Accounts and Bookkeeping

Website + role-based workspace + backend. Needs Node.js 22.13 or newer. The server has no npm dependencies (SQLite is built into Node).

## Run
```
export PLATFORM_ADMIN_EMAIL=you@example.com      # creates the Platform Admin (separate from tenant users)
export PLATFORM_ADMIN_PASSWORD='choose-a-strong-password'
npm start                                        # http://localhost:3000
```
- `/`    the website. Its "Get started" form creates a real business account (the Owner).
- `/app` sign-in. Every role lands on its own dedicated workspace.
- Data is kept in `data.db` (SQLite). No sample business data is created.

## Roles & Workspaces
- **Platform Admin (`platform`)**: Separate platform-level console (`Platform Overview`, `Tenants & Plans`, `Industry Templates & Platform Settings`, `Platform Audit`). No unrestricted access to tenant books.
- **Owner (`owner`)**: Full business access (`Overview` with period selector, widget layout & alert thresholds, `Accounts`, `New Voucher`, `Transactions & Recurring Journals`, `Customers & Vendors`, `Expenses & Bills`, `Banking`, `GST & TDS`, `Reports`, `Imports & Exports`, `Users & Invitations`, `Settings & Period Locks`, `Subscription & Billing`, `Audit Activity`).
- **Business Admin (`admin`)**: Team user management, business settings, and full bookkeeping/compliance access (`403` on Owner billing controls; cannot create/modify Owner or Admin).
- **Bookkeeper (`bookkeeper`)**: Dedicated `Bookkeeper Daily Workspace` with 13 quick actions, today's operational summary, voucher entry with GST/IRN/e-way fields, expenses & vendor bills, customers & vendors, CSV/OFX bank reconciliation, guided CSV/Tally/GSTR-2B import wizard, transaction history, and `Daily Summary`.
- **Accountant / CA (`ca`)**: `Accounting Review Workspace` with full books, COA & private templates, vouchers/journals/reversals, reconciliation review, GST/TDS working papers & GSTR-2B matching, all 9 financial/statutory reports, exports, and period locks (no users or billing).
- **Viewer (`viewer`)**: `Read-only Reports Dashboard` (without Owner/Admin activity log) + all 9 read-only reports & report exports (`403` on all write endpoints).

Permissions and menus are enforced on the server (`lib/roles.js` and `server.js`); tenant isolation is derived strictly from the authenticated session (`tenant_id` from browser input is ignored).

## Test
```
npm install      # only for the website test (jsdom)
npm test         # backend API checks + website checks
```

## Environment-dependent external integrations
- **Google Sheets Picker**: Requires `GOOGLE_CLIENT_ID` and `GOOGLE_API_KEY`; otherwise safely reports unconfigured status and supports CSV / OFX / Tally XML / GSTR-2B imports.
- **Billing Gateways**: Requires `RAZORPAY_KEY_ID` (India) or `STRIPE_SECRET_KEY` (international) for live payment processing; plan selection and status tracking are active in trial/unconfigured mode.
- **Database**: Preserves the zero-dependency Node.js + SQLite architecture (`node:sqlite`, WAL mode, busy timeout) with server-enforced tenant isolation and SQLite immutability triggers covering posted voucher financial/tax fields, line inserts/updates/deletes, and audit logs.

## Production Deployment Environment Variables
- `PORT` (default `3000`) and optional `HOST` (interface to bind)
- `DB_FILE` (path to persistent SQLite database file; default `./data.db`)
- `PLATFORM_ADMIN_EMAIL` / `PLATFORM_ADMIN_PASSWORD` (min 8 characters; creates initial Platform Admin)
- `COOKIE_SECURE=1` (force `Secure` cookie flag and HSTS when serving behind TLS)
- `TRUST_PROXY=1` (trust `X-Forwarded-Proto` / `X-Forwarded-For` / `X-Forwarded-Host` from a reverse proxy)
- `ALLOWED_ORIGINS` (optional comma-separated allowlist for cross-origin POST checks)

