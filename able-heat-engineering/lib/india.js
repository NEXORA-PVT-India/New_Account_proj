'use strict';

// Indian statutory helpers, GST state codes, INR formatting/words, and 18 COA templates.

const GST_STATES = {
  '01': 'Jammu and Kashmir', '02': 'Himachal Pradesh', '03': 'Punjab', '04': 'Chandigarh',
  '05': 'Uttarakhand', '06': 'Haryana', '07': 'Delhi', '08': 'Rajasthan',
  '09': 'Uttar Pradesh', '10': 'Bihar', '11': 'Sikkim', '12': 'Arunachal Pradesh',
  '13': 'Nagaland', '14': 'Manipur', '15': 'Mizoram', '16': 'Tripura',
  '17': 'Meghalaya', '18': 'Assam', '19': 'West Bengal', '20': 'Jharkhand',
  '21': 'Odisha', '22': 'Chhattisgarh', '23': 'Madhya Pradesh', '24': 'Gujarat',
  '26': 'Dadra and Nagar Haveli and Daman and Diu', '27': 'Maharashtra', '29': 'Karnataka',
  '30': 'Goa', '31': 'Lakshadweep', '32': 'Kerala', '33': 'Tamil Nadu',
  '34': 'Puducherry', '35': 'Andaman and Nicobar Islands', '36': 'Telangana',
  '37': 'Andhra Pradesh', '38': 'Ladakh', '97': 'Other Territory'
};

const GSTIN_RE = /^[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]$/;
const PAN_RE = /^[A-Z]{5}[0-9]{4}[A-Z]$/;
const TAN_RE = /^[A-Z]{4}[0-9]{5}[A-Z]$/;
const PIN_RE = /^[1-9][0-9]{5}$/;

const GSTIN_CHARS = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const IFSC_RE = /^[A-Z]{4}0[A-Z0-9]{6}$/;

const validateGSTIN = g => {
  const s = String(g || '').trim().toUpperCase();
  return GSTIN_RE.test(s) && Boolean(GST_STATES[s.slice(0, 2)]) ? s : null;
};
const hasValidGSTINChecksum = g => {
  const s = validateGSTIN(g);
  if (!s) return false;
  let sum = 0;
  for (let i = 0; i < 14; i++) {
    const p = GSTIN_CHARS.indexOf(s[i]) * (i % 2 === 0 ? 1 : 2);
    sum += Math.floor(p / 36) + (p % 36);
  }
  return GSTIN_CHARS[(36 - (sum % 36)) % 36] === s[14];
};
const validateIFSC = code => {
  const s = String(code || '').trim().toUpperCase();
  return IFSC_RE.test(s) ? s : null;
};
const todayIST = () => new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Kolkata', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date());
const validatePAN = p => {
  const s = String(p || '').trim().toUpperCase();
  return PAN_RE.test(s) ? s : null;
};
const validateTAN = t => {
  const s = String(t || '').trim().toUpperCase();
  return TAN_RE.test(s) ? s : null;
};
const validatePIN = p => {
  const s = String(p || '').trim();
  return PIN_RE.test(s) ? s : null;
};
const stateFromGSTIN = g => {
  const c = String(g || '').slice(0, 2);
  return GST_STATES[c] ? { code: c, name: GST_STATES[c] } : null;
};

/** Format integer paise as Indian lakh/crore INR string (e.g. ₹12,34,567.89). */
function inr(paise) {
  const n = Number(paise || 0);
  const neg = n < 0 ? '-' : '';
  const abs = Math.abs(Math.round(n));
  const rupees = Math.floor(abs / 100);
  const p = String(abs % 100).padStart(2, '0');
  const rs = String(rupees);
  let grouped = rs;
  if (rs.length > 3) {
    const last3 = rs.slice(-3);
    const rest = rs.slice(0, -3).replace(/\B(?=(\d{2})+(?!\d))/g, ',');
    grouped = rest + ',' + last3;
  }
  return `${neg}₹${grouped}.${p}`;
}

const ONES = ['', 'One', 'Two', 'Three', 'Four', 'Five', 'Six', 'Seven', 'Eight', 'Nine', 'Ten',
  'Eleven', 'Twelve', 'Thirteen', 'Fourteen', 'Fifteen', 'Sixteen', 'Seventeen', 'Eighteen', 'Nineteen'];
const TENS = ['', '', 'Twenty', 'Thirty', 'Forty', 'Fifty', 'Sixty', 'Seventy', 'Eighty', 'Ninety'];

function twoDigits(n) {
  if (n < 20) return ONES[n];
  return TENS[Math.floor(n / 10)] + (n % 10 ? ' ' + ONES[n % 10] : '');
}
function threeDigits(n) {
  const h = Math.floor(n / 100), r = n % 100;
  return (h ? ONES[h] + ' Hundred' + (r ? ' ' : '') : '') + (r ? twoDigits(r) : '');
}

/** Convert integer paise into Indian numbering words. */
function inrWords(paise) {
  const abs = Math.abs(Math.round(Number(paise || 0)));
  if (abs === 0) return 'Rupees Zero Only';
  const rupees = Math.floor(abs / 100);
  const p = abs % 100;
  const parts = [];
  const crore = Math.floor(rupees / 10000000);
  const lakh = Math.floor((rupees % 10000000) / 100000);
  const thousand = Math.floor((rupees % 100000) / 1000);
  const rem = rupees % 1000;
  if (crore) parts.push(threeDigits(crore) + ' Crore');
  if (lakh) parts.push(twoDigits(lakh) + ' Lakh');
  if (thousand) parts.push(twoDigits(thousand) + ' Thousand');
  if (rem) parts.push(threeDigits(rem));
  const rText = parts.length ? parts.join(' ') : 'Zero';
  const pText = p ? ` and ${twoDigits(p)} Paise` : '';
  return `${Number(paise) < 0 ? 'Minus ' : ''}Rupees ${rText}${pText} Only`;
}

const dmy = iso => (iso && /^\d{4}-\d{2}-\d{2}/.test(iso)) ? iso.slice(0, 10).split('-').reverse().join('-') : (iso || '');

/** Return Indian financial year label (April-March), e.g. 2026-27. */
function fyLabel(isoDate) {
  const d = isoDate || new Date().toISOString().slice(0, 10);
  const y = Number(d.slice(0, 4)), m = Number(d.slice(5, 7));
  const start = m >= 4 ? y : y - 1;
  return `${start}-${String(start + 1).slice(-2)}`;
}

function fyRange(isoDate) {
  const d = isoDate || new Date().toISOString().slice(0, 10);
  const y = Number(d.slice(0, 4)), m = Number(d.slice(5, 7));
  const start = m >= 4 ? y : y - 1;
  return { label: `${start}-${String(start + 1).slice(-2)}`, start: `${start}-04-01`, end: `${start + 1}-03-31`, startYear: start };
}

// Common base Chart of Accounts (sys=1 accounts are locked against deletion/type change)
const BASE_ACCOUNTS = [
  ['1001', 'Cash in hand', 'asset', 0, 'exempt', null, 'Current Assets - Cash and cash equivalents'],
  ['1002', 'Bank', 'asset', 1, 'exempt', null, 'Current Assets - Cash and cash equivalents'],
  ['1100', 'Trade receivables', 'asset', 1, 'exempt', null, 'Current Assets - Trade receivables'],
  ['1200', 'GST input credit', 'asset', 0, 'input_gst', null, 'Current Assets - Other current assets'],
  ['1201', 'Input CGST', 'asset', 1, 'input_gst', null, 'Current Assets - Other current assets'],
  ['1202', 'Input SGST', 'asset', 1, 'input_gst', null, 'Current Assets - Other current assets'],
  ['1203', 'Input IGST', 'asset', 1, 'input_gst', null, 'Current Assets - Other current assets'],
  ['1204', 'Input Cess', 'asset', 1, 'input_gst', null, 'Current Assets - Other current assets'],
  ['1205', 'RCM Input Credit', 'asset', 1, 'input_gst', null, 'Current Assets - Other current assets'],
  ['1210', 'TDS receivable', 'asset', 0, 'exempt', null, 'Current Assets - Other current assets'],
  ['1215', 'TCS receivable', 'asset', 1, 'exempt', null, 'Current Assets - Other current assets'],
  ['1500', 'Fixed assets', 'asset', 0, 'capital_goods', null, 'Non-current Assets - Property, plant and equipment'],
  ['1510', 'Accumulated depreciation', 'asset', 0, 'exempt', null, 'Non-current Assets - Accumulated depreciation'],
  ['2001', 'Trade payables', 'liability', 1, 'exempt', null, 'Current Liabilities - Trade payables'],
  ['2100', 'Tax payable', 'liability', 1, 'output_gst', null, 'Current Liabilities - Other current liabilities'],
  ['2110', 'GST output tax', 'liability', 0, 'output_gst', null, 'Current Liabilities - Other current liabilities'],
  ['2111', 'Output CGST', 'liability', 1, 'output_gst', null, 'Current Liabilities - Other current liabilities'],
  ['2112', 'Output SGST', 'liability', 1, 'output_gst', null, 'Current Liabilities - Other current liabilities'],
  ['2113', 'Output IGST', 'liability', 1, 'output_gst', null, 'Current Liabilities - Other current liabilities'],
  ['2114', 'Output Cess', 'liability', 1, 'output_gst', null, 'Current Liabilities - Other current liabilities'],
  ['2115', 'RCM Liability Payable', 'liability', 1, 'output_gst', null, 'Current Liabilities - Other current liabilities'],
  ['2120', 'TDS payable', 'liability', 0, 'exempt', null, 'Current Liabilities - Other current liabilities'],
  ['2125', 'TCS payable', 'liability', 1, 'exempt', null, 'Current Liabilities - Other current liabilities'],
  ['2130', 'Professional tax payable', 'liability', 0, 'exempt', null, 'Current Liabilities - Other current liabilities'],
  ['2135', 'TN Labour Welfare Fund payable', 'liability', 0, 'exempt', null, 'Current Liabilities - Other current liabilities'],
  ['2500', 'Loans', 'liability', 0, 'exempt', null, 'Non-current Liabilities - Borrowings'],
  ['3001', 'Share capital', 'equity', 0, 'exempt', null, 'Equity - Share capital'],
  ['3100', 'Reserves', 'equity', 0, 'exempt', null, 'Equity - Reserves and surplus'],
  ['3200', 'Retained earnings', 'equity', 1, 'exempt', null, 'Equity - Retained earnings'],
  ['4001', 'Revenue from operations', 'income', 0, 'taxable', null, 'Income - Revenue from operations'],
  ['5100', 'Salaries', 'expense', 0, 'exempt', null, 'Expenses - Employee benefits expense'],
  ['5200', 'Rent', 'expense', 0, 'taxable', '194I', 'Expenses - Other expenses'],
  ['5300', 'Depreciation', 'expense', 0, 'exempt', null, 'Expenses - Depreciation and amortisation'],
  ['5900', 'Other expenses', 'expense', 0, 'taxable', null, 'Expenses - Other expenses']
];

// 18 industry templates with specialist accounts added on top of BASE_ACCOUNTS
const INDUSTRY_TEMPLATES = [
  ['General company', 'Minimal Schedule III base for businesses that fit no other template.', [
    ['4010', 'Other operating income', 'income', 'taxable', null, 'Income - Other income'],
    ['5400', 'Professional and legal fees', 'expense', 'taxable', '194J', 'Expenses - Other expenses'],
    ['5500', 'Utilities and office expenses', 'expense', 'taxable', null, 'Expenses - Other expenses']
  ]],
  ['Trading and wholesale', 'Purchases, sales, returns, opening and closing stock, freight inward, discounts allowed and received.', [
    ['1300', 'Stock in trade', 'asset', 'taxable', null, 'Current Assets - Inventories'],
    ['4010', 'Sales returns', 'income', 'taxable', null, 'Income - Revenue from operations'],
    ['4020', 'Discounts received', 'income', 'exempt', null, 'Income - Other income'],
    ['5010', 'Purchases of stock in trade', 'expense', 'taxable', '194Q', 'Expenses - Purchases of stock-in-trade'],
    ['5020', 'Freight inward', 'expense', 'taxable', '194C', 'Expenses - Direct expenses'],
    ['5030', 'Discounts allowed', 'expense', 'exempt', null, 'Expenses - Other expenses']
  ]],
  ['Retail', 'Stock by category, POS cash, card and UPI clearing, payment gateway fees, shrinkage, store rent and staff.', [
    ['1010', 'POS card and UPI clearing', 'asset', 'exempt', null, 'Current Assets - Cash and cash equivalents'],
    ['1300', 'Retail inventory by category', 'asset', 'taxable', null, 'Current Assets - Inventories'],
    ['5010', 'Merchandise purchases', 'expense', 'taxable', null, 'Expenses - Purchases of stock-in-trade'],
    ['5410', 'Payment gateway fees', 'expense', 'taxable', '194H', 'Expenses - Finance and bank charges'],
    ['5420', 'Inventory shrinkage and loss', 'expense', 'exempt', null, 'Expenses - Other expenses']
  ]],
  ['Manufacturing', 'Raw materials, work in progress, finished goods, consumables, direct labour, factory overheads, power and fuel, job work charges, scrap sales.', [
    ['1300', 'Raw materials inventory', 'asset', 'taxable', null, 'Current Assets - Inventories'],
    ['1310', 'Work in progress (WIP)', 'asset', 'exempt', null, 'Current Assets - Inventories'],
    ['1320', 'Finished goods inventory', 'asset', 'taxable', null, 'Current Assets - Inventories'],
    ['4050', 'Scrap sales', 'income', 'taxable', null, 'Income - Other operating revenue'],
    ['5010', 'Raw materials consumed', 'expense', 'taxable', '194Q', 'Expenses - Cost of materials consumed'],
    ['5020', 'Direct labour', 'expense', 'exempt', null, 'Expenses - Employee benefits expense'],
    ['5030', 'Factory overheads and power/fuel', 'expense', 'taxable', null, 'Expenses - Manufacturing overheads'],
    ['5040', 'Job work charges', 'expense', 'taxable', '194C', 'Expenses - Direct expenses']
  ]],
  ['Textiles and garments', 'Yarn, fabric, dyeing and processing job work, piece-rate wages, duty drawback and export incentives, machinery.', [
    ['1300', 'Yarn and fabric stock', 'asset', 'taxable', null, 'Current Assets - Inventories'],
    ['4050', 'Duty drawback and export incentives', 'income', 'exempt', null, 'Income - Other operating revenue'],
    ['5010', 'Yarn and fabric purchases', 'expense', 'taxable', '194Q', 'Expenses - Cost of materials consumed'],
    ['5020', 'Dyeing and processing job work', 'expense', 'taxable', '194C', 'Expenses - Direct expenses'],
    ['5030', 'Piece-rate tailoring wages', 'expense', 'exempt', null, 'Expenses - Employee benefits expense']
  ]],
  ['Construction and contracting', 'Contract revenue, work in progress, retention money, mobilisation advances, subcontractor costs with TDS, site expenses, plant and equipment, bank guarantees.', [
    ['1110', 'Retention money receivable', 'asset', 'exempt', null, 'Current Assets - Other current assets'],
    ['1310', 'Contract work in progress', 'asset', 'exempt', null, 'Current Assets - Inventories'],
    ['2210', 'Mobilisation advances', 'liability', 'taxable', null, 'Current Liabilities - Other current liabilities'],
    ['4010', 'Contract revenue', 'income', 'taxable', null, 'Income - Revenue from operations'],
    ['5010', 'Subcontractor costs', 'expense', 'taxable', '194C', 'Expenses - Direct expenses'],
    ['5020', 'Site and consumables expenses', 'expense', 'taxable', null, 'Expenses - Direct expenses'],
    ['5410', 'Bank guarantee charges', 'expense', 'taxable', null, 'Expenses - Finance costs']
  ]],
  ['Real estate and developers', 'Land and development cost, project work in progress, customer advances, project bank accounts, approvals and statutory charges.', [
    ['1010', 'Project RERA escrow bank account', 'asset', 'exempt', null, 'Current Assets - Cash and cash equivalents'],
    ['1310', 'Land and project WIP', 'asset', 'exempt', null, 'Current Assets - Inventories'],
    ['2210', 'Customer booking advances', 'liability', 'taxable', null, 'Current Liabilities - Other current liabilities'],
    ['5010', 'Development and construction cost', 'expense', 'taxable', '194C', 'Expenses - Direct expenses'],
    ['5410', 'Approvals and statutory charges', 'expense', 'exempt', null, 'Expenses - Other expenses']
  ]],
  ['Services and consulting', 'Professional fees, subcontractors, travel, software subscriptions, unbilled revenue, client reimbursements.', [
    ['1110', 'Unbilled revenue', 'asset', 'taxable', null, 'Current Assets - Other current assets'],
    ['4010', 'Professional and consulting fees', 'income', 'taxable', null, 'Income - Revenue from operations'],
    ['4050', 'Client reimbursements', 'income', 'taxable', null, 'Income - Other operating revenue'],
    ['5010', 'Subcontractor consulting fees', 'expense', 'taxable', '194J', 'Expenses - Direct expenses'],
    ['5410', 'Software subscriptions', 'expense', 'taxable', null, 'Expenses - Other expenses'],
    ['5420', 'Travel and conveyance', 'expense', 'taxable', null, 'Expenses - Other expenses']
  ]],
  ['IT and software', 'Subscription and project revenue, deferred revenue, cloud hosting, capitalised software development, research and development.', [
    ['1520', 'Capitalised software development', 'asset', 'exempt', null, 'Non-current Assets - Intangible assets'],
    ['2210', 'Deferred SaaS revenue', 'liability', 'taxable', null, 'Current Liabilities - Other current liabilities'],
    ['4010', 'Subscription and SaaS revenue', 'income', 'taxable', null, 'Income - Revenue from operations'],
    ['5010', 'Cloud hosting and infrastructure', 'expense', 'taxable', null, 'Expenses - Direct expenses'],
    ['5410', 'Research and development', 'expense', 'taxable', '194J', 'Expenses - Other expenses']
  ]],
  ['Restaurants and hospitality', 'Food and beverage sales, raw materials consumed, aggregator commissions, service charge, gas, kitchen staff.', [
    ['1300', 'Kitchen ingredients and beverage stock', 'asset', 'taxable', null, 'Current Assets - Inventories'],
    ['4010', 'Food and beverage sales', 'income', 'taxable', null, 'Income - Revenue from operations'],
    ['5010', 'Raw materials and provisions consumed', 'expense', 'taxable', null, 'Expenses - Cost of materials consumed'],
    ['5410', 'Aggregator commissions', 'expense', 'taxable', '194H', 'Expenses - Other expenses'],
    ['5420', 'Cooking gas and fuel', 'expense', 'taxable', null, 'Expenses - Direct expenses']
  ]],
  ['Healthcare', 'Patient fees, pharmacy sales, consumables, doctors’ fees payable, medical equipment, insurance and TPA receivables.', [
    ['1110', 'Insurance and TPA receivables', 'asset', 'exempt', null, 'Current Assets - Trade receivables'],
    ['1300', 'Pharmacy and medical consumables', 'asset', 'taxable', null, 'Current Assets - Inventories'],
    ['2210', 'Doctors’ fees payable', 'liability', 'exempt', '194J', 'Current Liabilities - Other current liabilities'],
    ['4010', 'Patient consultation and procedure fees', 'income', 'exempt', null, 'Income - Revenue from operations'],
    ['4020', 'Pharmacy sales', 'income', 'taxable', null, 'Income - Revenue from operations']
  ]],
  ['Education and training', 'Tuition fees, fees received in advance, scholarships, teachers’ salaries, hostel and transport income.', [
    ['2210', 'Fees received in advance', 'liability', 'exempt', null, 'Current Liabilities - Other current liabilities'],
    ['4010', 'Tuition and course fees', 'income', 'exempt', null, 'Income - Revenue from operations'],
    ['4020', 'Hostel and transport income', 'income', 'taxable', null, 'Income - Other operating revenue'],
    ['5110', 'Teachers’ salaries and honorarium', 'expense', 'exempt', '194J', 'Expenses - Employee benefits expense'],
    ['5410', 'Scholarships and fee waivers', 'expense', 'exempt', null, 'Expenses - Other expenses']
  ]],
  ['Transport and logistics', 'Freight income, fuel, vehicle repairs, driver wages, tolls, vehicle insurance, depreciation, goods transport reverse charge.', [
    ['4010', 'Freight and logistics income', 'income', 'taxable', null, 'Income - Revenue from operations'],
    ['5010', 'Diesel and fuel', 'expense', 'exempt', null, 'Expenses - Direct expenses'],
    ['5020', 'Driver wages and batta', 'expense', 'exempt', null, 'Expenses - Employee benefits expense'],
    ['5030', 'Tolls and permit charges', 'expense', 'exempt', null, 'Expenses - Direct expenses'],
    ['5040', 'GTA reverse charge freight', 'expense', 'taxable', '194C', 'Expenses - Direct expenses'],
    ['5410', 'Vehicle repairs and insurance', 'expense', 'taxable', null, 'Expenses - Other expenses']
  ]],
  ['Agriculture and agri-processing', 'Produce purchases, advances to farmers, inventory, subsidies receivable, market fees, processing costs.', [
    ['1110', 'Advances to farmers', 'asset', 'exempt', null, 'Current Assets - Other current assets'],
    ['1120', 'Government subsidies receivable', 'asset', 'exempt', null, 'Current Assets - Other current assets'],
    ['1300', 'Agricultural produce inventory', 'asset', 'exempt', null, 'Current Assets - Inventories'],
    ['5010', 'Produce purchases', 'expense', 'exempt', null, 'Expenses - Cost of materials consumed'],
    ['5020', 'APMC market fees and processing', 'expense', 'taxable', null, 'Expenses - Direct expenses']
  ]],
  ['Automobile dealership and workshop', 'Vehicle stock, spares, service income, manufacturer incentives, floor-plan finance, registration and insurance pass-throughs.', [
    ['1300', 'Vehicle and spare parts stock', 'asset', 'taxable', null, 'Current Assets - Inventories'],
    ['2510', 'Floor-plan inventory finance', 'liability', 'exempt', null, 'Current Liabilities - Short-term borrowings'],
    ['4010', 'Vehicle and workshop service income', 'income', 'taxable', null, 'Income - Revenue from operations'],
    ['4050', 'Manufacturer incentives', 'income', 'taxable', null, 'Income - Other operating revenue'],
    ['5010', 'Vehicle and spares purchases', 'expense', 'taxable', '194Q', 'Expenses - Purchases of stock-in-trade']
  ]],
  ['Jewellery', 'Gold and silver stock by weight and value, making charges, old gold exchange, hallmarking, gold loans.', [
    ['1300', 'Gold and silver bullion stock', 'asset', 'taxable', null, 'Current Assets - Inventories'],
    ['2510', 'Gold metal loans', 'liability', 'exempt', null, 'Current Liabilities - Short-term borrowings'],
    ['4010', 'Jewellery sales and making charges', 'income', 'taxable', null, 'Income - Revenue from operations'],
    ['5010', 'Old gold exchange and bullion purchases', 'expense', 'taxable', null, 'Expenses - Purchases of stock-in-trade'],
    ['5020', 'Artisan making and hallmarking charges', 'expense', 'taxable', '194C', 'Expenses - Direct expenses']
  ]],
  ['E-commerce sellers', 'Marketplace sales, marketplace commissions and fees, tax collected at source credit, returns, payment gateway fees.', [
    ['1220', 'E-commerce GST TCS credit receivable', 'asset', 'exempt', null, 'Current Assets - Other current assets'],
    ['1300', 'Fulfillment warehouse stock', 'asset', 'taxable', null, 'Current Assets - Inventories'],
    ['4010', 'Marketplace sales', 'income', 'taxable', null, 'Income - Revenue from operations'],
    ['5010', 'Marketplace commissions and shipping fees', 'expense', 'taxable', '194O', 'Expenses - Direct expenses'],
    ['5410', 'Payment gateway fees', 'expense', 'taxable', null, 'Expenses - Finance and bank charges']
  ]],
  ['Non-profit and trusts', 'Corpus fund, grants, donations, restricted funds, income and expenditure presentation.', [
    ['3010', 'Corpus fund', 'equity', 'exempt', null, 'Funds - Corpus fund'],
    ['3020', 'Restricted project funds', 'equity', 'exempt', null, 'Funds - Restricted funds'],
    ['4010', 'Grants and donations received', 'income', 'exempt', null, 'Income - Grants and donations'],
    ['5010', 'Programme and charitable expenditure', 'expense', 'exempt', null, 'Expenditure - Programme expenses']
  ]]
];

const DEFAULT_GST_RATES = [
  ['Exempt / Nil', 0, '2025-09-22'],
  ['GST 5%', 500, '2025-09-22'],
  ['GST 18%', 1800, '2025-09-22'],
  ['Special 40%', 4000, '2025-09-22']
];

const DEFAULT_HSN_SAC = [
  ['9983', 'SAC', 'Accounting, consulting and engineering services', 1800],
  ['8419', 'HSN', 'Industrial heating and thermal equipment', 1800],
  ['7308', 'HSN', 'Fabricated structural steel items', 1800],
  ['9965', 'SAC', 'Goods transport agency services', 500]
];

// FY 2026-27 (Income-tax Act, 2025 s. 393(1); legacy 1961 Act section codes retained as keys)
const DEFAULT_TDS_SECTIONS = [
  ['194C', 'Contractors and sub-contractors — s.393(1) 6(i) (Ind/HUF 1%, Others 2%)', 200, 3000000],
  ['194J', 'Professional and technical fees — s.393(1) 6(iii) (Prof. 10%, Tech 2%; ₹50,000/FY)', 1000, 5000000],
  ['194I', 'Rent of land, building or machinery — s.393(1) 2(ii) (10% / 2%; ₹50,000/month)', 1000, 60000000],
  ['194H', 'Commission or brokerage — s.393(1) 1(ii) (2%; ₹20,000/FY)', 200, 2000000],
  ['194Q', 'Purchase of goods exceeding ₹50 lakh (0.1%)', 10, 500000000]
];

function defaultComplianceCalendar(fyStartYear) {
  const y = fyStartYear, y2 = y + 1;
  return [
    ['GSTR-1 Monthly Return (Apr)', 'GST', `${y}-05-11`, `Apr ${y}`],
    ['GSTR-3B Monthly Return (Apr)', 'GST', `${y}-05-20`, `Apr ${y}`],
    ['TDS Quarterly Return Q1 (24Q/26Q)', 'TDS', `${y}-07-31`, `Q1 FY ${y}-${String(y2).slice(-2)}`],
    ['Tamil Nadu Professional Tax (H1)', 'Tamil Nadu', `${y}-09-30`, `Apr-Sep ${y}`],
    ['TDS Quarterly Return Q2 (24Q/26Q)', 'TDS', `${y}-10-31`, `Q2 FY ${y}-${String(y2).slice(-2)}`],
    ['GSTR-9 / 9C Annual Return', 'GST', `${y}-12-31`, `FY ${y - 1}-${String(y).slice(-2)}`],
    ['Tamil Nadu Labour Welfare Fund (Annual)', 'Tamil Nadu', `${y2}-01-31`, `CY ${y}`],
    ['TDS Quarterly Return Q3 (24Q/26Q)', 'TDS', `${y2}-01-31`, `Q3 FY ${y}-${String(y2).slice(-2)}`],
    ['Tamil Nadu Professional Tax (H2)', 'Tamil Nadu', `${y2}-03-31`, `Oct ${y}-Mar ${y2}`],
    ['TDS Quarterly Return Q4 (24Q/26Q)', 'TDS', `${y2}-05-31`, `Q4 FY ${y}-${String(y2).slice(-2)}`]
  ];
}

module.exports = {
  GST_STATES, validateGSTIN, hasValidGSTINChecksum, validateIFSC, validatePAN, validateTAN, validatePIN,
  stateFromGSTIN, todayIST,
  inr, inrWords, dmy, fyLabel, fyRange,
  BASE_ACCOUNTS, INDUSTRY_TEMPLATES, DEFAULT_GST_RATES, DEFAULT_HSN_SAC, DEFAULT_TDS_SECTIONS, defaultComplianceCalendar
};
