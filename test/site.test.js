const { JSDOM } = require('jsdom');
const fs = require('fs'), path = require('path'), assert = require('assert');
const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
const previewPayload = {
  base_accounts: [
    { code: '1002', name: 'Bank', type: 'asset', sys: 1, gst_treatment: 'exempt', tds_section: null, schedule_iii: 'Current Assets - Cash and cash equivalents' },
    { code: '4001', name: 'Revenue from operations', type: 'income', sys: 0, gst_treatment: 'taxable', tds_section: null, schedule_iii: 'Income - Revenue from operations' }
  ],
  templates: [
    { id: 1, name: 'General company', description: 'Minimal Schedule III base.', accounts: [{ code: '5400', name: 'Professional fees', type: 'expense', sys: 0, gst_treatment: 'taxable', tds_section: '194J', schedule_iii: 'Expenses - Other expenses' }] },
    { id: 3, name: 'Retail', description: 'Retail template.', accounts: [{ code: '1010', name: 'POS card and UPI clearing', type: 'asset', sys: 0, gst_treatment: 'exempt', tds_section: null, schedule_iii: 'Current Assets - Cash and cash equivalents' }] }
  ]
};
let lastSignupPayload = null;
const dom = new JSDOM(html, {
  runScripts: 'dangerously',
  url: 'https://test.local/',
  beforeParse(w) {
    w.scrollTo = () => {};
    w.fetch = (u, opts) => {
      const body = opts && opts.body ? JSON.parse(opts.body) : {};
      if (u === '/api/templates/preview') {
        return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(previewPayload) });
      }
      if (u === '/api/signup/send-otp') {
        if (body.email === 'existing@company.in') {
          return Promise.resolve({ ok: false, status: 409, json: () => Promise.resolve({ error: 'This email address is already registered. Please log in or use another email address.' }) });
        }
        return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ ok: true, email: body.email, expires_in: 300, resend_in: 60 }) });
      }
      if (u === '/api/signup/verify-otp') {
        if (body.otp === '123456') {
          return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ ok: true, message: 'Email verified successfully!', verification_token: 'a'.repeat(64) }) });
        }
        return Promise.resolve({ ok: false, status: 400, json: () => Promise.resolve({ error: 'Incorrect verification code. 4 attempts remaining.' }) });
      }
      if (u === '/api/signup') {
        lastSignupPayload = body;
      }
      return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ ok: true }) });
    };
  }
});
const { document, Event } = dom.window;
const $ = id => document.getElementById(id);
const tick = () => new Promise(r => setTimeout(r, 15));
let n = 0;
const ok = (c, m) => { assert.ok(c, m); console.log('PASS ' + (++n) + '. ' + m); };
const go = async h => { dom.window.location.hash = h; await tick(); };
const shown = () => [...document.querySelectorAll('.view')].filter(v => !v.hidden).map(v => v.dataset.view);
const type = (id, v) => { $(id).value = v; };
const submit = () => $('signupForm').dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
const visible = s => !document.querySelector('[data-step="' + s + '"]').hidden;

(async () => {
  // Pages: every header button opens its own page
  ok(shown().length === 1 && shown()[0] === 'home', 'Home page shows first');
  const links = [...document.querySelectorAll('#nav a')].filter(a => a.getAttribute('href').startsWith('#')).map(a => a.getAttribute('href').slice(1));
  ok(links.length === 6, 'Header has 6 buttons: ' + links.join(', '));
  const titles = new Set();
  for (const l of links) {
    await go('#' + l);
    ok(shown().length === 1 && shown()[0] === l, 'Header button #' + l + ' opens only its own page');
    const v = document.querySelector('.view[data-view="' + l + '"]');
    ok(v.querySelector('h1') && v.querySelector('h1').textContent.trim().length > 0, 'Page #' + l + ' has a heading');
    ok(document.querySelector('#nav a[aria-current="page"]').getAttribute('href') === '#' + l, 'Header highlights the current page #' + l);
    titles.add(document.title);
    if (l !== 'get-started') ok(v.querySelectorAll('.blk').length >= 2, 'Page #' + l + ' has detail sections');
  }
  ok(titles.size === 6, 'Each page sets its own browser title');
  await go('#nonsense');
  ok(shown()[0] === 'home', 'Unknown address falls back to the home page');
  await go('#');
  document.querySelectorAll('.view[data-view="home"] a.card').forEach(a => ok(links.includes(a.getAttribute('href').slice(1)), 'Home card links to existing page ' + a.getAttribute('href')));

  // Content checks
  await go('#templates');
  ok(document.querySelectorAll('.view[data-view="templates"] .blk:last-child .card').length === 18, 'Templates page lists 18 industry templates');
  ok($('template').options.length === 19, 'Sign-up dropdown has the same 18 templates (+ prompt)');
  await go('#roles');
  ok(document.querySelectorAll('.view[data-view="roles"] tbody tr').length === 5, 'Roles page lists 5 roles');
  await go('#india');
  ok(document.querySelectorAll('.view[data-view="india"] tbody tr').length === 7, 'India page lists 7 return / e-invoice rows');
  ok(!/lorem|dummy|example|sample|undefined/i.test(document.body.textContent), 'No placeholder, dummy or broken text on any page');

  // Sign-up & Email OTP verification
  await go('#get-started');
  submit();
  ok(visible(1) && $('e-first').textContent && $('e-email').textContent && $('e-password').textContent, 'Empty step 1 is blocked with messages');
  type('first', 'A'); type('last', 'B'); type('email', 'not-an-email'); type('password', 'short');
  submit();
  ok(visible(1) && $('e-email').textContent && $('e-password').textContent, 'Bad email and short password are rejected');
  type('email', 'existing@company.in'); type('password', 'longenough1');
  $('togglePw').click();
  ok($('password').type === 'text', 'Show password toggle works');
  submit(); await tick();
  ok(visible(1) && $('otpPanel').hidden && $('e-email').textContent.includes('already registered') && !$('dupLogin').hidden, 'Duplicate email displays registered-email message and sign-in link');

  type('email', 'user@company.in');
  $('email').dispatchEvent(new Event('input', { bubbles: true }));
  submit(); await tick();
  const boxes = [...document.querySelectorAll('#otpBoxes .otp-box')];
  ok(visible(1) && !$('otpPanel').hidden && $('otpTargetEmail').textContent === 'user@company.in' && boxes.length === 6, 'OTP verification screen renders with target email and 6 individual boxes');
  ok($('resendOtpBtn').disabled && /60s/.test($('resendOtpBtn').textContent), 'Resend Code button starts with 60s countdown');

  boxes[0].value = '0'; boxes[0].dispatchEvent(new Event('input', { bubbles: true }));
  ok(document.activeElement === boxes[1], 'Entering a digit automatically focuses the next OTP box');
  '00000'.split('').forEach((d, i) => { boxes[i + 1].value = d; boxes[i + 1].dispatchEvent(new Event('input', { bubbles: true })); });
  submit(); await tick();
  ok(visible(1) && !$('otpPanel').hidden && /incorrect/i.test($('e-otp').textContent), 'Incorrect OTP displays error message');

  '123456'.split('').forEach((d, i) => { boxes[i].value = d; boxes[i].dispatchEvent(new Event('input', { bubbles: true })); });
  submit(); await tick();
  ok(visible(2) && !$('verifiedBanner').hidden && $('verifiedBanner').textContent.includes('Email verified successfully!'), 'Valid OTP displays green success message and moves to step 2');

  submit();
  ok(visible(2) && $('e-biz').textContent && $('e-template').textContent, 'Empty step 2 is blocked');
  $('previewTpl').click(); await tick();
  ok(!$('coaModal').hidden && $('coaTree').textContent.includes('Professional fees') && $('coaTree').textContent.includes('Bank'), 'COA preview modal opens and shows grouped base and template accounts');
  $('coaTplSelect').value = 'Retail';
  $('coaTplSelect').dispatchEvent(new Event('change', { bubbles: true }));
  ok($('coaTree').textContent.includes('POS card and UPI clearing'), 'Switching template inside modal updates previewed accounts');
  $('coaUseBtn').click();
  ok($('coaModal').hidden && $('template').value === 'Retail', 'Selecting a template in the modal populates the dropdown');
  type('biz', 'Test Co'); type('gstin', 'BADGSTIN'); $('template').value = 'Retail';
  submit();
  ok(visible(2) && $('e-gstin').textContent, 'Invalid GSTIN is rejected');
  type('gstin', '33aaaaa0000a1z5');
  submit();
  ok(visible(3), 'Valid GSTIN (lower case accepted) moves to step 3');
  $('back').click();
  ok(visible(2), 'Back returns to step 2');
  submit();
  submit();
  ok(visible(3) && $('e-consent').textContent, 'Consent is required to finish');
  $('consent').checked = true;
  document.querySelector('input[value="Cash"]').checked = true;
  submit(); await tick();
  ok(!$('done').hidden && $('signupForm').hidden && lastSignupPayload && lastSignupPayload.verification_token === 'a'.repeat(64), 'Completion screen is shown and signup submits verification token');
  const text = $('summary').textContent;
  ok(text.includes('Test Co') && text.includes('33AAAAA0000A1Z5') && text.includes('Retail') && text.includes('Cash'), 'Summary shows the details entered');
  ok([...document.querySelectorAll('#stepList li')].every(li => li.className === 'done'), 'All three steps are marked done');
  console.log('\nAll ' + n + ' checks passed.');
  process.exit(0);
})().catch(e => { console.error('FAIL:', e.message); process.exit(1); });

