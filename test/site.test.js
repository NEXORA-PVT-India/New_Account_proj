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
let lastFirebaseSignup = null;
let lastFirebaseAuthExchange = null;
let resendCalls = 0;
let reloadCalls = 0;
let mockEmailVerified = false;
const dom = new JSDOM(html, {
  runScripts: 'dangerously',
  url: 'https://test.local/',
  beforeParse(w) {
    w.scrollTo = () => {};
    w.__loadFirebase = () => Promise.resolve({
      firebaseSignUp: (email, password, displayName) => {
        lastFirebaseSignup = { email, password, displayName };
        return Promise.resolve({
          user: { uid: 'fb-uid-1', email, emailVerified: false, delete: () => Promise.resolve() },
          idToken: 'mock.fb.token',
          uid: 'fb-uid-1',
          emailVerified: false,
          verificationSent: true,
          verificationError: null
        });
      },
      firebaseResendVerification: () => {
        resendCalls += 1;
        return Promise.resolve(true);
      },
      firebaseReloadUser: user => {
        reloadCalls += 1;
        return Promise.resolve({
          user: { ...user, emailVerified: mockEmailVerified },
          emailVerified: mockEmailVerified,
          idToken: mockEmailVerified ? 'mock.fb.verified.token' : 'mock.fb.token'
        });
      },
      firebaseSignOut: () => Promise.resolve()
    });
    w.fetch = (u, opts) => {
      const body = opts && opts.body ? JSON.parse(opts.body) : {};
      if (u === '/api/templates/preview') {
        return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(previewPayload) });
      }
      if (u === '/api/signup/check-email') {
        if (body.email === 'existing@company.in') {
          return Promise.resolve({ ok: false, status: 409, json: () => Promise.resolve({ error: 'This email address is already registered. Please log in or use another email address.' }) });
        }
        return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ ok: true, available: true }) });
      }
      if (u === '/api/signup') {
        lastSignupPayload = body;
        return Promise.resolve({ ok: true, status: 201, json: () => Promise.resolve({ ok: true, requires_email_verification: true, email: body.email }) });
      }
      if (u === '/api/auth/firebase') {
        lastFirebaseAuthExchange = body;
        return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({ ok: true, token: 'sess.token' }) });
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
  const links = [...document.querySelectorAll('#nav a:not(.nav-home)')].filter(a => a.getAttribute('href').startsWith('#')).map(a => a.getAttribute('href').slice(1));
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
  await go('#home');
  ok(shown()[0] === 'home' && document.querySelector('#nav a.nav-home').getAttribute('aria-current') === 'page', 'Mobile Home menu button returns to main home page');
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

  // Sign-up flow (direct, email OTP removed)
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
  ok(visible(1) && $('e-email').textContent.includes('already registered') && !$('dupLogin').hidden, 'Duplicate email displays registered-email message and sign-in link');

  type('email', 'user@company.in');
  $('email').dispatchEvent(new Event('input', { bubbles: true }));
  submit(); await tick();
  ok(visible(2), 'Valid step 1 moves directly to step 2 without OTP');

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
  ok(!$('verifyEmailPanel').hidden && $('signupForm').hidden && $('done').hidden, 'Email verification screen is shown after unverified Firebase signup');
  ok(lastFirebaseSignup && lastFirebaseSignup.email === 'user@company.in' && lastFirebaseSignup.displayName === 'A B' && lastSignupPayload && lastSignupPayload.firebase_id_token === 'mock.fb.token', 'Firebase account created with display name and ID token sent to backend signup');
  ok($('verifyTargetEmail').textContent === 'user@company.in' && $('verifyOk').textContent.includes('Verification email sent'), 'Verification screen displays registered email and sent confirmation');
  ok($('resendVerifyBtn') && $('verifyBackLogin') && $('verifyBackLogin').getAttribute('href') === '/app', 'Verification screen provides Resend and Back to Login controls');
  $('resendVerifyBtn').disabled = false;
  $('resendVerifyBtn').click(); await tick();
  ok(resendCalls === 1 && $('verifyOk').textContent.includes('Verification email sent'), 'Resend Verification Email triggers Firebase resend');
  $('checkVerifyBtn').click(); await tick();
  ok(reloadCalls === 1 && !$('verifyEmailPanel').hidden && $('done').hidden && $('verifyErr').textContent === 'Your email address is not verified. Please verify your email before continuing.', 'Unverified reload blocks access with exact error message');
  mockEmailVerified = true;
  $('checkVerifyBtn').click(); await tick();
  ok(reloadCalls === 2 && lastFirebaseAuthExchange && lastFirebaseAuthExchange.id_token === 'mock.fb.verified.token' && $('verifyEmailPanel').hidden && !$('done').hidden, 'Verified reload exchanges fresh token and completes setup');
  const text = $('summary').textContent;
  ok(text.includes('Test Co') && text.includes('33AAAAA0000A1Z5') && text.includes('Retail') && text.includes('Cash'), 'Summary shows the details entered');
  ok([...document.querySelectorAll('#stepList li')].every(li => li.className === 'done'), 'All three steps are marked done');
  console.log('\nAll ' + n + ' checks passed.');
  process.exit(0);
})().catch(e => { console.error('FAIL:', e.message); process.exit(1); });

