const { JSDOM } = require('jsdom');
const fs = require('fs'), path = require('path'), assert = require('assert');
const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
const dom = new JSDOM(html, { runScripts: 'dangerously', url: 'https://test.local/', beforeParse(w) { w.scrollTo = () => {}; w.fetch = () => Promise.resolve({ ok: true, json: () => Promise.resolve({ ok: true }) }); } });
const { document, Event } = dom.window;
const $ = id => document.getElementById(id);
const tick = () => new Promise(r => setTimeout(r, 10));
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

  // Sign-up
  await go('#get-started');
  submit();
  ok(visible(1) && $('e-first').textContent && $('e-email').textContent && $('e-password').textContent, 'Empty step 1 is blocked with messages');
  type('first', 'A'); type('last', 'B'); type('email', 'not-an-email'); type('password', 'short');
  submit();
  ok(visible(1) && $('e-email').textContent && $('e-password').textContent, 'Bad email and short password are rejected');
  type('email', 'user@company.in'); type('password', 'longenough1');
  $('togglePw').click();
  ok($('password').type === 'text', 'Show password toggle works');
  submit();
  ok(visible(2), 'Valid step 1 moves to step 2');
  submit();
  ok(visible(2) && $('e-biz').textContent && $('e-template').textContent, 'Empty step 2 is blocked');
  type('biz', 'Test Co'); type('gstin', 'BADGSTIN'); $('template').value = 'Retail';
  submit();
  ok(visible(2) && $('e-gstin').textContent, 'Invalid GSTIN is rejected');
  type('gstin', '99AAAAA0000A1Z5');
  submit();
  ok(visible(2) && $('e-gstin').textContent, 'GSTIN with invalid state code is rejected');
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
  ok(!$('done').hidden && $('signupForm').hidden, 'Completion screen is shown');
  const text = $('summary').textContent;
  ok(text.includes('Test Co') && text.includes('33AAAAA0000A1Z5') && text.includes('Retail') && text.includes('Cash'), 'Summary shows the details entered');
  ok([...document.querySelectorAll('#stepList li')].every(li => li.className === 'done'), 'All three steps are marked done');
  console.log('\nAll ' + n + ' checks passed.');
})().catch(e => { console.error('FAIL:', e.message); process.exit(1); });
