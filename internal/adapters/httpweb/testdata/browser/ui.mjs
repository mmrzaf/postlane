// Accessibility and layout checks for the webmail pages in a real Chromium.
// Run through TestBrowserUI. Writes screenshots when SHOTS is set.
import { createRequire } from 'node:module';
import { readFileSync, mkdirSync } from 'node:fs';
const require = createRequire(process.env.PLAYWRIGHT_DIR + '/');
const { chromium } = require('playwright');

const { BASE, COOKIE_NAME, TOKEN, MESSAGE_ID, CHROMIUM, AXE, SHOTS } = process.env;
const failures = [];
const expect = (ok, what) => { if (!ok) failures.push(what); };
if (SHOTS) mkdirSync(SHOTS, { recursive: true });
const axeSource = readFileSync(AXE, 'utf8');

const pages = [
  ['login', '/login', false],
  ['inbox', '/mail/inbox', true],
  ['message', `/messages/${MESSAGE_ID}`, true],
  ['original', `/messages/${MESSAGE_ID}/original`, true],
  ['starred', '/mail/starred', true],
  ['search', '/mail/inbox?q=from:alice', true],
  ['compose', '/compose', true],
  ['settings', '/settings', true],
  ['security', '/settings/security', true],
  ['trash', '/mail/trash', true],
  ['error', '/messages/gone', true],
  ['admin', '/admin', true],
  ['accounts', '/admin/accounts', true],
  ['addresses', '/admin/addresses', true],
  ['queue', '/admin/queue', true],
  ['logs', '/admin/logs', true],
];
const viewports = [['desktop', { width: 1280, height: 800 }], ['mobile', { width: 390, height: 844 }]];
const schemes = ['light', 'dark'];

const browser = await chromium.launch({ executablePath: CHROMIUM || undefined });
async function checkAll(colorScheme, vpName, viewport) {
  // bypassCSP only lets axe be injected; the pages themselves are unchanged.
  const context = await browser.newContext({ viewport, colorScheme, bypassCSP: true });
  await context.addCookies([{ name: COOKIE_NAME, value: TOKEN, domain: new URL(BASE).hostname, path: '/', secure: true, httpOnly: true }]);
  for (const [name, path, authed] of pages) {
    const ctx = authed ? context : await browser.newContext({ viewport, colorScheme, bypassCSP: true });
    const page = await ctx.newPage();
    await page.goto(BASE + path);
    // Folded sections are checked open: hidden content escapes every check.
    await page.evaluate(() => document.querySelectorAll('details').forEach((d) => { d.open = true; }));
    const label = `${name}/${vpName}/${colorScheme}`;

    await page.evaluate(axeSource);
    const result = await page.evaluate(() => axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'] } }));
    for (const v of result.violations) {
      expect(false, `${label}: axe ${v.id} (${v.impact}): ${v.help} — ${v.nodes.slice(0, 3).map((n) => n.target.join(' ')).join(', ')}`);
    }

    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(overflow <= 0, `${label}: horizontal overflow of ${overflow}px`);

    // Nothing may be cut off or hide past the edge, which the page width alone
    // does not reveal.
    const clipped = await page.evaluate(() => [...document.querySelectorAll('.attachments a, .toolbar .btn, .row-link, .page-head .btn, .page-head h1, .card, .tile, .table td')]
      .filter((el) => el.checkVisibility() && el.getBoundingClientRect().right > window.innerWidth)
      .map((el) => el.textContent.trim().slice(0, 30)));
    expect(clipped.length === 0, `${label}: cut off: ${clipped.join(', ')}`);

    // The message has two sets of actions, one for each layout.
    if (name === 'message') {
      const shown = await page.locator('.toolbar button[value=trash]').evaluateAll((all) => all.filter((el) => el.checkVisibility()).length);
      expect(shown === 1, `${label}: ${shown} sets of message actions are visible, want 1`);
    }

    // Keyboard: the skip link is the first focusable element, and activating it
    // moves focus to main. (Some pages autofocus a field, so order is checked in
    // the DOM and the link is focused directly.)
    const firstFocusable = await page.evaluate(() => document.querySelector('a[href],button,input:not([type=hidden]),select,textarea,[tabindex]:not([tabindex="-1"])')?.className);
    expect(firstFocusable === 'skip-link', `${label}: first focusable element is "${firstFocusable}", want the skip link`);
    await page.focus('.skip-link');
    const shown = await page.evaluate(() => document.querySelector('.skip-link').getBoundingClientRect().top >= 0);
    expect(shown, `${label}: skip link stays off-screen when focused`);
    await page.keyboard.press('Enter');
    const afterSkip = await page.evaluate(() => document.activeElement?.id);
    expect(afterSkip === 'main', `${label}: skip link left focus on "${afterSkip}"`);

    if (SHOTS) await page.screenshot({ path: `${SHOTS}/${name}-${vpName}-${colorScheme}.png`, fullPage: true });
    await page.close();
    if (!authed) await ctx.close();
  }
  await context.close();
}
// The pages have no script, so what follows rests on HTML and CSS alone and a
// change in either can break it without any other test noticing.
async function checkStates() {
  const context = await browser.newContext({ viewport: viewports[0][1] });
  await context.addCookies([{ name: COOKIE_NAME, value: TOKEN, domain: new URL(BASE).hostname, path: '/', secure: true, httpOnly: true }]);
  const page = await context.newPage();
  const visible = (selector) => page.locator(selector).first().isVisible();

  await page.goto(`${BASE}/mail/inbox`);
  expect(!(await visible('.when-selected')), 'list: actions show with nothing selected');
  await page.locator('.pick').first().click();
  expect(await visible('.when-selected'), 'list: no actions for a selection');
  expect(!(await visible('.when-idle')), 'list: the idle bar stays beside the actions');
  // Generated text has no other way to be read back; its width tells 1 from 0 only by eye, so check the counter's scope.
  const scoped = await page.evaluate(() => {
    let node = document.querySelector('.selected-count').parentElement;
    const body = document.querySelector('.mail-body');
    for (let el = document.querySelector('.pick input'); el && el !== body; el = el.parentElement) {
      if (getComputedStyle(el).containerType !== 'normal') return false;
    }
    return body.contains(node);
  });
  expect(scoped, 'list: a size container between the rows and their counter stops the count at 0');
  await page.locator('.pick input').first().focus();
  await page.keyboard.press('Enter');
  await page.waitForTimeout(300);
  expect(await visible('.when-selected') && page.url().endsWith('/mail/inbox'), 'list: Enter in a checkbox sent the form');

  await page.click('.account-button');
  const menu = await page.locator('#account-menu').boundingBox();
  const button = await page.locator('.account-button').boundingBox();
  expect(menu && menu.y + menu.height <= button.y + 1 && menu.x < 40, 'account menu is not above its button');
  await page.keyboard.press('Escape');
  expect(!(await visible('#account-menu')), 'account menu stays open after Escape');

  await page.goto(`${BASE}/messages/${MESSAGE_ID}`);
  expect(!(await visible('.reply-actions')), 'message: reply buttons show before writing');
  await page.click('.reply textarea');
  await page.keyboard.type('Hi');
  expect(await visible('.reply-actions'), 'message: no way to send the reply');
  await page.keyboard.press('Tab');
  expect(await page.evaluate(() => document.activeElement?.value) === 'send', 'message: Send is not next after the text');

  await page.goto(`${BASE}/admin/accounts`);
  await page.click('[popovertarget=new-person]');
  expect(await page.evaluate(() => document.activeElement?.name) === 'display_name', 'accounts: the dialog does not take focus');

  await page.setViewportSize(viewports[1][1]);
  await page.goto(`${BASE}/mail/inbox`);
  expect(!(await visible('.sidebar')), 'phone: the drawer starts open');
  await page.click('.menu-button');
  expect(await visible('.sidebar .nav a'), 'phone: the menu button opens nothing');
  await context.close();
}

// Each combination has its own context, so they can run side by side.
await Promise.all([checkStates(), ...schemes.flatMap((scheme) => viewports.map(([name, size]) => checkAll(scheme, name, size)))]);
await browser.close();

if (failures.length) {
  console.error(failures.join('\n'));
  process.exit(1);
}
console.log('ui checks passed');
