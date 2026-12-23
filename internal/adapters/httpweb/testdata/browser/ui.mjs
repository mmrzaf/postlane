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
  ['trash', '/mail/trash', true],
  ['error', '/messages/gone', true],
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

    // Nothing may be cut off inside a clipping card or hide past the edge of the
    // action dock, which the page width alone does not reveal.
    const clipped = await page.evaluate(() => [...document.querySelectorAll('.attachment-list a, .action-dock .btn, .mail-row-main')]
      .filter((el) => { const box = el.getBoundingClientRect(); return box.right > window.innerWidth || box.right > el.closest('.message-card, .action-dock, .mail-row').getBoundingClientRect().right; })
      .map((el) => el.textContent.trim().slice(0, 30)));
    expect(clipped.length === 0, `${label}: cut off: ${clipped.join(', ')}`);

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
// Each combination has its own context, so they can run side by side.
await Promise.all(schemes.flatMap((scheme) => viewports.map(([name, size]) => checkAll(scheme, name, size))));
await browser.close();

if (failures.length) {
  console.error(failures.join('\n'));
  process.exit(1);
}
console.log('ui checks passed');
