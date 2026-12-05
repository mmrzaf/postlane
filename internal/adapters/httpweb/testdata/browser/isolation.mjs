// Drives a real Chromium against the message view. Exits non-zero with a list
// of failed expectations. Run through TestBrowserMessageIsolation.
import { createRequire } from 'node:module';
const require = createRequire(process.env.PLAYWRIGHT_DIR + '/');
const { chromium } = require('playwright');

const { BASE, EXT, COOKIE_NAME, TOKEN, MESSAGE_ID, CHROMIUM } = process.env;
const failures = [];
const expect = (ok, what) => { if (!ok) failures.push(what); };

const browser = await chromium.launch({ executablePath: CHROMIUM || undefined });
const context = await browser.newContext({ viewport: { width: 1200, height: 900 } });
await context.addCookies([{ name: COOKIE_NAME, value: TOKEN, domain: new URL(BASE).hostname, path: '/', secure: true, httpOnly: true }]);
const page = await context.newPage();
const dialogs = [];
page.on('dialog', async (d) => { dialogs.push(d.message()); await d.dismiss(); });

await page.goto(`${BASE}/messages/${MESSAGE_ID}`);
await page.locator('details.html-version summary').click();
const frameEl = page.locator('iframe[title="HTML email"]');
await frameEl.waitFor();
const frame = page.frame({ url: /\/html$/ });
expect(frame, 'message iframe loaded');
await page.waitForTimeout(1500); // let a meta refresh or script act if they were going to

expect(await frame.locator('p#marker').count() === 1, 'legitimate content rendered');
expect(page.url() === `${BASE}/messages/${MESSAGE_ID}`, 'top page URL unchanged');
expect(frame.url().endsWith('/html'), 'iframe not redirected by meta refresh');
expect(dialogs.length === 0, `script executed (dialogs: ${dialogs})`);
expect((await page.title()).includes('pwned') === false, 'script changed the top document');
expect(await frame.locator('a[href^="/"]').count() === 0, 'relative link survived');
expect(await frame.locator('a[href^="javascript:"]').count() === 0, 'javascript: link survived');
expect(await frame.locator('form, script, iframe').count() === 0, 'active elements survived');

const hits = await (await fetch(`${EXT}/__hits`)).json();
expect(hits.pixel === 0, `tracking pixel was fetched ${hits.pixel} time(s)`);
expect(hits.landing === 0, 'external page fetched before any click');

// Clicking a link must open a separate tab with no opener, and leave the app as it was.
const popupPromise = context.waitForEvent('page', { timeout: 5000 }).catch(() => null);
await frame.locator('a#ext').click();
const popup = await popupPromise;
expect(popup, 'link opened a new tab');
if (popup) {
  await popup.waitForLoadState();
  expect(popup.url().startsWith(`${EXT}/landing`), `new tab at ${popup.url()}`);
  expect(await popup.evaluate(() => window.opener === null), 'new tab has an opener');
}
expect(page.url() === `${BASE}/messages/${MESSAGE_ID}`, 'top page navigated after link click');
expect(frame.url().endsWith('/html'), 'iframe navigated after link click');

// A link without a safe target must do nothing at all.
const before = context.pages().length;
await frame.locator('a#bad').click({ trial: false }).catch(() => {});
await page.waitForTimeout(300);
expect(context.pages().length === before, 'unsafe link opened a tab');
expect(page.url() === `${BASE}/messages/${MESSAGE_ID}`, 'top page navigated after unsafe link');

await browser.close();
if (failures.length) { console.error(failures.map((f) => 'FAIL: ' + f).join('\n')); process.exit(1); }
console.log('browser isolation checks passed');
