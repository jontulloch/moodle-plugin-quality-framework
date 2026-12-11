const { test, expect } = require('@playwright/test');
const AxeBuilder = require('@axe-core/playwright').default;
const budgets = require('../budgets.json');
const tags = ['wcag2a','wcag2aa','wcag21a','wcag21aa','wcag22aa'];
const scan = page => new AxeBuilder({ page }).withTags(tags).analyze();
const overflow = page => page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth);
async function resources(page) {
    return page.evaluate(() => {
        const entries = [...performance.getEntriesByType('navigation'), ...performance.getEntriesByType('resource')];
        return { requests: entries.length, decodedBodyBytes: entries.reduce((sum, e) => sum + e.decodedBodySize, 0) };
    });
}
function withinBudget(m) {
    return m.requests <= budgets.maxRequests && m.decodedBodyBytes <= budgets.maxDecodedBodyBytes;
}
async function record(testInfo, name, data) {
    await testInfo.attach(name, { body: JSON.stringify(data, null, 2), contentType: 'application/json' });
}
for (const width of budgets.viewports) {
    test('accessibility and reflow at ' + width + 'px', async ({ page }, info) => {
        await page.setViewportSize({ width, height: 900 });
        await page.goto('/');
        expect(await overflow(page)).toBe(false);
        const initial = await scan(page);
        await record(info, 'axe-initial', initial);
        expect(initial.violations).toEqual([]);
        await page.getByLabel('Feedback category').selectOption('action');
        await expect(page.getByRole('status')).toHaveText('1 comment');
        const filtered = await scan(page);
        await record(info, 'axe-filtered', filtered);
        expect(filtered.violations).toEqual([]);
        await info.attach('viewport-screenshot', { body: await page.screenshot({ fullPage: true }), contentType: 'image/png' });
    });
}
test('keyboard task and resource budgets', async ({ page }, info) => {
    await page.goto('/');
    await page.keyboard.press('Tab');
    await expect(page.getByLabel('Feedback category')).toBeFocused();
    await page.keyboard.press('ArrowDown');
    await page.keyboard.press('Tab');
    await expect(page.getByRole('status')).toHaveText('1 comment');
    await expect(page.getByRole('heading', { name: 'Strength', exact: true })).toBeVisible();
    const measured = await resources(page);
    await record(info, 'resource-budget', { ...measured, scriptedInteractions: 3, budgets });
    expect(withinBudget(measured)).toBe(true);
    expect(3).toBeLessThanOrEqual(budgets.maxTaskInteractions);
});
test('negative probes identify actual defects', async ({ page }, info) => {
    await page.goto('/');
    await page.evaluate(() => { document.querySelector('label').remove(); });
    const broken = await scan(page);
    await record(info, 'negative-axe', broken);
    expect(broken.violations.some(v => v.id === 'select-name')).toBe(true);
    await page.reload();
    await page.setViewportSize({ width: 320, height: 900 });
    await page.evaluate(() => { document.querySelector('main').style.minWidth = '1000px'; });
    expect(await overflow(page)).toBe(true);
    await page.reload();
    await page.route('**/oversize.txt', route => route.fulfill({ contentType: 'text/plain', body: 'x'.repeat(24000) }));
    await page.evaluate(async () => { await (await fetch('/oversize.txt')).text(); });
    await expect.poll(async () => (await resources(page)).decodedBodyBytes).toBeGreaterThan(budgets.maxDecodedBodyBytes);
    const measured = await resources(page);
    await record(info, 'negative-resource-budget', measured);
    expect(withinBudget(measured)).toBe(false);
});
