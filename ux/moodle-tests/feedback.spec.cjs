const { test, expect } = require('@playwright/test');
const AxeBuilder = require('@axe-core/playwright').default;
const tags = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
const fixturePath = '/local/qualitytest/index.php';
async function login(page) {
    await page.goto(fixturePath);
    await expect(page.locator('#loginbtn')).toBeVisible();
    await page.locator('#username').fill('qualitystudent');
    await page.locator('#password').fill('Synthetic-Pilot-Only-123!');
    await page.locator('#loginbtn').click();
    try {
        await expect(page.locator('#loginbtn'), 'Login form should disappear after successful authentication').toHaveCount(0, { timeout: 15000 });
    } catch (error) {
        const messages = await page.locator('#loginerrormessage, .loginerrors, .alert-danger, [role="alert"]').allTextContents();
        console.log('Synthetic login diagnostics:', JSON.stringify({ path: new URL(page.url()).pathname, messages }));
        throw error;
    }
    await page.goto(fixturePath);
    await expect(page.locator('#quality-fixture'), 'Authenticated synthetic feedback must be visible').toBeVisible({ timeout: 15000 });
}
async function scan(page, info, name) {
    const result = await new AxeBuilder({ page }).include('#quality-fixture').withTags(tags).analyze();
    await info.attach(name, { body: JSON.stringify(result, null, 2), contentType: 'application/json' });
    expect(result.violations.map(v => ({ id: v.id, impact: v.impact, nodes: v.nodes.map(n => n.target) }))).toEqual([]);
}
test('guest must authenticate', async ({ page }) => {
    await page.goto(fixturePath);
    await expect(page.locator('#loginbtn')).toBeVisible();
    await expect(page.locator('#quality-fixture')).toHaveCount(0);
});
for (const width of [320,390,768,1280]) {
    test('Moodle Boost feedback at ' + width + 'px', async ({ page }, info) => {
        await page.setViewportSize({ width, height: 900 });
        await login(page);
        await page.goto(fixturePath);
        const fixture = page.locator('#quality-fixture');
        await expect(fixture).toBeVisible();
        await expect(fixture.locator('article')).toHaveCount(2);
        await scan(page, info, 'axe-initial');
        const layout = await fixture.evaluate(el => ({
            overflow: el.scrollWidth > el.clientWidth + 1,
            pageOverflow: document.documentElement.scrollWidth > innerWidth + 1,
        }));
        await info.attach('layout', { body: JSON.stringify(layout), contentType: 'application/json' });
        expect(layout.overflow).toBe(false);
        const filter = fixture.getByLabel('Feedback category');
        await filter.focus();
        await expect(filter).toBeFocused();
        await filter.press('End');
        await expect(filter).toHaveValue('action');
        await filter.press('Tab');
        await expect(fixture.getByRole('button', {name:'Apply filter'})).toBeFocused();
        await page.keyboard.press('Enter');
        await expect(fixture.locator('article')).toHaveCount(1);
        await expect(fixture.locator('article')).toHaveAttribute('data-category','action');
        await scan(page, info, 'axe-filtered');
        await info.attach('viewport-screenshot', {body: await page.screenshot({fullPage:true, animations:'disabled'}), contentType:'image/png'});
    });
}
test('Moodle fixture detects an accessibility and layout regression', async ({page}, info) => {
    await login(page);
    await page.goto(fixturePath);
    await page.locator('#quality-fixture label').evaluate(el => el.remove());
    const result = await new AxeBuilder({page}).include('#quality-fixture').withTags(tags).analyze();
    await info.attach('negative-axe', {body:JSON.stringify(result,null,2),contentType:'application/json'});
    expect(result.violations.some(v=>v.id==='select-name')).toBe(true);
    await page.setViewportSize({width:320,height:900});
    await page.locator('#quality-fixture article').first().evaluate(el=>el.style.minWidth='2000px');
    expect(await page.locator('#quality-fixture').evaluate(el=>el.scrollWidth>el.clientWidth+1)).toBe(true);
});
