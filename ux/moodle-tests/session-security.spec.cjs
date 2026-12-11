const { test, expect } = require('@playwright/test');
const base = 'http://127.0.0.1:8766';
const endpoint = '/local/qualitytest/session.php';
const fixture = '/local/qualitytest/index.php';
const empty = { cookies: [], origins: [] };

async function login(page, username, password) {
    await page.goto(fixture);
    const form = page.locator('form').filter({ has: page.locator('#loginbtn') });
    const token = await form.locator('input[name="logintoken"]').inputValue();
    expect(Boolean(token), 'login token present').toBe(true);
    const result = await page.request.post('/login/index.php', {
        form: { username, password, logintoken: token },
    });
    expect(result.ok()).toBe(true);
    await page.goto(fixture);
    await expect(page.locator('#quality-fixture')).toBeVisible();
}

async function read(page) {
    const result = await page.request.get(endpoint);
    expect(result.ok()).toBe(true);
    expect((result.headers()['content-type'] || '').includes('application/json')).toBe(true);
    return result.json();
}

async function denied(page, path = endpoint) {
    const response = await page.request.get(path);
    const body = await response.text();
    // Never attach response bodies, cookies, tokens or account credentials.
    expect(body.includes('"actor":'), 'protected actor not disclosed').toBe(false);
    expect(body.includes('"value":'), 'protected value not disclosed').toBe(false);
    expect(response.status() === 403 || new URL(response.url()).pathname === '/login/index.php').toBe(true);
}

async function key(page) {
    await page.goto(fixture);
    const value = await page.evaluate(() => window.M?.cfg?.sesskey);
    expect(typeof value === 'string' && value.length > 0, 'session key available').toBe(true);
    return value;
}

test('anonymous direct HTTP access is denied without disclosure', async ({page}) => {
    await denied(page);
});

test('explicit guest login cannot access protected session fixture', async ({page}) => {
    await page.goto(fixture);
    const guest = page.locator('#guestlogin');
    // Moodle guest login is a distinct form; use its actual token and action.
    await expect(guest).toHaveCount(1);
    await expect(guest.locator('#loginguestbtn')).toBeVisible();
    const token = await guest.locator('input[name="logintoken"]').inputValue();
    await page.request.post('/login/index.php', {form:{username:'guest',password:'guest',logintoken:token}});
    await page.goto('/');
    // Confirm actual guest authentication, not merely anonymous denial.
    const guestId = await page.evaluate(() => Number(window.M?.cfg?.userid || 0));
    expect(guestId > 0, 'guest account authenticated').toBe(true);
    const response = await page.request.get(endpoint, {maxRedirects:0});
    expect(response.status()).toBe(403);
    expect((await response.text()).includes('"actor":')).toBe(false);
});

test('independent authenticated sessions, logout and rejected session keys', async ({browser}) => {
    const a = await browser.newContext({baseURL:base, storageState:empty});
    const b = await browser.newContext({baseURL:base, storageState:empty});
    let replay;
    try {
        const pa = await a.newPage();
        const pb = await b.newPage();
        await login(pa,'qualitystudent','Synthetic-Pilot-Only-123!');
        await login(pb,'qualitypeer','Synthetic-Peer-Only-123!');
        expect(await read(pa)).toEqual({actor:'qualitystudent',value:'initial'});
        expect(await read(pb)).toEqual({actor:'qualitypeer',value:'initial'});
        const ka = await key(pa);
        const kb = await key(pb);
        expect(ka !== kb, 'independent session keys').toBe(true);
        const allowed = await pa.request.post(endpoint,{form:{sesskey:ka,value:'allowed'}});
        expect(allowed.ok()).toBe(true);
        expect(await read(pa)).toEqual({actor:'qualitystudent',value:'allowed'});
        expect(await read(pb)).toEqual({actor:'qualitypeer',value:'initial'});
        for (const form of [{value:'forbidden'},{value:'forbidden',sesskey:'invalid'},{value:'forbidden',sesskey:kb}]) {
            const response = await pa.request.post(endpoint,{form,maxRedirects:0});
            const body = await response.text();
            expect(body.includes('"actor":'), 'rejected response is not protected JSON').toBe(false);
            expect(await read(pa)).toEqual({actor:'qualitystudent',value:'allowed'});
            expect(await read(pb)).toEqual({actor:'qualitypeer',value:'initial'});
        }
        // Preserve pre-logout state in memory only to test server-side invalidation.
        replay = await browser.newContext({baseURL:base,storageState:await a.storageState()});
        const oldPage = await replay.newPage();
        expect(await read(oldPage)).toEqual({actor:'qualitystudent',value:'allowed'});
        await pa.goto('/login/logout.php?sesskey='+encodeURIComponent(ka));
        await denied(pa);
        await denied(oldPage);
        expect(await read(pb)).toEqual({actor:'qualitypeer',value:'initial'});
    } finally {
        if (replay) await replay.close();
        await a.close();
        await b.close();
    }
});
