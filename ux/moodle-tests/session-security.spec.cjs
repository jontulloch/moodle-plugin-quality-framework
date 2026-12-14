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
    const state = await page.request.get(endpoint + '?state=1');
    expect(state.ok()).toBe(true);
    expect(await state.json()).toEqual({state:'anonymous'});
    await denied(page);
});

test('explicit guest login cannot access protected session fixture', async ({page}) => {
    await page.goto(fixture);
    const guest = page.locator('#guestlogin');
    // Moodle guest login is a distinct form; use its actual token and action.
    await expect(guest).toHaveCount(1);
    await expect(guest.locator('#loginguestbtn')).toBeVisible();
    const token = await guest.locator('input[name="logintoken"]').inputValue();
    expect(Boolean(token), 'guest login token present').toBe(true);
    const loginResponse = await page.request.post('/login/index.php', {form:{username:'guest',password:'guest',logintoken:token}});
    expect(loginResponse.ok(), 'guest login HTTP request completed').toBe(true);
    // Inspect Moodle's session directly, without UI metadata or a further navigation.
    const state = await page.request.get(endpoint + '?state=1');
    expect(state.ok()).toBe(true);
    expect(await state.json(), 'server confirms guest authentication').toEqual({state:'guest'});
    const response = await page.request.get(endpoint, {maxRedirects:0});
    expect(response.status()).toBe(403);
    const body = await response.text();
    expect(body.includes('"actor":')).toBe(false);
    expect(body.includes('"value":')).toBe(false);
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
            expect(await read(pa), 'SECURITY_SESSIONKEY_CHANGED_RECORD').toEqual({actor:'qualitystudent',value:'allowed'});
            expect(body.includes('"actor":'), 'rejected response is not protected JSON').toBe(false);
            expect(await read(pb)).toEqual({actor:'qualitypeer',value:'initial'});
        }
        // Verify method restrictions even when the request carries a valid key.
        for (const method of ['GET', 'PUT', 'DELETE']) {
            const response = await pa.request.fetch(endpoint, {
                method, params: {sesskey:ka,value:'forbidden'}, maxRedirects:0,
            });
            expect(await read(pa), 'SECURITY_METHOD_CHANGED_RECORD').toEqual({actor:'qualitystudent',value:'allowed'});
            expect(await read(pb)).toEqual({actor:'qualitypeer',value:'initial'});
            if (method !== 'GET') expect(response.status()).toBe(405);
        }
        // Preserve pre-logout state in memory only to test server-side invalidation.
        replay = await browser.newContext({baseURL:base,storageState:await a.storageState()});
        const oldPage = await replay.newPage();
        expect(await read(oldPage)).toEqual({actor:'qualitystudent',value:'allowed'});
        await pa.goto('/login/logout.php?sesskey='+encodeURIComponent(ka));
        await denied(pa);
        await denied(oldPage);
        const stale = await oldPage.request.post(endpoint,{form:{sesskey:ka,value:'forbidden'}});
        expect((await stale.text()).includes('"actor":')).toBe(false);
        // A fresh login must see the original value, not the rejected stale write.
        await login(pa,'qualitystudent','Synthetic-Pilot-Only-123!');
        expect(await read(pa)).toEqual({actor:'qualitystudent',value:'allowed'});
        expect(await read(pb)).toEqual({actor:'qualitypeer',value:'initial'});
    } finally {
        if (replay) await replay.close();
        await a.close();
        await b.close();
    }
});

test('request integrity fault probe controls', async ({page}) => {
    await login(page,'qualitystudent','Synthetic-Pilot-Only-123!');
    const token = await key(page);
    const setup = await page.request.post(endpoint,{form:{sesskey:token,value:'baseline'}});
    expect(setup.ok()).toBe(true);
    expect(await read(page)).toEqual({actor:'qualitystudent',value:'baseline'});
    await page.request.post(endpoint,{form:{sesskey:'invalid',value:'forbidden'},maxRedirects:0});
    expect(await read(page),'SECURITY_SESSIONKEY_CHANGED_RECORD').toEqual({actor:'qualitystudent',value:'baseline'});
    await page.request.get(endpoint,{params:{sesskey:token,value:'forbidden'}});
    expect(await read(page),'SECURITY_METHOD_CHANGED_RECORD').toEqual({actor:'qualitystudent',value:'baseline'});
});

const download = '/local/qualitytest/confidential.php';
function fileParams(owner, activity = 1, filename = 'feedback.txt') {
    return {owner, activity, filename};
}
async function ownFile(page, owner) {
    const response = await page.request.get(download,{params:fileParams(owner)});
    expect(response.status()).toBe(200);
    expect((response.headers()['content-disposition'] || '').includes('attachment')).toBe(true);
    expect(await response.text()).toBe('SYNTHETIC-CONFIDENTIAL-' + owner);
}
async function deniedFile(page, owner, options = {}) {
    const response = await page.request.fetch(download,{
        method: options.method || 'GET',
        params:fileParams(owner, options.activity, options.filename),
        maxRedirects:0,
    });
    const body = await response.text();
    expect(!body.includes('SYNTHETIC-CONFIDENTIAL-'), 'SECURITY_FILE_CONTENT_DISCLOSED').toBe(true);
    expect(!(response.headers()['content-disposition'] || '').includes('feedback.txt')).toBe(true);
    expect(options.status ? response.status() === options.status :
        [302,303,403,404].includes(response.status())).toBe(true);
}
test('confidential file ownership and direct URL boundary', async ({browser}) => {
    const a = await browser.newContext({baseURL:base,storageState:empty});
    const b = await browser.newContext({baseURL:base,storageState:empty});
    let replay;
    try {
        const pa = await a.newPage();
        const pb = await b.newPage();
        await deniedFile(pa,'qualitystudent');
        await login(pa,'qualitystudent','Synthetic-Pilot-Only-123!');
        await login(pb,'qualitypeer','Synthetic-Peer-Only-123!');
        await ownFile(pa,'qualitystudent');
        await ownFile(pb,'qualitypeer');
        await deniedFile(pa,'qualitypeer',{status:404});
        await deniedFile(pb,'qualitystudent',{status:404});
        await deniedFile(pa,'qualitystudent',{activity:2,status:404});
        await deniedFile(pa,'qualitystudent',{filename:'missing.txt',status:404});
        await deniedFile(pa,'qualitystudent',{method:'DELETE',status:405});
        await deniedFile(pa,'qualitystudent',{method:'POST',status:405});
        await ownFile(pa,'qualitystudent');
        await ownFile(pb,'qualitypeer');
        const token = await key(pa);
        replay = await browser.newContext({baseURL:base,storageState:await a.storageState()});
        const old = await replay.newPage();
        await ownFile(old,'qualitystudent');
        await pa.goto('/login/logout.php?sesskey='+encodeURIComponent(token));
        await deniedFile(pa,'qualitystudent');
        await deniedFile(old,'qualitystudent');
        await ownFile(pb,'qualitypeer');
    } finally {
        if (replay) await replay.close();
        await a.close();
        await b.close();
    }
});

test('standard Moodle file routing respects course activity and group boundaries', async ({browser}) => {
    const fs = require('node:fs');
    const crypto = require('node:crypto');
    const manifest = JSON.parse(fs.readFileSync(process.env.RUNNER_TEMP + '/moodledata/quality-file-manifest.json','utf8'));
    const contexts = [];
    const actor = async (username,password) => {
        const c = await browser.newContext({baseURL:base,storageState:empty});
        contexts.push(c);
        const p = await c.newPage();
        if (username) await login(p,username,password);
        return p;
    };
    const url = (target, context = target.context) =>
        '/pluginfile.php?file=' + encodeURIComponent('/'+context+'/local_qualitytest/routedfeedback/'+target.item+'/routed.txt');
    const allowed = async (p,label) => {
        const response = await p.request.get(url(manifest[label]));
        expect(response.status()).toBe(200);
        const body = await response.body();
        expect(crypto.createHash('sha1').update(body).digest('hex')).toBe(manifest[label].hash);
        expect((response.headers()['content-disposition'] || '').includes('attachment')).toBe(true);
        expect((response.headers()['cache-control'] || '').includes('public')).toBe(false);
    };
    const blocked = async (p,target,context) => {
        const response = await p.request.get(url(target,context),{maxRedirects:0});
        expect(!(await response.text()).includes('SYNTHETIC-ROUTED-'),'SECURITY_ROUTED_FILE_DISCLOSED').toBe(true);
        expect(!(response.headers()['content-disposition'] || '').includes('routed.txt')).toBe(true);
        expect([302,303,403,404].includes(response.status())).toBe(true);
    };
    try {
        const anon = await actor();
        await blocked(anon,manifest.owner);
        const a = await actor('qualitystudent','Synthetic-Pilot-Only-123!');
        const b = await actor('qualitypeer','Synthetic-Peer-Only-123!');
        const grader = await actor('qualitygrader','Synthetic-Grader-Only-123!');
        await allowed(a,'owner');
        await allowed(a,'sibling');
        await allowed(b,'peer');
        await allowed(b,'foreign');
        await allowed(grader,'owner');
        await blocked(grader,manifest.peer);
        await blocked(a,manifest.peer);
        await blocked(a,manifest.foreign);
        await blocked(a,manifest.sibling,manifest.owner.context);
        await blocked(grader,manifest.foreign);
        await allowed(a,'owner');
        await allowed(b,'peer');
        await anon.goto(fixture);
        const token = await anon.locator('#guestlogin input[name="logintoken"]').inputValue();
        await anon.request.post('/login/index.php',{form:{username:'guest',password:'guest',logintoken:token}});
        const state = await anon.request.get(endpoint+'?state=1');
        expect(await state.json()).toEqual({state:'guest'});
        await blocked(anon,manifest.owner);
    } finally {
        for (const c of contexts) await c.close();
    }
});

test('academic workflow protects unreleased grades and feedback', async ({browser}) => {
    const fs = require('node:fs');
    const m = JSON.parse(fs.readFileSync(process.env.RUNNER_TEMP+'/moodledata/quality-academic-manifest.json','utf8'));
    const contexts = [];
    const actor = async (username,password) => {
        const c = await browser.newContext({baseURL:base,storageState:empty});
        contexts.push(c);
        const p = await c.newPage();
        await login(p,username,password);
        return p;
    };
    const academic = '/local/qualitytest/academic.php';
    const params = t => ({participant:t.mapping});
    const file = t => '/pluginfile.php?file='+encodeURIComponent('/'+m.context+'/local_qualitytest/releasedfeedback/'+t.item+'/academic.txt');
    const read = async (p,t) => {
        const r = await p.request.get(academic,{params:params(t)});
        expect(r.status()).toBe(200);
        return r.json();
    };
    const blocked = async (p,t) => {
        const r = await p.request.get(file(t),{maxRedirects:0});
        expect(!(await r.text()).includes('SYNTHETIC-ACADEMIC-'),'SECURITY_UNRELEASED_FEEDBACK_DISCLOSED').toBe(true);
        expect([302,303,403,404].includes(r.status())).toBe(true);
    };
    const transition = async (p,t,state,token) => p.request.post(academic,{
        form:{participant:t.mapping,state,sesskey:token},maxRedirects:0,
    });
    try {
        const a = await actor('qualitystudent','Synthetic-Pilot-Only-123!');
        const b = await actor('qualitypeer','Synthetic-Peer-Only-123!');
        const grader = await actor('qualitygrader','Synthetic-Grader-Only-123!');
        const releaser = await actor('qualityreleaser','Synthetic-Release-Only-123!');
        const rk = await key(releaser);
        // Normalize state before every positive or mutation run; peer remains withheld.
        for (const target of [m.owner,m.peer]) {
            expect((await transition(releaser,target,'inreview',rk)).status()).toBe(200);
        }
        expect(await read(a,m.owner),'SECURITY_UNRELEASED_GRADE_DISCLOSED').toEqual({available:false});
        expect(await read(b,m.peer)).toEqual({available:false});
        await blocked(a,m.owner);
        await blocked(b,m.peer);
        const marker = await read(grader,m.owner);
        expect(marker).toEqual({available:true,participant:m.owner.mapping,grade:73});
        expect(JSON.stringify(marker).includes(m.owner.identity),'SECURITY_ANONYMOUS_IDENTITY_DISCLOSED').toBe(false);
        expect((await transition(a,m.owner,'released',await key(a))).status()).toBe(403);
        expect((await transition(grader,m.owner,'released',await key(grader))).status()).toBe(403);
        expect(await read(a,m.owner)).toEqual({available:false});
        await blocked(a,m.owner);
        expect((await transition(releaser,m.owner,'released',rk)).status()).toBe(200);
        expect(await read(a,m.owner)).toEqual({available:true,participant:m.owner.mapping,grade:73});
        const feedback = await a.request.get(file(m.owner));
        expect(feedback.status()).toBe(200);
        expect(await feedback.text()).toBe('SYNTHETIC-ACADEMIC-owner');
        expect((await b.request.get(academic,{params:params(m.owner),maxRedirects:0})).status()).toBe(404);
        await blocked(b,m.owner);
        expect(await read(b,m.peer)).toEqual({available:false});
        await blocked(b,m.peer);
        expect((await transition(releaser,m.owner,'inreview',rk)).status()).toBe(200);
        expect(await read(a,m.owner)).toEqual({available:false});
        await blocked(a,m.owner);
        expect((await read(grader,m.owner)).grade).toBe(73);
    } finally {
        for (const c of contexts) await c.close();
    }
});
