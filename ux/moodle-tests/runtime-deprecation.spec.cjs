const {test, expect} = require('@playwright/test');
const {monitor} = require('../helpers/runtime-deprecation.cjs');
const url = '/local/qualitytest/interaction.php';

// The extra tests retain no screenshots, traces, videos or raw console messages.
test.use({trace: 'off', screenshot: 'off', video: 'off'});

async function attach(info, counts) {
    await info.attach('runtime-deprecation-counts', {
        body: Buffer.from(JSON.stringify(counts)), contentType: 'application/json',
    });
}

async function checkboxControl(page, deprecated) {
    await page.goto(url);
    await expect(page.locator('#quality-interaction')).toBeVisible();
    await page.waitForFunction(() => typeof window.require === 'function');
    // Resolve the actual installed Moodle module before opening the capture window.
    try {
        await page.evaluate(() => new Promise((resolve, reject) => {
            window.require(['core/checkbox-toggleall'], () => resolve(true), reject);
        }));
    } catch {
        throw new Error('Moodle checkbox module unavailable');
    }
    const stop = monitor(page);
    try {
        let toggled;
        try {
            toggled = await page.evaluate(legacy => new Promise((resolve, reject) => {
                window.require(['core/checkbox-toggleall'], checkbox => {
                    try {
                        // Detached synthetic controls; no change to the installed plugin or records.
                        const root = document.createElement('div');
                        const toggler = document.createElement('input');
                        const target = document.createElement('input');
                        for (const [el, role] of [[toggler, 'toggler'], [target, 'target']]) {
                            el.type = 'checkbox';
                            el.dataset.action = 'toggle';
                            el.dataset.togglegroup = 'qualitydeprecation';
                            el.dataset.toggle = role;
                            root.append(el);
                        }
                        toggler.checked = true;
                        if (legacy) {
                            checkbox.updateSlavesFromMasterState(root, 'qualitydeprecation');
                        } else {
                            checkbox.updateTargetsFromTogglerState(root, 'qualitydeprecation');
                        }
                        resolve(target.checked);
                    } catch (error) {
                        reject(error);
                    }
                }, reject);
            }), deprecated);
        } catch {
            throw new Error('Moodle checkbox control execution failed');
        }
        expect(toggled).toBe(true);
    } finally {
        // Console events are delivered during the awaited browser evaluation.
        var counts = stop();
    }
    return counts;
}

test('deprecated checkbox API emits a Moodle warning', async ({page}, info) => {
    const counts = await checkboxControl(page, true);
    expect(counts).toEqual({deprecations: 1, knownCheckbox: 1});
    await attach(info, counts);
});

test('supported checkbox API does not emit a Moodle warning', async ({page}, info) => {
    const counts = await checkboxControl(page, false);
    expect(counts).toEqual({deprecations: 0, knownCheckbox: 0});
    await attach(info, counts);
});

test('normal feedback interaction warning inventory', async ({page}, info) => {
    const stop = monitor(page);
    try {
        await page.goto(url);
        await expect(page.locator('#quality-interaction')).toBeVisible();
        await page.locator('#quality-open').click();
        await expect(page.locator('#quality-dialog')).toBeVisible();
        await page.locator('#quality-confirm').click();
        await expect(page.locator('#quality-dialog')).toBeHidden();
        await expect(page.locator('#quality-status')).toHaveText('Guidance confirmed');
        await page.locator('#quality-note').fill('Synthetic note');
        await page.getByRole('button', {name: 'Save note'}).click();
        await expect(page.locator('#quality-status')).toHaveText('Note saved for this example');
    } finally {
        var counts = stop();
    }
    // Normal warnings are advisory: they may originate in Moodle core, not the plugin.
    await attach(info, counts);
});
