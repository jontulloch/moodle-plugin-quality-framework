const { test, expect } = require('@playwright/test');
const fs = require('node:fs');
const fixturePath = '/local/qualitytest/index.php';
test('authenticate synthetic student through normal Moodle login', async ({page}) => {
    await page.goto(fixturePath);
    await expect(page.locator('#loginbtn')).toBeVisible();
    const form = page.locator('form').filter({ has: page.locator('#loginbtn') });
    const token = form.locator('input[name="logintoken"]');
    await expect(token).not.toHaveValue('');
    // Use the normal HTML login form, preserving Moodle's session cookie and CSRF token.
    await page.locator('#username').fill('qualitystudent');
    await page.locator('#password').fill('Synthetic-Pilot-Only-123!');
    await expect(page.locator('#username')).toHaveValue('qualitystudent');
    await expect(page.locator('#password')).toHaveValue('Synthetic-Pilot-Only-123!');
    const response = await page.request.post('/login/index.php', {
        form: {
            username: 'qualitystudent',
            password: 'Synthetic-Pilot-Only-123!',
            logintoken: await token.inputValue(),
        },
    });
    expect(response.ok()).toBe(true);
    await page.goto(fixturePath);
    if (await page.locator('#loginbtn').count()) {
        const messages = await page.locator('#loginerrormessage, .loginerrors, .alert-danger, [role="alert"]').allTextContents();
        console.log('Synthetic login diagnostics:', JSON.stringify({ path: new URL(page.url()).pathname, messages }));
    }
    await expect(page.locator('#quality-fixture')).toBeVisible({timeout:15000});
    fs.mkdirSync('.auth', {recursive:true});
    await page.context().storageState({path:'.auth/student.json'});
});
