const { defineConfig } = require('@playwright/test');
module.exports = defineConfig({
    testDir: './moodle-tests',
    workers: 1,
    projects: [
        { name: 'authenticate', testMatch: /auth\.setup\.cjs/, use: { trace: 'off', screenshot: 'off' } },
        { name: 'session-security', testMatch: /session-security\.spec\.cjs/, use: { storageState: { cookies: [], origins: [] }, trace: 'off', screenshot: 'off', video: 'off' } },
        { name: 'moodle', testMatch: /(feedback|visual-performance|accessibility|interaction|visual-accessibility|semantic-regression|runtime-deprecation)\.spec\.cjs/, dependencies: ['authenticate'], use: { storageState: '.auth/student.json' } },
    ],
    retries: 0,
    timeout: 90000,
    reporter: [['list'], ['json', { outputFile: 'results/moodle.json' }], ['html', { outputFolder: 'results/moodle-report', open: 'never' }]],
    use: { baseURL: 'http://127.0.0.1:8766', browserName: 'chromium', screenshot: 'only-on-failure', trace: 'retain-on-failure' },
    outputDir: 'results/moodle-artifacts',
});
