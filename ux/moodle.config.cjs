const { defineConfig } = require('@playwright/test');
module.exports = defineConfig({
    testDir: './moodle-tests',
    workers: 1,
    retries: 0,
    timeout: 90000,
    reporter: [['list'], ['json', { outputFile: 'results/moodle.json' }], ['html', { outputFolder: 'results/moodle-report', open: 'never' }]],
    use: { baseURL: 'http://127.0.0.1:8766', browserName: 'chromium', screenshot: 'only-on-failure', trace: 'retain-on-failure' },
    outputDir: 'results/moodle-artifacts',
});
