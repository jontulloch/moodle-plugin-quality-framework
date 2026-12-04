const { defineConfig } = require('@playwright/test');
module.exports = defineConfig({
    testDir: './tests',
    timeout: 30000,
    retries: 0,
    workers: 1,
    reporter: [['list'], ['json', { outputFile: 'results/results.json' }], ['html', { outputFolder: 'results/standalone-report', open: 'never' }]],
    use: { browserName: 'chromium', baseURL: 'http://127.0.0.1:8765', screenshot: 'only-on-failure', trace: 'retain-on-failure' },
    outputDir: 'results/artifacts',
    webServer: { command: 'python3 -m http.server 8765 --bind 127.0.0.1 --directory fixture', url: 'http://127.0.0.1:8765', reuseExistingServer: false },
});
