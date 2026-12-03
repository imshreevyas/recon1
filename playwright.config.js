const path = require('path');
const fs = require('fs');
const localBrowserPath = path.join(__dirname, '.playwright-browsers');
if (fs.existsSync(localBrowserPath)) process.env.PLAYWRIGHT_BROWSERS_PATH ||= localBrowserPath;
const testPort = Number(process.env.RECONDECK_TEST_PORT || (30_000 + Math.floor(Math.random() * 20_000)));
process.env.RECONDECK_TEST_PORT = String(testPort);
const { defineConfig } = require('@playwright/test');

module.exports = defineConfig({
  testDir: './tests/browser',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 30_000,
  expect: { timeout: 5_000 },
  reporter: [['list']],
  outputDir: 'test-results/browser',
  globalSetup: './tests/browser/global-setup.js',
  globalTeardown: './tests/browser/global-teardown.js',
  use: {
    baseURL: `http://127.0.0.1:${testPort}`,
    browserName: 'chromium',
    headless: true,
    viewport: { width: 1440, height: 900 },
    screenshot: 'only-on-failure',
    trace: 'retain-on-failure',
  },
});
