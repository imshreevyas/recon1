const path = require('path');
const { spawnSync } = require('child_process');
const browsers = path.resolve(__dirname, '..', '..', '.playwright-browsers');
if (require('fs').existsSync(browsers)) process.env.PLAYWRIGHT_BROWSERS_PATH ||= browsers;
const cli = require.resolve('@playwright/test/cli');
const result = spawnSync(process.execPath, [cli, 'test', '--config=playwright.config.js', ...process.argv.slice(2)], { stdio: 'inherit', env: process.env });
process.exit(result.status ?? 1);
