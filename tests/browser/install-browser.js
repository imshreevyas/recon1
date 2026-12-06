const path = require('path');
const { spawnSync } = require('child_process');

process.env.PLAYWRIGHT_BROWSERS_PATH = path.resolve(__dirname, '..', '..', '.playwright-browsers');
const cli = path.join(path.dirname(require.resolve('playwright/package.json')), 'cli.js');
const result = spawnSync(process.execPath, [cli, 'install', 'chromium'], { stdio: 'inherit', env: process.env });
process.exit(result.status ?? 1);
