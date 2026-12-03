const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

module.exports = async () => {
  const stateFile = path.resolve(__dirname, '..', '..', 'test-results', 'browser-server.json');
  if (!fs.existsSync(stateFile)) return;
  const { pid, dataDir } = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
  try {
    if (pid && process.platform === 'win32') {
      execFileSync('taskkill.exe', ['/pid', String(pid), '/t', '/f'], { stdio: 'ignore', windowsHide: true });
    } else if (pid) {
      process.kill(pid, 'SIGTERM');
    }
  } catch { /* server may already have stopped */ }
  if (dataDir && path.resolve(dataDir).startsWith(path.resolve(os.tmpdir()) + path.sep)) {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
  fs.rmSync(stateFile, { force: true });
};
