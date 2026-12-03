const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const http = require('http');

function checkServer(port, expectedDataDir) {
  return new Promise(resolve => {
    const request = http.get(`http://127.0.0.1:${port}/api/diagnostics`, response => {
      let body = '';
      response.setEncoding('utf8');
      response.on('data', chunk => { body += chunk; });
      response.on('end', () => {
        try {
          const diagnostics = JSON.parse(body);
          const normalizeWorkspacePath = value => {
            const resolved = fs.realpathSync.native(value).replace(/^\\\\\?\\/, '');
            return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
          };
          const matchesWorkspace = normalizeWorkspacePath(diagnostics.data_dir) === normalizeWorkspacePath(expectedDataDir);
          resolve(response.statusCode === 200 && matchesWorkspace ? '' : `HTTP ${response.statusCode}; isolated workspace match: ${matchesWorkspace}`);
        }
        catch { resolve(`HTTP ${response.statusCode}; invalid diagnostics response`); }
      });
    });
    request.setTimeout(1000, () => request.destroy());
    request.on('error', error => resolve(`connection ${error.code || 'error'}`));
  });
}

module.exports = async () => {
  const root = path.resolve(__dirname, '..', '..');
  const stateFile = path.join(root, 'test-results', 'browser-server.json');
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'recondeck-browser-workspace-'));
  const port = Number(process.env.RECONDECK_TEST_PORT);
  fs.mkdirSync(path.dirname(stateFile), { recursive: true });
  const logFile = path.join(path.dirname(stateFile), 'browser-server.log');
  const logFd = fs.openSync(logFile, 'w');
  const localPython = process.platform === 'win32'
    ? path.join(root, '.venv', 'Scripts', 'python.exe')
    : path.join(root, '.venv', 'bin', 'python');
  const python = process.env.PYTHON || (fs.existsSync(localPython)
    ? localPython
    : (process.platform === 'win32' ? 'python' : 'python3'));
  const child = spawn(python, ['-u', 'app.py'], {
    cwd: root,
    windowsHide: true,
    stdio: ['ignore', logFd, logFd],
    env: {
      ...process.env,
      RECONDECK_DATA_DIR: dataDir,
      RECONDECK_PORT: String(port),
      RECONDECK_OPEN_BROWSER: '0',
      RECONDECK_DNS_TIMEOUT: '0.25',
      RECONDECK_DNS_RETRIES: '0',
    },
  });
  let spawnError = '';
  child.on('error', error => { spawnError = error.code || error.message; });
  fs.closeSync(logFd);
  fs.writeFileSync(stateFile, JSON.stringify({ pid: child.pid, dataDir, port }));
  const deadline = Date.now() + 15_000;
  let lastHealthCheck = 'no response yet';
  while (Date.now() < deadline) {
    if (spawnError) throw new Error(`Could not launch isolated ReconDeck server with configured Python (${spawnError}).`);
    if (child.exitCode !== null) throw new Error(`Isolated ReconDeck server exited with code ${child.exitCode}.`);
    lastHealthCheck = await checkServer(port, dataDir);
    if (!lastHealthCheck) return;
    await new Promise(resolve => setTimeout(resolve, 150));
  }
  try { process.kill(child.pid); } catch { /* startup failure may already have exited */ }
  fs.rmSync(dataDir, { recursive: true, force: true });
  fs.rmSync(stateFile, { force: true });
  throw new Error(`Isolated ReconDeck server did not become ready on 127.0.0.1:${port}; last health check: ${lastHealthCheck}.`);
};
