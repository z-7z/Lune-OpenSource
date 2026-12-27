const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { randomUUID } = require('node:crypto');
const { tool, root } = require('./tools');

const MAX_SOURCE = 128 * 1024;
const MAX_OUTPUT = 256 * 1024;
const TIMEOUT_MS = 5000;

function executeLuau(source) {
  if (typeof source !== 'string' || !source.trim()) throw new Error('source is required.');
  if (Buffer.byteLength(source, 'utf8') > MAX_SOURCE) throw new Error('source exceeds 128 KiB.');
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'luau-api-'));
  const file = path.join(directory, 'main.luau');
  fs.writeFileSync(file, source, { mode: 0o600 });
  return new Promise((resolve, reject) => {
    let stdout = '';
    let stderr = '';
    let settled = false;
    const child = spawn(tool('luau'), [file], { cwd: root, env: { PATH: process.env.PATH || '' } });
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fs.rmSync(directory, { recursive: true, force: true });
      error ? reject(error) : resolve(result);
    };
    const append = (current, chunk) => (current + chunk.toString('utf8')).slice(0, MAX_OUTPUT);
    child.stdout.on('data', chunk => { stdout = append(stdout, chunk); });
    child.stderr.on('data', chunk => { stderr = append(stderr, chunk); });
    child.on('error', error => finish(error));
    child.on('close', code => finish(null, { ok: code === 0, exitCode: code, stdout, stderr }));
    const timer = setTimeout(() => { child.kill('SIGKILL'); finish(new Error('Execution timed out.')); }, TIMEOUT_MS);
  });
}

module.exports = { executeLuau, MAX_SOURCE, MAX_OUTPUT, TIMEOUT_MS };
