const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const root = path.resolve(__dirname, '..');
const manifest = require('../toolchain.json');
async function main() {
  const platform = process.platform;
  const arch = process.arch;
  if (!['linux', 'darwin', 'win32'].includes(platform)) throw new Error('Unsupported platform. Configure LUAU_COMPILE, LUAU_RUN and DARKLUA manually.');
  if (platform !== 'darwin' && arch !== 'x64') throw new Error('Official pinned Luau binaries require x64 on this platform. Configure tools manually.');
  const suffix = platform === 'win32' ? '.exe' : '';
  const luauAsset = platform === 'linux' ? 'luau-ubuntu.zip' : platform === 'darwin' ? 'luau-macos.zip' : 'luau-windows.zip';
  const darkAsset = platform === 'linux' ? 'darklua-linux-x86_64.zip' : platform === 'darwin' ? 'darklua-macos-' + (arch === 'arm64' ? 'aarch64' : 'x86_64') + '.zip' : 'darklua-windows-x86_64.zip';
  const destination = path.join(root, '.tools');
  fs.mkdirSync(destination, { recursive: true });
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'luau-setup-'));
  try {
    for (const [name, binaries] of [[luauAsset, ['luau-compile', 'luau']], [darkAsset, ['darklua']]]) {
      const asset = manifest.assets[name];
      const response = await fetch(asset.url, { signal: AbortSignal.timeout(120000) });
      if (!response.ok) throw new Error('Download failed: ' + name + ' (' + response.status + ')');
      const data = Buffer.from(await response.arrayBuffer());
      if (crypto.createHash('sha256').update(data).digest('hex') !== asset.sha256) throw new Error('Checksum mismatch: ' + name);
      const zip = path.join(temp, name);
      const folder = path.join(temp, name + '-files');
      fs.writeFileSync(zip, data);
      fs.mkdirSync(folder);
      const result = platform === 'win32'
        ? spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', 'Expand-Archive -LiteralPath $env:ARCHIVE_INPUT -DestinationPath $env:ARCHIVE_OUTPUT'], { env: { ...process.env, ARCHIVE_INPUT: zip, ARCHIVE_OUTPUT: folder }, windowsHide: true })
        : spawnSync('unzip', ['-q', zip, '-d', folder]);
      if (result.error || result.status !== 0) throw new Error('ZIP extraction failed. Install unzip on Linux/macOS.');
      for (const binary of binaries) {
        const target = path.join(destination, binary + suffix);
        fs.copyFileSync(path.join(folder, binary + suffix), target);
        if (platform !== 'win32') fs.chmodSync(target, 0o755);
      }
    }
    console.log('Installed pinned Luau ' + manifest.luau + ' and darklua ' + manifest.darklua + '.');
  } finally { fs.rmSync(temp, { recursive: true, force: true }); }
}
main().catch(error => { console.error(error.message); process.exitCode = 1; });
