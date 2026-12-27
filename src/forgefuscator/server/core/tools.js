const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../..');
function tool(name) {
  const names = { 'luau-compile': 'LUAU_COMPILE', luau: 'LUAU_RUN', darklua: 'DARKLUA' };
  const candidate = process.env[names[name]] || path.join(root, '.tools', process.platform === 'win32' ? name + '.exe' : name);
  if (!fs.existsSync(candidate)) throw new Error('Missing ' + name + '. Run npm run setup or configure ' + names[name] + '.');
  return candidate;
}
module.exports = { root, tool };
