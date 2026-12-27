# Lune-OpenSource 🌙

A small, open-source Discord bot that obfuscates Luau scripts with
**ForgeFuscator** — the old engine, now open — plus a legacy
environment logger. Attach a file, pick a level, get a file back.
That's it.

Built for the community — free to use, free to contribute to.

Every obfuscated output starts with a one-line watermark comment
(`-- Lune Project Open Source https://github.com/z-7z/Lune-OpenSource`).
It is only a comment: deleting it does not affect the script, and all
other comments are stripped from the output.

## Engine: ForgeFuscator

The obfuscator is **ForgeFuscator v6.0-beta**, vendored under
`src/forgefuscator/`. It compiles Luau to bytecode with the pinned
official `luau-compile` (0.744) and seals it in its VM + anti-tamper
shell (ForgeVM, ForgeCipher, ShardVault). This is the old engine,
published as-is; it is not the current private Astral/Zeox engine.

- **minimum** — fortress preset, cipherRounds 10
- **normal** — fortress preset, cipherRounds 11, quadruple encryption
- **maximum** — fortress preset, cipherRounds 16, quadruple encryption

**Luau only.** The output uses Luau syntax and does not run on plain
Lua or LuaJIT; `/obf` rejects those dialects with a clear error.
Expect roughly 170 KB of shell on a tiny script, and about 4x the
input size on larger ones.

On first run the bot downloads the pinned tools (`luau-compile` +
`darklua`, official releases, sha256-verified against
`src/forgefuscator/toolchain.json`) into `src/forgefuscator/.tools/`.
They are not committed to this repo. Linux x64, macOS and Windows
are supported; on other hosts set `LUAU_COMPILE` and `DARKLUA`.

> **Honest note:** obfuscation slows people down, it does not make
> client-side secrets safe. Don't ship keys inside scripts.

## Commands

```
/obf file:script.lua dialect:luau level:normal
/log file:script.lua
```

Prefix versions work too:

```
.obf luau normal
.log
```
with a `.lua` file attached, or paste code after the command
(a ` ```lua ` code block works too).

- **Dialect:** `luau` (Roblox) only — ForgeFuscator is Luau-only
- **Levels:** `minimum`, `normal`, `maximum`
- 256 KB file limit, `.lua` / `.luau` / `.txt` only
- The obfuscator never executes your code — it only transforms text

## Legacy logger

`/log` records what a script does with its environment (services,
prints, calls) and returns readable Luau. It uses **Kolenv**, the old
environment logger that was previously published in the Arena Bot
source drop — not the current private Logger.

Safety: the script runs inside a Lua WASM sandbox (wasmoon) in a
worker thread with a virtual filesystem only — no host files, no
network — and is terminated after 15 seconds.

## Run your own

Requirements: Node.js 18+ and a Discord bot token
([Discord Developer Portal](https://discord.com/developers/applications) →
your app → Bot → Reset Token). Enable the **Message Content** intent
if you want the prefix commands.

```bash
git clone https://github.com/z-7z/Lune-OpenSource.git
cd Lune-OpenSource
npm install
cp .env.example .env   # put your token in .env, or export it:
DISCORD_TOKEN=your-bot-token-here npm start
```

The token is read from the `DISCORD_TOKEN` environment variable only.
Never commit a real token.

Invite the bot with the `bot` and `applications.commands` scopes and
permission to send messages and attach files.

## Tests

```bash
npm test
```

## Project layout

```
src/index.js          Discord bot (Components V2, /obf + /log)
src/obfuscate.js      ForgeFuscator wrapper (levels, watermark, tool setup)
src/forgefuscator/    ForgeFuscator engine (vendored, MIT)
src/logger.js         Legacy logger runner (worker + timeout)
src/logger-worker.js  WASM sandbox worker
logger/Kolenv.lua     Legacy Kolenv environment logger (old version)
logger/compat.lua     Legacy compat shim for Kolenv
test/                 Unit tests
examples/             Sample script to try
```

The obfuscator core is a plain function you can reuse anywhere:

```js
const { obfuscate, ensureTools } = require('./src/obfuscate');
await ensureTools(); // first run: downloads pinned luau-compile + darklua
const output = obfuscate(sourceCode, { level: 'normal', dialect: 'luau' });
```

## Contributing

Issues and pull requests are welcome. Ideas: more transforms, better
Luau type-annotation handling, more tests.

Please keep it simple and honest — no fake "unbreakable" claims, and
user code must only ever run inside the WASM sandbox.

## License

MIT © MooNard Dev — see [LICENSE](LICENSE).
