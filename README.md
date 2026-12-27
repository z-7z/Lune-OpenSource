# Lune-OpenSource 🌙

A small, open-source Discord bot that obfuscates Lua, LuaJIT and Luau
scripts, plus a legacy environment logger. Attach a file, pick a
dialect and level, get a file back. That's it.

Built for the community — free to use, free to contribute to.

Every obfuscated output starts with a one-line watermark comment
(`-- Lune Project Open Source https://github.com/z-7z/Lune-OpenSource`).
It is only a comment: deleting it does not affect the script, and all
other comments are stripped from the output.

## Community edition — simplified on purpose

Lune-OpenSource's engine follows the same overall idea as the Zeox/Astral
obfuscator (dialects + levels + encoded constants), but this is a
**deliberately weakened, incomplete community version**, rewritten
from scratch for this repo. It is **not** the full engine:

| Full engine (private) | Lune-OpenSource (this repo) |
| --- | --- |
| Bytecode compiled into a custom VM | No VM at all — token-level transform only |
| Multi-layer container, packing, polymorphic shell | One small encoded constant pool |
| Control-flow flattening | None |
| Strong anti-tamper + anti-dump | One simple checksum (maximum level) |
| Environment fingerprinting | None |
| Seeded per-build polymorphism | Random names/keys only |

What Lune-OpenSource actually does:

- **minimum** — strip comments, rename locals
- **normal** — + strings moved into an XOR-encoded constant pool,
  number expressions
- **maximum** — + longer names, per-string keys, a simple integrity
  checksum, light dead code

> **Honest note:** this stops casual reading and copying. A determined
> person can reverse it. Don't rely on it to hide secrets.

New in this project (not in the private bot): a Components V2
interface, dialect selection in chat, and the legacy logger below.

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

- **Dialects:** `luau` (Roblox), `lua` (5.1+), `luajit`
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
src/obfuscate.js      Simplified obfuscator core (no dependencies)
src/logger.js         Legacy logger runner (worker + timeout)
src/logger-worker.js  WASM sandbox worker
logger/Kolenv.lua     Legacy Kolenv environment logger (old version)
logger/compat.lua     Legacy compat shim for Kolenv
test/                 Unit tests
examples/             Sample script to try
```

The obfuscator core is a plain function you can reuse anywhere:

```js
const { obfuscate } = require('./src/obfuscate');
const output = obfuscate(sourceCode, { level: 'normal', dialect: 'luau' });
```

## Contributing

Issues and pull requests are welcome. Ideas: more transforms, better
Luau type-annotation handling, more tests.

Please keep it simple and honest — no fake "unbreakable" claims, and
user code must only ever run inside the WASM sandbox.

## License

MIT © MooNard Dev — see [LICENSE](LICENSE).
