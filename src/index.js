'use strict';

const {
  AttachmentBuilder,
  Client,
  ContainerBuilder,
  Events,
  FileBuilder,
  GatewayIntentBits,
  MessageFlags,
  REST,
  Routes,
  SeparatorBuilder,
  SlashCommandBuilder,
  TextDisplayBuilder,
} = require('discord.js');
const { obfuscate, ensureTools, LEVELS } = require('./obfuscate');
const { runLogger } = require('./logger');

const MAX_FILE_BYTES = 256 * 1024; // 256 KB
const ALLOWED_EXTENSIONS = ['.lua', '.luau', '.txt'];
const ACCENT = 0x93a5fd; // moonlight silver-blue
const ACCENT_ERROR = 0xe06c75;

const token = process.env.DISCORD_TOKEN;
if (!token) {
  console.error('Missing DISCORD_TOKEN environment variable. See README.md.');
  process.exit(1);
}

function parseLevel(value) {
  const level = String(value || 'normal').toLowerCase();
  return LEVELS.includes(level) ? level : 'normal';
}

function parseDialect(value) {
  // ForgeFuscator is Luau-only; keep the requested value so the
  // obfuscator can reject lua/luajit with a clear error.
  return String(value || 'luau').toLowerCase();
}

// ------------------------------------------------------------ Components V2

function previewLines(output) {
  const lines = String(output).split('\n').slice(0, 5).map((line) => {
    const clean = line.replace(/`/g, "'").trimEnd();
    return clean.length > 120 ? `${clean.slice(0, 117)}...` : clean;
  });
  return lines.join('\n');
}

function resultCard({ title, lines, fileName, preview }) {
  const container = new ContainerBuilder()
    .setAccentColor(ACCENT)
    .addTextDisplayComponents(
      new TextDisplayBuilder().setContent(`## 🌙 ${title}`),
    )
    .addSeparatorComponents(new SeparatorBuilder())
    .addTextDisplayComponents(
      new TextDisplayBuilder().setContent(lines.join('\n')),
    );
  if (fileName) {
    container.addFileComponents(
      new FileBuilder().setURL(`attachment://${fileName}`),
    );
  }
  container
    .addSeparatorComponents(new SeparatorBuilder());
  if (preview) {
    container
      .addTextDisplayComponents(
        new TextDisplayBuilder().setContent(
          `**Preview (first 5 lines):**\n\`\`\`lua\n${preview}\n\`\`\``,
        ),
      )
      .addSeparatorComponents(new SeparatorBuilder());
  }
  container.addTextDisplayComponents(
    new TextDisplayBuilder().setContent(
      '-# Lune-Bot · ForgeFuscator open-source engine',
    ),
  );
  return container;
}

function errorCard(message) {
  return new ContainerBuilder()
    .setAccentColor(ACCENT_ERROR)
    .addTextDisplayComponents(
      new TextDisplayBuilder().setContent(`## 🌙 Something went wrong\n${message}`),
    );
}

function v2Payload(container, attachment) {
  const payload = {
    components: [container],
    flags: MessageFlags.IsComponentsV2,
  };
  if (attachment) payload.files = [attachment];
  return payload;
}

// ------------------------------------------------------------------ helpers

async function downloadAttachment(attachment) {
  if (attachment.size > MAX_FILE_BYTES) {
    throw new Error(`File is too large (max ${MAX_FILE_BYTES / 1024} KB).`);
  }
  const name = (attachment.name || '').toLowerCase();
  if (!ALLOWED_EXTENSIONS.some((ext) => name.endsWith(ext))) {
    throw new Error('Only .lua, .luau or .txt files are supported.');
  }
  const response = await fetch(attachment.url);
  if (!response.ok) throw new Error('Could not download the attachment.');
  const text = await response.text();
  if (Buffer.byteLength(text, 'utf8') > MAX_FILE_BYTES) {
    throw new Error(`File is too large (max ${MAX_FILE_BYTES / 1024} KB).`);
  }
  return text;
}

function checkInlineSize(code) {
  if (Buffer.byteLength(code, 'utf8') > MAX_FILE_BYTES) {
    throw new Error(`Code is too large (max ${MAX_FILE_BYTES / 1024} KB).`);
  }
}

function baseName(name) {
  return (name || 'script').replace(/\.[^.]*$/, '');
}

async function handleObfuscate({ source, name, level, dialect }) {
  await ensureTools();
  const output = obfuscate(source, { level, dialect });
  const fileName = `${baseName(name)}.lune.lua`;
  const attachment = new AttachmentBuilder(Buffer.from(output, 'utf8'), { name: fileName });
  const card = resultCard({
    title: 'Obfuscated',
    lines: [
      `**Dialect:** ${dialect}`,
      `**Level:** ${level}`,
      `**Size:** ${(Buffer.byteLength(source, 'utf8') / 1024).toFixed(1)} KB → ${(Buffer.byteLength(output, 'utf8') / 1024).toFixed(1)} KB`,
    ],
    fileName,
    preview: previewLines(output),
  });
  return v2Payload(card, attachment);
}

async function handleLog({ source, name }) {
  const output = await runLogger(source);
  const fileName = `${baseName(name)}.logged.lua`;
  const attachment = new AttachmentBuilder(Buffer.from(output, 'utf8'), { name: fileName });
  const card = resultCard({
    title: 'Environment log',
    lines: [
      'Recorded with the legacy Kolenv logger (old community version).',
      `**Output:** ${(Buffer.byteLength(output, 'utf8') / 1024).toFixed(1)} KB`,
    ],
    fileName,
    preview: previewLines(output),
  });
  return v2Payload(card, attachment);
}

// ------------------------------------------------------------------ commands

const levelOption = (option) => option
  .setName('level')
  .setDescription('Obfuscation level')
  .addChoices(
    { name: 'Minimum', value: 'minimum' },
    { name: 'Normal', value: 'normal' },
    { name: 'Maximum', value: 'maximum' },
  );

const dialectOption = (option) => option
  .setName('dialect')
  .setDescription('Script dialect (ForgeFuscator is Luau-only)')
  .addChoices(
    { name: 'Luau (Roblox)', value: 'luau' },
  );

const fileOption = (option) => option
  .setName('file')
  .setDescription('The .lua/.luau file');

const codeOption = (option) => option
  .setName('code')
  .setDescription('Or paste code directly');

const commands = [
  new SlashCommandBuilder()
    .setName('obf')
    .setDescription('Obfuscate a Luau script with ForgeFuscator')
    .addAttachmentOption(fileOption)
    .addStringOption(codeOption)
    .addStringOption(dialectOption)
    .addStringOption(levelOption),
  new SlashCommandBuilder()
    .setName('log')
    .setDescription('Record a script with the legacy environment logger')
    .addAttachmentOption(fileOption)
    .addStringOption(codeOption),
];

const client = new Client({
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMessages,
    GatewayIntentBits.MessageContent,
  ],
});

client.once(Events.ClientReady, async (readyClient) => {
  console.log(`Lune-Bot is online as ${readyClient.user.tag}`);
  const rest = new REST().setToken(token);
  await rest.put(Routes.applicationCommands(readyClient.user.id), {
    body: commands.map((command) => command.toJSON()),
  });
  console.log('Slash commands /obf and /log registered.');
});

client.on(Events.InteractionCreate, async (interaction) => {
  if (!interaction.isChatInputCommand()) return;
  if (interaction.commandName !== 'obf' && interaction.commandName !== 'log') return;
  await interaction.deferReply();
  try {
    const file = interaction.options.getAttachment('file');
    const code = interaction.options.getString('code');
    let source;
    let name = 'script.lua';
    if (file) {
      source = await downloadAttachment(file);
      name = file.name || name;
    } else if (code) {
      checkInlineSize(code);
      source = code;
    } else {
      await interaction.editReply(v2Payload(errorCard(
        'Attach a .lua/.luau file or paste code. Example: `/obf file:script.lua dialect:luau level:normal`',
      )));
      return;
    }
    const payload = interaction.commandName === 'obf'
      ? await handleObfuscate({
        source,
        name,
        level: parseLevel(interaction.options.getString('level')),
        dialect: parseDialect(interaction.options.getString('dialect')),
      })
      : await handleLog({ source, name });
    await interaction.editReply(payload);
  } catch (error) {
    await interaction.editReply(v2Payload(errorCard(error.message)));
  }
});

// Prefix commands:
//   .obf [lua|luajit|luau] [minimum|normal|maximum]  (+ file or code)
//   .log                                             (+ file or code)
client.on(Events.MessageCreate, async (message) => {
  if (message.author.bot) return;
  const match = message.content.match(/^\.(obf|log)\b\s*([\s\S]*)$/i);
  if (!match) return;
  const command = match[1].toLowerCase();
  let rest = (match[2] || '').trim();

  let level = 'normal';
  let dialect = 'luau';
  if (command === 'obf') {
    for (let i = 0; i < 2; i++) {
      const word = rest.match(/^(lua|luajit|luau|minimum|normal|maximum)\b\s*/i);
      if (!word) break;
      const value = word[1].toLowerCase();
      if (['lua', 'luajit', 'luau'].includes(value)) dialect = value;
      else level = value;
      rest = rest.slice(word[0].length).trim();
    }
  }

  const codeBlock = rest.match(/^```(?:lua|luau)?\n?([\s\S]*?)```$/i);
  const inline = codeBlock ? codeBlock[1].trim() : rest;

  try {
    let source;
    let name = 'script.lua';
    const attachment = message.attachments.first();
    if (attachment) {
      source = await downloadAttachment(attachment);
      name = attachment.name || name;
    } else if (inline) {
      checkInlineSize(inline);
      source = inline;
    } else {
      await message.reply(v2Payload(errorCard(
        command === 'obf'
          ? 'Attach a .lua/.luau file or paste code. Example: `.obf luau normal` with a file attached.'
          : 'Attach a .lua/.luau file or paste code. Example: `.log` with a file attached.',
      )));
      return;
    }
    const payload = command === 'obf'
      ? await handleObfuscate({ source, name, level, dialect })
      : await handleLog({ source, name });
    await message.reply(payload);
  } catch (error) {
    await message.reply(v2Payload(errorCard(error.message)));
  }
});

ensureTools().catch((error) => console.error('ForgeFuscator tools setup failed:', error.message));
client.login(token);
