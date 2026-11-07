#!/usr/bin/env node
'use strict';
/**
 * Prints a .env file as NUL-separated key/value pairs, for the shell scripts.
 *
 *   node backend/scripts/parse-env.js /path/to/.env
 *
 * The shell scripts (backup.sh, restore.sh) need the values in .env, and they
 * must be EXACTLY the values the app itself sees. Bash cannot read a .env
 * file the way the app does:
 *
 *   - `KEY=some value with spaces` is an assignment prefix for a command
 *     named "some" in bash, so the variable ends up unset.
 *   - `xargs` mangles the same line differently again.
 *   - an unquoted value ends at the first "#" in dotenv but not in bash.
 *
 * Any of those differences means the script encrypts the backup with a
 * different passphrase than the app believes it has - and the restore then
 * fails, or worse, silently produces ciphertext nobody can decrypt.
 *
 * So the file is parsed by dotenv itself: the very same parser server.js
 * uses. The bundled fallback below mirrors dotenv v16's LINE regex for the
 * rare case where node_modules is not installed.
 */
const fs = require('fs');
const path = require('path');

const file = process.argv[2];
if (!file) {
  process.stderr.write('usage: parse-env.js <file>\n');
  process.exit(2);
}

let src;
try {
  src = fs.readFileSync(file);
} catch (e) {
  process.stderr.write('cannot read ' + file + ': ' + e.message + '\n');
  process.exit(1);
}

// Prefer the installed dotenv so the values can never drift from the app's.
function parseWithDotenv(source) {
  const dotenvPath = path.join(__dirname, '..', '..', 'node_modules', 'dotenv');
  const dotenv = require(dotenvPath);
  return dotenv.parse(source);
}

// Mirrors dotenv v16's parser (MIT). Used only when dotenv is not installed.
function parseWithoutDotenv(source) {
  const LINE = /(?:^|^)\s*(?:export\s+)?([\w.-]+)(?:\s*=\s*?|:\s+?)(\s*'(?:\\'|[^'])*'|\s*"(?:\\"|[^"])*"|\s*`(?:\\`|[^`])*`|[^#\r\n]+)?\s*(?:#.*)?(?:$|$)/mg;
  const obj = {};
  let lines = source.toString().replace(/\r\n?/mg, '\n');
  let match;
  while ((match = LINE.exec(lines)) != null) {
    const key = match[1];
    let value = match[2] || '';
    value = value.trim();
    const maybeQuote = value[0];
    value = value.replace(/^(['"`])([\s\S]*)\1$/mg, '$2');
    if (maybeQuote === '"') {
      value = value.replace(/\\n/g, '\n').replace(/\\r/g, '\r');
    }
    obj[key] = value;
  }
  return obj;
}

let parsed;
try {
  parsed = parseWithDotenv(src);
} catch (e) {
  try {
    parsed = parseWithoutDotenv(src);
  } catch (e2) {
    process.stderr.write('cannot parse ' + file + ': ' + e2.message + '\n');
    process.exit(1);
  }
}

// NUL-separated so values containing spaces, newlines or quotes survive.
const out = [];
for (const key of Object.keys(parsed)) {
  out.push(key, parsed[key]);
}
process.stdout.write(out.join('\0') + '\0');
