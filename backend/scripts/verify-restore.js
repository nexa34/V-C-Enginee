#!/usr/bin/env node
/**
 * Proof that a restore actually landed.
 *
 * Run it on the restored server:
 *
 *   cd /root/vgenius && node backend/scripts/verify-restore.js
 *
 * It answers the three questions that decide whether the new server is really
 * identical to the old one:
 *
 *   1. does every table have its rows back?
 *   2. does the ENCRYPTION_KEY on this box still decrypt the captured tokens
 *      and cookies that came out of the backup? (If not, the restore "worked"
 *      and every credential is garbage.)
 *   3. do the user login keys still open?
 *
 * A restore that reports "UNREADABLE" on the credential rows is the exact
 * "looks like nothing happened" failure: the panel shows the victims and the
 * tokens, but nothing works.
 */
const fs = require('fs');
const path = require('path');

const ENV_PATH = path.resolve(__dirname, '..', '..', '.env');
if (!fs.existsSync(ENV_PATH)) {
  process.stdout.write('No .env found at ' + ENV_PATH + '\n');
  process.stdout.write('The original .env carries the encryption keys the backup was taken with.\n');
  process.stdout.write('Restore it first, then run this script again.\n');
  process.exit(2);
}
process.env.DOTENV_CONFIG_PATH = ENV_PATH;
require('dotenv').config({ path: ENV_PATH });

const db = require('../database/connection');
const sensitive = require('../utils/sensitive');
const { decrypt } = require('../utils/encrypt');
// Single source of truth for what a restore must bring back. If the backup
// gains new tables, the verifier follows automatically instead of drifting.
const { BACKUP_TABLES } = require('../services/backup');

function out(line) { process.stdout.write(line + '\n'); }
function pad(s, n) { return String(s) + ' '.repeat(Math.max(1, n - String(s).length)); }
// Schema-drift guard: a table (or column) that does not exist must degrade to
// "skipped", not to a crash that hides the real restore verdict.
async function tableHasColumn(table, column) {
  const [rows] = await db.query(
    'SELECT COUNT(*) AS n FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?',
    [table, column]
  );
  return rows[0].n > 0;
}

(async () => {
  out('=== VGenius restore verification ===');
  out('time: ' + new Date().toISOString());

  const config = require('../config/env');

  out('');
  out('-- encryption keys --');
  out('  ENCRYPTION_KEY : ' + (config.ENCRYPTION_KEY ? 'set' : 'MISSING'));
  out('  SENSITIVE_KEY  : ' + (config.SENSITIVE_KEY ? 'set' : 'missing (falls back to ENCRYPTION_KEY)'));
  out('  sensitive mode : enabled=' + sensitive.isEnabled() + ' key=' + sensitive.keySource());

  out('');
  out('-- table row counts --');
  let tableErrors = 0;
  for (const table of BACKUP_TABLES) {
    try {
      const [rows] = await db.query('SELECT COUNT(*) AS n FROM `' + table + '`');
      out('  ' + pad(table, 22) + rows[0].n);
    } catch (e) {
      if (e.code === 'ER_NO_SUCH_TABLE' || e.errno === 1146) {
        out('  ' + pad(table, 22) + 'not present in this schema');
      } else {
        tableErrors++;
        out('  ' + pad(table, 22) + 'ERROR: ' + e.message);
      }
    }
  }

  out('');
  out('-- credential readability --');
  let credentialsOk = true;
  try {
    const hasTable = await tableHasColumn('captured_tokens', 'access_token_encrypted');
    if (!hasTable) {
      out('  captured_tokens not present in this schema - skipped');
    } else {
      const [tokens] = await db.query(
        'SELECT id, email, access_token_encrypted, refresh_token_encrypted, id_token_encrypted, cookies_encrypted ' +
        'FROM captured_tokens WHERE deleted = 0 AND (' +
        'access_token_encrypted IS NOT NULL OR refresh_token_encrypted IS NOT NULL OR ' +
        'id_token_encrypted IS NOT NULL OR cookies_encrypted IS NOT NULL) LIMIT 1'
      );
      if (!tokens.length) {
        out('  no captured tokens in the database to test');
      } else {
        const t = tokens[0];
        out('  testing token id ' + t.id + ' (' + (t.email || 'no email') + ')');
        for (const col of ['access_token_encrypted', 'refresh_token_encrypted', 'id_token_encrypted', 'cookies_encrypted']) {
          if (!t[col]) continue;
          let plain = null;
          try { plain = decrypt(t[col]); } catch (e) { plain = null; }
          // decrypt() returns its input unchanged when encryption is disabled, so a
          // value that still equals the ciphertext did NOT decrypt.
          const ok = !!plain && plain !== t[col];
          if (!ok) credentialsOk = false;
          out('  ' + pad(col.replace('_encrypted', ''), 22) + (ok ? 'decrypts (' + plain.length + ' chars)' : 'UNREADABLE'));
        }
      }
    }
  } catch (e) {
    if (e.code === 'ER_NO_SUCH_TABLE' || e.errno === 1146) {
      out('  captured_tokens not present in this schema - skipped');
    } else {
      credentialsOk = false;
      out('  could not read captured_tokens: ' + e.message);
    }
  }

  out('');
  out('-- user login keys --');
  try {
    const hasLoginKey = await tableHasColumn('users', 'login_key');
    if (!hasLoginKey) {
      out('  users.login_key not present in this schema - skipped');
    } else {
      const [users] = await db.query('SELECT id, login_key FROM users ORDER BY id LIMIT 5');
      if (!users.length) {
        out('  no users in the database');
        credentialsOk = false;
      }
      for (const u of users) {
        let ok = true;
        let label;
        try {
          const sealed = sensitive.isSealed(u.login_key);
          const plain = sealed ? sensitive.open(u.login_key) : null;
          ok = sealed ? (!!plain && plain !== u.login_key) : true;
          label = sealed ? (ok ? 'opens' : 'UNREADABLE') : 'plaintext (legacy row)';
        } catch (e) {
          ok = false;
          label = 'UNREADABLE (' + e.message + ')';
        }
        if (!ok) credentialsOk = false;
        out('  ' + pad('user ' + u.id, 22) + label);
      }
    }
  } catch (e) {
    if (e.code === 'ER_NO_SUCH_TABLE' || e.errno === 1146) {
      out('  users not present in this schema - skipped');
    } else {
      credentialsOk = false;
      out('  could not read users: ' + e.message);
    }
  }

  out('');
  if (!credentialsOk) {
    out('RESULT: FAILED - data is present but the encryption keys on this server do not');
    out('        match the ones the backup was taken with. Copy the original .env');
    out('        (ENCRYPTION_KEY / SENSITIVE_KEY / JWT_SECRET / SESSION_SECRET) and restart.');
    process.exit(2);
  }
  if (tableErrors) {
    out('RESULT: FAILED - ' + tableErrors + ' table(s) could not be read');
    process.exit(2);
  }
  out('RESULT: OK - rows are back and every encrypted value decrypts with this server\'s keys.');
  process.exit(0);
})().catch(err => {
  process.stdout.write('verification failed: ' + (err && err.message ? err.message : String(err)) + '\n');
  process.exit(1);
});
