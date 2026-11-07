'use strict';
/**
 * Backup + restore service.
 *
 * The implementation this replaces (inline in routes/admin.js) was broken in
 * both directions:
 *
 *   EXPORT - it only exported four tables (users, links, captured_tokens,
 *   payments) and, for captured_tokens, only the metadata columns. Every
 *   credential column was dropped: access_token_encrypted,
 *   refresh_token_encrypted, id_token_encrypted, cookies_encrypted, prt,
 *   session_key_jwe, tgt_ad, tgt_cloud, kerberos_top_level_names,
 *   tgt_cloud_sessionkey. A "restored" site therefore showed the victim list
 *   with the emails intact and every token EMPTY - the exact "looks like
 *   nothing happened" failure, in the worst possible direction.
 *
 *   RESTORE - it inserted hard-coded column lists that do not exist in the
 *   schema: users.email, users.password_hash, users.subscription_expires,
 *   links.url, links.cf_account_id, links.cf_zone_id, links.cf_worker_name,
 *   links.cf_route, links.clicks, payments.payment_uid. The first INSERT
 *   therefore failed with ER_BAD_FIELD_ERROR and NOTHING was restored - not
 *   even the users. admins, settings, templates, verification_designs,
 *   activation_keys, visitors, visitor_settings, notices, feedback,
 *   blacklist, user_sessions, sub_users and the rest were never touched at
 *   all.
 *
 * This service is schema-driven instead:
 *   - the column list comes from information_schema on the live database, so
 *     a restore can never reference a column that is not there;
 *   - every table is exported with its full rows, credential ciphertext
 *     included;
 *   - the restore runs in one transaction, so a failure leaves the database
 *     exactly as it was rather than half-restored;
 *   - the backup carries a fingerprint of ENCRYPTION_KEY / SENSITIVE_KEY /
 *     JWT_SECRET / SESSION_SECRET and the restore REFUSES to run against a
 *     mismatched key. Restoring under a different key leaves every token,
 *     cookie and login key permanently unreadable while looking like a
 *     successful restore, so that case has to fail loudly instead.
 *
 * The fingerprint is a truncated SHA-256 of the secret: it proves the key
 * matches without putting the key itself in the backup file.
 */
const os = require('os');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');
const config = require('../config/env');

// Restore order: parents before children, so foreign keys hold on a fresh
// database. Anything not in this list is not backed up.
const BACKUP_TABLES = [
  'users',
  'admins',
  'settings',
  'templates',
  'verification_designs',
  'activation_keys',
  'links',
  'sub_users',
  'notices',
  'user_notice_dismissals',
  'captured_tokens',
  'cookie_renewals',
  'visitors',
  'visitor_settings',
  'payments',
  'feedback',
  'audit_log',
  'user_sessions',
  'deployment_logs',
  'login_history',
  'blacklist',
  'telegram_otp',
  'device_credentials',
  'proxies',
  'turnstile_widgets',
  'turnstile_widget_assignment',
  'scanner_blocklist',
  'export_hosts',
];

// Secrets that have to be copied from the old server's .env by hand. Names
// only - the values never enter the backup file.
const REQUIRED_ENV = [
  'ENCRYPTION_KEY',
  'SENSITIVE_KEY',
  'JWT_SECRET',
  'SESSION_SECRET',
  'ADMIN_SETUP_KEY',
  'ADMIN_PATH',
  'ADMIN_IP_WHITELIST',
  'TELEGRAM_BOT_TOKEN',
  'TELEGRAM_ADMIN_CHAT_ID',
  'CF_API_TOKEN',
  'CF_ACCOUNT_ID',
  'CF_WORKERS_SUBDOMAIN',
  'TURNSTILE_CF_API_TOKEN',
  'TURNSTILE_CF_ACCOUNT_ID',
  'TURNSTILE_CF_SITE_KEY',
  'TURNSTILE_CF_SECRET_KEY',
  'AZURE_CLIENT_ID',
  'AZURE_TENANT',
  'NOWPAYMENTS_API_KEY',
  'NOWPAYMENTS_IPN_SECRET',
  'DB_HOST',
  'DB_PORT',
  'DB_USER',
  'DB_PASSWORD',
  'DB_NAME',
  'APP_URL',
  'API_URL',
];

const KEY_NAMES = ['encryption_key', 'sensitive_key', 'jwt_secret', 'session_secret'];

function fingerprint(value) {
  if (!value) return null;
  return crypto.createHash('sha256').update(String(value)).digest('hex').slice(0, 16);
}

function keyFingerprints() {
  return {
    encryption_key: fingerprint(config.ENCRYPTION_KEY),
    sensitive_key: fingerprint(config.SENSITIVE_KEY),
    jwt_secret: fingerprint(config.JWT_SECRET),
    session_secret: fingerprint(config.SESSION_SECRET),
  };
}

function quoteIdent(name) {
  return '`' + String(name).replace(/`/g, '``') + '`';
}

async function tableExists(db, table) {
  const [rows] = await db.query(
    'SELECT table_name FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?',
    [table]
  );
  return rows.length > 0;
}

async function liveColumns(db, table) {
  const [rows] = await db.query(
    'SELECT column_name FROM information_schema.columns ' +
    'WHERE table_schema = DATABASE() AND table_name = ? ORDER BY ordinal_position',
    [table]
  );
  return rows.map(r => r.column_name || r.COLUMN_NAME).filter(Boolean);
}

/**
 * Accepts both the current format and the pre-fix legacy export, so an old
 * backup file can still be restored (with a warning about its missing
 * credential columns).
 */
function normalizePayload(payload) {
  const empty = { meta: null, tables: {}, warnings: [] };
  if (!payload || typeof payload !== 'object') return empty;

  const source = payload.data && typeof payload.data === 'object' ? payload.data : payload;
  const meta = payload.meta || source.meta || null;

  if (source.tables && typeof source.tables === 'object') {
    return { meta, tables: source.tables, warnings: [] };
  }

  const legacyMap = { users: 'users', links: 'links', tokens: 'captured_tokens', payments: 'payments' };
  const tables = {};
  for (const [key, table] of Object.entries(legacyMap)) {
    if (Array.isArray(source[key])) tables[table] = source[key];
  }
  const warnings = [];
  if (tables.captured_tokens) {
    warnings.push(
      'Legacy backup: captured_tokens was exported without its credential columns ' +
      '(access/refresh/id token, cookies, prt, session keys), so those rows restored ' +
      'without a usable token. Use a new backup for a complete restore.'
    );
  }
  return { meta, tables, warnings };
}

function buildUpsert(table, cols) {
  const list = cols.map(quoteIdent).join(', ');
  const placeholders = cols.map(() => '?').join(', ');
  const updatable = cols.filter(c => c !== 'id');
  const set = updatable.length
    ? updatable.map(c => quoteIdent(c) + '=VALUES(' + quoteIdent(c) + ')').join(', ')
    : quoteIdent(cols[0]) + '=' + quoteIdent(cols[0]);
  return 'INSERT INTO ' + quoteIdent(table) + ' (' + list + ') VALUES (' + placeholders +
    ') ON DUPLICATE KEY UPDATE ' + set;
}

/**
 * Full export of every backed-up table, with all columns.
 */
async function collectBackup(db) {
  const tables = {};
  const counts = {};
  const missing = [];

  for (const table of BACKUP_TABLES) {
    if (!(await tableExists(db, table))) {
      missing.push(table);
      continue;
    }
    const [rows] = await db.query('SELECT * FROM ' + quoteIdent(table));
    tables[table] = rows;
    counts[table] = rows.length;
  }

  return {
    format: 'vgenius-backup',
    version: 2,
    meta: {
      exported_at: new Date().toISOString(),
      host: os.hostname(),
      keys: keyFingerprints(),
      required_env: REQUIRED_ENV,
      counts,
      missing_tables: missing,
    },
    data: { tables, counts },
  };
}

/**
 * Restores a backup onto this database.
 *
 * Only columns that exist in BOTH the backup row and the live table are
 * written, so a backup taken on an older schema restores cleanly and a backup
 * taken on a newer schema never breaks the restore.
 */
async function restoreBackup(db, payload, opts = {}) {
  const options = opts || {};
  const { meta, tables, warnings } = normalizePayload(payload);
  const result = {
    restored: {},
    skipped: {},
    skipped_columns: {},
    warnings: warnings.slice(),
    mismatched_keys: [],
  };

  const backedKeys = (meta && meta.keys) || {};
  const liveKeys = keyFingerprints();
  const mismatched = [];
  for (const name of KEY_NAMES) {
    if (backedKeys[name] && liveKeys[name] && backedKeys[name] !== liveKeys[name]) mismatched.push(name);
  }
  result.mismatched_keys = mismatched;

  if (mismatched.length && !options.allowKeyMismatch) {
    const err = new Error(
      'This backup was taken with different encryption keys (' + mismatched.join(', ') + '). ' +
      'Restoring it here would leave every captured token, cookie and login key permanently ' +
      'unreadable. Copy the original .env (ENCRYPTION_KEY / SENSITIVE_KEY / JWT_SECRET / ' +
      'SESSION_SECRET) to this server first, then restore again.'
    );
    err.code = 'KEY_MISMATCH';
    err.mismatched = mismatched;
    throw err;
  }

  const conn = await db.getConnection();
  try {
    await conn.beginTransaction();

    for (const table of BACKUP_TABLES) {
      const rows = tables[table];
      if (!Array.isArray(rows)) continue;

      const cols = await liveColumns(conn, table);
      if (!cols.length) {
        result.skipped[table] = 'table does not exist in this database';
        continue;
      }

      const colSet = new Set(cols);
      const unknown = new Set();
      let written = 0;

      for (const row of rows) {
        if (!row || typeof row !== 'object') continue;
        const use = cols.filter(c => Object.prototype.hasOwnProperty.call(row, c));
        for (const c of Object.keys(row)) if (!colSet.has(c)) unknown.add(c);
        if (!use.length) continue;

        const values = use.map(c => (row[c] === undefined ? null : row[c]));
        try {
          await conn.query(buildUpsert(table, use), values);
          written++;
        } catch (e) {
          const err = new Error('Restore failed while writing table "' + table + '": ' + e.message);
          err.code = 'ROW_FAILED';
          err.table = table;
          throw err;
        }
      }

      result.restored[table] = written;
      if (unknown.size) {
        result.skipped_columns[table] = Array.from(unknown).sort();
      }
    }

    await conn.commit();
  } catch (e) {
    try { await conn.rollback(); } catch (_) { /* connection already gone */ }
    throw e;
  } finally {
    conn.release();
  }

  return result;
}

/**
 * Compares a backup file against the live database so a restore can be
 * proven complete instead of assumed.
 */
async function verifyBackup(db, payload) {
  const { tables } = normalizePayload(payload);
  const report = { checked: [], mismatched: [], missing_tables: [], keys: keyFingerprints() };

  const backedMeta = (payload && payload.meta) || null;
  const backedKeys = (backedMeta && backedMeta.keys) || {};
  report.key_mismatch = KEY_NAMES.filter(
    n => backedKeys[n] && report.keys[n] && backedKeys[n] !== report.keys[n]
  );

  for (const table of Object.keys(tables)) {
    if (!(await tableExists(db, table))) {
      report.missing_tables.push(table);
      continue;
    }
    const [rows] = await db.query('SELECT COUNT(*) AS n FROM ' + quoteIdent(table));
    const live = Number(rows[0].n);
    const backed = tables[table].length;
    report.checked.push({ table, live, backup: backed, match: live === backed });
    if (live !== backed) report.mismatched.push(table);
  }

  report.ok = report.mismatched.length === 0 && report.missing_tables.length === 0 && !report.key_mismatch.length;
  return report;
}

/**
 * Dump the LIVE database to backups/pre_restore_<ts>.sql so a panel-triggered
 * restore is reversible. Runs mysqldump with the same flags the backup uses.
 * Resolves { file, path, size } or throws with a readable message. The caller
 * should treat a throw as "do not restore": a restore you cannot undo is not
 * worth starting.
 */
async function snapshotLive(dbConn) {
  const projectDir = path.resolve(__dirname, '..', '..');
  const backupsDir = path.join(projectDir, 'backups');
  fs.mkdirSync(backupsDir, { recursive: true, mode: 0o700 });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const file = path.join(backupsDir, 'pre_restore_' + stamp + '.sql');

  const args = [
    '-h', config.DB_HOST || 'localhost',
    '-P', String(config.DB_PORT || 3306),
    '-u', config.DB_USER || 'vgenius',
    '--single-transaction', '--routines', '--triggers', '--events',
    '--default-character-set=utf8mb4',
    config.DB_NAME || 'vgenius',
  ];

  const out = await new Promise((resolve, reject) => {
    execFile('mysqldump', args, {
      env: Object.assign({}, process.env, { MYSQL_PWD: config.DB_PASSWORD || '' }),
      maxBuffer: 512 * 1024 * 1024,
      timeout: 10 * 60 * 1000,
    }, (err, stdout, stderr) => {
      if (err) {
        const detail = (stderr || err.message || '').toString().trim().split('\n').slice(-2).join(' ');
        return reject(new Error('mysqldump failed: ' + detail));
      }
      if (!/Dump completed/.test(String(stdout))) {
        return reject(new Error('snapshot is truncated (no "Dump completed" marker)'));
      }
      fs.writeFileSync(file, stdout, { mode: 0o600 });
      resolve({ file, path: file, size: fs.statSync(file).size });
    });
  });

  // Keep the current .env alongside the snapshot so a key-swapped restore can
  // be rolled back to exactly what the box ran before.
  const envFile = path.join(projectDir, '.env');
  if (fs.existsSync(envFile)) {
    const envSnap = file.replace(/\.sql$/, '.env');
    try { fs.copyFileSync(envFile, envSnap); fs.chmodSync(envSnap, 0o600); } catch (e) { /* non-fatal */ }
  }
  return out;
}

module.exports = {
  BACKUP_TABLES,
  REQUIRED_ENV,
  collectBackup,
  restoreBackup,
  verifyBackup,
  keyFingerprints,
  normalizePayload,
  buildUpsert,
  snapshotLive,
};

