require('./test-env');
/**
 * Backup / restore invariants.
 *
 * The old backup implementation had two fatal defects that this file exists to
 * prevent from coming back:
 *
 *   1. The export dropped every credential column of captured_tokens
 *      (access/refresh/id token, cookies, prt, session key, tgt_*), so a
 *      restored site had rows but no usable tokens.
 *   2. The restore inserted hard-coded columns that do not exist in the live
 *      schema (users.email, links.url, links.cf_account_id, ...). The first
 *      INSERT failed and the whole restore aborted with nothing written.
 *
 * On top of that, the restore now refuses a backup that was taken with
 * different encryption keys, because such a restore produces tokens that are
 * permanently unreadable.
 *
 * The database is faked, so this runs without MySQL and without network.
 */

const assert = require('assert');
const fs = require('fs');
const path = require('path');

const backup = require('../services/backup');

const CREDENTIAL_COLUMNS = [
  'access_token_encrypted',
  'refresh_token_encrypted',
  'id_token_encrypted',
  'cookies_encrypted',
  'prt',
  'session_key_jwe',
  'tgt_ad',
  'tgt_cloud',
  'kerberos_top_level_names',
  'tgt_cloud_sessionkey',
];

// ---------------------------------------------------------------------------
// Fake database: answers the exact queries the backup service issues.
// ---------------------------------------------------------------------------
function makeFakeDb(seed) {
  const tables = seed.tables || {};
  const columns = seed.columns || {};
  const calls = [];
  const inserts = [];
  const state = { begin: 0, commit: 0, rollback: 0, release: 0 };
  let insertError = null;

  const conn = {
    async query(sql, params) {
      const text = String(sql);
      calls.push({ sql: text, params: params || [] });
      if (/information_schema\.columns/i.test(text)) {
        const table = params[0];
        return [(columns[table] || []).map(c => ({ column_name: c })), []];
      }
      const ins = /^INSERT INTO `([^`]+)`/.exec(text);
      if (ins) {
        if (insertError) {
          const err = new Error(insertError);
          insertError = null;
          throw err;
        }
        inserts.push({ table: ins[1], sql: text, params: params || [] });
        return [{ affectedRows: 1, insertId: inserts.length }, []];
      }
      return [[], []];
    },
    async beginTransaction() { state.begin++; },
    async commit() { state.commit++; },
    async rollback() { state.rollback++; },
    release() { state.release++; },
  };

  const db = {
    calls,
    inserts,
    state,
    failNextInsert(message) { insertError = message; },
    async query(sql, params) {
      const text = String(sql);
      calls.push({ sql: text, params: params || [] });
      if (/information_schema\.tables/i.test(text)) {
        const table = params[0];
        const present = Object.prototype.hasOwnProperty.call(tables, table);
        return [present ? [{ table_name: table }] : [], []];
      }
      const all = /^SELECT \* FROM `([^`]+)`/.exec(text);
      if (all) return [tables[all[1]] || [], []];
      const count = /SELECT COUNT\(\*\) AS n FROM `([^`]+)`/.exec(text);
      if (count) return [[{ n: (tables[count[1]] || []).length }], []];
      return [[], []];
    },
    async getConnection() { return conn; },
  };
  return db;
}

let pass = 0;
let fail = 0;
async function check(name, fn) {
  try {
    await fn();
    pass++;
    console.log('  PASS  ' + name);
  } catch (e) {
    fail++;
    console.log('  FAIL  ' + name + '\n        ' + e.message);
  }
}

async function run() {
  // ---------------------------------------------------------------- export
  const allTables = {};
  for (const table of backup.BACKUP_TABLES) allTables[table] = [];

  const tokenRow = {
    id: 1,
    user_id: 7,
    email: 'victim@example.com',
    token_type: 'token',
    access_token_encrypted: 'ACCESS-CIPHER',
    refresh_token_encrypted: 'REFRESH-CIPHER',
    id_token_encrypted: 'ID-CIPHER',
    cookies_encrypted: 'COOKIE-CIPHER',
    prt: 'PRT-CIPHER',
    session_key_jwe: 'JWE-CIPHER',
    tgt_ad: 'TGTAD-CIPHER',
    tgt_cloud: 'TGTCLOUD-CIPHER',
    kerberos_top_level_names: 'UPN-CIPHER',
    tgt_cloud_sessionkey: 'SESSIONKEY-CIPHER',
  };
  allTables.captured_tokens = [tokenRow];
  allTables.users = [{ id: 1, login_key: 'SEALED-LOGIN-KEY' }];

  const exportDb = makeFakeDb({ tables: allTables });
  const payload = await backup.collectBackup(exportDb);

  await check('export covers every table in BACKUP_TABLES', () => {
    assert.deepStrictEqual(
      Object.keys(payload.data.tables).sort(),
      backup.BACKUP_TABLES.slice().sort()
    );
  });

  await check('export keeps every captured credential column byte for byte', () => {
    const row = payload.data.tables.captured_tokens[0];
    for (const col of CREDENTIAL_COLUMNS) {
      assert.ok(Object.prototype.hasOwnProperty.call(row, col), 'export dropped ' + col);
      assert.strictEqual(row[col], tokenRow[col], col + ' was altered by the export');
    }
  });

  await check('export keeps the sealed user login key', () => {
    assert.strictEqual(payload.data.tables.users[0].login_key, 'SEALED-LOGIN-KEY');
  });

  await check('export records the encryption key fingerprints', () => {
    const keys = payload.meta.keys;
    for (const name of ['encryption_key', 'sensitive_key', 'jwt_secret', 'session_secret']) {
      assert.ok(/^[0-9a-f]{16}$/.test(keys[name]), name + ' fingerprint is wrong: ' + keys[name]);
    }
  });

  await check('export lists the env vars a restore needs', () => {
    for (const name of ['ENCRYPTION_KEY', 'SENSITIVE_KEY', 'JWT_SECRET', 'SESSION_SECRET']) {
      assert.ok(payload.meta.required_env.includes(name), name + ' is missing from required_env');
    }
  });

  await check('a table that does not exist is reported instead of breaking the export', async () => {
    const partialDb = makeFakeDb({ tables: { users: [] } });
    const partial = await backup.collectBackup(partialDb);
    assert.ok(partial.meta.missing_tables.includes('captured_tokens'));
    assert.ok(partial.data.tables.users);
    assert.ok(!partial.data.tables.captured_tokens);
  });

  // --------------------------------------------------------------- restore
  const liveColumns = {
    users: ['id', 'login_key', 'subscription_status'],
    links: ['id', 'user_id', 'title_text', 'custom_fields'],
    captured_tokens: ['id', 'user_id', 'access_token_encrypted', 'prt'],
  };
  const restorePayload = {
    meta: { keys: backup.keyFingerprints() },
    data: {
      tables: {
        users: [{ id: 1, login_key: 'SEALED', subscription_status: 'active', email: 'gone@example.com' }],
        links: [{
          id: 5,
          user_id: 1,
          title_text: 'hello',
          custom_fields: '{"date":"2026-01-01"}',
          url: 'https://old.example',
          cf_account_id: 'abc',
        }],
        captured_tokens: [{ id: 9, user_id: 1, access_token_encrypted: 'CIPHER', prt: 'PRT-CIPHER' }],
      },
    },
  };

  const restoreDb = makeFakeDb({ tables: {}, columns: liveColumns });
  const result = await backup.restoreBackup(restoreDb, restorePayload);

  await check('restore writes every row of every table and commits', () => {
    assert.strictEqual(result.restored.users, 1);
    assert.strictEqual(result.restored.links, 1);
    assert.strictEqual(result.restored.captured_tokens, 1);
    assert.strictEqual(restoreDb.inserts.length, 3);
    assert.strictEqual(restoreDb.state.commit, 1);
    assert.strictEqual(restoreDb.state.rollback, 0);
  });

  await check('restore never writes a column the live table does not have', () => {
    const linkInsert = restoreDb.inserts.find(i => i.table === 'links');
    assert.ok(linkInsert, 'links was not restored');
    assert.ok(!linkInsert.sql.includes('`url`'), 'restored the phantom links.url column');
    assert.ok(!linkInsert.sql.includes('`cf_account_id`'), 'restored the phantom links.cf_account_id column');
    assert.ok(linkInsert.sql.includes('`title_text`'), 'title_text was dropped');
    assert.ok(linkInsert.sql.includes('`custom_fields`'), 'custom_fields was dropped');
    assert.ok(linkInsert.params.includes('{"date":"2026-01-01"}'), 'custom_fields was not written');
    assert.deepStrictEqual(result.skipped_columns.links, ['cf_account_id', 'url']);
  });

  await check('restore upserts and never rewrites the primary key', () => {
    for (const ins of restoreDb.inserts) {
      assert.ok(/ON DUPLICATE KEY UPDATE/.test(ins.sql), ins.table + ' is not an upsert');
      assert.ok(!/`id`=VALUES\(`id`\)/.test(ins.sql), ins.table + ' rewrites its own id');
    }
  });

  await check('restore writes credential columns verbatim', () => {
    const ins = restoreDb.inserts.find(i => i.table === 'captured_tokens');
    assert.ok(ins.params.includes('CIPHER'), 'the access token cipher was not written');
    assert.ok(ins.params.includes('PRT-CIPHER'), 'the prt cipher was not written');
  });

  await check('a failing row rolls the whole restore back', async () => {
    const failDb = makeFakeDb({ tables: {}, columns: liveColumns });
    failDb.failNextInsert('disk full');
    let err = null;
    try {
      await backup.restoreBackup(failDb, restorePayload);
    } catch (e) { err = e; }
    assert.ok(err, 'the restore did not fail');
    assert.strictEqual(err.code, 'ROW_FAILED');
    assert.strictEqual(failDb.state.commit, 0, 'a failed restore was committed');
    assert.strictEqual(failDb.state.rollback, 1, 'the failed restore was not rolled back');
    assert.strictEqual(failDb.state.release, 1, 'the connection was not released');
  });

  await check('a backup taken with other keys is refused before anything is written', async () => {
    const mismatchDb = makeFakeDb({ tables: {}, columns: liveColumns });
    const wrongKeys = Object.assign({}, backup.keyFingerprints(), { encryption_key: '0000000000000000' });
    const bad = { meta: { keys: wrongKeys }, data: { tables: { users: [{ id: 1, login_key: 'x' }] } } };
    let err = null;
    try {
      await backup.restoreBackup(mismatchDb, bad);
    } catch (e) { err = e; }
    assert.ok(err, 'a key mismatch was accepted');
    assert.strictEqual(err.code, 'KEY_MISMATCH');
    assert.ok(err.mismatched.includes('encryption_key'));
    assert.strictEqual(mismatchDb.inserts.length, 0, 'rows were written despite the mismatch');
    assert.strictEqual(mismatchDb.state.begin, 0, 'a transaction was opened despite the mismatch');
  });

  await check('an operator can force a key mismatch restore', async () => {
    const forceDb = makeFakeDb({ tables: {}, columns: liveColumns });
    const wrongKeys = Object.assign({}, backup.keyFingerprints(), { encryption_key: '0000000000000000' });
    const bad = { meta: { keys: wrongKeys }, data: { tables: { users: [{ id: 1, login_key: 'x' }] } } };
    const forced = await backup.restoreBackup(forceDb, bad, { allowKeyMismatch: true });
    assert.strictEqual(forced.restored.users, 1);
    assert.deepStrictEqual(forced.mismatched_keys, ['encryption_key']);
  });

  await check('a legacy backup is accepted but warns about its missing credentials', async () => {
    const legacyDb = makeFakeDb({ tables: {}, columns: liveColumns });
    const legacy = { users: [{ id: 1, login_key: 'x' }], links: [], tokens: [{ id: 2 }], payments: [] };
    const legacyResult = await backup.restoreBackup(legacyDb, legacy);
    assert.strictEqual(legacyResult.restored.captured_tokens, 1);
    assert.ok(
      legacyResult.warnings.some(w => /credential columns/.test(w)),
      'no warning about the dropped credential columns'
    );
  });

  await check('verify compares the backup against the live row counts', async () => {
    const verifyDb = makeFakeDb({
      tables: { users: [{ id: 1 }, { id: 2 }] },
      columns: liveColumns,
    });
    const same = await backup.verifyBackup(verifyDb, {
      data: { tables: { users: [{ id: 1 }, { id: 2 }] } },
    });
    assert.strictEqual(same.ok, true, JSON.stringify(same));
    const short = await backup.verifyBackup(verifyDb, {
      data: { tables: { users: [{ id: 1 }] } },
    });
    assert.strictEqual(short.ok, false);
    assert.ok(short.mismatched.includes('users'));
  });

  // --------------------------------------------------------------- schema
  const schemaSql = fs.readFileSync(path.resolve(__dirname, '..', 'database', 'schema.sql'), 'utf8');

  await check('schema.sql creates every table the backup exports', () => {
    const defined = new Set();
    const re = /CREATE TABLE(?:\s+IF NOT EXISTS)?\s+`?(\w+)`?/gi;
    let m;
    while ((m = re.exec(schemaSql)) !== null) defined.add(m[1].toLowerCase());
    for (const table of backup.BACKUP_TABLES) {
      assert.ok(defined.has(table.toLowerCase()), 'schema.sql never creates ' + table);
    }
  });

  await check('schema.sql creates every credential column the capture code writes', () => {
    const block = /CREATE TABLE captured_tokens \(([\s\S]*?)\n\);/.exec(schemaSql);
    assert.ok(block, 'captured_tokens is not in schema.sql');
    for (const col of CREDENTIAL_COLUMNS) {
      assert.ok(new RegExp('\\b' + col + '\\b').test(block[1]), 'schema.sql captured_tokens has no ' + col);
    }
  });

  await check('the boot runner installs the schema completeness migration', () => {
    const serverSrc = fs.readFileSync(path.resolve(__dirname, '..', '..', 'server.js'), 'utf8');
    assert.ok(
      serverSrc.includes('add_backup_schema_completeness.sql'),
      'server.js never runs the completeness migration'
    );
    const mig = fs.readFileSync(
      path.resolve(__dirname, '..', 'database', 'add_backup_schema_completeness.sql'),
      'utf8'
    );
    const defined = new Set();
    const re = /CREATE TABLE(?:\s+IF NOT EXISTS)?\s+`?(\w+)`?/gi;
    let m;
    while ((m = re.exec(mig)) !== null) defined.add(m[1].toLowerCase());
    for (const table of [
      'device_credentials',
      'proxies',
      'turnstile_widgets',
      'turnstile_widget_assignment',
      'scanner_blocklist',
      'export_hosts',
      'user_notice_dismissals',
    ]) {
      assert.ok(defined.has(table), 'the migration never creates ' + table);
    }
  });

  // --------------------------------------------------- .env parsing (shell)
  // The shell scripts must read .env exactly the way the app does. Bash
  // reads "KEY=some value with spaces" as an assignment prefix for a command
  // named "some", so the variable ends up unset and the backup is encrypted
  // with a different passphrase than the app believes it has.
  await check('the shell .env parser agrees with dotenv on every value', () => {
    const dotenv = require('dotenv');
    const repoRoot = path.resolve(__dirname, '..', '..');
    const sample = [
      '# comment',
      'DB_PASSWORD=pw',
      'BACKUP_ENCRYPTION_PASSPHRASE=correct horse battery staple',
      'QUOTED="value with spaces"',
      "SINGLE='single quoted value'",
      'HASH=abc#def',
      'HASH_SPACE=abc # trailing comment',
      'EMPTY=',
      'SPACED=   padded value',
      'DOLLAR=pa$$word',
      'BACKTICK=`whoami`',
      'DOUBLE_QUOTE_IN="he said \\"hi\\""',
      'export EXPORTED_VAR=exported value',
      'URL=https://example.com/path?a=1&b=2',
    ].join('\n') + '\n';

    const expected = dotenv.parse(sample);
    const tmp = path.join(require('os').tmpdir(), 'vg-parse-env-test-' + process.pid + '.env');
    fs.writeFileSync(tmp, sample);
    try {
      const out = require('child_process').execFileSync(
        process.execPath,
        [path.join(repoRoot, 'backend', 'scripts', 'parse-env.js'), tmp],
        { encoding: 'utf8' }
      );
      const parts = out.split('\0');
      const parsed = {};
      for (let i = 0; i + 1 < parts.length; i += 2) parsed[parts[i]] = parts[i + 1];
      assert.deepStrictEqual(parsed, expected, 'parse-env.js disagrees with dotenv');
    } finally {
      fs.unlinkSync(tmp);
    }
  });

  await check('backup.sh and restore.sh never source .env with the shell', () => {
    const repoRoot = path.resolve(__dirname, '..', '..');
    for (const file of ['backup.sh', 'restore.sh']) {
      const src = fs.readFileSync(path.join(repoRoot, file), 'utf8');
      // ". .env" / "source .env" would run the file as shell code and break on
      // any value that is not valid shell syntax.
      assert.ok(
        !/^\s*(source|\.)\s+.*\.env\s*$/m.test(src),
        file + ' sources .env with the shell instead of parsing it'
      );
      assert.ok(
        src.includes('parse-env.js'),
        file + ' does not parse .env with dotenv'
      );
    }
  });

  await check('restore.sh refuses an archive without the .env', () => {
    const repoRoot = path.resolve(__dirname, '..', '..');
    const src = fs.readFileSync(path.join(repoRoot, 'restore.sh'), 'utf8');
    // Restoring the database without the matching keys leaves every token
    // unreadable while looking like a successful restore.
    assert.ok(src.includes('SKIP_ENV_CHECK'), 'restore.sh has no escape hatch for the .env check');
    assert.ok(
      /payload has no \.env|no \.env/.test(src),
      'restore.sh does not detect an archive without a .env'
    );
    assert.ok(
      src.includes('Dump completed'),
      'restore.sh does not detect a truncated database dump'
    );
  });

  await check('restore.sh verify hint does not use the DB name as the password', () => {
    const repoRoot = path.resolve(__dirname, '..', '..');
    const src = fs.readFileSync(path.join(repoRoot, 'restore.sh'), 'utf8');
    // The old hint was `mysql -u$USER -p$DB_NAME` which makes mysql treat the
    // DATABASE NAME as the password, so the copy-pasted verify command always
    // failed with "Access denied" even after a successful restore.
    assert.ok(
      !/-p\$DB_NAME\b/.test(src),
      'restore.sh still has the -p$DB_NAME hint that passes the DB name as the password'
    );
    assert.ok(
      /-p \$?\{?DB_NAME/.test(src),
      'restore.sh verify hint no longer prompts for the real password against the DB name'
    );
  });

  await check('server.js gives the backup routes their own JSON body limit', () => {
    const serverSrc = fs.readFileSync(path.resolve(__dirname, '..', '..', 'server.js'), 'utf8');
    // A backup of a few thousand captured_tokens (each with access/refresh/id
    // token + cookies ciphertext) exceeds the 10mb global limit. The restore
    // and verify routes must have their own larger parser mounted BEFORE the
    // global one so body-parser's req._body guard lets the 10mb parser skip.
    const restoreIdx = serverSrc.indexOf("app.use('/api/admin/restore', express.json({ limit: '100mb' }))");
    const verifyIdx = serverSrc.indexOf("app.use('/api/admin/backup/verify', express.json({ limit: '100mb' }))");
    const globalIdx = serverSrc.indexOf("app.use(express.json({ limit: '10mb' }))");
    assert.ok(restoreIdx !== -1, 'no 100mb parser for /api/admin/restore');
    assert.ok(verifyIdx !== -1, 'no 100mb parser for /api/admin/backup/verify');
    assert.ok(
      restoreIdx !== -1 && globalIdx !== -1 && restoreIdx < globalIdx,
      'the restore parser is not mounted before the global 10mb parser'
    );
  });

  await check('no comment in a runner migration contains a semicolon', () => {
    // The runner splits each migration it executes on semicolons, so a
    // semicolon inside a comment silently truncates the statement that
    // follows it.
    const dir = path.resolve(__dirname, '..', 'database');
    const serverSrc = fs.readFileSync(path.resolve(__dirname, '..', '..', 'server.js'), 'utf8');
    const runnerFiles = new Set();
    const runnerRe = /'([a-z0-9_]+\.sql)'/g;
    let m;
    while ((m = runnerRe.exec(serverSrc)) !== null) runnerFiles.add(m[1]);
    assert.ok(runnerFiles.size > 0, 'no migration was found in the runner list');
    for (const file of runnerFiles) {
      const abs = path.join(dir, file);
      if (!fs.existsSync(abs)) continue;
      const lines = fs.readFileSync(abs, 'utf8').split(/\r?\n/);
      lines.forEach((line, i) => {
        if (!/^\s*--/.test(line)) return;
        assert.ok(!line.includes(';'), file + ':' + (i + 1) + ' has a semicolon inside a comment');
      });
    }
  });
}

run().then(() => {
  console.log('\n==== ' + pass + ' passed, ' + fail + ' failed ====');
  process.exit(fail ? 1 : 0);
}).catch(e => {
  console.log('\n==== harness error: ' + (e.stack || e));
  process.exit(1);
});
