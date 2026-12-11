require('./test-env');
/**
 * Admin first-run setup route.
 *
 * Regression guard for the bug that made this endpoint a dead end from the
 * browser: backend/routes/auth.js registered POST /admin-setup TWICE, and the
 * first (a no-op stub that neither called next() nor responded) shadowed the
 * real implementation. Express runs the first matching handler, so the request
 * simply hung - no response, no error - and the setup page's
 * `await fetch(...)` never resolved. The operator clicked "Create Admin
 * Account" and nothing at all happened.
 *
 * Static + behavioural: exactly one matching route layer must exist, and the
 * endpoint must actually answer (a hang is a failure, not a timeout excuse).
 */
const express = require('express');
const http = require('http');
const assert = require('assert');

const CONN_PATH = require.resolve('../database/connection');
const AUTH_PATH = require.resolve('../routes/auth');

let countResult = 0;
const inserts = [];
const fakeDb = {
  async query(sql, params) {
    const s = String(sql).replace(/\s+/g, ' ').trim();
    if (/^SELECT COUNT\(\*\) as count FROM admins/i.test(s)) return [[{ count: countResult }]];
    if (/^INSERT INTO admins/i.test(s)) {
      inserts.push({ sql: s, params: Array.isArray(params) && Array.isArray(params[1]) ? params[1] : params });
      return [{ insertId: 1 }];
    }
    if (/^UPDATE admins/i.test(s)) return [{ affectedRows: 1 }];
    if (/^INSERT INTO login_history/i.test(s)) return [{ insertId: 1 }];
    if (/^SHOW COLUMNS/i.test(s)) return [[]];
    return [[]];
  },
  sealDet: (v) => v,
  open: (v) => v,
  sensitive: {},
  openUser: (r) => r,
};
require.cache[CONN_PATH] = { id: CONN_PATH, filename: CONN_PATH, loaded: true, exports: fakeDb };

const authRouter = require(AUTH_PATH);

let pass = 0, fail = 0;
function check(name, cond, extra) {
  if (cond) { pass++; process.stdout.write('  PASS  ' + name + '\n'); }
  else { fail++; process.stdout.write('  FAIL  ' + name + (extra ? ' -> ' + extra : '') + '\n'); }
}

// ---------- static: the shadowing stub must not come back ----------
process.stdout.write('\n── admin-setup: route registration ──');
const layers = authRouter.stack.filter((l) => l.route && l.route.path === '/admin-setup');
check('exactly ONE POST /admin-setup layer', layers.length === 1,
  'found ' + layers.length + ' (' + layers.map((l) => Object.keys(l.route.methods).join(',')).join(' ') + ')');
check('that layer is a POST', layers.length === 1 && !!layers[0].route.methods.post, 'methods');
check('handler body is the real implementation (queries admins)',
  layers.length === 1 && /SELECT COUNT/.test(String(layers[0].route.stack[0].handle)),
  layers.length === 1 ? String(layers[0].route.stack[0].handle).replace(/\s+/g, ' ').slice(0, 70) : 'no layer');

// ---------- behavioural: the endpoint must ANSWER ----------
process.stdout.write('\n── admin-setup: behaviour ──');
const app = express();
app.use(express.json());
app.use('/api/auth', authRouter);
const server = http.createServer(app);

function start() {
  return new Promise((res) => server.listen(0, '127.0.0.1', () => res(server.address().port)));
}
function post(port, body) {
  return Promise.race([
    fetch('http://127.0.0.1:' + port + '/api/auth/admin-setup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    }).then(async (r) => ({ status: r.status, json: await r.json().catch(() => null) })),
    // A no-op handler never answers; treat that as a hard failure.
    new Promise((res) => setTimeout(() => res({ status: 0, json: null, hung: true }), 15000)),
  ]);
}

(async () => {
  const port = await start();
  const setupKey = process.env.ADMIN_SETUP_KEY;
  const good = { email: 'operator@example.invalid', password: 'CorrectHorseBattery9', setup_key: setupKey };

  let r = await post(port, good);
  check('happy path: responds 200 (does not hang)', r.status === 200 && r.json && r.json.success === true,
    'status=' + r.status + (r.hung ? ' HUNG - no response' : '') + ' body=' + JSON.stringify(r.json));
  check('happy path: inserted a superadmin row',
    inserts.length === 1 && inserts[0].params && inserts[0].params[2] === 'superadmin',
    JSON.stringify(inserts[0] || null));
  check('happy path: password stored bcrypt-hashed, not plaintext',
    inserts.length === 1 && inserts[0].params && inserts[0].params[1] !== good.password
    && /^\$2[aby]\$\d{2}\$/.test(inserts[0].params[1]),
    inserts[0] ? String(inserts[0].params[1]).slice(0, 12) : 'none');

  r = await post(port, { ...good, setup_key: 'wrong-key' });
  check('wrong setup key -> 403', r.status === 403, 'status=' + r.status + ' body=' + JSON.stringify(r.json));

  r = await post(port, { ...good, password: 'short' });
  check('password < 12 chars -> 400', r.status === 400, 'status=' + r.status + ' body=' + JSON.stringify(r.json));

  r = await post(port, { email: 'operator@example.invalid', setup_key: setupKey });
  check('missing password -> 400', r.status === 400, 'status=' + r.status + ' body=' + JSON.stringify(r.json));

  countResult = 1; // simulate an existing admin row
  const beforeLen = inserts.length;
  r = await post(port, good);
  check('admin already exists -> 403', r.status === 403 && r.json && /already exists/i.test(r.json.error),
    'status=' + r.status + ' body=' + JSON.stringify(r.json));
  check('already-exists: no insert attempted', inserts.length === beforeLen,
    'inserts ' + beforeLen + ' -> ' + inserts.length);

  server.close();
  process.stdout.write('\n==== ' + pass + ' passed, ' + fail + ' failed ====\n');
  process.exit(fail ? 1 : 0);
})().catch((e) => {
  process.stdout.write('  FAIL  test harness error -> ' + (e && e.message ? e.message : e) + '\n');
  process.exit(1);
});