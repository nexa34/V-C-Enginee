require('./test-env');
/**
 * Admin template listing regression test.
 *
 * The admin panel's templates page fetches GET /api/admin/templates and renders
 * one card per entry. Historically that endpoint returned only rows from the
 * `templates` table, so every template that shipped in the repo (served from
 * ./templates/<folder>) but had no DB row was invisible in the panel - the page
 * looked broken even though the templates worked fine.
 *
 * The fix (backend/services/templateloader.js buildAdminTemplateList) merges DB
 * rows with the folders on disk and returns a `template_key` (the real folder
 * name) so asset URLs resolve. Disk-only entries carry id: null / builtin:true
 * and render as read-only until `npm run seed:templates` gives them a row.
 *
 * Self-contained: stubs ../database/connection and the auth middleware, then
 * exercises (a) the merge logic directly and (b) the mounted route.
 */
const fs = require('fs');
const path = require('path');
const http = require('http');
const express = require('express');

const CONN_PATH = require.resolve('../database/connection');
const AUTH_PATH = require.resolve('../middleware/auth');
const UPLOAD_PATH = require.resolve('../routes/admin-upload');

const TEMPLATES_DIR = path.join(__dirname, '..', '..', 'templates');
const SKIP = new Set(['assets', 'custom']);

function diskFolders() {
  return fs.readdirSync(TEMPLATES_DIR, { withFileTypes: true })
    .filter(e => e.isDirectory() && !SKIP.has(e.name))
    .map(e => e.name)
    .sort();
}

let dbRows = [];
const fakeDb = {
  async query(sql) {
    const s = String(sql).replace(/\s+/g, ' ').trim();
    if (/^SELECT \* FROM templates/i.test(s)) return [dbRows.slice()];
    if (/^INSERT INTO templates/i.test(s)) return [{ insertId: 1 }];
    return [{}];
  },
};
require.cache[CONN_PATH] = { id: CONN_PATH, filename: CONN_PATH, loaded: true, exports: fakeDb };
require.cache[AUTH_PATH] = {
  id: AUTH_PATH, filename: AUTH_PATH, loaded: true,
  exports: { adminAuth: (req, res, next) => { req.admin = { id: 1 }; next(); } },
};

const loader = require('../services/templateloader');
const adminUpload = require(UPLOAD_PATH);

let pass = 0, fail = 0;
function check(name, cond, extra) {
  if (cond) { pass++; process.stdout.write('  PASS  ' + name + '\n'); }
  else { fail++; process.stdout.write('  FAIL  ' + name + (extra ? ' -> ' + extra : '') + '\n'); }
}

// ─────────── merge logic ───────────
process.stdout.write('\n── admin templates: merge (db + disk) ──');
const folderCount = diskFolders().length;
const mergedEmpty = loader.buildAdminTemplateList([]);
const present = new Set((mergedEmpty || []).map(t => t.template_key));
check('every on-disk template folder is present (' + folderCount + ')',
  folderCount > 0 && diskFolders().every(d => present.has(d)),
  'missing: ' + diskFolders().filter(d => !present.has(d)).join(','));
check('disk-only entries carry id:null and builtin:true',
  mergedEmpty.every(t => t.id === null && t.builtin === true),
  JSON.stringify(mergedEmpty.slice(0, 3)));
check('disk-only entries carry a template_key that exists on disk',
  mergedEmpty.every(t => typeof t.template_key === 'string' && fs.existsSync(path.join(TEMPLATES_DIR, t.template_key)) && fs.statSync(path.join(TEMPLATES_DIR, t.template_key)).isDirectory()),
  'some entry has an unresolvable template_key');
check('no duplicate template_key values',
  new Set(mergedEmpty.map(t => t.template_key)).size === mergedEmpty.length);
check('disk-only entries default to status active',
  mergedEmpty.every(t => t.status === 'active'));

check('config.preload === false -> no_preload',
  loader.decorateTemplateRow({ config_json: JSON.stringify({ preload: false }) }).category === 'no_preload');
check('config.preload === true -> preload',
  loader.decorateTemplateRow({ config_json: JSON.stringify({ preload: true }) }).category === 'preload');
check('explicit category wins over config',
  loader.decorateTemplateRow({ config_json: JSON.stringify({ preload: false }), category: 'preload' }).category === 'preload');


// db row that matches a disk folder must not be duplicated
dbRows = [{
  id: 999, name: 'SharePoint 3', category: 'preload', version: '1.0.0',
  status: 'active', config_json: JSON.stringify({ name: 'SharePoint 3', preload: true }),
  thumbnail_url: null, zip_path: '',
}];
const mergedOne = loader.buildAdminTemplateList(dbRows);
const sp = mergedOne.filter(t => t.template_key === 'sharepoint3');
check('db row + disk folder merge into exactly one entry', sp.length === 1, 'found ' + sp.length);
check('merged entry keeps the db id and is not builtin',
  sp.length === 1 && sp[0].id === 999 && sp[0].builtin === false,
  sp.length ? JSON.stringify(sp[0]) : 'missing');
check('merge did not grow the list beyond disk size',
  mergedOne.length === mergedEmpty.length,
  'merged=' + mergedOne.length + ' disk=' + mergedEmpty.length);

// ─────────── route: GET /api/admin/templates ───────────
process.stdout.write('\n── admin templates: GET /api/admin/templates ──');
const app = express();
app.use('/api/admin', adminUpload);
const server = http.createServer(app);

function start() {
  return new Promise((res) => server.listen(0, '127.0.0.1', () => res(server.address().port)));
}
function get(port, p) {
  return fetch('http://127.0.0.1:' + port + p, { headers: { Authorization: 'Bearer test' } })
    .then(async r => ({ status: r.status, json: await r.json().catch(() => null) }));
}

(async () => {
  const port = await start();
  dbRows = [];
  let r = await get(port, '/api/admin/templates');
  check('empty db: 200 with every disk folder listed',
    r.status === 200 && Array.isArray(r.json) && r.json.length === diskFolders().length &&
    r.json.every(t => t.template_key),
    'status=' + r.status + ' len=' + (Array.isArray(r.json) ? r.json.length : 'n/a'));

  dbRows = [{
    id: 123, name: 'SharePoint 3', category: 'preload', version: '1.0.0',
    status: 'active', config_json: JSON.stringify({ name: 'SharePoint 3', preload: true }),
    thumbnail_url: null, zip_path: '',
  }];
  r = await get(port, '/api/admin/templates');
  const viaRoute = Array.isArray(r.json) ? r.json.find(t => t.template_key === 'sharepoint3') : null;
  check('db row wins with its id and builtin=false',
    r.status === 200 && viaRoute && viaRoute.id === 123 && viaRoute.builtin === false,
    JSON.stringify(viaRoute));

  server.close();
  process.stdout.write('\n==== ' + pass + ' passed, ' + fail + ' failed ====\n');
  process.exit(fail ? 1 : 0);
})().catch(err => {
  console.error('test harness error:', err);
  server.close();
  process.exit(1);
});