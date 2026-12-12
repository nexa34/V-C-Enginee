require('./test-env');
/**
 * Verification-design listing regression test.
 *
 * The user-facing link editor (user-panel/links.html) and the admin designs
 * page both list verification designs. Historically both endpoints returned
 * only rows from the `verification_designs` table, which ships with two seeded
 * rows (Outlook, Minimal Clean). Every other design that ships with the app
 * lives on disk in ./verification-designs (slider.html, microsoft.css, ...) and
 * was therefore invisible - most visibly the SLIDER design never appeared in
 * the dropdown, so a user could not pick it at all.
 *
 * The fix (backend/services/templateloader.js buildDesignList) merges DB rows
 * with the assets on disk and returns a `key` (the slug the loader resolves to
 * an asset) so the value stored on the link always resolves. Disk-only entries
 * carry id: null / builtin:true and render as read-only in the admin panel.
 *
 * Two more defects are covered here because they made the dropdown lie:
 *   - "Minimal Clean" never resolved to minimal-clean.css (display name vs
 *     slug), so the design silently rendered with the Outlook CSS;
 *   - outlook.css / minimal-clean.css ship as 0-byte placeholders and the real
 *     CSS only exists in verification_designs.css_content, so the renderer
 *     produced an unstyled page for both seeded designs.
 *
 * Self-contained: stubs ../database/connection and the auth middleware, then
 * exercises (a) the merge logic, (b) the CSS/HTML resolution and (c) both
 * mounted routes.
 */
const fs = require('fs');
const path = require('path');
const http = require('http');
const express = require('express');

const CONN_PATH = require.resolve('../database/connection');
const AUTH_PATH = require.resolve('../middleware/auth');
const UPLOAD_PATH = require.resolve('../routes/admin-upload');
const TEMPLATES_PATH = require.resolve('../routes/templates');

const DESIGNS_DIR = path.join(__dirname, '..', '..', 'verification-designs');

// The slug the backend stores and resolves ("Minimal Clean" -> "minimal-clean").
function slug(value) {
  return String(value || '').toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
}

// Every design asset that ships on disk, keyed by its slug.
function diskDesignKeys() {
  const keys = new Set();
  if (!fs.existsSync(DESIGNS_DIR)) return keys;
  for (const file of fs.readdirSync(DESIGNS_DIR)) {
    const m = /^(.+)\.(css|html)$/i.exec(file);
    if (!m) continue;
    keys.add(slug(m[1]));
  }
  return keys;
}

let dbRows = [];        // rows returned by the listing routes
let dbDesignRows = [];  // full rows returned by the CSS cache query

const fakeDb = {
  async query(sql) {
    const s = String(sql).replace(/\s+/g, ' ').trim();
    if (/^SELECT \* FROM verification_designs/i.test(s)) return [dbDesignRows.slice()];
    if (/^SELECT id, name, thumbnail_url FROM verification_designs/i.test(s)) return [dbRows.slice()];
    if (/^SELECT name, css_content FROM verification_designs/i.test(s)) {
      return [dbDesignRows.map(r => ({ name: r.name, css_content: r.css_content }))];
    }
    if (/^SELECT setting_key, setting_value FROM settings/i.test(s)) return [[]];
    return [{}];
  },
};
require.cache[CONN_PATH] = { id: CONN_PATH, filename: CONN_PATH, loaded: true, exports: fakeDb };
require.cache[AUTH_PATH] = {
  id: AUTH_PATH, filename: AUTH_PATH, loaded: true,
  exports: {
    adminAuth: (req, res, next) => { req.admin = { id: 1 }; next(); },
    userAuth: (req, res, next) => { req.user = { id: 1 }; next(); },
  },
};

const loader = require('../services/templateloader');
const adminUpload = require(UPLOAD_PATH);
const templatesRoutes = require(TEMPLATES_PATH);

let pass = 0, fail = 0;
function check(name, cond, extra) {
  if (cond) { pass++; process.stdout.write('  PASS  ' + name + '\n'); }
  else { fail++; process.stdout.write('  FAIL  ' + name + (extra ? ' -> ' + extra : '') + '\n'); }
}


// ─────────── merge logic ───────────
process.stdout.write('\n── verification designs: merge (db + disk) ──');
const diskKeys = diskDesignKeys();
const mergedEmpty = loader.buildDesignList([]);
const mergedKeys = new Set(mergedEmpty.map(d => d.key));

check('every on-disk design asset is present (' + diskKeys.size + ')',
  diskKeys.size > 0 && [...diskKeys].every(k => mergedKeys.has(k)),
  'missing: ' + [...diskKeys].filter(k => !mergedKeys.has(k)).join(','));
check('slider (the reported bug) is listed',
  mergedEmpty.some(d => d.key === 'slider'),
  'keys: ' + [...mergedKeys].join(','));
check('disk-only entries carry id:null and builtin:true',
  mergedEmpty.every(d => d.id === null && d.builtin === true),
  JSON.stringify(mergedEmpty.slice(0, 3)));
check('disk-only entries carry a key that resolves to an asset on disk',
  mergedEmpty.every(d => d.key && diskKeys.has(d.key)),
  'unresolvable: ' + mergedEmpty.filter(d => !diskKeys.has(d.key)).map(d => d.key).join(','));
check('no duplicate keys',
  new Set(mergedEmpty.map(d => d.key)).size === mergedEmpty.length);
check('disk-only entries default to status active',
  mergedEmpty.every(d => d.status === 'active'));
check('the merged list is sorted by display name',
  mergedEmpty.map(d => String(d.name).toLowerCase()).join('|') ===
    mergedEmpty.map(d => String(d.name).toLowerCase()).slice().sort().join('|'),
  mergedEmpty.map(d => d.name).join(','));

// A db row that matches a disk asset must not be duplicated.
dbRows = [{ id: 55, name: 'Slider', thumbnail_url: null }];
const mergedOne = loader.buildDesignList(dbRows);
const sliderEntries = mergedOne.filter(d => d.key === 'slider');
check('db row + disk asset merge into exactly one entry',
  sliderEntries.length === 1, 'found ' + sliderEntries.length);
check('merged entry keeps the db id and is not builtin',
  sliderEntries.length === 1 && sliderEntries[0].id === 55 && sliderEntries[0].builtin === false,
  JSON.stringify(sliderEntries[0]));
check('the merge did not grow the list beyond the disk assets',
  mergedOne.length === diskKeys.size,
  'merged=' + mergedOne.length + ' disk=' + diskKeys.size);

// The display name may differ from the resolvable key.
dbRows = [{ id: 7, name: 'Minimal Clean', thumbnail_url: null }];
const mc = loader.buildDesignList(dbRows).find(d => d.id === 7);
check('db design name is paired with a resolvable slug key',
  !!mc && mc.key === 'minimal-clean', JSON.stringify(mc));
check('db design keeps its display name',
  !!mc && mc.name === 'Minimal Clean', JSON.stringify(mc));

// ─────────── routes + css/html resolution ───────────
const app = express();
app.use('/api/admin', adminUpload);
app.use('/api/templates', templatesRoutes);
const server = http.createServer(app);

function start() {
  return new Promise((res) => server.listen(0, '127.0.0.1', () => res(server.address().port)));
}
function get(port, p) {
  return fetch('http://127.0.0.1:' + port + p, { headers: { Authorization: 'Bearer test' } })
    .then(async r => ({ status: r.status, json: await r.json().catch(() => null) }));
}

(async () => {
  process.stdout.write('\n── verification designs: GET /api/admin/designs ──');
  const port = await start();

  dbRows = [];
  dbDesignRows = [];
  let r = await get(port, '/api/admin/designs');
  const adminList = Array.isArray(r.json) ? r.json : [];
  check('200 and every disk design listed',
    r.status === 200 && adminList.length === diskKeys.size,
    'status=' + r.status + ' len=' + adminList.length + ' disk=' + diskKeys.size);
  check('slider is listed for the admin panel',
    adminList.some(d => d.key === 'slider' && d.builtin === true && d.id === null),
    JSON.stringify(adminList.filter(d => d.key === 'slider')));
  check('disk-only entries are read-only in the admin panel',
    adminList.filter(d => d.id === null).every(d => d.builtin === true));

  dbRows = [{ id: 42, name: 'Outlook', thumbnail_url: null }];
  dbDesignRows = [{ id: 42, name: 'Outlook', thumbnail_url: null, css_content: '.verification-wrapper { color: #111111; }' }];
  r = await get(port, '/api/admin/designs');
  const viaAdmin = Array.isArray(r.json) ? r.json.find(d => d.id === 42) : null;
  check('db row wins with its id and builtin=false',
    r.status === 200 && !!viaAdmin && viaAdmin.builtin === false,
    JSON.stringify(viaAdmin));
  check('db row + disk asset stay merged (one outlook entry)',
    Array.isArray(r.json) && r.json.filter(d => d.key === 'outlook').length === 1,
    Array.isArray(r.json) ? String(r.json.filter(d => d.key === 'outlook').length) : 'n/a');

  process.stdout.write('\n── verification designs: GET /api/templates/designs (user dropdown) ──');
  dbRows = [];
  r = await get(port, '/api/templates/designs');
  const userList = Array.isArray(r.json) ? r.json : [];
  check('200 and slider is offered to the user',
    r.status === 200 && userList.some(d => d.key === 'slider'),
    'status=' + r.status + ' keys=' + userList.map(d => d.key).join(','));
  check('every entry exposes a key and a display name',
    userList.every(d => typeof d.key === 'string' && d.key && typeof d.name === 'string' && d.name),
    JSON.stringify(userList.slice(0, 3)));
  check('no duplicate keys',
    new Set(userList.map(d => d.key)).size === userList.length);

  process.stdout.write('\n── verification designs: css + html resolution ──');
  dbDesignRows = [
    { id: 1, name: 'Outlook', css_content: '.verification-wrapper { color: #111111; }' },
    { id: 2, name: 'Minimal Clean', css_content: '.verification-wrapper { color: #222222; }' },
  ];
  await loader.refreshDbDesignCache();

  check('slider resolves to its HTML asset',
    loader.loadVerificationDesignHTML('slider').hasHtml === true);
  check('slider resolves through its display name too',
    loader.loadVerificationDesignHTML('Slider').hasHtml === true);
  check('a disk css resolves by slug ("microsoft-v2")',
    loader.loadVerificationDesignCSS('microsoft-v2').trim().length > 0);
  check('db css is used when the disk asset is an empty placeholder (Minimal Clean)',
    loader.loadVerificationDesignCSS('Minimal Clean').includes('#222222'),
    loader.loadVerificationDesignCSS('Minimal Clean'));
  check('db css is used when the disk asset is an empty placeholder (Outlook)',
    loader.loadVerificationDesignCSS('Outlook').includes('#111111'),
    loader.loadVerificationDesignCSS('Outlook'));
  check('db css is reachable through the stored slug too',
    loader.loadVerificationDesignCSS('minimal-clean').includes('#222222'),
    loader.loadVerificationDesignCSS('minimal-clean'));

  process.stdout.write('\n── verification designs: rendered page ──');
  const rendered = await loader.renderPageHtml(
    { id: 1, template_type: 'sharepoint3', verification_design: 'microsoft-v2', pages: 1 },
    { id: 1 }, {});
  check('the selected design css reaches the rendered page',
    rendered.includes('.verification-card'), 'len=' + rendered.length);
  const renderedSlider = await loader.renderPageHtml(
    { id: 2, template_type: 'sharepoint3', verification_design: 'slider', pages: 1 },
    { id: 1 }, {});
  check('the slider overlay is injected into the rendered page',
    renderedSlider.includes('vgSliderLayer') && renderedSlider.includes('sliderContainer'));
  check('the db-driven design css reaches the rendered page',
    (await loader.renderPageHtml(
      { id: 3, template_type: 'sharepoint3', verification_design: 'minimal-clean', pages: 1 },
      { id: 1 }, {})).includes('#222222'));

  server.close();
  process.stdout.write('\n==== ' + pass + ' passed, ' + fail + ' failed ====\n');
  process.exit(fail ? 1 : 0);
})().catch(err => {
  console.error('test harness error:', err);
  server.close();
  process.exit(1);
});

