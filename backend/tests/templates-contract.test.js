require('./test-env');
/**
 * Template contract regression test.
 *
 * A template is brand chrome plus the verification UI that
 * templates/assets/vg-engine.js drives. That shared engine is injected into
 * every rendered page, so a template only has to expose a small, fixed set of
 * elements and call the engine's functions:
 *
 *   #startBtn #codePanel #codeValue #codeHint #timerPill #refreshBtn
 *   #actionRow #copyBtn #verifyBtn #statusMsg #overlay
 *   [data-page-title] [data-page-message] [data-primary-button]
 *   [data-doc-title] [data-doc-filename] [data-doc-pages]
 *
 * The bug this test was written for: templates/sharepoint3/index.html called
 * `copyCode()`, which is defined only in templates/sharepoint3/script.js - and
 * that file is NEVER loaded (the backend only injects a template script.js when
 * the template contains a {{SCRIPT}} placeholder, and no template does). The
 * shared engine exports copyAndOpenPopup() instead, so the "Copy code" button
 * of the app's fallback template threw "copyCode is not defined" and never
 * copied anything.
 *
 * So the first check here is the generic one: every function an onclick
 * handler calls must actually exist at runtime - in the template's own inline
 * script, in the shared engine, or as a browser global.
 */
const fs = require('fs');
const path = require('path');

const CONN_PATH = require.resolve('../database/connection');
require.cache[CONN_PATH] = {
    id: CONN_PATH, filename: CONN_PATH, loaded: true,
    exports: { async query() { return [[]]; } },
};

const loader = require('../services/templateloader');

const ROOT = path.join(__dirname, '..', '..');
const TEMPLATES_DIR = path.join(ROOT, 'templates');
const ENGINE_PATH = path.join(TEMPLATES_DIR, 'assets', 'vg-engine.js');
const SKIP = new Set(['assets', 'custom']);

// Functions the shared engine exports to window.
const engineSrc = fs.readFileSync(ENGINE_PATH, 'utf8');
const engineFns = new Set(Array.from(engineSrc.matchAll(/window\.([A-Za-z_$][\w$]*)\s*=/g), m => m[1]));

// Browser builtins a handler may legitimately call.
const BROWSER_GLOBALS = new Set([
    'alert', 'blur', 'close', 'confirm', 'focus', 'open', 'print', 'prompt',
    'scrollTo', 'submit', 'reset', 'location', 'history', 'top', 'self', 'parent', 'event',
]);

// Templates added from the redirect/lure pages.
const NEW_TEMPLATES = ['auth-wall', 'document-view', 'download-portal'];

const REQUIRED_IDS = [
    'startBtn', 'codePanel', 'codeValue', 'codeHint', 'timerPill',
    'refreshBtn', 'actionRow', 'copyBtn', 'verifyBtn', 'statusMsg', 'overlay',
];
const REQUIRED_DATA = [
    'data-page-title', 'data-page-message', 'data-primary-button',
    'data-doc-title', 'data-doc-filename', 'data-doc-pages',
];

let pass = 0, fail = 0;
function check(name, cond, extra) {
    if (cond) { pass++; process.stdout.write('  PASS  ' + name + '\n'); }
    else { fail++; process.stdout.write('  FAIL  ' + name + (extra ? ' -> ' + extra : '') + '\n'); }
}

function templateDirs() {
    return fs.readdirSync(TEMPLATES_DIR, { withFileTypes: true })
        .filter(e => e.isDirectory() && !SKIP.has(e.name))
        .map(e => e.name)
        .sort();
}

function inlineScripts(html) {
    const out = [];
    const re = /<script([^>]*)>([\s\S]*?)<\/script>/gi;
    let m;
    while ((m = re.exec(html))) {
        if (/src\s*=/i.test(m[1] || '')) continue;
        out.push(m[2]);
    }
    return out;
}

// Names of the functions an onclick handler calls.
function handlerFns(html) {
    const names = new Set();
    const re = /onclick\s*=\s*"([^"]*)"/gi;
    let m;
    while ((m = re.exec(html))) {
        const body = m[1];
        if (body.includes('{{')) continue; // filled in at render time
        const call = /([A-Za-z_$][\w$]*)\s*\(/g;
        let c;
        while ((c = call.exec(body))) names.add(c[1]);
    }
    return Array.from(names);
}

// Functions a template defines for itself.
// NOTE: a template's script.js is only ever injected when the template carries
// a {{SCRIPT}} placeholder - the backend does not append it otherwise. So it
// only counts as "defined" in that case. (templates/sharepoint3/script.js
// defines copyCode() but is never injected, which is exactly why its copy
// button was broken.)
function localFns(dir, scripts, html) {
    const names = new Set();
    const sources = scripts.slice();
    if (html && html.includes('{{SCRIPT}}')) {
        const scriptPath = path.join(TEMPLATES_DIR, dir, 'script.js');
        if (fs.existsSync(scriptPath)) sources.push(fs.readFileSync(scriptPath, 'utf8'));
    }
    for (const src of sources) {
        const def = /function\s+([A-Za-z_$][\w$]*)\s*\(/g;
        let m;
        while ((m = def.exec(src))) names.add(m[1]);
        const win = /window\.([A-Za-z_$][\w$]*)\s*=/g;
        while ((m = win.exec(src))) names.add(m[1]);
    }
    return names;
}


(async () => {
    const dirs = templateDirs();
    process.stdout.write('\n── templates: discovery ──');
    check('the loader sees every template folder (' + dirs.length + ')', dirs.length >= 20);
    const adminList = loader.buildAdminTemplateList([]);
    const listed = new Set(adminList.map(t => t.template_key));
    for (const dir of dirs) {
        check('the admin panel lists ' + dir, listed.has(dir));
    }

    process.stdout.write('\n── templates: onclick handlers must resolve ──');
    for (const dir of dirs) {
        const html = fs.readFileSync(path.join(TEMPLATES_DIR, dir, 'index.html'), 'utf8');
        const scripts = inlineScripts(html);
        const local = localFns(dir, scripts, html);
        const unresolved = handlerFns(html).filter(fn =>
            !local.has(fn) && !engineFns.has(fn) && !BROWSER_GLOBALS.has(fn));
        check(dir + ': every onclick handler resolves', unresolved.length === 0, unresolved.join(','));
    }

    process.stdout.write('\n── templates: the new ones satisfy the full contract ──');
    for (const dir of NEW_TEMPLATES) {
        const file = path.join(TEMPLATES_DIR, dir, 'index.html');
        if (!fs.existsSync(file)) { check(dir + ': index.html exists', false); continue; }
        const html = fs.readFileSync(file, 'utf8');
        for (const id of REQUIRED_IDS) {
            check(dir + ': has #' + id, new RegExp('id="' + id + '"').test(html));
        }
        for (const attr of REQUIRED_DATA) {
            check(dir + ': has [' + attr + ']', html.includes(attr));
        }
        check(dir + ': #codePanel stays hidden until .show',
            /\.code-panel\s*\{[^}]*display:\s*none/.test(html) && /\.code-panel\.show\s*\{[^}]*display:\s*block/.test(html));
        check(dir + ': #overlay stays hidden until .show',
            /\.overlay\s*\{[^}]*display:\s*none/.test(html) && /\.overlay\.show\s*\{[^}]*display:\s*flex/.test(html));
        check(dir + ': no console.* in the template', !/console\./.test(html));
        let parses = true;
        for (const s of inlineScripts(html)) {
            try { new Function(s); } catch (e) { parses = false; check(dir + ': inline script parses', false, e.message); }
        }
        if (parses) check(dir + ': inline script(s) parse', true);

        let cfg = null;
        try { cfg = JSON.parse(fs.readFileSync(path.join(TEMPLATES_DIR, dir, 'config.json'), 'utf8')); } catch (e) {}
        check(dir + ': config.json parses', !!cfg);
        if (cfg) {
            const keys = (cfg.fields || []).map(f => f.key);
            for (const k of ['title', 'message', 'button_text', 'file_name', 'pages']) {
                check(dir + ': config has field ' + k, keys.includes(k));
            }
        }
    }

    process.stdout.write('\n── templates: every template renders ──');
    for (const dir of dirs) {
        const rendered = await loader.renderPageHtml(
            { id: 1, template_type: dir, verification_design: 'outlook', pages: 2, title_text: 'Verify now' },
            { id: 1 }, {});
        const leftover = (rendered.match(/\{\{[A-Z_]+\}\}/g) || []);
        check(dir + ': renders without unresolved tokens', rendered.length > 1500 && leftover.length === 0,
            'len=' + rendered.length + ' leftover=' + leftover.join(','));
        check(dir + ': the shared engine is injected', rendered.includes('window.generateCode'));
        check(dir + ': the Turnstile layer is injected', rendered.includes('vgCfLayer'));
    }

    process.stdout.write('\n==== ' + pass + ' passed, ' + fail + ' failed ====\n');
    process.exit(fail ? 1 : 0);
})().catch(err => {
    console.error('test harness error:', err);
    process.exit(1);
});
