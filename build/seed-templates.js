#!/usr/bin/env node
'use strict';
/**
 * Seed the `templates` table with one row per folder under ./templates that
 * has no matching DB row yet.
 *
 * Why this exists: the admin panel (admin-panel/templates.html) can only offer
 * Edit / Upload BG / Download / Delete for templates that have a DB id.
 * Templates that ship with the repo (templates/sharepoint3, templates/docusign4,
 * ...) are served straight from disk and had no row, so those buttons were dead
 * and the page looked like it was "missing" templates. This creates a row for
 * every on-disk folder that lacks one, so the panel can manage them like any
 * uploaded template.
 *
 * Matching is by normalized name (the same normalization the app uses when it
 * resolves a template name to a folder: lowercase, strip non-alphanumerics). A
 * DB row whose `name`, `zip_path` basename, or config.json `name` matches an
 * on-disk folder is considered to cover it.
 *
 * Idempotent: re-running after a row exists inserts nothing.
 *
 * Usage:
 *   node build/seed-templates.js             # insert missing rows
 *   node build/seed-templates.js --dry-run   # print only
 */
const fs = require('fs');
const path = require('path');

const DRY_RUN = process.argv.includes('--dry-run');
const TEMPLATES_DIR = path.join(__dirname, '..', 'templates');
const SKIP = new Set(['assets', 'custom']);

function normalizeKey(v) {
  return String(v || '').toLowerCase().trim().replace(/[^a-z0-9]+/g, '');
}

function listDiskTemplates() {
  if (!fs.existsSync(TEMPLATES_DIR)) return [];
  return fs.readdirSync(TEMPLATES_DIR, { withFileTypes: true })
    .filter(e => e.isDirectory() && !SKIP.has(e.name))
    .map(e => e.name)
    .sort();
}

function readConfig(dir) {
  const p = path.join(TEMPLATES_DIR, dir, 'config.json');
  if (!fs.existsSync(p)) return { config: {}, raw: '{}' };
  try {
    const raw = fs.readFileSync(p, 'utf8');
    const config = JSON.parse(raw);
    return { config: config && typeof config === 'object' ? config : {}, raw };
  } catch (e) {
    return { config: {}, raw: '{}' };
  }
}

function rowForFolder(dir) {
  const { config, raw } = readConfig(dir);
  const name = String(config.name || dir).trim() || dir;
  const category = config.preload === false ? 'no_preload' : 'preload';
  const version = String(config.version || '1.0.0').slice(0, 16);
  return {
    name: name.slice(0, 128),
    category,
    version,
    status: 'active',
    config_json: raw,
    thumbnail_url: null,
    zip_path: path.join(TEMPLATES_DIR, dir),
  };
}

// All the identifiers a DB row is matched by. A row "covers" a folder when any
// of these normalizes to the same key as the folder (or its config name).
function rowIdentifiers(row) {
  const ids = [row.name, row.zip_path ? path.basename(row.zip_path) : null];
  if (row.config_json) {
    try {
      const cfg = JSON.parse(row.config_json);
      if (cfg && cfg.name) ids.push(cfg.name);
    } catch (e) { /* unparseable config_json is not an identifier */ }
  }
  return ids;
}

async function main() {
  const folders = listDiskTemplates();

  if (DRY_RUN) {
    console.log('dry-run: templates on disk = ' + folders.length);
    for (const dir of folders) {
      const row = rowForFolder(dir);
      console.log('  would insert  ' + row.name + '  [' + dir + ']');
    }
    console.log('run without --dry-run to insert them.');
    return;
  }

  const db = require('../backend/database/connection');
  const [rows] = await db.query('SELECT id, name, config_json, zip_path FROM templates');

  const covered = new Set();
  for (const row of rows) {
    for (const id of rowIdentifiers(row)) {
      const k = normalizeKey(id);
      if (k) covered.add(k);
    }
  }

  let inserted = 0;
  for (const dir of folders) {
    const row = rowForFolder(dir);
    if (covered.has(normalizeKey(row.name)) || covered.has(normalizeKey(dir))) continue;
    await db.query(
      'INSERT INTO templates (name, category, version, status, config_json, thumbnail_url, zip_path) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [row.name, row.category, row.version, row.status, row.config_json, row.thumbnail_url, row.zip_path]
    );
    console.log('inserted  ' + row.name + '  [' + dir + ']');
    inserted++;
  }

  console.log('done: ' + inserted + ' template(s) inserted, ' + (folders.length - inserted) + ' already present.');
  await db.end();
}

main().catch(err => {
  console.error('seed failed: ' + err.message);
  process.exit(1);
});
