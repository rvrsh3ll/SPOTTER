#!/usr/bin/env node
/*
 * Configuration panel: third-party connection switches, OSINT egress bypass
 * switches, and the Flare skip note.
 *
 * The switches are 0/1 settings. renderConfig paints those as checkboxes, and
 * saveConfig sends '0' or '1'. A disabled Flare run must not read as "no
 * credentials" or as a missing API key. Each vendor's Bypass Proxy switch
 * defaults off and saves on its own.
 *
 *   node scripts/smoke_frontend_third_party.js
 *
 * Exit 0 = pass. Exit 1 = an assertion failed. Exit 2 = jsdom missing.
 * jsdom has no layout, so this does not check spacing or scroll.
 */

'use strict';

const fs = require('fs');
const { execFileSync } = require('child_process');

const { REPO_ROOT, INDEX, loadJsdom } = require('./smoke_frontend_lib');
const { JSDOM, VirtualConsole } = loadJsdom();

let failures = 0, checks = 0;
function ok(cond, label, extra) {
  checks++;
  if (cond) { console.log(`  ok    ${label}`); return true; }
  failures++;
  console.error(`  FAIL  ${label}${extra !== undefined ? `\n        got: ${extra}` : ''}`);
  return false;
}
function section(t) { console.log(`\n── ${t}`); }

function settingsGroup(group) {
  return JSON.parse(execFileSync('python3', ['-c', `
import json, os, sys
os.environ.pop("NEO4J_PASSWORD", None)
for key in list(os.environ):
    if key.endswith("_BYPASS_PROXY"):
        os.environ.pop(key, None)
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.path.insert(0, "scripts")
import spotter_settings as st
print(json.dumps([r for r in st.effective() if r["group"] == ${JSON.stringify(group)}]))
`], { cwd: REPO_ROOT, encoding: 'utf8', env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' } }));
}
const rows = settingsGroup('Third-party connections');
const egress = settingsGroup('OSINT egress');

const vc = new VirtualConsole();
vc.on('jsdomError', () => {});
const dom = new JSDOM(fs.readFileSync(INDEX, 'utf8'), {
  runScripts: 'dangerously', pretendToBeVisual: true,
  url: 'http://localhost:8080/', virtualConsole: vc,
});
const w = dom.window;
const d = w.document;

(async () => {
  section('panel');
  ok(rows.length === 22, 'settings spec exposes 22 third-party switches', rows.length);
  ok(rows.every(r => r.type === 'int' && r.lo === 0 && r.hi === 1 && r.value === 1),
     'each switch defaults on');
  ok(/third-party connection switches/.test(d.querySelector('#cfg-modal .ilm-meta').textContent),
     'configuration dialog names the switches');

  /* CFG_ROWS is a script-level let, so the open path is what assigns it.
     A successful save also refreshes campaigns, which calls fetchJson again,
     so keep the settings save body instead of the last request. */
  let saveBody = null;
  w.fetchJson = async (_url, opts) => {
    let body = {};
    try { body = JSON.parse(opts && opts.body || '{}'); } catch (_) {}
    if (body.action === 'save') saveBody = body;
    const posted = body.values || {};
    const settings = rows.map(r => Object.assign({}, r, {
      value: posted[r.name] != null ? Number(posted[r.name]) : r.value,
      source: posted[r.name] != null ? 'override' : r.source,
    }));
    return { ok: true, is_admin: true, settings };
  };
  await w.openConfig();
  const headers = [...d.querySelectorAll('#cfg-body .cfg-ghdr')].map(el => el.textContent);
  ok(headers.length === 1 && headers[0] === 'Third-party connections',
     'the group renders once', headers.join(' | '));
  const boxes = [...d.querySelectorAll('#cfg-body input[type="checkbox"]')];
  ok(boxes.length === 22, 'every switch is a checkbox', boxes.length);
  ok(boxes.length === 22 && boxes.every(b => b.checked && !b.disabled),
     'admin sees every switch on and editable');
  const flare = d.getElementById('cfg-FLARE_ENABLED');
  ok(!!(flare && flare.type === 'checkbox' && flare.getAttribute('aria-label') === 'Flare.io'),
     'Flare.io is a labeled checkbox');
  const help = flare ? flare.closest('.cfg-row').querySelector('.cfg-help').textContent : '';
  ok(/api\.flare\.io/.test(help) && /Default on/.test(help),
     'Flare help says what Off skips', help);

  flare.checked = false;
  await w.saveConfig();
  const posted = (saveBody && saveBody.values) || {};
  ok(saveBody && saveBody.action === 'save' && posted.FLARE_ENABLED === '0'
     && posted.SHODAN_ENABLED === '1',
     'unchecking Flare saves 0 and leaves the others on',
     JSON.stringify({
       action: saveBody && saveBody.action,
       flare: posted.FLARE_ENABLED,
       shodan: posted.SHODAN_ENABLED,
       err: d.getElementById('cfg-err').textContent,
     }));
  ok(d.getElementById('cfg-FLARE_ENABLED').checked === false
     && /Saved/.test(d.getElementById('cfg-note').textContent),
     'the panel shows Flare off after a save');

  w.fetchJson = async () => ({ ok: true, is_admin: false, settings: rows });
  await w.openConfig();
  ok(d.getElementById('cfg-FLARE_ENABLED').disabled, 'a non-admin cannot toggle');
  ok(d.getElementById('cfg-save').style.display === 'none', 'a non-admin does not see Save');

  section('OSINT egress');
  ok(egress.length === 22, 'settings spec exposes 22 bypass switches', egress.length);
  ok(egress.every(r => /_BYPASS_PROXY$/.test(r.name) && r.type === 'int'
        && r.lo === 0 && r.hi === 1 && r.value === 0),
     'each bypass switch defaults off');
  ok(/A Bypass Proxy switch does not open a direct hop while the kill switch is armed/.test(
       d.body.textContent),
     'the kill-switch note covers every Bypass Proxy switch');

  /* Same save-vs-boot trap as the enable switches: only action === 'save'
     is the panel write. syncCampaignsOnBoot calls fetchJson again after it. */
  let egressSave = null;
  w.fetchJson = async (_url, opts) => {
    let body = {};
    try { body = JSON.parse(opts && opts.body || '{}'); } catch (_) {}
    if (body.action === 'save') egressSave = body;
    const posted = body.values || {};
    const settings = egress.map(r => Object.assign({}, r, {
      value: posted[r.name] != null ? Number(posted[r.name]) : r.value,
      source: posted[r.name] != null ? 'override' : r.source,
    }));
    return { ok: true, is_admin: true, settings };
  };
  await w.openConfig();
  const egressHeaders = [...d.querySelectorAll('#cfg-body .cfg-ghdr')].map(el => el.textContent);
  ok(egressHeaders.length === 1 && egressHeaders[0] === 'OSINT egress',
     'the egress group renders once', egressHeaders.join(' | '));
  const egressBoxes = [...d.querySelectorAll('#cfg-body input[type="checkbox"]')];
  ok(egressBoxes.length === 22 && egressBoxes.every(b => !b.checked && !b.disabled),
     'admin sees every bypass switch off and editable',
     egressBoxes.map(b => (b.checked ? 'on ' : 'off ') + b.id).join(', '));
  const flareBypass = d.getElementById('cfg-FLARE_BYPASS_PROXY');
  ok(!!(flareBypass && flareBypass.type === 'checkbox'
        && flareBypass.getAttribute('aria-label') === 'Flare.io: Bypass Proxy'),
     'Flare.io bypass is a labeled checkbox');
  const bypassHelp = flareBypass
    ? flareBypass.closest('.cfg-row').querySelector('.cfg-help').textContent : '';
  ok(/api\.flare\.io/.test(bypassHelp) && /Default off/.test(bypassHelp),
     'Flare bypass help says what On does', bypassHelp);
  const censysRow = d.getElementById('cfg-CENSYS_BYPASS_PROXY');
  const censysText = censysRow
    ? censysRow.closest('.cfg-row').textContent : '';
  ok(/Censys: Bypass Proxy/.test(censysText) && !/Shodan/.test(censysText),
     'Censys bypass is its own switch', censysText);
  const binaryRow = d.getElementById('cfg-BINARYEDGE_BYPASS_PROXY');
  const binaryText = binaryRow ? binaryRow.closest('.cfg-row').textContent : '';
  ok(/BinaryEdge: Bypass Proxy/.test(binaryText) && !/FOFA/.test(binaryText),
     'BinaryEdge bypass is its own switch', binaryText);

  flareBypass.checked = true;
  await w.saveConfig();
  const egressPosted = (egressSave && egressSave.values) || {};
  ok(egressSave && egressSave.action === 'save'
     && egressPosted.FLARE_BYPASS_PROXY === '1'
     && egressPosted.SHODAN_BYPASS_PROXY === '0'
     && egressPosted.CENSYS_BYPASS_PROXY === '0'
     && egressPosted.FOFA_BYPASS_PROXY === '0'
     && egressPosted.BINARYEDGE_BYPASS_PROXY === '0',
     'checking Flare bypass saves 1 and leaves the other vendors on the proxy',
     JSON.stringify({
       action: egressSave && egressSave.action,
       flare: egressPosted.FLARE_BYPASS_PROXY,
       shodan: egressPosted.SHODAN_BYPASS_PROXY,
       censys: egressPosted.CENSYS_BYPASS_PROXY,
       fofa: egressPosted.FOFA_BYPASS_PROXY,
       err: d.getElementById('cfg-err').textContent,
     }));
  ok(d.getElementById('cfg-FLARE_BYPASS_PROXY').checked === true
     && d.getElementById('cfg-SHODAN_BYPASS_PROXY').checked === false
     && /Saved/.test(d.getElementById('cfg-note').textContent),
     'the panel shows only Flare bypass on after a save');

  d.getElementById('cfg-FLARE_BYPASS_PROXY').checked = false;
  await w.saveConfig();
  ok(egressSave && egressSave.action === 'save'
     && egressSave.values.FLARE_BYPASS_PROXY === '0',
     'unchecking Flare bypass saves 0',
     egressSave && egressSave.values && egressSave.values.FLARE_BYPASS_PROXY);

  section('flare skip note');
  const disabled = 'Flare.io disabled in Configuration — breach search skipped';
  const missing = 'FLARE_API_KEY not set in n8n environment — breach search skipped';
  const none = 'No exposed credentials found for this domain';
  ok(w._flareSkipNote({ errors: ['Flare.io disabled in Configuration — domain breach search skipped'] }) === disabled,
     'a disabled Flare run says the module was disabled');
  ok(w._flareSkipNote({ errors: ['FLARE_API_KEY not set — breach search skipped'] }) === missing,
     'a missing key stays a missing-key note');
  ok(w._flareSkipNote({ errors: ['Shodan disabled in Configuration — API skipped'] }) === none,
     'another module being off is not a Flare skip');
  ok(w._flareSkipNote({ flare_exposed_creds: 0, errors: [] }) === none,
     'a real empty Flare result still says no credentials');

  console.log(`\n${checks - failures}/${checks} passed`);
  process.exit(failures ? 1 : 0);
})().catch(err => {
  console.error(err);
  process.exit(1);
});
