#!/usr/bin/env node
/*
 * Dossier social-account false positive.
 *
 *   - each enriched account on the card has an FP chip
 *   - marking hides it, leaves it out of the dossier export, and posts
 *     /webhook/social-fp with the normalized URL
 *   - a URL already on the dossier's false_positives list is hidden before
 *     anyone clicks, and Show brings it back so the mark can be cleared
 *   - the same chip on a Super-Enrich result marks that account
 *
 *   node scripts/smoke_frontend_social_fp.js
 */
'use strict';

const fs = require('fs');
const { INDEX, loadJsdom } = require('./smoke_frontend_lib');
const { JSDOM, VirtualConsole } = loadJsdom();

let failures = 0, checks = 0;
function ok(cond, label, extra) {
  checks++;
  if (cond) return true;
  failures++;
  console.error(`  FAIL  ${label}${extra !== undefined ? `\n        got: ${extra}` : ''}`);
  return false;
}
function section(name) { console.log(`\n── ${name}`); }
const sleep = ms => new Promise(r => setTimeout(r, ms));

function dossier() {
  return {
    identity: { id: 'ind-9', name: 'CN=Jane Doe', username: 'jdoe' },
    personal: {}, professional: {}, social: {
      linkedin: 'https://www.linkedin.com/in/JaneDoe/',
      linkedin_id: 'sp-li',
      twitter: 'https://twitter.com/janedoe',
      github: 'https://github.com/janedoe',
      other: [{ id: 'sp-ig', platform: 'instagram', username: 'jane', url: 'https://instagram.com/jane' }],
      false_positives: [],
    },
    breach: {}, ad: { permissions: [], groups: [] }, beacons: [], credentials: {},
  };
}

async function main() {
  const html = fs.readFileSync(INDEX, 'utf8');
  section('load');
  const vc = new VirtualConsole();
  const errs = [];
  vc.on('jsdomError', e => errs.push(e.message));
  const dom = new JSDOM(html, {
    runScripts: 'dangerously', url: 'http://localhost/',
    virtualConsole: vc, pretendToBeVisual: true,
  });
  const w = dom.window, d = w.document;
  await sleep(40);
  ok(errs.length === 0, 'no jsdomError during load', errs.join(' | '));
  ok(typeof w.toggleSocialFP === 'function', 'toggleSocialFP is defined');
  ok(html.includes("'s.social_fps'"), 'social FP store is campaign-scoped');

  section('card');
  const card = dossier();
  w.renderCard(card);
  const chips = [...d.querySelectorAll('#dres .soc-fp')];
  ok(chips.length === 4, 'one FP chip per enriched account', chips.length);
  ok(/LinkedIn/.test(d.getElementById('dres').textContent), 'LinkedIn account is shown');

  const calls = [];
  w.fetchJson = async (url, opts) => {
    calls.push({ url, opts });
    return { ok: true, false_positives: ['https://www.linkedin.com/in/janedoe'] };
  };
  chips.find(b => /linkedin/i.test(b.dataset.socUrl || '')).click();
  await sleep(30);
  ok(calls.length === 1, 'mark posts one webhook', calls.length);
  ok(/\/webhook\/social-fp$/.test(calls[0].url), 'posts to /webhook/social-fp', calls[0].url);
  let body = null;
  try { body = JSON.parse(calls[0].opts.body); } catch { /* */ }
  ok(body && body.action === 'false_positive', 'action is false_positive', JSON.stringify(body));
  ok(body && body.individual_id === 'ind-9', 'body names the person');
  ok(body && body.profile_id === 'sp-li', 'body names the LinkedIn profile node', body && body.profile_id);
  ok(body && body.url === 'https://www.linkedin.com/in/janedoe', 'url is normalized', body && body.url);
  const shown = d.getElementById('dres').textContent;
  ok(!/LinkedIn/.test(shown), 'marked account is hidden on the card', shown);
  ok(/1 false positive/.test(shown), 'card offers to show the hidden account');
  // _lastDossier is a script-scoped let, so it is not a window property.
  // renderCard keeps the same object this fixture passed in.
  const report = w.buildDossierReport(card);
  const social = (report.sections || []).find(s => s.key === 'social');
  const urls = JSON.stringify(social || {});
  ok(social && !/linkedin\.com\/in\/janedoe/i.test(urls), 'hidden account is left out of the export', urls);
  ok(/twitter\.com\/janedoe/.test(urls), 'an unmarked account is still exported');

  section('reveal and clear');
  calls.length = 0;
  d.querySelector('#dres .sh .btn').click();
  await sleep(10);
  ok(/LinkedIn/.test(d.getElementById('dres').textContent), 'Show puts the marked account back');
  const on = [...d.querySelectorAll('#dres .soc-fp.on-fp')];
  ok(on.length === 1, 'revealed account wears the FP mark', on.length);
  on[0].click();
  await sleep(30);
  let cleared = null;
  try { cleared = JSON.parse(calls[0].opts.body); } catch { /* */ }
  ok(cleared && cleared.action === 'clear', 'second click clears the mark', JSON.stringify(cleared));
  ok(/LinkedIn/.test(d.getElementById('dres').textContent), 'cleared account is shown again');
  ok(!/false positive/.test(d.getElementById('dres').textContent), 'the reveal control goes away');

  section('graph list hides before a click');
  const prestamped = dossier();
  prestamped.social.false_positives = ['https://instagram.com/jane/'];
  w.renderCard(prestamped);
  const text = d.getElementById('dres').textContent;
  ok(!/INSTAGRAM/.test(text), 'a graph false positive is hidden on first draw', text);
  ok(/1 false positive/.test(text), 'the graph mark is counted');

  section('super-enrich result');
  w.renderSuperEnrich([{
    target: { id: 'ind-9', label: 'CN=Jane Doe' },
    data: {
      status: 'ok', subject: { email: 'jdoe@corp.local' }, identity: {
        social_profiles: [{ platform: 'github', url: 'https://github.com/janedoe', display_name: 'Jane' }],
      }, correlation: {}, breaches: [], sources: {},
    },
  }]);
  const se = d.querySelector('#sedm-body .soc-fp');
  ok(!!se, 'Super-Enrich result has an FP chip');
  calls.length = 0;
  se.click();
  await sleep(30);
  let seBody = null;
  try { seBody = JSON.parse(calls[0].opts.body); } catch { /* */ }
  ok(seBody && seBody.individual_id === 'ind-9' && seBody.action === 'false_positive',
     'the result chip marks that person', JSON.stringify(seBody));

  console.log(`\n${failures ? 'FAILED' : 'OK'} — ${checks - failures}/${checks} checks passed`);
  process.exit(failures ? 1 : 0);
}

main().catch(e => { console.error('FATAL', e); process.exit(2); });
