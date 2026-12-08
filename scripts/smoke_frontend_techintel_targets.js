#!/usr/bin/env node
/*
 * Headless smoke test for the Tech Intel target switcher.
 *
 * A campaign with more than one organization used to paint every target as
 * one estate. The chips under the Tech Intel header narrow that cached
 * payload: All keeps the mixed view, and each organization or bare domain
 * shows only the rows that name it. Endpoint inventory with no domain stays
 * on the primary organization.
 *
 *   node scripts/smoke_frontend_techintel_targets.js
 *
 * Exit 0 = pass. Exit 1 = an assertion failed. Exit 2 = cannot run.
 */

'use strict';

const fs = require('fs');
const { INDEX, loadJsdom } = require('./smoke_frontend_lib');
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

const vc = new VirtualConsole();
vc.on('jsdomError', () => {});
const dom = new JSDOM(fs.readFileSync(INDEX, 'utf8'), {
  runScripts: 'dangerously', pretendToBeVisual: true,
  url: 'http://localhost:8080/', virtualConsole: vc,
});
const w = dom.window;
const d = w.document;

function setupCampaign(objectives) {
  w.localStorage.clear();
  w.eval('_tiFocusKey = null; _tiDataFull = null;');
  const camp = { id: 'camp-1', name: 'Smoke', sketchId: 'sk-1', created: '2026-01-01T00:00:00Z',
                 objectives };
  w.localStorage.setItem('s.campaigns', JSON.stringify([camp]));
  w.localStorage.setItem('s.activeCamp', JSON.stringify(camp));
  return camp;
}

const FIXTURE = {
  os_inventory: [{ os: 'Windows 10', count: 2, risk: 'supported', eol: false, cve_count: 0 }],
  os_device_map: {
    'Windows 10': [
      { hostname: 'PC1', users: ['bob'], os_risk: 'supported', is_dc: false },
      { hostname: 'WEB.second.com', users: ['ann'], os_risk: 'supported', is_dc: false },
    ],
  },
  device_dossier_map: {
    PC1: { hostname: 'PC1', domain: '', is_eol: false },
    'WEB.second.com': { hostname: 'WEB.second.com', domain: 'second.com', dnshostname: 'web.second.com', is_eol: false },
  },
  user_tech_profiles: [
    { user: 'bob', tech_stack: ['Office'], hv_tech: [], primary_device: { hostname: 'PC1' } },
    { user: 'ann@second.com', tech_stack: ['nginx'], hv_tech: ['nginx'], primary_device: { hostname: 'WEB.second.com' } },
  ],
  tech_catalog: { Office: 1, nginx: 1 },
  tech_user_map: {},
  total_devices: 2, total_individuals: 2, eol_device_count: 0, hv_user_count: 1,
  vulnerable_tech: [
    { name: 'OpenSSL', kind: 'technology', cve_count: 1, affected_hosts: ['PC1'] },
    { name: 'nginx', kind: 'service', domain: 'second.com', host: 'www.second.com', hostnames: ['www.second.com'], cve_count: 3 },
  ],
  perimeter_tech: [
    { name: 'Apache', domain: 'primary.com', host: 'www.primary.com', hostnames: ['www.primary.com'], kind: 'service', cve_count: 1 },
    { name: 'nginx', domain: 'second.com', host: 'www.second.com', hostnames: ['www.second.com'], kind: 'service', cve_count: 2 },
    { name: 'Microsoft 365 Exchange Online', platform_basis: 'mx', kind: 'technology', host: '', ip: '', cve_count: 4 },
  ],
  perimeter_tech_total: 9,
  cloud_exposure: [
    { asset: 'primary-logs', endpoint: 'https://primary-logs.s3.amazonaws.com', domain: 'primary.com', exposure_score: 10, categories: [] },
    { asset: 'second-logs', endpoint: 'https://second-logs.s3.amazonaws.com', domain: 'second.com', exposure_score: 80, categories: [] },
  ],
  cloud_exposure_total: 6,
  attack_narratives: [], legacy_systems: [], stale_devices: [],
};

function names(sel) {
  return [...d.querySelectorAll(sel)].map(el => (el.textContent || '').replace(/\s+/g, ' ').trim());
}
/* let bindings in the page are not properties of window. */
function tiData() { return w.eval('_tiData'); }
function tiFull() { return w.eval('_tiDataFull'); }

section('one target does not filter');
setupCampaign({ targetType: 'organization', targetName: 'Primary Inc', companyEmail: 'a@primary.com', organizations: [] });
w.renderTechIntel(FIXTURE);
ok(d.getElementById('ti-domain-badge').textContent === 'Primary Inc',
   'a single organization is a badge, not a switcher', d.getElementById('ti-domain-badge').textContent);
ok(d.getElementById('ti-domain-picks').style.display === 'none',
   'the chip row stays hidden when there is nothing to switch');
ok(names('#ti-perimeter .ti-perim-name').some(t => t.indexOf('Apache') !== -1)
   && names('#ti-perimeter .ti-perim-name').some(t => t.indexOf('nginx') !== -1),
   'a single target still shows every perimeter row', names('#ti-perimeter .ti-perim-name').join(' | '));
ok(tiData() === tiFull(), 'a single target renders the cached payload unchanged');

section('chips list every organization, and All is the mixed view');
setupCampaign({
  targetType: 'organization', targetName: 'Primary Inc', companyEmail: 'a@primary.com',
  organizations: [{ name: 'Second Ltd', domains: 'second.com', emails: 'hr@second.com' }],
});
w.localStorage.setItem('s.domainRecon', JSON.stringify([
  { id: 'r1', campaignId: 'camp-1', domain: 'primary.com', technologies: [], platform_tech: [], open_buckets: [] },
  { id: 'r2', campaignId: 'camp-1', domain: 'second.com', technologies: [],
    platform_tech: [{ name: 'Microsoft 365 Exchange Online', vendor: 'Microsoft', category: 'mail-platform', basis: 'mx', evidence: 'mx' }],
    open_buckets: [{ bucket: 'second-extra', endpoint: 'https://second-extra.s3.amazonaws.com', provider: 'aws', exposure_score: 20 }] },
]));
w.eval('_tiFocusKey = null');
w.renderTechIntel(FIXTURE);
const chips = names('#ti-domain-picks .dr-dom-chip');
ok(chips[0] === 'All' && chips.indexOf('Primary Inc') !== -1 && chips.indexOf('Second Ltd') !== -1,
   'the header lists All plus each organization', chips.join(','));
ok(d.querySelector('#ti-domain-picks .dr-dom-chip.on').textContent === 'All',
   'All is selected until the operator picks a target');
ok(names('#ti-perimeter .ti-perim-name').filter(t => t.indexOf('Apache') !== -1).length === 1
   && names('#ti-perimeter .ti-perim-name').filter(t => t.indexOf('nginx') !== -1).length === 1,
   'All still shows both organizations\' perimeter', names('#ti-perimeter .ti-perim-name').join(' | '));
ok(d.querySelector('[data-ti-stat="devices"] .ti-sv').textContent === '2',
   'All keeps the campaign device count');

section('an organization chip narrows endpoint inventory and perimeter');
w.selectTiTarget(1);
ok(d.querySelector('#ti-domain-picks .dr-dom-chip.on').textContent === 'Second Ltd',
   'the clicked organization is the selected chip');
ok(w.localStorage.getItem('s.tiFocus::camp-1') === w._tiTargets()[1].key,
   'the choice is stored with the campaign', w.localStorage.getItem('s.tiFocus::camp-1'));
const secondPerim = names('#ti-perimeter .ti-perim-name');
ok(secondPerim.some(t => t.indexOf('nginx') !== -1) && !secondPerim.some(t => t.indexOf('Apache') !== -1),
   'Second Ltd shows its perimeter and not the primary\'s', secondPerim.join(' | '));
ok(secondPerim.some(t => t.indexOf('Exchange Online') !== -1),
   'a DNS platform with no domain on the inventory row is rebuilt from that domain\'s recon',
   secondPerim.join(' | '));
ok(d.querySelector('[data-ti-stat="devices"] .ti-sv').textContent === '1',
   'the device count drops to the hosts under that organization');
const secondHosts = ((tiData().os_device_map || {})['Windows 10'] || []).map(x => x.hostname);
ok(secondHosts.length === 1 && secondHosts[0] === 'WEB.second.com',
   'only the host under that organization remains in the OS map', secondHosts.join(','));
ok(names('#ti-profile-body tr').some(t => t.indexOf('ann@second.com') !== -1)
   && !names('#ti-profile-body tr').some(t => /\bbob\b/.test(t)),
   'user profiles follow the organization', names('#ti-profile-body tr').join(' | '));
const secondCloud = d.getElementById('ti-cloud').textContent;
ok(secondCloud.indexOf('second-logs') !== -1 && secondCloud.indexOf('second-extra') !== -1
   && secondCloud.indexOf('primary-logs') === -1,
   'cloud rows follow the domain, including a bucket that was only in the recon cache',
   secondCloud.slice(0, 300));
const secondVuln = d.getElementById('ti-vulnerable').textContent;
ok(secondVuln.indexOf('nginx') !== -1 && secondVuln.indexOf('OpenSSL') === -1,
   'external vulnerabilities follow the domain and unattributed endpoint software does not',
   secondVuln.slice(0, 200));

w.eval('_tiFocusKey = null');
w.renderTechIntel(FIXTURE);
ok(d.querySelector('#ti-domain-picks .dr-dom-chip.on').textContent === 'Second Ltd',
   'reloading the tab reads the saved target back');

section('the primary keeps unattributed endpoint inventory');
w.selectTiTarget(0);
const primaryPerim = names('#ti-perimeter .ti-perim-name');
ok(primaryPerim.some(t => t.indexOf('Apache') !== -1) && !primaryPerim.some(t => t.indexOf('nginx') !== -1),
   'the primary shows its own perimeter', primaryPerim.join(' | '));
ok(!primaryPerim.some(t => t.indexOf('Exchange Online') !== -1),
   'another organization\'s DNS platform is not filed on the primary', primaryPerim.join(' | '));
ok(names('#ti-profile-body tr').some(t => t.indexOf('bob') !== -1)
   && !names('#ti-profile-body tr').some(t => t.indexOf('ann@second.com') !== -1),
   'a device with no domain stays on the primary, and the other org\'s user does not',
   names('#ti-profile-body tr').join(' | '));
ok(d.getElementById('ti-catalog').textContent.indexOf('Office') !== -1
   && d.getElementById('ti-catalog').textContent.indexOf('nginx') === -1,
   'the primary catalog drops software that belonged only to the other organization');
ok(d.getElementById('ti-vulnerable').textContent.indexOf('OpenSSL') !== -1,
   'endpoint software with no internet domain stays on the primary');
ok(d.getElementById('ti-cloud').textContent.indexOf('primary-logs') !== -1
   && d.getElementById('ti-cloud').textContent.indexOf('second-logs') === -1,
   'the primary cloud row is not the other organization\'s bucket');

section('All returns the mixed estate');
w.selectTiTarget('all');
ok(names('#ti-perimeter .ti-perim-name').some(t => t.indexOf('Apache') !== -1)
   && names('#ti-perimeter .ti-perim-name').some(t => t.indexOf('nginx') !== -1),
   'All shows both perimeters again', names('#ti-perimeter .ti-perim-name').join(' | '));
ok(!tiData()._ti_target, 'All does not stamp a single target on the view');

function stat(name) {
  const el = d.querySelector('[data-ti-stat="' + name + '"] .ti-sv');
  return el ? el.textContent : '';
}

section('headline cards follow the selected target');
// Every device is an AD box on CORP.LOCAL, which is not either organization's
// internet domain. The campaign totals are larger than the capped lists. Both
// org chips used to show the same cards: the AD domain matched nobody, so the
// estate was dropped from each of them (or the uncapped totals were copied
// onto every chip whose capped list did not shrink).
setupCampaign({
  targetType: 'organization', targetName: 'Primary Inc', companyEmail: 'a@primary.com',
  organizations: [{ name: 'Second Ltd', domains: 'second.com', emails: 'hr@second.com' }],
});
w.localStorage.setItem('s.domainRecon', JSON.stringify([
  { id: 'r1', campaignId: 'camp-1', domain: 'primary.com', technologies: [], platform_tech: [], open_buckets: [] },
  { id: 'r2', campaignId: 'camp-1', domain: 'second.com', technologies: [],
    platform_tech: [{ name: 'Microsoft 365 Exchange Online', vendor: 'Microsoft', category: 'mail-platform', basis: 'mx', evidence: 'mx' }],
    open_buckets: [] },
]));
w.eval('_tiFocusKey = null');
w.renderTechIntel(Object.assign({}, FIXTURE, {
  os_device_map: { 'Windows 10': [{ hostname: 'PC1', users: ['bob'], os_risk: 'supported', is_dc: false }] },
  device_dossier_map: {
    PC1: { hostname: 'PC1', domain: 'CORP.LOCAL', dnshostname: 'pc1.corp.local', is_eol: true },
  },
  user_tech_profiles: [
    { user: 'bob', tech_stack: ['Office'], hv_tech: ['Office'], primary_device: { hostname: 'PC1' } },
  ],
  tech_catalog: { Office: 20, Excel: 10 },
  total_devices: 40, total_individuals: 25, eol_device_count: 6, hv_user_count: 4,
  stale_device_count: 15, stale_devices: [],
}));
ok(stat('devices') === '40' && stat('individuals') === '25' && stat('techs') === '2',
   'All keeps the campaign headline totals', [stat('devices'), stat('individuals'), stat('techs')].join(','));
w.selectTiTarget(0);
ok(stat('devices') === '40', 'the primary keeps the AD estate the capped map did not show a foreign host in', stat('devices'));
ok(stat('eol') === '6' && stat('individuals') === '25' && stat('hv') === '4' && stat('stale') === '15',
   'the primary keeps the uncapped people and staleness totals',
   [stat('eol'), stat('individuals'), stat('hv'), stat('stale')].join(','));
ok(stat('techs') === '2', 'the primary catalog stays with the AD users', stat('techs'));
w.selectTiTarget(1);
ok(stat('devices') === '0', 'the other organization does not inherit the AD device total', stat('devices'));
ok(stat('eol') === '0' && stat('individuals') === '0' && stat('hv') === '0',
   'EOL, individuals and HV tech users follow that organization',
   [stat('eol'), stat('individuals'), stat('hv')].join(','));
ok(stat('stale') === '0', 'an empty stale list is not the campaign stale total', stat('stale'));
ok(stat('techs') === '0', 'technologies found are that organization\'s, not the AD catalog', stat('techs'));
ok(stat('devices') !== '40' && stat('individuals') !== '25',
   'switching from the primary to the other organization changes the cards');

section('a parent AD domain is not also the subsidiary\'s estate');
setupCampaign({
  targetType: 'organization', targetName: 'Primary Inc', companyEmail: 'a@primary.com',
  organizations: [{ name: 'Mail Org', domains: 'mail.primary.com' }],
});
w.eval('_tiFocusKey = null');
w.renderTechIntel({
  os_inventory: [{ os: 'Windows 10', count: 1, risk: 'supported', eol: false, cve_count: 0 }],
  os_device_map: { 'Windows 10': [{ hostname: 'PC1', users: ['bob'], os_risk: 'supported', is_dc: false }] },
  device_dossier_map: { PC1: { hostname: 'PC1', domain: 'primary.com', dnshostname: 'pc1.primary.com', is_eol: false } },
  user_tech_profiles: [
    { user: 'bob', tech_stack: ['Office'], hv_tech: [], primary_device: { hostname: 'PC1' } },
  ],
  tech_catalog: { Office: 1 },
  total_devices: 8, total_individuals: 8, eol_device_count: 0, hv_user_count: 0,
  stale_device_count: 3, stale_devices: [],
  vulnerable_tech: [], perimeter_tech: [], cloud_exposure: [],
  attack_narratives: [], legacy_systems: [],
});
w.selectTiTarget(1);
ok(stat('devices') === '0' && stat('individuals') === '0' && stat('stale') === '0',
   'mail.primary.com does not count hosts whose domain is primary.com',
   [stat('devices'), stat('individuals'), stat('stale')].join(','));
w.selectTiTarget(0);
ok(stat('devices') === '8' && stat('individuals') === '8',
   'the parent organization keeps that AD estate',
   [stat('devices'), stat('individuals')].join(','));

section('a domain typed beside the primary, with no organization card, is its own chip');
setupCampaign({
  targetType: 'organization', targetName: 'Primary Inc', companyEmail: 'a@primary.com',
  additionalIds: 'extra.com', organizations: [],
});
w.eval('_tiFocusKey = null');
const targets = w.eval('_tiTargets()');
ok(targets.some(t => t.label === 'Primary Inc') && targets.some(t => t.label === 'extra.com' && t.kind === 'domain'),
   'an additional domain with no organization card is still a target',
   targets.map(t => t.kind + ':' + t.label).join(','));

console.log(`\n${failures ? 'FAILED' : 'PASSED'}: ${checks - failures}/${checks} checks`);
process.exit(failures ? 1 : 0);
