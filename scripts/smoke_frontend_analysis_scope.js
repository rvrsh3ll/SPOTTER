#!/usr/bin/env node
/*
 * Live Analysis can be run for every domain or organization, or for one.
 *
 * Domain Recon's per-source items still enrich the focused domain. "Enrich
 * All" is every source for that one domain. The two new items run every
 * source for one organization, or for every configured domain, and a batch
 * restores the domain the operator was looking at.
 *
 * Security Analysis hides its organization menu until a campaign has two.
 * "All organizations" sends no focus_domains. One organization overlays the
 * identity fields and names its domains. An organization with no domain does
 * not start a run. Each Attack Path Analysis card collapses from its header,
 * and a repaint keeps that choice.
 *
 *   node scripts/smoke_frontend_analysis_scope.js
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
  const camp = {
    id: 'camp-1', name: 'Smoke', sketchId: 'sk-1', created: '2026-01-01T00:00:00Z',
    objectives,
  };
  w.localStorage.setItem('s.campaigns', JSON.stringify([camp]));
  w.localStorage.setItem('s.activeCamp', JSON.stringify(camp));
  return camp;
}

const TWO = {
  targetType: 'organization', targetName: 'Primary Inc',
  companyEmail: 'a@primary.com', missionStatement: 'map the estate', socialRegions: [],
  organizations: [{ name: 'Second Ltd', domains: 'second.com', emails: 'hr@second.com' }],
};

(async () => {
  section('the Domain Recon menu can run one domain, one organization, or every domain');
  const menu = d.getElementById('dr-menu');
  ok(!!menu && /Enrich All/.test(menu.textContent), 'Enrich All is still the all-sources item');
  ok(!!menu && /Enrich this organization/.test(menu.textContent), 'the menu can enrich the focused organization');
  ok(!!menu && /Enrich every domain/.test(menu.textContent), 'the menu can enrich every configured domain');
  const items = [...menu.querySelectorAll('.act-item')];
  const enrichAll = items.find(el => el.textContent.trim() === 'Enrich All');
  ok(enrichAll && /runDomainRecon\(null,\['all'\]\)/.test(enrichAll.getAttribute('onclick') || ''),
     'Enrich All still enriches the focused domain, not every domain');

  section('a single domain is one run');
  setupCampaign({
    targetType: 'organization', targetName: 'Primary Inc',
    companyEmail: 'a@primary.com', missionStatement: '', socialRegions: [], organizations: [],
  });
  w._drFocusDomain = 'primary.com';
  const calls = [];
  const disabledAtCall = [];
  w.fetchJson = async (url, opts) => {
    const u = String(url);
    if (u.includes('/webhook/domain-recon')) {
      const body = JSON.parse(opts.body);
      calls.push(body.domain);
      disabledAtCall.push(!!(d.getElementById('dr-run') && d.getElementById('dr-run').disabled));
      return { domain: body.domain, errors: [] };
    }
    return {};
  };
  await w.runDomainReconMany('all');
  ok(calls.length === 1 && calls[0] === 'primary.com',
     'one configured domain does not start a batch', calls.join(','));
  ok(d.getElementById('dr-run').disabled === false, 'the button is enabled again after that run');

  section('every domain runs in order and restores the focused domain');
  setupCampaign(TWO);
  w._drFocusDomain = 'second.com';
  calls.length = 0;
  disabledAtCall.length = 0;
  await w.runDomainReconMany('all');
  ok(calls.join(',') === 'primary.com,second.com',
     'every configured domain is enriched, primary first', calls.join(','));
  ok(disabledAtCall.length === 2 && disabledAtCall.every(Boolean),
     'the run button stays disabled for the whole batch', JSON.stringify(disabledAtCall));
  ok(w._drFocusDomain === 'second.com',
     'the domain the operator was viewing is restored', w._drFocusDomain);
  ok(d.getElementById('dr-run').disabled === false, 'the button is enabled when the batch finishes');

  section('this organization follows the focused domain');
  w._drFocusDomain = 'second.com';
  calls.length = 0;
  await w.runDomainReconMany('org');
  ok(calls.length === 1 && calls[0] === 'second.com',
     'one domain on the focused organization is a single run', calls.join(','));

  setupCampaign({
    targetType: 'organization', targetName: 'Primary Inc',
    companyEmail: 'a@primary.com', missionStatement: '', socialRegions: [],
    organizations: [{ name: 'Wide Ltd', domains: 'wide.com shop.wide.com' }],
  });
  w._drFocusDomain = 'shop.wide.com';
  calls.length = 0;
  await w.runDomainReconMany('org');
  ok(calls.join(',') === 'wide.com,shop.wide.com',
     'every domain on that organization is enriched', calls.join(','));
  ok(w._drFocusDomain === 'shop.wide.com', 'the previous focus is restored after the organization batch', w._drFocusDomain);

  section('a focused domain that is not on an organization card runs alone');
  setupCampaign(TWO);
  const camp = JSON.parse(w.localStorage.getItem('s.activeCamp'));
  w.localStorage.setItem('s.domainRecon', JSON.stringify([
    { id: 'rx', campaignId: camp.id, domain: 'extra.com', timestamp: '2026-11-12T12:00:00Z' },
  ]));
  w._drFocusDomain = 'extra.com';
  calls.length = 0;
  await w.runDomainReconMany('org');
  ok(calls.length === 1 && calls[0] === 'extra.com',
     'a domain with no organization card is enriched by itself', calls.join(','));

  section('a long domain list stops at twelve and says so');
  const many = [];
  for (let i = 1; i <= 13; i++) many.push('d' + String(i).padStart(2, '0') + '.com');
  setupCampaign({
    targetType: 'organization', targetName: 'Primary Inc',
    companyEmail: 'a@primary.com', missionStatement: '', socialRegions: [],
    organizations: [{ name: 'Many Ltd', domains: many.join(' ') }],
  });
  const notes = [];
  w.toast = (msg) => { notes.push(String(msg)); };
  calls.length = 0;
  await w.runDomainReconMany('all');
  ok(calls.length === 12, 'only the first 12 domains are started', String(calls.length));
  ok(calls[0] === 'primary.com' && calls[1] === 'd01.com',
     'the primary domain and the next domains are the ones that start', calls.slice(0, 3).join(','));
  ok(notes.some(m => /skipped/i.test(m)),
     'the operator is told the rest were skipped', notes.filter(m => /skipped/i.test(m)).join(' | '));
  ok(d.getElementById('dr-run').disabled === false, 'the button is enabled after a capped batch');

  section('Security Analysis scope');
  setupCampaign({
    targetType: 'organization', targetName: 'Only Inc',
    companyEmail: 'a@only.com', missionStatement: 'one', socialRegions: [], organizations: [],
  });
  w.renderAnalysisList();
  const sel = d.getElementById('an-scope');
  ok(sel && sel.style.display === 'none', 'one organization hides the scope menu');

  setupCampaign(TWO);
  w.saveFPTargets({ 'Alice Admin': { ts: 1 } });
  w.renderAnalysisList();
  ok(sel.style.display !== 'none', 'two organizations show the scope menu');
  const labels = [...sel.options].map(o => o.textContent.trim());
  ok(labels[0] === 'All organizations' && labels.some(t => t.indexOf('Primary Inc') !== -1)
     && labels.some(t => t.indexOf('Second Ltd') !== -1),
     'the menu lists every organization and the whole campaign', labels.join(' | '));

  let sent = null;
  w.fetchJson = async (url, opts) => {
    const u = String(url);
    if (u.includes('security-analysis')) {
      sent = JSON.parse(opts.body);
      return { targets: [], scenarios: [{ id: 'SCENARIO-1' }], summary: 'scoped', individuals_count: 2, analysis_run_id: 'run-1' };
    }
    return {};
  };
  sel.value = 'all';
  await w.runAnalysis();
  ok(sent && Array.isArray(sent.focus_domains) && sent.focus_domains.length === 0,
     'All organizations sends no focus domains', JSON.stringify(sent && sent.focus_domains));
  ok(sent && sent.analysis_scope === 'all', 'and names the scope all', sent && sent.analysis_scope);
  ok(sent && Array.isArray(sent.operator_tags.false_positive) && sent.operator_tags.false_positive.includes('Alice Admin'),
     'false-positive marks are still shipped', JSON.stringify(sent && sent.operator_tags && sent.operator_tags.false_positive));
  ok(sent && Array.isArray(sent.organizations) && sent.organizations.length === 2,
     'the whole organization list is still sent for an all-campaign run',
     sent && sent.organizations && sent.organizations.length);

  sel.value = 'primary';
  sent = null;
  await w.runAnalysis();
  ok(sent && sent.focus_domains.join(',') === 'primary.com' && sent.focus_primary === true,
     'the primary organization sends its domain and the primary flag',
     JSON.stringify(sent && { d: sent.focus_domains, p: sent.focus_primary }));
  ok(sent && sent.target_name === 'Primary Inc' && sent.company_email === 'a@primary.com',
     'and keeps the primary identity fields', JSON.stringify(sent && [sent.target_name, sent.company_email]));

  const second = [...sel.options].find(o => o.textContent.indexOf('Second Ltd') !== -1);
  sel.value = second.value;
  sent = null;
  await w.runAnalysis();
  ok(sent && sent.focus_domains.join(',') === 'second.com' && sent.focus_primary === false,
     'the other organization sends only its domain',
     JSON.stringify(sent && { d: sent.focus_domains, p: sent.focus_primary }));
  ok(sent && sent.target_name === 'Second Ltd' && sent.company_email === 'hr@second.com',
     'and overlays that organization\'s name and email',
     JSON.stringify(sent && [sent.target_name, sent.company_email]));
  ok(sent && sent.company_email_domain === 'second.com',
     'the prompt domain is that organization\'s domain', sent && sent.company_email_domain);
  ok(sent && Array.isArray(sent.campaign_domains)
     && sent.campaign_domains.includes('primary.com') && sent.campaign_domains.includes('second.com'),
     'the campaign domain list is still sent so a parent does not keep a subsidiary',
     JSON.stringify(sent && sent.campaign_domains));
  const latest = w.getAnalyses().find(a => a.scopeLabel === 'Second Ltd');
  ok(!!latest, 'the saved record is labeled with that organization');
  w.renderAnalysisList();
  ok(/Second Ltd/.test(d.getElementById('analysis-list').textContent),
     'the analysis card shows which organization the run was for');
  ok(!latest.status, 'a saved run is not filed with a review status', latest && latest.status);
  ok(!d.getElementById('af-all') && !d.querySelector('.status-sel'),
     'the analysis panel has no review-status controls');
  const toolRec = await w.executeSpotterTool('get_analysis', { which: 'latest', section: 'summary' });
  ok(toolRec && toolRec.record && !('status' in toolRec.record)
     && !(toolRec.data && Object.prototype.hasOwnProperty.call(toolRec.data, 'status')),
     'get_analysis does not report a review status',
     JSON.stringify(toolRec && { record: toolRec.record, data: toolRec.data }));

  section('an organization with no domain does not start a whole-campaign run');
  setupCampaign({
    targetType: 'organization', targetName: 'Primary Inc',
    companyEmail: 'a@primary.com', missionStatement: 'map', socialRegions: [],
    organizations: [{ name: 'Bare Org', notes: 'no domain yet' }],
  });
  w.renderAnalysisList();
  const bare = [...sel.options].find(o => o.textContent.indexOf('Bare Org') !== -1);
  ok(!!bare, 'an organization with no domain is still listed', [...sel.options].map(o => o.textContent.trim()).join(' | '));
  sel.value = bare.value;
  sent = null;
  const blocked = [];
  w.toast = (msg) => { blocked.push(String(msg)); };
  await w.runAnalysis();
  ok(sent === null, 'no security-analysis request was sent');
  ok(blocked.some(m => /no domain/i.test(m)),
     'the operator is told to add a domain first', blocked.join(' | '));
  ok(d.getElementById('an-run').disabled === false, 'Run Analysis stays enabled after that refusal');

  section('an attack path analysis card collapses from its header');
  w.localStorage.setItem('s.analyses', JSON.stringify([
    { id: 'run-new', campaignId: 'camp-1', campaignName: 'Smoke', timestamp: '2026-12-09T12:00:00.000Z',
      individualsCount: 3, summary: 'newest write-up', scenarios: [], targets: [] },
    { id: 'run-old', campaignId: 'camp-1', campaignName: 'Smoke', timestamp: '2026-12-01T12:00:00.000Z',
      individualsCount: 1, summary: 'older write-up', scenarios: [], targets: [] },
  ]));
  w.renderAnalysisList();
  const cards = [...d.querySelectorAll('#analysis-list .an-card')];
  ok(cards.length === 2, 'two runs render as two attack path cards', String(cards.length));
  ok(cards.every(c => !c.classList.contains('is-collapsed') && c.querySelector('.an-body') && !c.querySelector('.an-body').hidden),
     'cards start expanded');
  const older = d.getElementById('ancard-run-old');
  const newer = d.getElementById('ancard-run-new');
  const fold = older.querySelector('.an-fold');
  const exp = older.querySelector('.an-exp-btn');
  ok(!!fold && fold.getAttribute('aria-expanded') === 'true', 'the header is the expand control');
  ok(fold.contains(older.querySelector('.an-title')) && fold.contains(older.querySelector('.an-meta')),
     'the title and the meta line are inside the collapse control');
  ok(!!exp && !exp.closest('.an-fold'), 'export stays outside the collapse control');
  older.querySelector('.an-title').click();
  ok(older.classList.contains('is-collapsed') && older.querySelector('.an-body').hidden
     && fold.getAttribute('aria-expanded') === 'false',
     'clicking the title hides that card\'s write-up');
  ok(!newer.classList.contains('is-collapsed') && !newer.querySelector('.an-body').hidden,
     'the other card stays open');
  exp.click();
  ok(older.classList.contains('is-collapsed') && older.querySelector('.an-body').hidden,
     'export does not expand a collapsed card');
  newer.querySelector('.an-exp-btn').click();
  ok(!newer.classList.contains('is-collapsed'), 'export does not collapse an open card');
  w.renderAnalysisList();
  const older2 = d.getElementById('ancard-run-old');
  const newer2 = d.getElementById('ancard-run-new');
  ok(older2.classList.contains('is-collapsed') && older2.querySelector('.an-body').hidden
     && older2.querySelector('.an-fold').getAttribute('aria-expanded') === 'false',
     'a repaint keeps the collapsed card closed');
  ok(!newer2.classList.contains('is-collapsed') && !newer2.querySelector('.an-body').hidden,
     'a repaint keeps the other card open');
  ok(/older write-up/.test(older2.querySelector('.an-body').textContent),
     'the collapsed write-up is still in the card');
  older2.querySelector('.an-fold').click();
  ok(!older2.classList.contains('is-collapsed') && !older2.querySelector('.an-body').hidden
     && older2.querySelector('.an-fold').getAttribute('aria-expanded') === 'true',
     'clicking the header again expands the card');

  console.log(`\n${failures ? 'FAILED' : 'PASSED'}: ${checks - failures}/${checks} checks`);
  process.exit(failures ? 1 : 0);
})().catch(err => {
  console.error(err);
  process.exit(1);
});
