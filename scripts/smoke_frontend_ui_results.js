#!/usr/bin/env node
/*
 * Headless smoke for the durable copy of results the dashboard displays.
 *
 * Domain recon, security analysis, tech inventory, the vulnerability summary
 * and Site Clone job cards used to live only in localStorage. A reload that
 * aborted the wait, or a quota miss after the card was already on screen,
 * came back empty. hydrateDisplayedResults() pulls /webhook/ui-results once
 * per campaign, and persistDisplayedResult() writes the card the operator
 * just saw. Clone cards are one record per job id.
 *
 *   SPOTTER_JSDOM=... node scripts/smoke_frontend_ui_results.js
 *
 * Offline. The boot fetch throws so syncCampaignsOnBoot leaves the seeded
 * campaign alone. No request leaves the host.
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
function section(t) { console.log(`\n-- ${t}`); }

function jsonResp(data, status) {
  const text = JSON.stringify(data);
  status = status || 200;
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: h => String(h).toLowerCase() === 'content-type' ? 'application/json' : null },
    text: async () => text,
    json: async () => data,
  };
}

const CAMP = { id: 'camp-ui-results', name: 'UI Results', owner: 'op' };

function boot() {
  const jsdomErrors = [];
  const vc = new VirtualConsole();
  vc.on('jsdomError', e => jsdomErrors.push((e && e.detail && e.detail.message) || e.message));
  return new Promise(resolve => {
    let settled = false;
    const finish = (w) => {
      if (settled) return;
      settled = true;
      resolve({ w, jsdomErrors });
    };
    const dom = new JSDOM(fs.readFileSync(INDEX, 'utf8'), {
      runScripts: 'dangerously', pretendToBeVisual: true,
      url: 'https://spotter.localhost:5443/', virtualConsole: vc,
      beforeParse(w) {
        w.localStorage.setItem('s.campaigns', JSON.stringify([CAMP]));
        w.localStorage.setItem('s.activeCamp', JSON.stringify(CAMP));
        w.localStorage.setItem('s.campaigns.serverMigrated.v1', '1');
        /* Throw during boot. A list-campaigns reply of [] would wipe the seed,
           and a real network call is not this test. */
        w.fetch = async () => { throw new Error('boot-stub'); };
        w.document.addEventListener('DOMContentLoaded', () => {
          setTimeout(() => finish(w), 0);
        });
      },
    });
    setTimeout(() => finish(dom.window), 1500);
  });
}

async function main() {
  section('Hydrate displayed results from the host copy');
  const { w, jsdomErrors } = await boot();
  ok(jsdomErrors.length === 0, 'boot completes without a jsdom error', jsdomErrors.join(' | '));
  ok(w.eval('getActiveCamp() && getActiveCamp().id') === CAMP.id,
     'seeded campaign is still active after boot',
     w.eval('getActiveCamp() && getActiveCamp().id'));

  const calls = [];
  let mode = 'load';
  const intervalIds = [];
  const origSetInterval = w.setInterval.bind(w);
  w.setInterval = (fn, ms, ...rest) => {
    const id = origSetInterval(fn, ms, ...rest);
    intervalIds.push(id);
    return id;
  };
  w.fetch = async (url, opts) => {
    const body = opts && opts.body ? JSON.parse(opts.body) : null;
    calls.push({ url: String(url), body });
    if (mode === 'throw') throw new Error('ui-results down');
    if (String(url).includes('ui-results') && body && body.action === 'load') {
      return jsonResp({
        ok: true,
        campaign_id: body.campaign_id,
        records: [
          {
            kind: 'domain-recon', key: 'example.test', saved_at: '2026-11-13T22:03:13Z',
            payload: {
              domain: 'www.example.test', registrar: 'Example Registrar',
              subdomains: ['a.example.test'], timestamp: '2026-11-13T22:03:13Z',
            },
          },
          {
            kind: 'analysis', key: 'an-1', saved_at: '2026-11-13T22:04:00Z',
            payload: { id: 'an-1', summary: 'kept finding', timestamp: '2026-11-13T22:04:00Z' },
          },
          {
            kind: 'tech-intel', key: 'latest', saved_at: '2026-11-13T22:05:00Z',
            payload: { technologies: [{ name: 'nginx' }], timestamp: '2026-11-13T22:05:00Z' },
          },
          {
            kind: 'vuln-scan', key: 'latest', saved_at: '2026-11-13T22:06:00Z',
            payload: { findings: [{ name: 'example' }], timestamp: '2026-11-13T22:06:00Z' },
          },
          {
            kind: 'site-clone', key: 'sc-host', saved_at: '2026-11-14T12:00:00Z',
            payload: {
              id: 'sc-host', url: 'https://example.test', status: 'done',
              updated: '2026-11-14T12:00:00Z', finished: '2026-11-14T12:00:00Z',
              finding_count: 1,
              findings: [{ category: 'email', value: 'a@example.test', severity: 'medium' }],
              summary: { email: 1 },
            },
          },
          {
            kind: 'site-clone', key: 'sc-run', saved_at: '2026-11-14T12:05:00Z',
            payload: {
              id: 'sc-run', url: 'https://running.test', status: 'running',
              updated: '2026-11-14T12:05:00Z', created: '2026-11-14T12:04:00Z',
              findings: [],
            },
          },
        ],
      });
    }
    return jsonResp({ ok: true });
  };

  await w.hydrateDisplayedResults();
  const loadCalls = calls.filter(c => c.body && c.body.action === 'load');
  ok(loadCalls.length === 1, 'hydrate loads once', loadCalls.length);
  ok(loadCalls[0].body.campaign_id === CAMP.id, 'load is scoped to the active campaign');
  ok(!calls.some(c => c.body && c.body.action === 'save'),
     'hydrate does not write back to the host');

  const recs = w.eval('getDomainRecons()');
  const rec = recs.find(r => r.domain === 'example.test');
  ok(!!rec && rec.registrar === 'Example Registrar' && rec.campaignId === CAMP.id,
     'domain recon card is restored for example.test',
     rec && (rec.domain + ' / ' + rec.registrar));
  ok(rec && rec.domain === 'example.test', 'www. prefix is stripped from the restored domain', rec && rec.domain);
  ok(w.document.getElementById('dr-empty').style.display === 'none',
     'domain recon empty state is hidden once the card is back');
  ok(/Example Registrar/.test(w.document.getElementById('dr-content').textContent),
     'restored registrar is on the domain recon panel');

  const analyses = w.eval('getAnalyses()');
  ok(analyses.some(a => a.id === 'an-1' && a.summary === 'kept finding' && a.campaignId === CAMP.id),
     'security analysis record is restored');
  const ti = w.eval('getTechIntelStore()[tiCampKey()]');
  ok(ti && ti.data && ti.data.technologies && ti.data.technologies[0].name === 'nginx',
     'tech inventory is restored under the campaign key');
  const vs = w.eval('getVulnScanStore()[tiCampKey()]');
  ok(vs && vs.data && vs.data.findings && vs.data.findings[0].name === 'example',
     'vulnerability summary is restored under the campaign key');

  const cloneJobs = w.acloneGetJobs();
  const clone = cloneJobs.find(j => j.id === 'sc-host');
  ok(!!clone && clone.status === 'done' && clone.findings && clone.findings[0].value === 'a@example.test',
     'site clone job is restored onto the campaign',
     clone && (clone.id + ' / ' + (clone.findings && clone.findings[0] && clone.findings[0].value)));
  ok(/example\.test/.test(w.document.getElementById('aclone-jobs').textContent || ''),
     'restored clone is on the Active list');
  ok(intervalIds.length === 1, 'a restored running clone resumes polling', intervalIds.length);
  intervalIds.splice(0).forEach(id => w.clearInterval(id));

  const before = calls.length;
  await w.hydrateDisplayedResults();
  ok(calls.length === before, 'a second hydrate for the same campaign does not refetch', calls.length - before);

  section('Newer local card wins, and a reveal is not stored');
  w.eval(`_uiResultCampId = null`);
  w.localStorage.setItem('s.domainRecon', JSON.stringify([{
    id: 'local-1', campaignId: CAMP.id, domain: 'example.test',
    registrar: 'Local Registrar', timestamp: '2099-01-01T00:00:00Z',
  }]));
  w.acloneSaveJobs([{
    id: 'sc-host', url: 'https://example.test', status: 'failed',
    updated: '2099-06-01T00:00:00Z', error: 'local stall', findings: [],
  }], { persist: false });
  await w.hydrateDisplayedResults();
  const kept = w.eval('getDomainRecons()').find(r => r.domain === 'example.test');
  ok(kept && kept.registrar === 'Local Registrar',
     'a newer local domain recon is not overwritten by the host copy',
     kept && kept.registrar);
  const keptJob = w.acloneGetJobs().find(j => j.id === 'sc-host');
  ok(keptJob && keptJob.error === 'local stall',
     'a newer local clone card is not overwritten by the host copy',
     keptJob && keptJob.error);
  intervalIds.splice(0).forEach(id => w.clearInterval(id));

  calls.length = 0;
  w.persistDisplayedResult('domain-recon', 'example.test', {
    domain: 'example.test', flare_domain_revealed: true, registrar: 'Should Not Land',
  });
  w.persistDisplayedResult('domain-recon', 'example.test', {
    domain: 'example.test', credentials_included: true, registrar: 'Should Not Land',
  });
  await new Promise(r => setTimeout(r, 0));
  ok(!calls.some(c => c.body && c.body.action === 'save'),
     'a credential reveal is not posted',
     calls.filter(c => c.body && c.body.action === 'save').length);

  w.persistDisplayedResult('domain-recon', 'example.test', {
    domain: 'example.test', registrar: 'Posted', subdomains: ['a.example.test'],
  });
  w.persistDisplayedResult('analysis', 'an-1', { id: 'an-1', summary: 'posted' });
  await new Promise(r => setTimeout(r, 20));
  const saves = calls.filter(c => c.body && c.body.action === 'save');
  const drSave = saves.find(c => c.body.kind === 'domain-recon');
  const anSave = saves.find(c => c.body.kind === 'analysis');
  ok(!!drSave && drSave.body.merge === true && drSave.body.key === 'example.test',
     'domain recon save merges so a partial re-run keeps the other sources',
     drSave && drSave.body.merge);
  ok(!!anSave && anSave.body.merge === false,
     'analysis save replaces the previous snapshot',
     anSave && anSave.body.merge);

  section('A failed load can be retried');
  w.eval(`_uiResultCampId = null`);
  mode = 'throw';
  calls.length = 0;
  await w.hydrateDisplayedResults();
  ok(w.eval('_uiResultCampId') === null, 'a failed load clears the hydrated flag');
  mode = 'load';
  await w.hydrateDisplayedResults();
  ok(calls.filter(c => c.body && c.body.action === 'load').length === 2,
     'the next refresh tries the host copy again',
     calls.filter(c => c.body && c.body.action === 'load').length);

  section('Clone cards save once and stay out of the campaign registry');
  intervalIds.splice(0).forEach(id => w.clearInterval(id));
  calls.length = 0;
  w.acloneSaveJobs([{ id: 'sc-new', url: 'https://new.test', status: 'failed', error: 'stall' }]);
  w.acloneSaveJobs([{ id: 'sc-new', url: 'https://new.test', status: 'failed', error: 'stall' }]);
  await new Promise(r => setTimeout(r, 20));
  const cloneSaves = calls.filter(c => c.body && c.body.action === 'save' && c.body.kind === 'site-clone');
  ok(cloneSaves.length === 1, 'a clone job is saved once until it changes', cloneSaves.length);
  ok(cloneSaves[0] && cloneSaves[0].body.key === 'sc-new' && cloneSaves[0].body.merge === false,
     'clone save replaces that job and does not merge',
     cloneSaves[0] && cloneSaves[0].body.merge);
  w.acloneSaveJobs([{ id: 'sc-new', url: 'https://new.test', status: 'failed', error: 'stall again' }]);
  await new Promise(r => setTimeout(r, 20));
  ok(calls.filter(c => c.body && c.body.action === 'save' && c.body.kind === 'site-clone').length === 2,
     'a changed clone job is saved again');

  calls.length = 0;
  await w.pushCampaigns(w.getCampaigns());
  const pushed = calls.find(c => String(c.url).includes('save-campaigns'));
  ok(!!pushed && Array.isArray(pushed.body.campaigns)
     && pushed.body.campaigns.every(c => !c.activeJobs),
     'shared campaign registry is not given clone job cards',
     pushed && JSON.stringify(pushed.body).slice(0, 240));
  ok(w.acloneGetJobs().some(j => j.id === 'sc-new'),
     'local clone cards stay after the registry push');

  section('Boot keeps clone cards the registry does not have');
  w.localStorage.setItem('s.campaigns', JSON.stringify([{
    id: CAMP.id, name: 'UI Results', owner: 'op',
    activeJobs: [{
      id: 'sc-local', url: 'https://kept.test', status: 'failed', error: 'stall',
      created: '2026-11-15T15:00:00Z', finished: '2026-11-15T15:05:00Z',
    }],
  }]));
  w.localStorage.setItem('s.activeCamp', JSON.stringify({ id: CAMP.id, name: 'UI Results', owner: 'op' }));
  const adopted = w.acloneAdoptServerCampaigns([{ id: CAMP.id, name: 'UI Results', owner: 'op' }]);
  ok(adopted[0].activeJobs && adopted[0].activeJobs[0].id === 'sc-local',
     'adopting the registry keeps this browser\'s clone cards');
  const newerHost = w.acloneAdoptServerCampaigns([{
    id: CAMP.id, name: 'UI Results', owner: 'op',
    activeJobs: [{
      id: 'sc-local', url: 'https://kept.test', status: 'done',
      updated: '2099-01-01T00:00:00Z', findings: [{ category: 'email', value: 'host@kept.test' }],
    }],
  }]);
  ok(newerHost[0].activeJobs[0].status === 'done'
     && newerHost[0].activeJobs[0].findings[0].value === 'host@kept.test',
     'a newer host clone card wins over the local one');

  calls.length = 0;
  w.acloneBackfillHostJobs(w.getCampaigns());
  await new Promise(r => setTimeout(r, 20));
  ok(calls.some(c => c.body && c.body.kind === 'site-clone' && c.body.key === 'sc-local'),
     'a clone card with no host stamp is posted once');
  calls.length = 0;
  w.acloneBackfillHostJobs(w.getCampaigns());
  await new Promise(r => setTimeout(r, 20));
  ok(!calls.some(c => c.body && c.body.action === 'save'),
     'a stamped clone card is not posted again on the next boot');

  console.log(`\n${checks - failures}/${checks} passed`);
  w.close();
  process.exit(failures ? 1 : 0);
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
