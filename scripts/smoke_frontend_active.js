#!/usr/bin/env node
/*
 * Headless smoke test for the Active tab and Site Clone UI.
 *
 *   node scripts/smoke_frontend_active.js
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

function setupCampaign(extra) {
  w.localStorage.clear();
  const camp = {
    id: 'camp-1', name: 'Smoke', sketchId: 'sk-1', created: '2026-01-01T00:00:00Z',
    objectives: w.objDefaults(), activeJobs: [],
    ...(extra || {}),
  };
  w.localStorage.setItem('s.campaigns', JSON.stringify([camp]));
  w.localStorage.setItem('s.activeCamp', JSON.stringify(camp));
  return camp;
}

section('tab wiring');
ok(!!d.getElementById('tb-active'), 'Active tab button exists');
ok(!!d.getElementById('pnl-active'), 'Active panel exists');
ok(typeof w.sw === 'function' && typeof w.acloneDefaults === 'function',
   'sw() and acloneDefaults() are defined');
setupCampaign();
w.sw('active');
ok(d.getElementById('tb-active').classList.contains('on'), 'sw("active") selects the tab');
ok(d.getElementById('pnl-active').classList.contains('on'), 'sw("active") shows the panel');
ok(!d.getElementById('tb-targets').classList.contains('on'), 'other tabs are deselected');

section('defaults');
const def = w.acloneDefaults();
ok(def.maxDepth === 2 && def.maxTime === 300 && def.connectTimeout === 20,
   'default depth 2, connect 20s, max time 300s', JSON.stringify(def));
ok(def.sameHost === true && def.robots === true && def.external === 'none',
   'default stay-on-host, follow robots, no externals');
ok(def.includeImages && def.includeJs && def.includeCss && def.includeOther && def.respectOpsec,
   'default includes images/js/css/other and respects OPSEC');
ok(def.deobfuscate === true && def.deobfuscateTimeout === 180,
   'default deobfuscates JavaScript with a 180s timeout', JSON.stringify({d: def.deobfuscate, t: def.deobfuscateTimeout}));
ok(d.getElementById('aclone-depth').value === '2', 'form max depth default is 2', d.getElementById('aclone-depth').value);
ok(d.getElementById('aclone-robots').checked, 'form follow-robots is checked');
ok(d.getElementById('aclone-opsec').checked, 'form respect-OPSEC is checked');
ok(d.getElementById('aclone-deobf') && d.getElementById('aclone-deobf').checked,
   'form Deobfuscate JavaScript is checked');
ok(d.getElementById('aclone-ocr') && d.getElementById('aclone-ocr').checked,
   'form OCR images is checked');
ok(def.ocrImages === true, 'defaults.ocrImages is true');
ok(d.getElementById('aclone-docker-dns') && !d.getElementById('aclone-docker-dns').checked,
   'form Allow Docker DNS (leaks lookups) is present and unchecked');
ok(def.allowDockerDns === false, 'defaults.allowDockerDns is false');
ok(d.getElementById('aclone-deobf-timeout') && d.getElementById('aclone-deobf-timeout').value === '180',
   'form deobfuscation timeout default is 180s', d.getElementById('aclone-deobf-timeout') && d.getElementById('aclone-deobf-timeout').value);

section('options round-trip');
const edited = { ...def, maxDepth: 3, maxTime: 120, robots: false, external: 'same_registrable', includeImages: false, deobfuscate: false, deobfuscateTimeout: 90, ocrImages: false };
w.acloneWriteOptions(edited);
const read = w.acloneReadOptions();
ok(read.maxDepth === 3 && read.maxTime === 120, 'numeric options survive a write/read', JSON.stringify(read));
ok(read.robots === false && read.includeImages === false && read.external === 'same_registrable',
   'toggles and external mode survive a write/read', JSON.stringify(read));
ok(read.deobfuscate === false && read.deobfuscateTimeout === 90,
   'deobfuscate toggle and timeout survive a write/read', JSON.stringify(read));
ok(read.ocrImages === false, 'OCR images toggle survives a write/read', JSON.stringify(read));
w.acloneWriteOptions({ ...def, allowDockerDns: true });
ok(w.acloneReadOptions().allowDockerDns === true,
   'allowDockerDns survives a write/read');
w.acloneWriteOptions(def);
ok(!d.getElementById('aclone-docker-dns').checked,
   'writing defaults clears the Docker DNS override');

section('send to Active');
setupCampaign({
  objectives: {
    ...w.objDefaults(),
    targetType: 'organization',
    targetName: 'Example Corp',
    companyEmail: 'ops@example.com',
    organizations: [{ name: 'Partner', domains: 'partner.test', urls: 'https://careers.partner.test', emails: '', tech: '', notes: '' }],
  },
});
w.acloneSend('example.com', 'test');
ok(d.getElementById('tb-active').classList.contains('on'), 'acloneSend switches to the Active tab');
ok((d.getElementById('aclone-url').value || '').indexOf('example.com') !== -1,
   'URL input is filled', d.getElementById('aclone-url').value);

setupCampaign({
  objectives: {
    ...w.objDefaults(),
    organizations: [{ name: 'Partner', domains: 'partner.test', urls: 'https://careers.partner.test', emails: '', tech: '', notes: '' }],
  },
});
w.sw('objectives');
const sendBtn = [...d.querySelectorAll('[data-obj-org] button')].find(b => /Active/i.test(b.textContent || ''));
ok(!!sendBtn, 'org card has Send URLs to Active', sendBtn && sendBtn.textContent);
if (sendBtn) sendBtn.click();
ok((d.getElementById('aclone-url').value || '').indexOf('partner.test') !== -1,
   'org-card send fills a URL from the card', d.getElementById('aclone-url').value);

section('job persistence + export allowlist');
setupCampaign();
w.acloneSaveJobs([{
  id: 'sc-1', url: 'https://example.com', status: 'done',
  finding_count: 4, summary: { email: 2 }, findings: [{ category: 'email', value: 'a@b.c', severity: 'medium', source_path: 'index.html' }],
}]);
const reloaded = JSON.parse(w.localStorage.getItem('s.campaigns'))[0];
ok(Array.isArray(reloaded.activeJobs) && reloaded.activeJobs[0].id === 'sc-1',
   'jobs persist on the campaign record');
ok(reloaded.activeJobs[0].findings[0].value === 'a@b.c', 'finding values survive save');
const normed = w.acloneNormaliseJobs([{ id: 'x', url: 'https://a.test', status: 'queued', secret: 'nope', junk: 1, warnings: ['webcrack skipped'], deobfuscation: { tool: 'webcrack' } }]);
ok(normed.length === 1 && !('secret' in normed[0]) && !('junk' in normed[0]),
   'normaliser drops unknown fields', JSON.stringify(normed[0]));
ok(normed[0].warnings && normed[0].warnings[0] === 'webcrack skipped' && normed[0].deobfuscation.tool === 'webcrack',
   'normaliser keeps warnings and deobfuscation status', JSON.stringify(normed[0]));

section('DNS label on the job card');
setupCampaign();
w.sw('active');
w.acloneSaveJobs([{
  id: 'sc-dns-tor', url: 'https://example.com', status: 'running',
  dns: { label: 'via TOR', via: 'tor', resolver: 'TOR ssh-tunnel-api:9050' },
}]);
w.acloneRender();
const cardTor = d.querySelector('.aclone-job[data-job="sc-dns-tor"]');
ok(cardTor && /DNS:\s*via TOR/.test(cardTor.textContent || ''),
   'job card renders DNS: via TOR', cardTor && cardTor.textContent);
w.acloneSaveJobs([{
  id: 'sc-dns-ip', url: 'https://example.com', status: 'done',
  dns: { label: '77.88.8.8', via: 'resolver', resolver: '77.88.8.8' },
}]);
w.acloneRender();
const cardIp = d.querySelector('.aclone-job[data-job="sc-dns-ip"]');
ok(cardIp && /DNS:\s*77\.88\.8\.8/.test(cardIp.textContent || ''),
   'job card renders DNS: 77.88.8.8', cardIp && cardIp.textContent);
w.acloneSaveJobs([{
  id: 'sc-dns-ov', url: 'https://example.com', status: 'queued',
  dns: { label: 'Docker (override)', via: 'docker_override' },
}]);
w.acloneRender();
const cardOv = d.querySelector('.aclone-job[data-job="sc-dns-ov"]');
ok(cardOv && /DNS:\s*Docker \(override\)/.test(cardOv.textContent || ''),
   'job card renders DNS: Docker (override)', cardOv && cardOv.textContent);
const normDns = w.acloneNormaliseJobs([
  { id: 'x', url: 'https://a.test', status: 'queued', dns: { label: 'via SOCKS5', via: 'socks5' }, leak: 1 },
]);
ok(normDns[0].dns && normDns[0].dns.label === 'via SOCKS5' && !('leak' in normDns[0]),
   'normaliser keeps dns and still drops unknown fields', JSON.stringify(normDns[0]));

section('Prompt index label on the job card');
setupCampaign();
w.sw('active');
w.acloneSaveJobs([{
  id: 'sc-rag', url: 'https://example.com', status: 'done',
  ingested: { ok: true, written: 2, site_rag: { ok: true, chunks_indexed: 7, pages: 3, collection: 'company_site__sk-1' } },
}]);
w.acloneRender();
const cardRag = d.querySelector('.aclone-job[data-job="sc-rag"]');
ok(cardRag && /Prompt:\s*7 chunks/.test(cardRag.textContent || ''),
   'job card renders Prompt: 7 chunks', cardRag && cardRag.textContent);
w.acloneShowFindings('sc-rag');
const findings = d.getElementById('aclone-findings');
ok(findings && /Prompt index: 7 chunk/.test(findings.textContent || ''),
   'findings pane names the Prompt index', findings && findings.textContent);

section('candidate URLs from multi-org objectives');
setupCampaign({
  objectives: {
    ...w.objDefaults(),
    targetType: 'organization',
    targetName: 'Primary',
    companyEmail: 'it@primary.test',
    additionalIds: 'https://intranet.primary.test',
    organizations: [{ name: 'Sub', domains: 'sub.primary.test', urls: '', emails: '', tech: '', notes: '' }],
  },
});
const cands = w.acloneCandidateUrls();
ok(cands.some(u => u.indexOf('primary.test') !== -1), 'includes company-email domain', cands);
ok(cands.some(u => u.indexOf('intranet.primary.test') !== -1), 'includes additional identifier URL', cands);
ok(cands.some(u => u.indexOf('sub.primary.test') !== -1), 'includes additional org domain', cands);

section('View source on recovered findings');
setupCampaign();
w.sw('active');
ok(!!d.getElementById('aclone-src-modal'), 'View source dialog is in the page');
ok(typeof w.acloneCanViewSource === 'function' && typeof w.acloneViewSource === 'function',
   'View source helpers are defined');
ok(w.acloneCanViewSource({ source_path: 'deobf/js/app.js', deobfuscated: true }),
   'deobfuscated findings can be opened');
ok(w.acloneCanViewSource({ source_path: 'ocr/example.com/banner.png.txt', ocr: true }),
   'OCR findings can be opened');
ok(w.acloneCanViewSource({ source_path: 'deobf/sourcemaps/js/hidden.js' }),
   'sourcemap paths can be opened');
ok(!w.acloneCanViewSource({ source_path: 'index.html', category: 'email' }),
   'raw HTML findings do not get View source');
w.acloneSaveJobs([{
  id: 'sc-src', url: 'https://example.com', status: 'done',
  ingested: { ok: true, written: 4, endpoints: 2 },
  findings: [
    { category: 'js_endpoint', severity: 'medium', value: 'https://api.example.com/v1',
      source_path: 'deobf/js/app.js', source_line: 4, deobfuscated: true, deobfuscator: 'webcrack',
      evidence: "const api_base = 'https://api.example.com/v1'" },
    { category: 'email', severity: 'medium', value: '<script>alert(1)</script>@evil.test',
      source_path: 'index.html' },
  ],
}]);
w.acloneRender();
w.acloneShowFindings('sc-src');
const findingsSrc = d.getElementById('aclone-findings');
ok(findingsSrc && /2 endpoints/.test(findingsSrc.textContent || ''),
   'findings pane names ingested endpoints', findingsSrc && findingsSrc.textContent);
const viewBtn = findingsSrc && findingsSrc.querySelector('.aclone-src-btn');
ok(viewBtn && viewBtn.getAttribute('data-path') === 'deobf/js/app.js'
   && viewBtn.getAttribute('data-line') === '4',
   'View source is offered on the recovered JS finding', viewBtn && viewBtn.outerHTML);
ok(findingsSrc && findingsSrc.querySelectorAll('.aclone-src-btn').length === 1,
   'View source is only offered on recovered sources');
ok(findingsSrc && findingsSrc.innerHTML.indexOf('<script>alert(1)</script>') === -1
   && findingsSrc.innerHTML.indexOf('&lt;script&gt;') !== -1,
   'finding values are escaped and not executed', findingsSrc && findingsSrc.innerHTML);

section('HTTrack boilerplate is hidden');
// Do not setupCampaign() or sw('active') here. Both re-render the Active
// panel and remove the View source button the next section still clicks.
w.acloneSaveJobs([{
  id: 'sc-ht', url: 'https://example.com', status: 'done',
  finding_count: 5,
  summary: { meta: 2, html_comment: 2, email: 1 },
  findings: [
    { category: 'meta', severity: 'low', source_path: 'index.html',
      value: 'description=HTTrack is an easy-to-use website mirror utility. It allows you to download a World Wide website',
      evidence: 'HTTrack is an easy-to-use website mirror utility' },
    { category: 'meta', severity: 'low', source_path: 'example.com/index.html',
      value: 'generator=WordPress 6.4.2', evidence: 'WordPress 6.4.2' },
    { category: 'html_comment', severity: 'info', source_path: 'example.com/index.html',
      value: 'Added by HTTrack', evidence: 'Added by HTTrack' },
    { category: 'html_comment', severity: 'info', source_path: 'example.com/index.html',
      value: "Mirrored from example.com/ by HTTrack Website Copier/3.x [XR&CO'2014], Mon, 16 Nov 2026 21:54:22 GMT",
      evidence: 'Mirrored from example.com/ by HTTrack Website Copier/3.x' },
    { category: 'email', severity: 'medium', source_path: 'example.com/index.html',
      value: 'info@example.com', evidence: 'info@example.com' },
  ],
}]);
const htJob = w.acloneGetJobs().find(j => j.id === 'sc-ht');
ok(htJob && htJob.findings.length === 2,
   'normaliser drops HTTrack findings', JSON.stringify(htJob && htJob.findings));
ok(htJob && htJob.findings.some(f => f.value === 'info@example.com')
   && htJob.findings.some(f => /wordpress/i.test(f.value)),
   'real email and generator stay');
ok(htJob && !JSON.stringify(htJob.findings).toLowerCase().includes('httrack'),
   'no HTTrack text remains in the job');
ok(htJob && htJob.finding_count === 2,
   'finding count excludes HTTrack rows', htJob && htJob.finding_count);
ok(htJob && htJob.summary.meta === 1 && !htJob.summary.html_comment && htJob.summary.email === 1,
   'summary counts drop the copier rows', htJob && htJob.summary);
const htCreated = w.acloneDropHttrackFindings([
  { category: 'html_comment', severity: 'info', source_path: 'www.example.com/index.html',
    value: "Created by HTTrack Website Copier/3.49-4 [XR&CO'2014]",
    evidence: "Created by HTTrack Website Copier/3.49-4 [XR&CO'2014]" },
  { category: 'html_comment', severity: 'info', source_path: 'www.example.com/index.html',
    value: "Created by HTTrack Website Copier/3.49-4 [XR&amp;CO'2014]",
    evidence: "Created by HTTrack Website Copier/3.49-4" },
  { category: 'meta', severity: 'info', source_path: 'www.example.com/index.html',
    value: 'Content-Type=text/html;charset=UTF-8', evidence: 'text/html;charset=UTF-8' },
  { category: 'meta', severity: 'info', source_path: 'www.example.com/index.html',
    value: 'Refresh=0; URL=index.html', evidence: '0; URL=index.html' },
  { category: 'meta', severity: 'info', source_path: 'www.example.com/index.html',
    value: 'Refresh=0;URL=./index.html', evidence: '0;URL=./index.html' },
  { category: 'html_comment', severity: 'info', source_path: 'www.example.com/index.html',
    value: 'keep this deployment note', evidence: 'keep this deployment note' },
  { category: 'meta', severity: 'info', source_path: 'www.example.com/index.html',
    value: 'description=Acme builds turbines', evidence: 'Acme builds turbines' },
  { category: 'meta', severity: 'info', source_path: 'other.example.com/page.html',
    value: 'Content-Type=text/html;charset=UTF-8', evidence: 'text/html;charset=UTF-8' },
  { category: 'meta', severity: 'info', source_path: 'www.example.com/page.html',
    value: 'Refresh=0; URL=login.html', evidence: '0; URL=login.html' },
  { category: 'meta', severity: 'info', source_path: 'www.example.com/page.html',
    value: 'Refresh=5; URL=https://example.com/go', evidence: '5; URL=https://example.com/go' },
]);
ok(htCreated.length === 5, 'Created by stamp, charset, and index refresh are hidden',
   JSON.stringify(htCreated.map(f => f.value)));
ok(!htCreated.some(f => /httrack/i.test(f.value)), 'Created by HTTrack comment is hidden');
ok(!htCreated.some(f => f.source_path === 'www.example.com/index.html' && /content-type/i.test(f.value)),
   'charset meta beside the Created by stamp is hidden');
ok(!htCreated.some(f => /url\s*=\s*(?:\.\/)?index\.html/i.test(f.value)),
   'zero-delay refresh to index.html is hidden');
ok(htCreated.some(f => /deployment note/.test(f.value))
   && htCreated.some(f => /turbines/.test(f.value)),
   'real comment and description on the stamped page stay');
ok(htCreated.some(f => f.source_path === 'other.example.com/page.html' && /content-type/i.test(f.value)),
   'charset meta without a copier stamp stays');
ok(htCreated.some(f => /login\.html/.test(f.value))
   && htCreated.some(f => /https:\/\/example.com\/go/.test(f.value)),
   'refresh to another page or a real url stays');

section('Active tab layout');
// Structure only. Do not sw('active') or acloneRender() here: both clear
// the findings pane the view-source section still has on screen.
const optFold = d.getElementById('aclone-options');
const histFold = d.getElementById('aclone-history');
const findingsEl = d.getElementById('aclone-findings');
ok(optFold && optFold.tagName === 'DETAILS', 'clone options fold is a details element');
ok(optFold && optFold.contains(d.getElementById('aclone-depth'))
   && optFold.contains(d.getElementById('aclone-opsec')),
   'depth and OPSEC toggles stay inside clone options');
ok(histFold && histFold.tagName === 'DETAILS' && histFold.contains(d.getElementById('aclone-jobs')),
   'clone history wraps the job list');
ok(histFold && !histFold.open, 'clone history starts collapsed', histFold && histFold.open);
ok(findingsEl && histFold && !!(findingsEl.compareDocumentPosition(histFold) & 4)
   && !histFold.contains(findingsEl),
   'findings sit above clone history');
ok(!!d.getElementById('aclone-queue') && !!d.getElementById('aclone-url')
   && !!d.getElementById('aclone-start'),
   'the URL field, queue, and start button stay on the form');
ok(!!d.getElementById('aew-urls') && !!d.getElementById('aew-start')
   && d.getElementById('aew-opsec') && d.getElementById('aew-opsec').checked,
   'EyeWitness has a target list and respects OPSEC by default');
ok(!!d.getElementById('dr-ew-active'), 'Domain Recon has EyeWitness in Active');

const srcCalls = [];
const origFetchJson = w.fetchJson;
w.fetchJson = async function (url, opts) {
  srcCalls.push({ url, body: JSON.parse((opts && opts.body) || '{}') });
  return {
    ok: true, path: 'deobf/js/app.js', start_line: 3, end_line: 5, focus_line: 4,
    text: "const other = 2;\nconst api_base = 'https://api.example.com/v1';\nconst tail = 3;",
  };
};
section('domain recon CTA');
ok(!!d.getElementById('dr-clone-active'), 'Domain Recon has Clone in Active button');
ok(typeof w.acloneSendFromDomainRecon === 'function', 'acloneSendFromDomainRecon is defined');
ok(typeof w.acloneSendSelectedAssets === 'function', 'acloneSendSelectedAssets is defined');

(async () => {
  // Finish the View source click after helpers above stubbed fetchJson.
  // If the stub is still in place from the previous section, reuse it;
  // otherwise this is a no-op when the button or stub is missing.
  if (typeof origFetchJson !== 'undefined' && d.querySelector('.aclone-src-btn')) {
    try {
      await w.acloneViewSource(d.querySelector('.aclone-src-btn'));
      const modal = d.getElementById('aclone-src-modal');
      const pre = d.getElementById('aclone-src-content');
      const meta = d.getElementById('aclone-src-meta');
      ok(modal && !modal.classList.contains('hidden'), 'View source dialog opens');
      ok(srcCalls[0] && srcCalls[0].body && srcCalls[0].body.action === 'source'
         && srcCalls[0].body.path === 'deobf/js/app.js'
         && srcCalls[0].body.job_id === 'sc-src',
         'View source posts action=source to the site-clone webhook',
         srcCalls[0]);
      ok(pre && pre.textContent.indexOf('api.example.com/v1') !== -1
         && pre.querySelector('.aclone-src-focus'),
         'dialog shows the snippet as text with the focus line marked',
         pre && pre.innerHTML);
      ok(pre && pre.querySelectorAll('script').length === 0,
         'recovered source is not inserted as a script element');
      ok(meta && /never executed/.test(meta.textContent || ''),
         'dialog states the snippet is not executed', meta && meta.textContent);
      w.acloneCloseSource();
      ok(modal.classList.contains('hidden'), 'View source dialog can be closed');
      const cssText = [...d.styleSheets].flatMap((sheet) => {
        try { return [...sheet.cssRules].map((r) => r.cssText || ''); }
        catch (e) { return []; }
      }).join('\n');
      ok(/#aclone-src-modal\.hidden/.test(cssText) && /display:\s*none/.test(cssText),
         'View source modal CSS hides #aclone-src-modal.hidden with display:none');
      ok(w.getComputedStyle(modal).display === 'none',
         'closed View source modal is actually display:none (not a stuck overlay)',
         w.getComputedStyle(modal).display);

      await w.acloneViewSource(d.querySelector('.aclone-src-btn'));
      ok(!modal.classList.contains('hidden') && w.getComputedStyle(modal).display !== 'none',
         'View source modal is visible after reopen');
      const xBtn = modal.querySelector('.ilm-close');
      ok(!!xBtn, 'View source modal has an X close button');
      xBtn.dispatchEvent(new w.MouseEvent('click', { bubbles: true }));
      ok(modal.classList.contains('hidden') && w.getComputedStyle(modal).display === 'none',
         'X button closes the View source modal');

      await w.acloneViewSource(d.querySelector('.aclone-src-btn'));
      d.dispatchEvent(new w.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      ok(modal.classList.contains('hidden') && w.getComputedStyle(modal).display === 'none',
         'Escape closes the View source modal');

      await w.acloneViewSource(d.querySelector('.aclone-src-btn'));
      modal.dispatchEvent(new w.MouseEvent('click', { bubbles: true }));
      ok(modal.classList.contains('hidden') && w.getComputedStyle(modal).display === 'none',
         'clicking the backdrop closes the View source modal');
    } finally {
      w.fetchJson = origFetchJson;
    }
  }

  section('unregistered site-clone webhook');
  const origFetch = w.fetch;
  async function withFetch(status, body, contentType, requestUrl) {
    w.fetch = async () => ({
      status,
      ok: status >= 200 && status < 300,
      headers: { get: (k) => (String(k).toLowerCase() === 'content-type' ? contentType : null) },
      text: async () => body,
    });
    try {
      return await w.fetchJson(requestUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'start', url: 'https://example.com' }),
      });
    } finally {
      w.fetch = origFetch;
    }
  }
  const siteUrl = 'http://localhost:8080/webhook/site-clone';
  try {
    await withFetch(404, JSON.stringify({
      code: 404,
      message: 'The requested webhook "POST site-clone" is not registered.',
    }), 'application/json', siteUrl);
    ok(false, 'JSON 404 unregistered site-clone should throw');
  } catch (e) {
    ok(/Site Clone workflow not active/.test(e.message)
       && /32-site-clone\.json/.test(e.message)
       && /deploy_workflow\.sh/.test(e.message),
       'JSON 404 unregistered site-clone names WF32 and the deploy command',
       e && e.message);
  }
  try {
    await withFetch(500,
      '<html><head><title>Error</title></head><body>The requested webhook "POST site-clone" is not registered.</body></html>',
      'text/html', siteUrl);
    ok(false, 'HTML 500 unregistered site-clone should throw');
  } catch (e) {
    ok(/Site Clone workflow not active/.test(e.message),
       'HTML 500 with not-registered text names WF32', e && e.message);
  }
  try {
    await withFetch(500,
      '<html><head><title>Error</title></head><body><pre>Internal Server Error</pre></body></html>',
      'text/html', siteUrl);
    ok(false, 'generic HTML 500 on site-clone should throw');
  } catch (e) {
    ok(/Site Clone workflow not active/.test(e.message),
       'generic HTML 500 on site-clone is treated as an unregistered WF32',
       e && e.message);
  }
  try {
    await withFetch(500,
      '<html><head><title>Error</title></head><body><pre>Internal Server Error</pre></body></html>',
      'text/html', 'http://localhost:8080/webhook/create-sketch');
    ok(false, 'generic HTML 500 on another webhook should throw');
  } catch (e) {
    ok(/n8n workflow crashed/.test(e.message)
       && !/Site Clone workflow not active/.test(e.message),
       'generic HTML 500 on another webhook still reports a crash',
       e && e.message);
  }

  w.acloneShowFindings('sc-ht');
  const htPane = d.getElementById('aclone-findings');
  ok(htPane && !/website mirror utility/i.test(htPane.textContent || '')
     && /info@example\.com/.test(htPane.textContent || '')
     && /WordPress/.test(htPane.textContent || ''),
     'findings pane omits the HTTrack description', htPane && htPane.textContent);

  section('Prompt inventory and search_intel see Site Clone findings');
  setupCampaign();
  w.acloneSaveJobs([{
    id: 'sc-inv', url: 'https://example.com', status: 'done',
    finding_count: 2, summary: { email: 1, js_secret: 1 },
    findings: [
      { category: 'email', value: 'osint@example.com', severity: 'medium', source_path: 'index.html' },
      { category: 'js_secret', value: 'sk-***REDACTED***', severity: 'high', source_path: 'deobf/app.js' },
    ],
    ingested: { ok: true, written: 3, emails: 1, credentials: 1,
      site_rag: { ok: true, chunks_indexed: 4, pages: 2, collection: 'company_site__sk-1' } },
  }]);
  const inv = w.spotterDataInventory();
  const cloneItem = inv.items.find(i => /Site Clone/.test(i.source));
  ok(!!cloneItem, 'the campaign inventory includes a Site Clone item');
  ok(cloneItem && cloneItem.status === 'AVAILABLE',
     'a finished clone is marked AVAILABLE', cloneItem && cloneItem.status);
  ok(cloneItem && /3 sketch nodes/.test(cloneItem.detail) && /Prompt index 4 chunks/.test(cloneItem.detail),
     'it reports sketch ingest and the Prompt index', cloneItem && cloneItem.detail);
  ok(cloneItem && /does not start Domain Recon/.test(cloneItem.detail),
     'it says Site Clone does not auto-run Domain Recon');

  const hits = [];
  // _toolSearchIntel is async and walks stores itself; call it.
  const res = await w._toolSearchIntel({ query: 'osint@example.com', limit: 12 });
  const found = JSON.stringify(res);
  ok(/osint@example.com/.test(found) && /site_clone/.test(found),
     'search_intel finds an email on a finished clone job', found.slice(0, 500));
  ok(res.site_clone && res.site_clone.list_with === 'get_site_clone'
     && res.site_clone.page_text_with === 'ask_company_website',
     'search_intel names the clone tools', JSON.stringify(res.site_clone));
  ok(cloneItem && /get_site_clone/.test(cloneItem.tool) && /ask_company_website/.test(cloneItem.tool),
     'inventory points Site Clone at the prompt tools', cloneItem && cloneItem.tool);

  section('get_site_clone lists comments from the card and the server');
  w.acloneSaveJobs([{
    id: 'sc-comments', url: 'https://supercam.example/', status: 'done',
    finding_count: 3,
    summary: { html_comment: 1, js_comment: 1, email: 1 },
    findings: [
      { category: 'html_comment', value: 'rollout note stays in the card', source_path: 'index.html' },
      { category: 'js_comment', value: '// cache buster left in app.js', source_path: 'app.js', source_line: 4 },
      { category: 'email', value: 'ops@supercam.example', source_path: 'index.html' },
    ],
  }]);
  const comments = await w.executeSpotterTool('get_site_clone', { category: 'comments', limit: 10 });
  const commentBlob = JSON.stringify(comments);
  ok(comments && comments.status === 'ok' && comments.total === 2 && comments.source === 'active-card',
     'a complete card lists HTML and JS comments without a server call', commentBlob.slice(0, 400));
  ok(/rollout note/.test(commentBlob) && /cache buster/.test(commentBlob) && !/ops@supercam/.test(commentBlob),
     'category=comments omits the email', commentBlob.slice(0, 400));
  const toolNames = w.eval('SPOTTER_TOOLS.map(t => t.function.name)');
  ok(toolNames.indexOf('get_site_clone') !== -1 && toolNames.indexOf('ask_company_website') !== -1,
     'both clone tools are in the prompt schema', toolNames.filter(n => /clone|company/.test(n)).join(','));

  w.acloneSaveJobs([{
    id: 'sc-prefix', url: 'https://supercam.example/', status: 'done',
    finding_count: 40,
    summary: { html_comment: 30 },
    findings: [
      { category: 'email', value: 'only-on-card@supercam.example', source_path: 'index.html' },
    ],
  }]);
  const prevFetch = w.fetch;
  w.fetch = async function () {
    return {
      status: 200,
      ok: true,
      headers: { get: () => 'application/json' },
      text: async () => JSON.stringify({
        ok: true,
        jobs: [{ job_id: 'sc-prefix', url: 'https://supercam.example/', finding_count: 40 }],
        category: 'comments',
        total: 1,
        offset: 0,
        limit: 80,
        returned: 1,
        findings: [{ category: 'html_comment', value: 'server-only maintenance window', source_path: 'a.html' }],
      }),
    };
  };
  try {
    const serverComments = await w.executeSpotterTool('get_site_clone', { category: 'comments' });
    ok(serverComments && serverComments.source === 'server'
       && /server-only maintenance window/.test(JSON.stringify(serverComments.findings)),
       'a prefix card reads the full comment list from the server',
       JSON.stringify(serverComments).slice(0, 400));
  } finally {
    w.fetch = prevFetch;
  }

  section('hosts with web services queue in Active');
  // _assetRowsById is a script-level let, so assign it inside the page.
  const assetRows = {
    h1: { id: 'h1', name: 'vpn', type: 'HOST', ip: '203.0.113.9', fqdn: 'vpn.example.com' },
    ssh: { id: 'ssh', name: '22/tcp (ssh OpenSSH 8.0)', type: 'SERVICE', product: 'OpenSSH',
      detail: 'OpenSSH 8.0', host_ip: '203.0.113.9', hostnames: ['vpn.example.com'] },
    web: { id: 'web', name: '443/tcp (https nginx 1.18.0)', type: 'SERVICE', product: 'nginx',
      detail: 'nginx 1.18.0', host_ip: '203.0.113.9',
      hostnames: '["vpn.example.com","www.example.com"]' },
    web2: { id: 'web2', name: '8080/tcp (http Apache httpd)', type: 'SERVICE', product: 'Apache httpd',
      detail: 'Apache httpd', host_ip: '203.0.113.9', hostnames: [] },
    smbhost: { id: 'smbhost', name: 'files', type: 'HOST', ip: '198.51.100.4' },
    smb: { id: 'smb', name: '445/tcp (microsoft-ds Samba)', type: 'SERVICE', product: 'Samba',
      detail: 'Samba', host_ip: '198.51.100.4', hostnames: [] },
    plain: { id: 'plain', name: '80/tcp (http)', type: 'SERVICE', host_ip: '203.0.113.10',
      hostnames: ['app.example.com'] },
  };
  w.eval('_assetRowsById = ' + JSON.stringify(assetRows));
  const hostUrls = w.acloneUrlsFromAsset(assetRows.h1);
  ok(hostUrls[0] === 'https://vpn.example.com',
     'a host uses the first hostname of its https service', hostUrls);
  ok(hostUrls.indexOf('http://203.0.113.9:8080') !== -1,
     'a non-default http port on that host is its own URL', hostUrls);
  ok(!hostUrls.some(u => /www\.example\.com/.test(u)),
     'extra hostnames on one service are not extra clone URLs', hostUrls);
  ok(!hostUrls.some(u => /22\b|ssh/i.test(u)), 'ssh on the same host is not a clone URL', hostUrls);
  ok(w.acloneUrlsFromAsset(assetRows.ssh).length === 0, 'an ssh service yields no URL');
  ok(w.acloneUrlsFromAsset(assetRows.smbhost).length === 0,
     'a host with only smb yields no URL');
  ok(w.acloneUrlsFromAsset(assetRows.plain)[0] === 'http://app.example.com',
     'port 80 stays http and omits the default port',
     w.acloneUrlsFromAsset(assetRows.plain));
  const campUrls = w.acloneCandidateUrls();
  ok(campUrls.indexOf('https://vpn.example.com') !== -1
     && campUrls.indexOf('http://203.0.113.9:8080') !== -1,
     'From campaign lists web services', campUrls);
  ok(!campUrls.some(u => /198\.51\.100\.4/.test(u)),
     'From campaign skips a host that has no web service', campUrls);

  d.querySelectorAll('#pnl-targets .trow-cb').forEach(cb => { cb.checked = false; });
  const hold = d.createElement('div');
  hold.innerHTML = '<table><tbody>'
    + '<tr data-aid="h1"><td><input type="checkbox" class="trow-cb" data-label="vpn" checked></td></tr>'
    + '<tr data-aid="smbhost"><td><input type="checkbox" class="trow-cb" data-label="files"></td></tr>'
    + '</tbody></table>';
  d.getElementById('pnl-targets').appendChild(hold);
  let cloneStarts = 0;
  const fetchBeforeSend = w.fetchJson;
  w.fetchJson = async function () {
    cloneStarts += 1;
    return fetchBeforeSend.apply(this, arguments);
  };
  w.acloneSendSelectedAssets();
  ok(cloneStarts === 0, 'sending a host to Active does not start the clone');
  w.fetchJson = fetchBeforeSend;
  ok((d.getElementById('aclone-url').value || '') === 'https://vpn.example.com',
     'Clone in Active fills the first web service', d.getElementById('aclone-url').value);
  const queue = d.getElementById('aclone-queue');
  ok(queue && /vpn\.example\.com/.test(queue.textContent || '')
     && /203\.0\.113\.9:8080/.test(queue.textContent || ''),
     'the other web services stay in a queue', queue && queue.textContent);
  const queued = queue && queue.querySelector('.aclone-q[data-url="http://203.0.113.9:8080"]');
  ok(!!queued, 'each queued service is a button');
  if (queued) w.acloneUseQueued(queued);
  ok(d.getElementById('aclone-url').value === 'http://203.0.113.9:8080',
     'picking a queued service fills the URL and does not start a clone',
     d.getElementById('aclone-url').value);
  d.querySelectorAll('#pnl-targets .trow-cb').forEach(cb => { cb.checked = false; });
  hold.querySelector('[data-aid="smbhost"] .trow-cb').checked = true;
  d.getElementById('aclone-url').value = 'https://sentinel.example';
  w.acloneSendSelectedAssets();
  ok(d.getElementById('aclone-url').value === 'https://sentinel.example',
     'a host with no web service is not sent', d.getElementById('aclone-url').value);

  section('eyewitness send');
  d.querySelectorAll('#pnl-targets .trow-cb').forEach(cb => { cb.checked = false; });
  hold.querySelector('[data-aid="h1"] .trow-cb').checked = true;
  d.getElementById('aew-urls').value = '';
  let ewStarts = 0;
  w.fetchJson = async function () { ewStarts += 1; return { ok: false, error: 'should not start' }; };
  w.aewSendSelectedAssets();
  ok(ewStarts === 0, 'sending targets to EyeWitness does not start the scan');
  w.fetchJson = fetchBeforeSend;
  const ewBox = d.getElementById('aew-urls');
  ok(ewBox && ewBox.value.indexOf('https://vpn.example.com') !== -1
     && ewBox.value.indexOf('http://203.0.113.9:8080') !== -1
     && ewBox.value.indexOf('198.51.100.4') === -1,
     'EyeWitness in Active lists each web service and skips the smb host', ewBox && ewBox.value);
  ok(d.getElementById('pnl-active').classList.contains('on'), 'EyeWitness send opens the Active tab');
  d.getElementById('aew-urls').value = 'https://vpn.example.com\njavascript:alert(1)\nhttps://user:secret@vpn.example.com/admin';
  const ewCalls = [];
  w.fetchJson = async function (_url, opts) {
    ewCalls.push(JSON.parse((opts && opts.body) || '{}'));
    return { ok: true, status: 'queued', job_id: 'ew-smoke', url_count: 1 };
  };
  await w.aewStart();
  ok(ewCalls[0] && ewCalls[0].action === 'start' && ewCalls[0].urls.length === 1
     && ewCalls[0].urls[0] === 'https://vpn.example.com'
     && String(ewCalls[0].job_id || '').indexOf('ew-') === 0
     && ewCalls[0].options && ewCalls[0].options.respect_opsec === true,
     'Start EyeWitness posts the cleaned list', ewCalls[0]);
  ok(!/secret/.test(JSON.stringify(ewCalls[0] || {})), 'a URL with credentials is not sent');
  const ewJob = d.getElementById('aew-jobs');
  ok(ewJob && /queued/i.test(ewJob.textContent || '') && ewJob.querySelectorAll('script').length === 0,
     'the scan card shows queued as text', ewJob && ewJob.textContent);
  w.fetchJson = fetchBeforeSend;
  d.querySelectorAll('#pnl-targets .trow-cb').forEach(cb => { cb.checked = false; });

  section('clone history collapses');
  const histEl = d.getElementById('aclone-history');
  histEl.open = false;
  delete histEl.dataset.user;
  delete histEl.dataset.prog;
  w.acloneSaveJobs([
    { id: 'sc-run', url: 'https://vpn.example.com', status: 'running', findings: [] },
    { id: 'sc-old', url: 'https://example.com', status: 'done', findings: [] },
  ]);
  w.acloneRender();
  const sum = d.getElementById('aclone-history-sum');
  ok(sum && sum.textContent === 'Clone history (2 · 1 running)',
     'history summary counts jobs and how many are running', sum && sum.textContent);
  ok(!histEl.open, 'a refresh does not open clone history');
  ok(/vpn\.example\.com/.test(d.getElementById('aclone-jobs').textContent || ''),
     'job rows stay inside the history fold', d.getElementById('aclone-jobs').textContent);
  histEl.dataset.prog = '1';
  histEl.dispatchEvent(new w.Event('toggle'));
  ok(histEl.dataset.user !== '1' && !histEl.dataset.prog,
     'a programmatic open does not count as the operator collapsing history');
  histEl.dispatchEvent(new w.Event('toggle'));
  ok(histEl.dataset.user === '1', 'the operator toggling history is remembered');
  histEl.open = false;
  w.acloneLoad();
  ok(!histEl.open, 'returning to Active leaves history collapsed after the operator closed it');
  delete histEl.dataset.user;
  histEl.open = false;
  w.acloneLoad();
  ok(histEl.open, 'Active opens history when a clone is running and the operator has not collapsed it');
  const fetchBeforeStart = w.fetchJson;
  w.fetchJson = async () => ({ ok: true, status: 'queued', job_id: 'sc-new' });
  histEl.open = false;
  histEl.dataset.user = '1';
  d.getElementById('aclone-url').value = 'https://vpn.example.com';
  try {
    await w.acloneStart();
    ok(histEl.open, 'starting a clone opens history');
  } catch (e) {
    ok(false, 'starting a clone opens history', e && e.message);
  } finally {
    w.fetchJson = fetchBeforeStart;
  }

  section('direct calls and the external-call log');
  ok(!!d.getElementById('active-calls'), 'Active tab has a direct-calls log');
  ok(!!d.getElementById('active-calls-csv') && !!d.getElementById('active-calls-json'),
     'the call log exports as CSV and JSON');
  const scopedSrc = fs.readFileSync(INDEX, 'utf8');
  const scopedAt = scopedSrc.indexOf('const CAMP_SCOPED_KEYS');
  const scopedBlock = scopedSrc.slice(scopedAt, scopedSrc.indexOf('];', scopedAt) + 2);
  ok(scopedBlock.includes("'s.activeCalls'"), 'the call log is campaign-scoped');
  w.localStorage.removeItem('s.activeCalls::camp-1');
  const listed = w.activeEnqueueDirect([
    { tool: 'http-get', target: 'https://example.com', host: 'example.com', port: 443, reason: 'website-title' },
    { tool: 'http-get', target: 'https://alpha.example.com', host: 'alpha.example.com', port: 443, reason: 'fofa-no-key' },
  ], 'domain-recon');
  ok(listed === 2, 'two direct calls are queued', listed);
  const again = w.activeEnqueueDirect([
    { tool: 'http-get', target: 'https://example.com', host: 'example.com', port: 443, reason: 'website-title' },
  ], 'domain-recon');
  ok(again === 0, 'a call that is already queued is not listed again', again);
  const callsHost = d.getElementById('active-calls');
  ok(/https:\/\/example\.com/.test(callsHost.textContent || '')
     && /https:\/\/alpha\.example\.com/.test(callsHost.textContent || ''),
     'queued calls render on the Active tab', callsHost.textContent);
  const queuedRows = w.getActiveCalls().filter(r => r.status === 'queued');
  ok(queuedRows.length === 2 && queuedRows.every(r => r.ts && r.tool === 'http-get'),
     'each queued call has a timestamp', JSON.stringify(queuedRows));
  const dismiss = callsHost.querySelector('[data-active-act="dismiss"][data-active-id="' + queuedRows[0].id + '"]');
  ok(!!dismiss, 'a queued call can be dismissed');
  if (dismiss) dismiss.click();
  const afterDismiss = w.getActiveCalls();
  ok(afterDismiss.some(r => r.status === 'dismissed' && r.target === queuedRows[0].target)
     && afterDismiss.some(r => r.status === 'queued' && r.target === queuedRows[1].target),
     'dismiss appends a log row and leaves the other call queued',
     JSON.stringify(afterDismiss.map(r => r.status + ' ' + r.target)));
  let blob = null;
  w._downloadBlob = function (content, filename, mime) { blob = { content: String(content), filename, mime }; };
  w.activeExportCalls('csv');
  ok(blob && /\.csv$/.test(blob.filename) && blob.content.indexOf('ts,tool,target,status') === 0
     && blob.content.indexOf('website-title') !== -1 && blob.content.indexOf(queuedRows[0].ts) !== -1,
     'CSV export is timestamped and names the call', blob && blob.content.slice(0, 180));
  w.activeExportCalls('json');
  let parsed = null;
  try { parsed = JSON.parse(blob.content); } catch (e) { parsed = null; }
  ok(Array.isArray(parsed) && parsed.some(r => r.ts && r.target === 'https://example.com'),
     'JSON export is the timestamped call log', blob && blob.filename);
  const use = d.getElementById('active-calls').querySelector('[data-active-act="clone"]');
  let targetFetches = 0;
  const fetchBeforeUse = w.fetchJson;
  w.fetchJson = async function () { targetFetches += 1; return { ok: true }; };
  if (use) use.click();
  ok(targetFetches === 0, 'handing a listed call to Site Clone does not fetch the target');
  ok(d.getElementById('aclone-url').value === 'https://alpha.example.com',
     'Use in Site Clone fills the URL and does not start a clone',
     d.getElementById('aclone-url').value);
  w.fetchJson = async () => ({ ok: true, status: 'queued', job_id: 'sc-log' });
  try {
    await w.acloneStart();
  } catch (e) {
    ok(false, 'starting a clone writes a log row', e && e.message);
  }
  ok(w.getActiveCalls().some(r => r.tool === 'site-clone' && r.job_id === 'sc-log'
     && r.status === 'queued' && r.ts),
     'starting a clone writes a timestamped log row');
  w.fetchJson = async () => ({
    ok: true, status: 'running',
    call_log: [
      { ts: '2026-12-09T00:00:01Z', tool: 'dns-preflight', target: 'alpha.example.com', status: 'done', detail: '203.0.113.9', via: 'via TOR' },
      { ts: '2026-12-09T00:00:02Z', tool: 'httrack', target: 'https://alpha.example.com', status: 'running', detail: 'mirror started', via: 'via TOR' },
    ],
  });
  const polled = w.acloneGetJobs().find(j => j.id === 'sc-log');
  await w.acloneRefreshOne(polled);
  await w.acloneRefreshOne(w.acloneGetJobs().find(j => j.id === 'sc-log'));
  const serverRows = w.getActiveCalls().filter(r => r.source === 'site-clone');
  ok(serverRows.filter(r => r.tool === 'dns-preflight').length === 1
     && serverRows.some(r => r.tool === 'httrack' && r.ts === '2026-12-09T00:00:02Z'),
     'a status poll merges the server call log once',
     JSON.stringify(serverRows));
  w.fetchJson = fetchBeforeUse;

  section('clone file browser');
  setupCampaign();
  ok(w.acloneFileHref('camp-1', 'sc-files', 'mirror/a b.html', true)
     === '/clone-files/camp-1/sc-files/mirror/a%20b.html?dl=1',
     'download href encodes the path and asks for an attachment',
     w.acloneFileHref('camp-1', 'sc-files', 'mirror/a b.html', true));
  ok(w.acloneFileHref('camp-1', 'sc-files', 'mirror/pic.png', false)
     === '/clone-files/camp-1/sc-files/mirror/pic.png',
     'image preview href is inline');
  ok(w.acloneFileHref('camp-1', 'sc-files', 'mirror/../etc/passwd', true) === '',
     'file href rejects parent segments');
  ok(w.acloneFileHref('camp-1', 'sc-files', 'status.json', true) === '',
     'file href stays under mirror, deobf, or ocr');
  ok(w.acloneFileHref('camp/1', 'sc-files', 'mirror/a.html', true) === '',
     'file href rejects a campaign id the API would not accept');
  w.acloneSaveJobs([{ id: 'sc-files', url: 'https://example.com/files', status: 'done', findings: [] }]);
  w.acloneRender();
  const filesBtn = [...d.querySelectorAll('.aclone-job[data-job="sc-files"] button')]
    .find(b => b.textContent === 'Files');
  ok(!!filesBtn, 'job card has a Files button');
  const browserHost = d.getElementById('aclone-browser');
  ok(browserHost && d.getElementById('aclone-history').contains(browserHost)
     && d.getElementById('aclone-history').contains(d.getElementById('aclone-jobs')),
     'the file browser mounts inside clone history, above the job list');
  const fileCalls = [];
  const fetchBeforeFiles = w.fetchJson;
  w.fetchJson = async function (_url, opts) {
    const body = JSON.parse((opts && opts.body) || '{}');
    fileCalls.push(body);
    if (body.op === 'preview') {
      return {
        ok: true, kind: 'text', path: body.path, size: 40,
        text: '<script>alert(1)</script>', truncated: false,
      };
    }
    return {
      ok: true, path: body.path || '', truncated: false,
      entries: [
        { name: '<img src=x onerror=alert(1)>', path: 'mirror/x.html', kind: 'file', size: 40, preview: 'text' },
        { name: 'pic.png', path: 'mirror/pic.png', kind: 'file', size: 8, preview: 'image' },
        { name: 'sub', path: 'mirror/sub', kind: 'dir' },
      ],
    };
  };
  try {
    const histEl = d.getElementById('aclone-history');
    histEl.open = false;
    await w.acloneOpenFiles('sc-files');
    ok(histEl.open, 'opening files opens clone history');
    ok(fileCalls[0] && fileCalls[0].action === 'files' && fileCalls[0].op === 'list'
       && fileCalls[0].job_id === 'sc-files' && fileCalls[0].campaign_id === 'camp-1',
       'the browser lists through the site-clone webhook', fileCalls[0]);
    const list = d.getElementById('aclone-b-list');
    const hostile = list && [...list.querySelectorAll('.aclone-b-ent')]
      .find(b => b.textContent.indexOf('onerror') !== -1);
    ok(!!hostile && hostile.textContent.indexOf('<img') !== -1
       && list.querySelectorAll('img').length === 0
       && (dlAttr => dlAttr.indexOf('<') === -1 && dlAttr.indexOf('>') === -1)(list.querySelector('a.aclone-b-dl').getAttribute('download') || ''),
       'a hostile file name is shown as text and the download name is plain',
       list && list.innerHTML);
    const dl = list && list.querySelector('a.aclone-b-dl');
    ok(dl && dl.getAttribute('href') === '/clone-files/camp-1/sc-files/mirror/x.html?dl=1'
       && !dl.hasAttribute('target'),
       'each file has an attachment download link', dl && dl.outerHTML);
    const filter = d.querySelector('#aclone-browser .aclone-b-filter');
    filter.value = 'pic';
    filter.dispatchEvent(new w.Event('input'));
    ok(d.querySelectorAll('#aclone-b-list .aclone-b-ent').length === 1
       && d.querySelector('#aclone-b-list .aclone-b-ent').textContent === 'pic.png',
       'the name filter hides the other entries');
    filter.value = '';
    filter.dispatchEvent(new w.Event('input'));
    hostile.click();
    for (let i = 0; i < 20 && !d.getElementById('aclone-b-pre'); i++) {
      await new Promise(r => setTimeout(r, 10));
    }
    const pre = d.getElementById('aclone-b-pre');
    ok(pre && pre.textContent.indexOf('<script>alert(1)</script>') !== -1
       && pre.querySelectorAll('script').length === 0,
       'HTML preview is text and is not inserted as a script', pre && pre.innerHTML);
    ok(fileCalls.some(c => c.action === 'files' && c.op === 'preview' && c.path === 'mirror/x.html'),
       'preview posts action=files op=preview', fileCalls);
    const pic = [...d.querySelectorAll('.aclone-b-ent')].find(b => b.textContent === 'pic.png');
    if (pic) pic.click();
    const img = d.querySelector('.aclone-b-img');
    ok(img && img.getAttribute('src') === '/clone-files/camp-1/sc-files/mirror/pic.png'
       && img.getAttribute('src').indexOf('dl=1') === -1,
       'an image preview loads the inline file URL', img && img.outerHTML);
    const sub = [...d.querySelectorAll('.aclone-b-ent')].find(b => b.textContent === 'sub/');
    if (sub) sub.click();
    for (let i = 0; i < 20 && !fileCalls.some(c => c.path === 'mirror/sub'); i++) {
      await new Promise(r => setTimeout(r, 10));
    }
    ok(fileCalls.some(c => c.op === 'list' && c.path === 'mirror/sub'),
       'a folder opens the next listing', fileCalls.map(c => c.path));
    const close = [...d.querySelectorAll('#aclone-browser button')].find(b => b.textContent === 'Close');
    if (close) close.click();
    ok(!d.getElementById('aclone-b-list'), 'Close removes the file browser');
  } finally {
    w.fetchJson = fetchBeforeFiles;
  }

  console.log(`\n${failures ? 'FAILED' : 'PASSED'}: ${checks - failures}/${checks} checks`);
  process.exit(failures ? 1 : 0);
})();
