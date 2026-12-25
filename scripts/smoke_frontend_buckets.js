#!/usr/bin/env node
/*
 * Headless smoke for the open-bucket browser.
 *
 * A Domain Recon row and a Tech Intel cloud row grow a Browse button. The
 * click opens the same kind of folder browser as Site Clone, and the POST
 * carries the campaign proxy. The kill switch with no proxy does not fetch.
 * File text is assigned with textContent.
 *
 *   node scripts/smoke_frontend_buckets.js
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

const PASS = 's3cret-proxy-pass';
const CAMP = { id: 'bk-1', name: 'Buckets', sketchId: 'sk-b', created: '2026-12-10T00:00:00Z' };

function jsonResponse(obj, status) {
  const body = JSON.stringify(obj);
  return {
    ok: !status || status < 400,
    status: status || 200,
    async text() { return body; },
  };
}

function delay(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

const calls = [];
w.fetch = async (url, opts) => {
  let body = null;
  try { body = opts && opts.body ? JSON.parse(opts.body) : null; } catch { body = opts && opts.body; }
  calls.push({ url: String(url), body });
  const path = String(url);
  if (path.endsWith('/session')) {
    const via = body && body.proxy && body.proxy.socks_url ? 'proxy' : 'direct';
    return jsonResponse({
      ok: true, token: 'tok-session-1234567890abcd',
      label: 'example-pub.s3.amazonaws.com', provider: 'aws', via,
    });
  }
  if (path.endsWith('/list')) {
    const prefix = (body && body.prefix) || '';
    if (prefix === 'logs/') {
      return jsonResponse({
        ok: true, prefix: 'logs/', via: body && body.proxy ? 'proxy' : 'direct',
        truncated: false, continuation: '',
        entries: [{ kind: 'file', name: 'deep.txt', path: 'logs/deep.txt', size: 3, preview: 'text' }],
      });
    }
    return jsonResponse({
      ok: true, prefix: '', via: body && body.proxy ? 'proxy' : 'direct',
      truncated: false, continuation: '',
      entries: [
        { kind: 'dir', name: 'logs', path: 'logs/', preview: 'file' },
        { kind: 'file', name: 'notes.txt', path: 'notes.txt', size: 42, preview: 'text' },
        { kind: 'file', name: 'pic.png', path: 'pic.png', size: 128, preview: 'image' },
      ],
    });
  }
  if (path.endsWith('/preview')) {
    return jsonResponse({
      ok: true, kind: 'text', path: 'notes.txt', name: 'notes.txt', size: 42,
      text: 'hello <script>alert(1)</script>', truncated: false,
    });
  }
  if (path.endsWith('/grant')) {
    const key = (body && body.key) || 'file';
    return jsonResponse({ ok: true, url: '/bucket-files/granttoken12345678/' + key });
  }
  if (path.endsWith('/close')) return jsonResponse({ ok: true });
  return jsonResponse({ ok: false, error: 'unexpected ' + path }, 404);
};

function setProxy() {
  w.localStorage.setItem('s.campaigns', JSON.stringify([CAMP]));
  w.localStorage.setItem('s.activeCamp', JSON.stringify(CAMP));
  w.localStorage.setItem('s.infrastructure::bk-1', JSON.stringify({
    enabled: true,
    proxyType: 'socks5',
    socksHost: 'proxy.example',
    socksPort: '1080',
    socksUser: 'op',
    socksPass: PASS,
  }));
  w.localStorage.removeItem('s.infraKillSwitch');
}

const RECON = {
  domain: 'example.com',
  timestamp: '2026-12-10T00:00:00Z',
  open_buckets: [{
    provider: 'aws', service: 's3', bucket: 'example-pub',
    endpoint: 'example-pub.s3.amazonaws.com',
    url: 'https://example-pub.s3.amazonaws.com',
    region: 'us-east-1', listable: true, object_count: 2,
    exposure_score: 70, sensitive_categories: [], discovery_method: 'probe',
  }],
};

setTimeout(() => {
  (async () => {
    section('domain recon browse');
    setProxy();
    let threw = '';
    try { w.renderDomainRecon(RECON); } catch (e) { threw = e && e.stack || String(e); }
    ok(!threw, 'renderDomainRecon still accepts an open bucket', threw.split('\n')[0]);

    const btn = d.querySelector('#dr-content [data-bucket-id]');
    ok(!!btn && btn.textContent === 'Browse', 'a listable bucket has a Browse button', btn && btn.outerHTML);
    ok(btn && btn.getAttribute('onclick') === 'event.stopPropagation();bucketOpenFrom(this)',
       'the button does not embed the bucket JSON', btn && btn.getAttribute('onclick'));
    ok(btn && btn.tagName === 'BUTTON', 'Browse is a button');

    w.bucketOpenFrom(btn);
    await delay(40);

    const session = calls.find(c => c.url === '/bucket-browse/session');
    ok(!!session, 'opening a bucket posts a session', calls.map(c => c.url).join(','));
    ok(session && session.body && session.body.bucket && session.body.bucket.bucket === 'example-pub',
       'the session names the bucket', session && JSON.stringify(session.body && session.body.bucket));
    ok(session && session.body && session.body.proxy && /socks5h:\/\//.test(session.body.proxy.socks_url || ''),
       'the session uses the configured proxy with remote DNS',
       session && session.body && session.body.proxy && session.body.proxy.socks_url);
    ok(session && session.body && session.body.proxy && session.body.proxy.socks
       && session.body.proxy.socks.password === PASS,
       'the proxy password is sent to the API');

    const modal = d.getElementById('bucket-browser-modal');
    ok(modal && !modal.classList.contains('hidden'), 'the browser modal opens');
    const listed = d.getElementById('bucket-b-list');
    const listText = listed ? listed.textContent : '';
    ok(/logs\//.test(listText) && /notes\.txt/.test(listText), 'the listing paints a folder and a file', listText);
    const hint = (d.getElementById('bucket-b-hint') || {}).textContent || '';
    ok(/Listing through the configured proxy/.test(hint), 'the hint says the listing uses the proxy', hint);
    ok(!hint.includes(PASS) && !/socks5h?:\/\//.test(hint), 'the hint does not show the proxy', hint);
    ok(!(modal.textContent || '').includes(PASS), 'the modal does not show the proxy password');

    const file = [...d.querySelectorAll('#bucket-b-list .aclone-b-ent')].find(el => el.textContent === 'notes.txt');
    ok(!!file, 'the file row is a button');
    file.click();
    await delay(40);
    const pre = d.getElementById('bucket-b-pre');
    ok(pre && pre.textContent.includes('<script>alert(1)</script>'),
       'preview text is text, including a script tag', pre && pre.textContent);
    ok(!d.querySelector('#bucket-b-preview script'), 'the preview does not create a script element');

    const row = [...d.querySelectorAll('#bucket-b-list .aclone-b-row')].find(el => /notes\.txt/.test(el.textContent));
    const dl = row && [...row.querySelectorAll('button')].find(el => el.textContent === 'Download');
    ok(!!dl, 'a file row has Download');
    const beforeGrant = calls.filter(c => c.url === '/bucket-browse/grant').length;
    const downloads = [];
    const origClick = w.HTMLAnchorElement.prototype.click;
    w.HTMLAnchorElement.prototype.click = function () {
      downloads.push((this.getAttribute('href') || '') + '|' + (this.getAttribute('download') || ''));
      return origClick.apply(this, arguments);
    };
    dl.click();
    await delay(40);
    w.HTMLAnchorElement.prototype.click = origClick;
    const grant = calls.filter(c => c.url === '/bucket-browse/grant').slice(beforeGrant);
    ok(grant.length === 1 && grant[0].body && grant[0].body.key === 'notes.txt',
       'Download mints a grant for that object', grant.map(c => c.body && c.body.key));
    ok(downloads.length === 1
       && downloads[0].indexOf('/bucket-files/') === 0
       && downloads[0].indexOf('?dl=1|notes.txt') !== -1,
       'Download follows the grant with dl=1 and the file name', downloads[0]);

    const pic = [...d.querySelectorAll('#bucket-b-list .aclone-b-ent')].find(el => el.textContent === 'pic.png');
    pic.click();
    await delay(40);
    const imgGrant = calls.filter(c => c.url === '/bucket-browse/grant' && c.body && c.body.key === 'pic.png');
    ok(imgGrant.length === 1, 'an image preview mints a grant');
    const img = d.querySelector('#bucket-b-preview img');
    const imgSrc = img ? (img.getAttribute('src') || '') : '';
    const previewText = (d.getElementById('bucket-b-preview') || {}).textContent || '';
    ok((img && imgSrc.indexOf('/bucket-files/') === 0 && imgSrc.indexOf('dl=1') === -1)
       || /image preview|Could not load the image/.test(previewText),
       'the image is requested inline, without dl=1', imgSrc || previewText.slice(0, 180));

    const dir = [...d.querySelectorAll('#bucket-b-list .aclone-b-ent')].find(el => el.textContent === 'logs/');
    dir.click();
    await delay(40);
    ok(/deep\.txt/.test((d.getElementById('bucket-b-list') || {}).textContent || ''),
       'opening a folder lists inside it');
    ok(/logs/.test((d.getElementById('bucket-b-crumb') || {}).textContent || ''),
       'the folder is on the breadcrumb');

    const filter = d.querySelector('#bucket-browser .aclone-b-filter');
    filter.value = 'no-such-name';
    filter.dispatchEvent(new w.Event('input', { bubbles: true }));
    ok(/No names match/.test((d.getElementById('bucket-b-list') || {}).textContent || ''),
       'the name filter hides non-matching rows');

    w.bucketClose();
    await delay(20);
    ok(modal.classList.contains('hidden'), 'Close hides the browser');
    ok(calls.some(c => c.url === '/bucket-browse/close'), 'Close drops the session');

    section('direct and kill switch');
    w.localStorage.setItem('s.infrastructure::bk-1', JSON.stringify({
      enabled: false, proxyType: 'none',
    }));
    const again = d.querySelector('#dr-content [data-bucket-id]');
    w.bucketOpenFrom(again);
    await delay(40);
    const direct = calls.filter(c => c.url === '/bucket-browse/session').pop();
    ok(direct && direct.body && !direct.body.proxy, 'with no proxy the session does not invent one',
       direct && JSON.stringify(direct.body && direct.body.proxy));
    const directHint = (d.getElementById('bucket-b-hint') || {}).textContent || '';
    ok(/leaves from the SPOTTER host/.test(directHint),
       'the hint says a direct listing leaves from this host', directHint);
    w.bucketClose();
    await delay(20);

    const n = calls.length;
    w.localStorage.setItem('s.infraKillSwitch', '1');
    w.bucketOpenFrom(d.querySelector('#dr-content [data-bucket-id]'));
    await delay(30);
    ok(calls.length === n, 'kill switch with no proxy does not fetch', calls.slice(n).map(c => c.url).join(','));
    const toast = (d.getElementById('tc') || {}).textContent || '';
    ok(/Kill switch is on\./.test(toast) && /This request was not sent\./.test(toast),
       'the kill switch toast matches the other egress blocks', toast);
    ok(d.getElementById('bucket-browser-modal').classList.contains('hidden'),
       'a blocked browse does not open the modal');

    section('tech intel');
    w.localStorage.removeItem('s.infraKillSwitch');
    let threwTi = '';
    try {
      w.renderTechIntel({
        os_inventory: [], tech_catalog: {}, user_tech_profiles: [],
        cloud_exposure: [{
          asset: 'example-pub', endpoint: 'example-pub.s3.amazonaws.com',
          provider: 'aws', service: 's3', url: 'https://example-pub.s3.amazonaws.com',
          bucket: 'example-pub', region: 'us-east-1',
          exposure_score: 10, object_count: 2, categories: [],
          attack_bonus: 0, attack_basis: '',
        }],
        cloud_exposure_total: 1, cloud_unattributed: true,
      });
    } catch (e) { threwTi = e && e.stack || String(e); }
    ok(!threwTi, 'renderTechIntel still accepts a cloud row', threwTi.split('\n')[0]);
    const cloud = d.getElementById('ti-cloud');
    ok(cloud && /Object names only/.test(cloud.textContent), 'the object-names caveat stays');
    ok(cloud && cloud.querySelector('[data-bucket-id]'), 'Tech Intel cloud rows can browse');
    ok(cloud && cloud.querySelectorAll('img').length === 0, 'the cloud panel still has no injected image');

    console.log(`\n${checks} checks, ${failures} failed`);
    process.exit(failures ? 1 : 0);
  })().catch(err => {
    console.error(err && err.stack || err);
    process.exit(1);
  });
}, 0);
