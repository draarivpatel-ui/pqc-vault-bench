'use strict';

/*
 * Repository compliance suite for PQC Vault Bench.
 * Locks the strict submission rules: no em or en dashes in any text file,
 * no model attribution statement anywhere, no private contact details, and
 * the docs stay consistent with the real test counts and API surface.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const TEXT_EXT = new Set(['.md', '.html', '.js', '.mjs', '.json', '.txt', '.css', '.srt']);
const SKIP_DIRS = new Set(['.git', 'node_modules', '.venv', '__pycache__', 'dist', 'build']);

function textFiles() {
  const out = [];
  (function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const p = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(p);
      else if (TEXT_EXT.has(path.extname(entry.name).toLowerCase())) out.push(p);
    }
  }(root));
  return out;
}

function read(rel) { return fs.readFileSync(path.join(root, rel), 'utf8'); }

test('COMPLIANCE 01: no em dashes or en dashes in any text file', () => {
  const re = new RegExp('[' + String.fromCharCode(0x2013, 0x2014) + ']');
  for (const f of textFiles()) {
    assert.equal(re.test(fs.readFileSync(f, 'utf8')), false,
      'dash found in ' + path.relative(root, f));
  }
});

test('COMPLIANCE 02: no model attribution, model name or vendor assistant string', () => {
  const d = (...c) => String.fromCharCode(...c);
  const names = [
    d(99, 104, 97, 116, 103, 112, 116),
    d(99, 108, 97, 117, 100, 101),
    d(97, 110, 116, 104, 114, 111, 112, 105, 99),
    d(111, 112, 101, 110, 97, 105),
    d(103, 101, 109, 105, 110, 105),
    d(108, 108, 97, 109, 97),
    d(109, 105, 115, 116, 114, 97, 108),
    d(99, 111, 112, 105, 108, 111, 116),
    d(108, 97, 114, 103, 101, 32, 108, 97, 110, 103, 117, 97, 103, 101, 32, 109, 111, 100, 101, 108),
    d(103, 101, 110, 101, 114, 97, 116, 101, 100, 32, 98, 121, 32, 97, 110, 32, 97, 105),
    d(97, 105, 32, 97, 115, 115, 105, 115, 116, 97, 110, 116),
    d(97, 105, 32, 100, 105, 115, 99, 108, 111, 115, 117, 114, 101)
  ];
  const banned = new RegExp('\\b(' + names.join('|') + ')\\b', 'i');
  for (const f of textFiles()) {
    const t = fs.readFileSync(f, 'utf8');
    assert.equal(banned.test(t), false, 'disclosure or model name in ' + path.relative(root, f));
  }
});

test('COMPLIANCE 03: no private email or street address strings', () => {
  const mail = /[a-z0-9._%+-]+@(?:gmail|outlook|yahoo|icloud|hotmail)\.[a-z]+/i;
  const street = /\b\d{3,6}\s+(?:[A-Z][a-z]+\s+){1,3}(?:Manor|Lane|Drive|Street|Avenue|Road|Court|Way)\b/;
  for (const f of textFiles()) {
    const text = fs.readFileSync(f, 'utf8');
    assert.equal(mail.test(text), false, path.relative(root, f));
    assert.equal(street.test(text), false, path.relative(root, f));
  }
});

test('COMPLIANCE 04: no emoji or pictographs in any text file', () => {
  for (const f of textFiles()) {
    assert.equal(/\p{Extended_Pictographic}/u.test(fs.readFileSync(f, 'utf8')), false,
      path.relative(root, f));
  }
});

test('COMPLIANCE 05: required documents exist', () => {
  for (const f of ['README.md', 'DEVPOST_UPGRADE.md', 'LICENSE', 'package.json',
    'src/pqc.js', 'src/analysis.js', 'src/domtable.js', 'index.html', 'app.js']) {
    assert.ok(fs.existsSync(path.join(root, f)), f + ' must exist');
  }
});

test('COMPLIANCE 06: package.json declares both test suites with zero dependencies', () => {
  const pkg = JSON.parse(read('package.json'));
  assert.deepEqual(pkg.dependencies || {}, {});
  assert.match(pkg.scripts.test, /analysis\.test\.js/);
  assert.match(pkg.scripts.test, /compliance\.test\.js/);
});

test('COMPLIANCE 07: the browser page loads both library modules before the app', () => {
  const html = read('index.html');
  assert.ok(html.indexOf('src/pqc.js') < html.indexOf('src/analysis.js'));
  assert.ok(html.indexOf('src/analysis.js') < html.indexOf('app.js'));
});

test('COMPLIANCE 08: README and DEVPOST_UPGRADE report the same verified test total', () => {
  const readme = read('README.md'), devpost = read('DEVPOST_UPGRADE.md');
  const m = readme.match(/(\d+) passing (?:unit )?tests/);
  assert.ok(m, 'README states a passing test count');
  const n = Number(m[1]);
  assert.match(devpost, new RegExp('\\b' + n + '\\b'), 'DEVPOST_UPGRADE repeats the same total');
  assert.match(readme, /477 passing tests \(110 core, 35 analysis, 56 QDay \/ Aevum integration, 106 parameter matrix and benchmark report, 148 migration lab, 22 compliance\)/,
    'README per-suite counts are stale');
  const suites = [
    ['test/pqc.test.js', 110],
    ['test/analysis.test.js', 35],
    ['test/qday-aevum.test.js', 56],
    ['test/parammatrix.test.js', 106],
    ['test/migration-lab.test.js', 148],
    ['test/compliance.test.js', 22]
  ];
  for (const [suite, count] of suites) {
    assert.ok(devpost.includes('`' + suite + '` | ' + count + ' |'),
      'DEVPOST_UPGRADE stale count for ' + suite);
  }
});

test('COMPLIANCE 09: README states the educational scope boundary honestly', () => {
  const readme = read('README.md');
  assert.match(readme, /not FIPS 203 validated/i);
  assert.match(readme, /not constant time/i);
  assert.match(readme, /Do not use it to protect real funds/i);
  assert.match(readme, /not the standardized WOTS\+ construction/i);
  assert.match(readme, /not RFC 8391 XMSS/i);
  assert.match(readme, /simplified WOTS-style and XMSS-style hash signatures/);
  assert.match(readme, /stable wire identifier `XMSS-SHA256-WOTS16`/);
  const script = read('demo/SCRIPT.md');
  assert.match(script, /simplified WOTS-style sign and verify verdict/);
  assert.match(script, /simplified XMSS-style tree sign/);
  assert.doesNotMatch(script, /\| WOTS\+ sign and verify verdict; XMSS tree sign/);
});

test('COMPLIANCE 10: the page makes no network requests', () => {
  // The social preview image is named by its first-party absolute URL because link
  // crawlers need one; the page itself never requests it. Anything else stays banned.
  const html = read('index.html').replace(/<script[\s\S]*?<\/script>/g, '')
    .replaceAll('https://aariv.xyz/pqc-vault-bench/docs/og-preview.png', '');
  assert.equal(/https?:\/\//.test(html), false);
});

test('COMPLIANCE 11: no smooth-scroll behavior and no banned title furniture', () => {
  const css = read('style.css');
  assert.equal(/scroll-behavior/.test(css), false);
  const html = read('index.html');
  assert.equal(/class="(?:eyebrow|kicker|lede)"/.test(html), false);
  // Titles stand alone: every section-head holds only its h2.
  const heads = html.match(/<div class="section-head">[\s\S]*?<\/div>/g) || [];
  assert.ok(heads.length >= 6, 'expected at least six section heads');
  for (const h of heads) {
    assert.equal(/<p[\s>]/.test(h), false, h.slice(0, 80));
    assert.equal(/<span[^>]*kicker/.test(h), false, h.slice(0, 80));
  }
});

test('COMPLIANCE 12: hero stat test count matches the README total', () => {
  const readme = read('README.md');
  const m = readme.match(/(\d+) passing (?:unit )?tests/);
  assert.ok(m, 'README states a passing test count');
  const html = read('index.html');
  assert.match(html, new RegExp('id="stat-tests">' + m[1] + '<'),
    'index.html stat-tests must equal the README total');
});

test('COMPLIANCE 13: settlement verification binds txRequest, nonce, deadline and XMSS root', () => {
  const src = read('src/qday-aevum.js');
  for (const k of ['txRequestOk', 'nonceOk', 'nonceFreshOk', 'deadlineOk', 'xmssRootOk', 'schemaOk', 'addressesOk', 'displayOk']) {
    assert.match(src, new RegExp(k), 'missing check ' + k);
  }
  assert.match(src, /consumeSettlementAnchor/, 'production nonce consumption API missing');
  // The wallet-facing spend path consumes verified payload fields only.
  assert.match(src, /const verifiedSnapshot =/);
  assert.match(src, /consumeSettlementAnchor\(verifiedSnapshot/);
  assert.match(src, /data: verifiedSnapshot\.payload\.calldata/);
  assert.match(src, /from: verifiedSnapshot\.payload\.payer/);
});

test('COMPLIANCE 14: simulated sends are honestly labeled, never fabricated hashes', () => {
  const src = read('src/qday-aevum.js');
  assert.match(src, /simulated: true/);
  assert.match(src, /txHash: null/);
  assert.match(src, /explorerUrl: null/);
  const app = read('app.js');
  assert.match(app, /nothing broadcast/i);
});

test('COMPLIANCE 15: static browser hardening stays explicit and local', () => {
  const html = read('index.html');
  const m = html.match(/<link rel="icon" href="([^"]+)"/);
  assert.ok(m, 'a favicon link is required to avoid a 404');
  const embedded = m[1].match(/^data:image\/png;base64,([A-Za-z0-9+/=]+)$/);
  assert.ok(embedded, 'the favicon is embedded as a data URL, so no favicon request can 404');
  assert.deepEqual([...Buffer.from(embedded[1], 'base64').subarray(0, 8)],
    [137, 80, 78, 71, 13, 10, 26, 10], 'png favicon data keeps the png signature');
  for (const tag of html.match(/<meta\s+http-equiv=["']Content-Security-Policy["'][^>]*>/gi) || []) {
    assert.equal(/frame-ancestors/i.test(tag), false,
      'frame-ancestors is ignored inside a meta CSP');
  }
  assert.match(html, /<button\b(?=[^>]*id=["']judge-demo-run["'])(?=[^>]*type=["']button["'])[^>]*>/,
    'the 30s judge demo button stays type=button outside any form submission path');
  assert.match(html, /<div\b(?=[^>]*id=["']judge-proof["'])(?=[^>]*aria-live=["']polite["'])[^>]*>/,
    'the judge proof card stays aria-live polite');

  const css = read('style.css');
  assert.match(css, /@media \(max-width: 900px\) \{[\s\S]*?\.hero \{ grid-template-columns: 1fr/,
    'the hero grid collapses before mobile widths');
  assert.match(css, /@media \(max-width: 900px\) \{[\s\S]*?\.grid-2 \{ grid-template-columns: 1fr/,
    'two-column cards collapse before mobile widths');
  assert.match(css, /\.table-wrap \{ overflow-x:\s*auto/, 'wide data tables stay inside scroll containers');
  assert.match(css, /\.hero-chart, \.chart \{ overflow-x:\s*auto; \}/, 'wide charts stay inside scroll containers');
  assert.match(css, /\.hero-panel, \.card, \.grid-2 > \* \{ min-width:\s*0; \}/,
    'cards can shrink inside narrow mobile tracks');
  assert.match(css, /\.hex-row code \{[\s\S]*?word-break:\s*break-all/,
    'long hex rows wrap instead of widening the page');
});

test('COMPLIANCE 16: print output has a deliberate light layout', () => {
  const css = read('style.css');
  assert.match(css, /@media print/);
  assert.match(css, /@page \{ size: letter portrait/);
  assert.match(css, /--surface-1: #ffffff/);
  assert.match(css, /\.site-head,\s*\.hero-actions/);
  assert.match(css, /\.table-wrap \{ overflow: visible; \}/);
});

test('COMPLIANCE 17: reduced motion removes the two animated state cues', () => {
  const css = read('style.css');
  assert.match(css, /@media \(prefers-reduced-motion: reduce\)/);
  assert.match(css, /\.risk-fill,\s*\.skip-link \{ transition: none !important; \}/);
});

test('COMPLIANCE 18: desktop section links meet the minimum target height', () => {
  const css = read('style.css');
  assert.match(css, /\.head-nav a \{[^}]*min-height: 44px/);
  assert.match(css, /\.qday-links a \{[^}]*min-width: 44px/);
  assert.match(css, /#lab-table tbody th, #lab-table tbody td \{ padding-block: 14px; \}/);
  assert.match(css, /\.table-wrap \{ max-width: 100%; \}/);
  assert.match(css, /#lab-frontier svg \{ min-width: 620px; \}/);
  assert.match(css, /\.head-nav a \{[^}]*display: inline-flex/);
});


test('COMPLIANCE 19: print output hides every form control instead of printing widgets', () => {
  const css = read('style.css');
  assert.match(css, /@media print[\s\S]*input,[\s\S]*select,[\s\S]*textarea \{ display: none !important; \}/);
  assert.doesNotMatch(css, /@media print[\s\S]*display: inline-block !important/);
});

test('COMPLIANCE 20: explicit controls meet the 44px target floor', () => {
  const css = read('style.css');
  assert.match(css, /button,[\s\S]*min-width: 44px/);
  assert.match(css, /button,[\s\S]*min-height: 44px/);
  assert.match(css, /\.head-nav a \{[^}]*min-width: 44px/);
  assert.match(css, /\.head-nav a \{[^}]*min-height: 44px/);
});

test('COMPLIANCE 21: keyboard focus and highlighted tree text stay visible', () => {
  const css = read('style.css');
  assert.match(css, /svg \[tabindex\]:focus-visible \{ outline: 2px solid var\(--accent\)/);
  assert.match(css, /\.tree-node\.path \{[^}]*color: var\(--text-primary\)/);
  assert.match(css, /\.tree-node\.root \{[^}]*color: var\(--text-primary\)/);
  assert.match(read('app.js'), /height: rowH, fill: 'transparent'/);
  assert.match(read('app.js'), /r: 23, fill: 'transparent'/);
  assert.match(css, /input:not\(\[type="checkbox"\]\):not\(\[type="radio"\]\), select, textarea \{ border-color: var\(--muted\); \}/);
});

test('COMPLIANCE 22: the social preview card is absolute, large and committed', () => {
  const image = 'https://aariv.xyz/pqc-vault-bench/docs/og-preview.png';
  const html = read('index.html');
  const meta = (key) => {
    for (const tag of html.match(/<meta\s[^>]*>/gi) || []) {
      const attrs = Object.fromEntries(
        [...tag.matchAll(/([a-z:-]+)="([^"]*)"/gi)].map((m) => [m[1].toLowerCase(), m[2]])
      );
      if (attrs.property === key || attrs.name === key) return attrs.content;
    }
    return undefined;
  };
  assert.equal(meta('og:image'), image, 'og:image must be the absolute first-party preview');
  assert.equal(meta('twitter:image'), image, 'twitter:image must be the absolute first-party preview');
  assert.equal(meta('twitter:card'), 'summary_large_image', 'twitter:card must render a large image');
  assert.equal(meta('og:image:width'), '1200');
  assert.equal(meta('og:image:height'), '630');
  // Pages publishes the repository root, so the URL path must be the committed file path.
  assert.equal(new URL(image).pathname, '/pqc-vault-bench/docs/og-preview.png');
  const file = path.join(root, 'docs', 'og-preview.png');
  assert.ok(fs.statSync(file).size > 1000, 'docs/og-preview.png is present and not a stub');
  const png = fs.readFileSync(file);
  assert.deepEqual([...png.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10], 'png signature');
  assert.equal(png.toString('ascii', 12, 16), 'IHDR', 'first chunk is IHDR');
  assert.equal(png.readUInt32BE(16), 1200, 'width');
  assert.equal(png.readUInt32BE(20), 630, 'height');
  assert.equal(png.toString('ascii', png.length - 8, png.length - 4), 'IEND', 'png is complete');
});
