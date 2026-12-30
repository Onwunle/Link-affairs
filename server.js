// LinkCheck Backend — server.js (hardened)
// Run with: node server.js
// Install:  npm i express helmet express-rate-limit tldts
// Requires Node 18+

'use strict';

const express = require('express');
const path = require('path');
const dns = require('dns').promises;
const net = require('net');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { getDomain } = require('tldts');

const app = express();
const PORT = process.env.PORT || 3000;

const MAX_URL_LENGTH = 2048;
const MAX_REDIRECTS = 3;
const CACHE_TTL_MS = 10 * 60 * 1000;
const CACHE_MAX = 500;

// If deployed behind a proxy (Render, Railway, Nginx...), set TRUST_PROXY=1
// so rate limiting sees real visitor IPs. Leave unset if running without a proxy.
if (process.env.TRUST_PROXY) app.set('trust proxy', Number(process.env.TRUST_PROXY));

// ── Security headers ──
// 'unsafe-inline' is allowed because the frontend likely uses inline <script>/<style>.
// Tighten later by moving inline code to separate files.
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        ...helmet.contentSecurityPolicy.getDefaultDirectives(),
        'script-src': ["'self'", "'unsafe-inline'"],
'script-src-attr': ["'unsafe-inline'"],
        'style-src': ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
        'font-src': ["'self'", 'https://fonts.gstatic.com', 'data:'],
        'img-src': ["'self'", 'data:'],
        'connect-src': ["'self'"],
        'upgrade-insecure-requests': null,
      },
    },
  })
);

app.use(express.static(path.join(__dirname, 'public')));

// ── Rate limiting (per IP) ──
app.use(
  '/api/',
  rateLimit({
    windowMs: 60 * 1000,
    limit: 20,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests. Please wait a minute and try again.' },
  })
);

// ── Heuristic patterns ──
const SUSPICIOUS_KEYWORDS = [
  /free.{0,10}airtime/i, /win.{0,10}prize/i, /claim.{0,10}reward/i,
  /verify.{0,10}account/i, /urgent.{0,10}action/i, /bank.{0,10}portal/i,
  /paypal.{0,10}secure/i, /netflix.{0,10}login/i, /password.{0,10}reset/i,
  /mtn.{0,10}promo/i, /airtel.{0,10}reward/i, /gtbank.{0,10}verify/i,
  /opay.{0,10}bonus/i, /palmpay.{0,10}claim/i,
];

const SUSPICIOUS_TLDS = [
  '.xyz', '.tk', '.ml', '.ga', '.cf', '.gq',
  '.top', '.click', '.loan', '.work', '.party',
];

// ── Input filtering ──
// Characters that never belong in a URL we want to check.
const FORBIDDEN_CHARS = /[\u0000-\u001f\u007f\s<>"`{}\\^|]/;

// Payload-style words/sentences (SQL injection, script injection, etc.).
// This is a defence-in-depth filter, NOT a replacement for parameterized queries.
const BLOCKED_INPUT_PATTERNS = [
  /\bunion\b[\s\S]{0,30}\bselect\b/i,
  /\bselect\b[\s\S]{0,40}\bfrom\b/i,
  /\bdrop\s+(table|database)\b/i,
  /\b(insert\s+into|delete\s+from|update\s+\w+\s+set)\b/i,
  /\bexec(ute)?\s*\(/i,
  /\bor\b\s*['"]?\s*\d+\s*['"]?\s*=\s*['"]?\s*\d+/i, // or 1=1
  /;\s*(drop|delete|insert|update|select|exec|shutdown)\b/i,
  /\/\*|\*\//, // SQL block comments
  /<\s*\/?\s*(script|iframe|img|svg|object|embed)/i,
  /\bon(error|load|click|mouseover)\s*=/i,
  /(javascript|vbscript|data|file):/i,
  /\$\{|\{\{/, // template injection
  /(\.\.\/|\.\.\\|%2e%2e)/i, // path traversal
];

function validateInput(raw) {
  if (typeof raw !== 'string') return { error: 'URL must be a single text value' };
  const input = raw.trim();
  if (!input) return { error: 'URL is required' };
  if (input.length > MAX_URL_LENGTH) return { error: 'URL is too long' };
  if (FORBIDDEN_CHARS.test(input)) return { error: 'URL contains invalid characters' };

  // Check raw and decoded (twice, to catch double-encoding) forms
  let decoded1 = input;
  let decoded2 = input;
  try { decoded1 = decodeURIComponent(input); } catch { /* keep raw */ }
  try { decoded2 = decodeURIComponent(decoded1); } catch { decoded2 = decoded1; }
  const variants = [input, decoded1, decoded2];
  if (BLOCKED_INPUT_PATTERNS.some(p => variants.some(v => p.test(v)))) {
    return { error: 'This input was blocked for security reasons' };
  }

  // Only http/https schemes
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(input) && !/^https?:\/\//i.test(input)) {
    return { error: 'Only http and https links can be checked' };
  }

  return { value: input };
}

// ── SSRF protection ──
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b, c] = ip.split('.').map(Number);
    return (
      a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0 && c === 0) ||
      (a === 198 && (b === 18 || b === 19))
    );
  }
  const l = ip.toLowerCase();
  return (
    l === '::1' || l === '::' ||
    l.startsWith('fc') || l.startsWith('fd') || l.startsWith('fe8') ||
    l.startsWith('fe9') || l.startsWith('fea') || l.startsWith('feb') ||
    l.startsWith('::ffff:')
  );
}

function blockedError() {
  return Object.assign(new Error('blocked'), { code: 'BLOCKED' });
}

async function assertPublicHost(hostname) {
  const host = hostname.replace(/^\[|\]$/g, '');
  if (/\.(local|localhost|internal|lan|home|corp)$/i.test(host)) throw blockedError();
  if (net.isIP(host)) {
    if (isPrivateIp(host)) throw blockedError();
    return;
  }
  let addrs;
  try {
    addrs = await dns.lookup(host, { all: true });
  } catch {
    throw Object.assign(new Error('dns'), { code: 'DNS' });
  }
  if (addrs.some(a => isPrivateIp(a.address))) throw blockedError();
}

const FETCH_HEADERS = {
  'User-Agent': 'Mozilla/5.0 (compatible; LinkCheck/1.0; +dtechplatform.com.ng)',
};

// Fetch that validates every redirect hop against the SSRF rules.
async function safeFetch(startUrl, method) {
  let current = startUrl;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const u = new URL(current);
    if (!['http:', 'https:'].includes(u.protocol)) throw blockedError();
    if (u.port && !['80', '443'].includes(u.port)) throw blockedError();
    await assertPublicHost(u.hostname);

    const r = await fetch(current, {
      method,
      redirect: 'manual',
      signal: AbortSignal.timeout(6000),
      headers: FETCH_HEADERS,
    });

    const loc = r.headers.get('location');
    if (r.status >= 300 && r.status < 400 && loc) {
      r.body?.cancel?.().catch(() => {});
      current = new URL(loc, current).toString();
      continue;
    }
    return r;
  }
  throw Object.assign(new Error('redirects'), { code: 'REDIRECTS' });
}

// ── Individual checks (each one never throws) ──
async function checkReachability(urlStr) {
  const start = Date.now();
  try {
    let r;
    try {
      r = await safeFetch(urlStr, 'HEAD');
      if ([403, 405, 501].includes(r.status)) {
        r.body?.cancel?.().catch(() => {});
        r = await safeFetch(urlStr, 'GET');
      }
    } catch (e) {
      if (e.code === 'BLOCKED' || e.code === 'REDIRECTS') throw e;
      r = await safeFetch(urlStr, 'GET'); // some servers reset HEAD requests
    }
    r.body?.cancel?.().catch(() => {});
    const responseTime = Date.now() - start;
    const reachable = r.status < 500;
    return {
      reachable,
      responseTime,
      delta: reachable ? 0 : -10,
      check: {
        icon: reachable ? '✅' : '⚠️',
        name: 'Reachability',
        result: reachable ? 'safe' : 'warning',
        label: reachable ? `Online — responded in ${responseTime}ms` : 'Server not reachable',
      },
    };
  } catch (e) {
    if (e.code === 'BLOCKED') {
      return {
        reachable: false, responseTime: null, delta: -20,
        check: {
          icon: '🚨', name: 'Reachability', result: 'danger',
          label: 'Redirects to a private or disallowed address',
        },
      };
    }
    if (e.code === 'REDIRECTS') {
      return {
        reachable: false, responseTime: null, delta: -15,
        check: {
          icon: '⚠️', name: 'Reachability', result: 'warning',
          label: 'Too many redirects',
        },
      };
    }
    return {
      reachable: false, responseTime: null, delta: -10,
      check: { icon: '⚠️', name: 'Reachability', result: 'warning', label: 'Could not reach the site' },
    };
  }
}

async function checkDomainAge(domain) {
  const unavailable = (label) => ({
    domainAge: null, registeredDate: null, delta: 0,
    check: { icon: '❓', name: 'Domain Age', result: 'warning', label },
  });

  // RDAP only knows registrable domains (example.com, not www.example.com)
  const registrable = net.isIP(domain) ? null : getDomain(domain);
  if (!registrable) return unavailable('Domain age not available for this address');

  // Free hosting (vercel.app, netlify.app...): the age found would be the host's, not this site's
  const ownName = getDomain(domain, { allowPrivateDomains: true });
  if (ownName && ownName !== registrable) {
    return unavailable(`Hosted on ${registrable}, so this site's own age is unknown`);
  }

  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(registrable)}`, {
      signal: AbortSignal.timeout(6000),
      headers: { ...FETCH_HEADERS, Accept: 'application/rdap+json' },
    });
    if (res.status === 404) return unavailable('No registration record found');
    if (!res.ok) return unavailable('WHOIS lookup failed (error ' + res.status + ')');

    const rdap = await res.json();
    const regEvent = (rdap.events || []).find(e => e.eventAction === 'registration');
    if (!regEvent) return unavailable('Registration date not found');

    const regDate = new Date(regEvent.eventDate);
    if (Number.isNaN(regDate.getTime())) return unavailable('Registration date not found');

    const domainAge = Math.floor((Date.now() - regDate.getTime()) / 86400000);
    const registeredDate = regDate.toLocaleDateString('en-NG', {
      year: 'numeric', month: 'short', day: 'numeric',
    });
    const delta = domainAge < 30 ? -30 : domainAge < 180 ? -10 : 0;

    return {
      domainAge, registeredDate, delta,
      check: {
        icon: domainAge < 30 ? '🚨' : domainAge < 180 ? '⚠️' : '✅',
        name: 'Domain Age',
        result: domainAge < 30 ? 'danger' : domainAge < 180 ? 'warning' : 'safe',
        label:
          domainAge < 30
            ? `Only ${domainAge} days old — very suspicious`
            : domainAge < 180
            ? `${Math.floor(domainAge / 30)} months old — still fairly new`
            : `${Math.floor(domainAge / 365)} year(s) old — established`,
      },
    };
  } catch {
    return unavailable('Could not look up domain age');
  }
}

async function checkSafeBrowsing(urlStr) {
  const GSB_KEY = process.env.GSB_API_KEY;
  if (!GSB_KEY) {
    return {
      delta: 0,
      check: {
        icon: '⚠️', name: 'Google Safe Browsing', result: 'warning',
        label: 'Not configured (set GSB_API_KEY to enable)',
      },
    };
  }
  try {
    const res = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(GSB_KEY)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: { clientId: 'linkcheck-dtech', clientVersion: '1.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url: urlStr }],
          },
        }),
        signal: AbortSignal.timeout(5000),
      }
    );
    if (!res.ok) throw new Error('gsb http ' + res.status);
    const data = await res.json();
    const flagged = Array.isArray(data.matches) && data.matches.length > 0;
    return {
      delta: flagged ? -50 : 0,
      check: {
        icon: flagged ? '🚨' : '✅',
        name: 'Google Safe Browsing',
        result: flagged ? 'danger' : 'safe',
        label: flagged ? 'Flagged as dangerous by Google' : 'Not in Google threat database',
      },
    };
  } catch {
    return {
      delta: 0,
      check: { icon: '❓', name: 'Google Safe Browsing', result: 'warning', label: 'Check unavailable' },
    };
  }
}

// ── Tiny in-memory cache ──
const cache = new Map();
function cacheGet(key) {
  const hit = cache.get(key);
  if (!hit) return null;
  if (Date.now() - hit.time > CACHE_TTL_MS) {
    cache.delete(key);
    return null;
  }
  return hit.body;
}
function cacheSet(key, body) {
  if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value);
  cache.set(key, { time: Date.now(), body });
}

const VERDICTS = {
  safe: {
    title: 'No major red flags found',
    desc: 'This is an automated check, not a guarantee. Always stay alert with unfamiliar sites.',
  },
  warning: {
    title: 'Proceed with caution',
    desc: 'Some suspicious signals found. Do not enter personal or banking details.',
  },
  danger: {
    title: 'This link looks dangerous',
    desc: 'Multiple red flags detected. We strongly advise against visiting this link.',
  },
};

const HOSTNAME_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/i;

// ── Main check endpoint ──
app.get('/api/check', async (req, res, next) => {
  try {
    // 1. Validate and filter input
    const { value, error } = validateInput(req.query.url);
    if (error) return res.status(400).json({ error });

    let urlStr = /^https?:\/\//i.test(value) ? value : 'https://' + value;

    let urlObj;
    try {
      urlObj = new URL(urlStr);
    } catch {
      return res.status(400).json({ error: 'Invalid URL format' });
    }

    const hasCredentials = Boolean(urlObj.username || urlObj.password);
    urlObj.username = '';
    urlObj.password = '';
    urlStr = urlObj.toString();

    const domain = urlObj.hostname.replace(/^\[|\]$/g, '');
    const isIp = net.isIP(domain) !== 0;
    if (!isIp && !HOSTNAME_RE.test(domain)) {
      return res.status(400).json({ error: 'Invalid domain name' });
    }
    if (urlObj.port && !['80', '443'].includes(urlObj.port)) {
      return res.status(400).json({ error: 'Only standard web ports (80/443) are allowed' });
    }

    // 2. Block internal/private targets up front
    try {
      await assertPublicHost(domain);
    } catch (e) {
      if (e.code === 'BLOCKED') {
        return res.status(400).json({ error: 'This address cannot be checked' });
      }
      // DNS failure: continue, the reachability check will report it
    }

    // 3. Cache
    const cacheKey = urlStr;
    const cached = cacheGet(cacheKey);
    if (cached) return res.json(cached);

    // 4. Run network checks in parallel
    const [reach, age, gsb] = await Promise.all([
      checkReachability(urlStr),
      checkDomainAge(domain),
      checkSafeBrowsing(urlStr),
    ]);

    let score = 100 + reach.delta + age.delta + gsb.delta;
    const checks = [reach.check];

    // HTTPS
    const hasHttps = urlObj.protocol === 'https:';
    if (!hasHttps) score -= 20;
    checks.push({
      icon: hasHttps ? '🔒' : '⚠️',
      name: 'HTTPS / SSL',
      result: hasHttps ? 'safe' : 'warning',
      label: hasHttps ? 'Encrypted connection (HTTPS)' : 'No HTTPS — traffic is unencrypted',
    });

    // Heuristics
    let decodedUrl = urlStr;
    try { decodedUrl = decodeURIComponent(urlStr); } catch { /* keep raw */ }
    const keywordMatch = SUSPICIOUS_KEYWORDS.some(p => p.test(decodedUrl));
    const tldMatch = SUSPICIOUS_TLDS.some(tld => domain.endsWith(tld));
    const longSubdomain = domain.split('.').length > 4;
    const heuristicHits = [keywordMatch, tldMatch, longSubdomain, isIp, hasCredentials]
      .filter(Boolean).length;

    if (heuristicHits >= 2) score -= 30;
    else if (heuristicHits === 1) score -= 15;

    checks.push({
      icon: heuristicHits >= 2 ? '🚨' : heuristicHits === 1 ? '⚠️' : '✅',
      name: 'Heuristic Analysis',
      result: heuristicHits >= 2 ? 'danger' : heuristicHits === 1 ? 'warning' : 'safe',
      label:
        heuristicHits >= 2
          ? 'Multiple suspicious signals detected'
          : heuristicHits === 1
          ? 'One suspicious signal detected'
          : 'No suspicious patterns found',
    });

    checks.push(age.check, gsb.check);

    // 5. Verdict
    score = Math.max(0, Math.min(100, score));
    const verdict = score >= 70 ? 'safe' : score >= 40 ? 'warning' : 'danger';

    const body = {
      verdict,
      verdictTitle: VERDICTS[verdict].title,
      verdictDesc: VERDICTS[verdict].desc,
      score,
      reachable: reach.reachable,
      responseTime: reach.responseTime,
      domainAge: age.domainAge,
      registeredDate: age.registeredDate,
      checks,
    };

    cacheSet(cacheKey, body);
    res.json(body);
  } catch (err) {
    next(err);
  }
});

// ── Health check (for your host) ──
app.get('/health', (req, res) => res.json({ ok: true }));

// ── Error handler (never leak internals) ──
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);
  if (res.headersSent) return next(err);
  res.status(500).json({ error: 'Something went wrong. Please try again.' });
});

process.on('unhandledRejection', (reason) => console.error('Unhandled rejection:', reason));

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`\n✅ LinkCheck is running → http://localhost:${PORT}\n`);
  });
}

module.exports = app;
