import fs from 'node:fs';

const PROFILES = new Set(['basic', 'session', 'strict']);
const SENSITIVE_NAME = /(session|sid|auth|token|jwt|csrf|xsrf|refresh|access|login|user)/i;

export function extractSetCookieLines(text) {
  const input = String(text ?? '');
  const lines = [];
  if (input.trim().startsWith('[')) {
    try { const arr = JSON.parse(input); if (Array.isArray(arr)) return arr.map(String); } catch {}
  }
  if (input.trim().startsWith('{')) {
    try {
      const obj = JSON.parse(input);
      const v = obj['set-cookie'] || obj['Set-Cookie'] || obj.setCookie;
      if (Array.isArray(v)) return v.map(String);
      if (v) return splitCombinedSetCookie(String(v));
    } catch {}
  }
  for (const raw of input.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const m = line.match(/^set-cookie\s*:\s*(.+)$/i);
    if (m) lines.push(m[1]);
    else if (/^[^=;\s]+=/.test(line)) lines.push(line);
  }
  return lines.flatMap(splitCombinedSetCookie);
}

export function splitCombinedSetCookie(value) {
  const s = String(value ?? '');
  const out = [];
  let start = 0;
  let inExpires = false;
  for (let i = 0; i < s.length; i += 1) {
    const rest = s.slice(i).toLowerCase();
    if (rest.startsWith('expires=')) inExpires = true;
    if (inExpires && s[i] === ';') inExpires = false;
    if (!inExpires && s[i] === ',' && /\s*[^=;,\s]+=/.test(s.slice(i + 1, i + 80))) {
      out.push(s.slice(start, i).trim());
      start = i + 1;
    }
  }
  const tail = s.slice(start).trim();
  if (tail) out.push(tail);
  return out;
}

export function parseSetCookie(line) {
  const parts = String(line ?? '').split(';').map(p => p.trim());
  const [pair, ...attrParts] = parts;
  const eq = pair.indexOf('=');
  const name = eq === -1 ? pair : pair.slice(0, eq);
  const value = eq === -1 ? '' : pair.slice(eq + 1);
  const attrs = {};
  for (const part of attrParts) {
    if (!part) continue;
    const idx = part.indexOf('=');
    const key = (idx === -1 ? part : part.slice(0, idx)).trim().toLowerCase();
    const val = idx === -1 ? true : part.slice(idx + 1).trim();
    attrs[key] = val;
  }
  return { raw: line, name, value, attrs };
}

function issue(severity, code, message, fix, cookie) { return { severity, code, message, fix, cookie: cookie?.name || '' }; }
function has(c, attr) { return Object.prototype.hasOwnProperty.call(c.attrs, attr); }
function sameSite(c) { return String(c.attrs.samesite || '').toLowerCase(); }
function maxAge(c) { if (!has(c, 'max-age')) return null; const n = Number(c.attrs['max-age']); return Number.isFinite(n) ? n : NaN; }
function expiresTime(c) { if (!has(c, 'expires')) return null; const t = Date.parse(c.attrs.expires); return Number.isNaN(t) ? NaN : t; }
function isSensitive(c) { return SENSITIVE_NAME.test(c.name); }
function domainLooksBroad(d='') { return String(d).startsWith('.') || String(d).split('.').length <= 2; }

export function auditCookies(textOrCookies, options = {}) {
  const profile = PROFILES.has(options.profile) ? options.profile : 'basic';
  const lines = Array.isArray(textOrCookies) ? textOrCookies : extractSetCookieLines(textOrCookies);
  const cookies = lines.map(parseSetCookie).filter(c => c.name);
  const issues = [];
  if (!cookies.length) issues.push({ severity: 'warn', code: 'no-cookies', message: 'No Set-Cookie headers found.', fix: 'Provide raw headers, Set-Cookie lines, or JSON containing set-cookie.' });
  const names = new Map();
  for (const c of cookies) {
    if (names.has(c.name)) issues.push(issue('warn', 'duplicate-cookie-name', `Duplicate cookie name "${c.name}".`, 'Ensure duplicate cookies differ intentionally by Path/Domain.', c));
    else names.set(c.name, c);
    if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(c.name)) issues.push(issue('error', 'bad-cookie-name', 'Cookie name contains invalid characters.', 'Use RFC-compatible token characters.', c));
    if (/[\r\n]/.test(c.raw)) issues.push(issue('error', 'header-injection-risk', 'Cookie contains newline characters.', 'Reject CRLF in cookie values and attributes.', c));
    if (!has(c, 'secure')) issues.push(issue(profile === 'basic' ? 'warn' : 'error', 'missing-secure', 'Cookie is missing Secure.', 'Add Secure so it is only sent over HTTPS.', c));
    if (isSensitive(c) && !has(c, 'httponly')) issues.push(issue('error', 'missing-httponly', 'Sensitive cookie is missing HttpOnly.', 'Add HttpOnly to reduce script access risk.', c));
    if (!has(c, 'samesite')) issues.push(issue(profile === 'strict' ? 'error' : 'warn', 'missing-samesite', 'Cookie is missing SameSite.', 'Add SameSite=Lax or Strict; use None only for required cross-site cookies.', c));
    else if (!['lax', 'strict', 'none'].includes(sameSite(c))) issues.push(issue('error', 'bad-samesite', `Invalid SameSite value "${c.attrs.samesite}".`, 'Use Lax, Strict, or None.', c));
    if (sameSite(c) === 'none' && !has(c, 'secure')) issues.push(issue('error', 'none-without-secure', 'SameSite=None requires Secure in modern browsers.', 'Add Secure or avoid SameSite=None.', c));
    if (sameSite(c) === 'none' && profile === 'strict') issues.push(issue('warn', 'third-party-cookie', 'SameSite=None enables third-party cookie usage.', 'Use only when cross-site cookie behavior is required.', c));
    if (has(c, 'domain') && domainLooksBroad(c.attrs.domain)) issues.push(issue('warn', 'broad-domain', `Domain "${c.attrs.domain}" may be broad.`, 'Prefer host-only cookies by omitting Domain where possible.', c));
    if (!has(c, 'path')) issues.push(issue('warn', 'missing-path', 'Cookie is missing Path.', 'Set Path explicitly, commonly Path=/.', c));
    else if (!String(c.attrs.path).startsWith('/')) issues.push(issue('error', 'bad-path', 'Cookie Path should start with /.', 'Use Path=/ or another absolute path.', c));
    if (c.name.startsWith('__Host-')) {
      if (!has(c, 'secure')) issues.push(issue('error', 'host-prefix-missing-secure', '__Host- cookies require Secure.', 'Add Secure.', c));
      if (has(c, 'domain')) issues.push(issue('error', 'host-prefix-has-domain', '__Host- cookies must not set Domain.', 'Remove Domain.', c));
      if (c.attrs.path !== '/') issues.push(issue('error', 'host-prefix-path-not-root', '__Host- cookies require Path=/.', 'Set Path=/.', c));
    }
    if (c.name.startsWith('__Secure-') && !has(c, 'secure')) issues.push(issue('error', 'secure-prefix-missing-secure', '__Secure- cookies require Secure.', 'Add Secure.', c));
    const ma = maxAge(c);
    if (Number.isNaN(ma)) issues.push(issue('error', 'bad-max-age', 'Max-Age must be a number of seconds.', 'Use Max-Age=3600 style syntax.', c));
    if (ma !== null && !Number.isNaN(ma) && isSensitive(c) && ma > 60 * 60 * 24 * 30) issues.push(issue('warn', 'long-sensitive-lifetime', 'Sensitive cookie lifetime is longer than 30 days.', 'Shorten session/token cookie lifetime where possible.', c));
    const exp = expiresTime(c);
    if (Number.isNaN(exp)) issues.push(issue('error', 'bad-expires', 'Expires is not a valid HTTP date.', 'Use a valid GMT HTTP date.', c));
    if (exp && exp < Date.now()) issues.push(issue('warn', 'already-expired', 'Cookie Expires date is already in the past.', 'Confirm this is intentional deletion behavior.', c));
    if (profile === 'session' && isSensitive(c) && (has(c, 'expires') || has(c, 'max-age'))) issues.push(issue('warn', 'session-cookie-persistent', 'Session profile expects sensitive cookies to be session cookies.', 'Omit Expires/Max-Age for browser-session lifetime when appropriate.', c));
  }
  const summary = { cookies: cookies.length, issues: issues.length, errors: issues.filter(i => i.severity === 'error').length, warnings: issues.filter(i => i.severity === 'warn').length };
  const score = Math.max(0, Math.min(100, 100 - summary.errors * 18 - summary.warnings * 5));
  return { ok: summary.errors === 0, profile, score, grade: grade(score), summary, issues, cookies: cookies.map(c => ({ name: c.name, secure: has(c, 'secure'), httpOnly: has(c, 'httponly'), sameSite: c.attrs.samesite || '', path: c.attrs.path || '', domain: c.attrs.domain || '' })) };
}
function grade(score) { return score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F'; }

export function formatReport(report, format = 'text') {
  if (format === 'json') return JSON.stringify(report, null, 2) + '\n';
  if (format === 'markdown') {
    const lines = ['# Cookie Security Doctor Report', '', `Profile: ${report.profile} · Grade: ${report.grade} · Score: ${report.score}/100`, '', `Cookies: ${report.summary.cookies} · Errors: ${report.summary.errors} · Warnings: ${report.summary.warnings}`, ''];
    if (!report.issues.length) lines.push('✅ Cookies look safer for this profile.');
    else lines.push('| Severity | Code | Cookie | Fix |', '|---|---|---|---|', ...report.issues.map(i => `| ${i.severity} | \`${i.code}\` | ${escapeMd(i.cookie || '')} | ${escapeMd(i.fix || i.message)} |`));
    return lines.join('\n') + '\n';
  }
  const lines = [`Cookie Security Doctor: ${report.ok ? 'ok' : 'errors found'}`, `Profile: ${report.profile}`, `Grade: ${report.grade}`, `Score: ${report.score}/100`, `Cookies: ${report.summary.cookies}`, `Errors: ${report.summary.errors}`, `Warnings: ${report.summary.warnings}`];
  if (report.issues.length) lines.push('', ...report.issues.map(i => `- [${i.severity}] ${i.code}${i.cookie ? ` (${i.cookie})` : ''}: ${i.message} Fix: ${i.fix}`));
  return lines.join('\n') + '\n';
}
function escapeMd(s) { return String(s).replace(/\|/g, '\\|'); }
export function readText(file) { return file === '-' ? fs.readFileSync(0, 'utf8') : fs.readFileSync(file, 'utf8'); }
