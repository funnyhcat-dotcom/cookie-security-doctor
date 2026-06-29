import test from 'node:test';
import assert from 'node:assert/strict';
import { splitCombinedSetCookie, extractSetCookieLines, parseSetCookie, auditCookies, formatReport } from '../src/index.js';

test('splits combined set-cookie without breaking expires comma', () => {
  const lines = splitCombinedSetCookie('a=1; Expires=Wed, 21 Oct 2030 07:28:00 GMT; Secure, b=2; Secure');
  assert.equal(lines.length, 2);
});

test('extracts raw headers and json', () => {
  assert.equal(extractSetCookieLines('Set-Cookie: sid=1; Secure\nX: y').length, 1);
  assert.equal(extractSetCookieLines('{"set-cookie":["a=1; Secure"]}').length, 1);
});

test('parses cookie attributes', () => {
  const c = parseSetCookie('__Host-sid=abc; Secure; HttpOnly; SameSite=Lax; Path=/');
  assert.equal(c.name, '__Host-sid');
  assert.equal(c.attrs.secure, true);
});

test('accepts a strong session cookie', () => {
  const r = auditCookies('Set-Cookie: __Host-session=abc; Secure; HttpOnly; SameSite=Lax; Path=/', { profile: 'session' });
  assert.equal(r.summary.errors, 0);
});

test('detects insecure sensitive cookies', () => {
  const r = auditCookies('Set-Cookie: session=abc; SameSite=None; Domain=.example.com; Path=app; Max-Age=99999999', { profile: 'strict' });
  assert.ok(r.summary.errors >= 4);
});

test('formats reports', () => {
  const r = auditCookies('a=1; Secure; SameSite=Lax; Path=/');
  assert.match(formatReport(r, 'text'), /Cookie Security/);
  assert.match(formatReport(r, 'markdown'), /Report/);
  assert.doesNotThrow(() => JSON.parse(formatReport(r, 'json')));
});
