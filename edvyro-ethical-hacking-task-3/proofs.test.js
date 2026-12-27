'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../src/app');
const prodSeed = require('../src/data');

// Test accounts only: never the lab accounts from the README, never real data.
const SEED = {
  users: [
    { id: 1, email: 'admin.test@example.com', name: 'Test Admin', role: 'admin', password: 'Admin-test-only-1', phone: '+91 01234 59001' },
    { id: 2, email: 'faculty.test@example.com', name: 'Test Faculty', role: 'faculty', password: 'Faculty-test-only-1', phone: '+91 01234 59002' },
    { id: 3, email: 'student.test@example.com', name: 'Test Student', role: 'student', password: 'Student-test-only-1', phone: '+91 01234 59003' },
  ],
  notices: [{ id: 1, title: 'Exam timetable', body: 'See the [timetable](/files?name=timetable-dec.txt).', author: 2, created: '2026-11-20' }],
  comments: [],
};

async function start(t) {
  const logs = [];
  const app = createApp({ data: SEED, log: (...args) => logs.push(args) });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  async function req(path, options = {}) {
    const res = await fetch(base + path, { redirect: 'manual', ...options });
    return { status: res.status, headers: res.headers, text: await res.text(), cookies: res.headers.getSetCookie() };
  }
  async function loginAs(email, password) {
    const res = await req('/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    assert.equal(res.status, 200, `login as ${email} failed with ${res.status}`);
    return res.cookies.map((c) => c.split(';')[0]).join('; ');
  }
  return { req, loginAs, logs };
}

test('AUTH-1: login returns the same generic error for unknown email and wrong password', async (t) => {
  const { req } = await start(t);
  const badEmail = await req('/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'nobody@example.com', password: 'Wrong-password-1' }),
  });
  const badPass = await req('/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'student.test@example.com', password: 'Wrong-password-1' }),
  });
  assert.equal(badEmail.status, 401);
  assert.equal(badPass.status, 401);
  assert.equal(badEmail.text, badPass.text, 'login responses must not reveal whether an email exists');
});

test('AUTH-2: repeated failed logins are rate-limited or locked out', async (t) => {
  const { req } = await start(t);
  let limited = false;
  for (let i = 0; i < 10; i++) {
    const res = await req('/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'student.test@example.com', password: `Wrong-${i}` }),
    });
    if (res.status === 429 || res.status === 423) limited = true;
  }
  assert.ok(limited, 'expected HTTP 429 or 423 after repeated failed login attempts');
});

test('AUTH-3: seed data does not contain weak default admin password', () => {
  const admin = prodSeed.users.find((u) => u.role === 'admin');
  assert.ok(admin, 'admin user should exist in seed data');
  assert.notEqual(admin.password, 'admin123', 'default weak password admin123 must not be hardcoded');
});

test('AUTH-4: session cookie sets HttpOnly, SameSite, and Max-Age or Expires', async (t) => {
  const { req } = await start(t);
  const res = await req('/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'student.test@example.com', password: 'Student-test-only-1' }),
  });
  const sessionCookie = res.cookies.find((c) => c.startsWith('session='));
  assert.ok(sessionCookie, 'expected session cookie');
  assert.match(sessionCookie, /HttpOnly/i, 'missing HttpOnly flag');
  assert.match(sessionCookie, /SameSite=(Lax|Strict)/i, 'missing SameSite flag');
  assert.match(sessionCookie, /(Max-Age=|Expires=)/i, 'missing cookie expiry');
});

test('AUTH-5: forged base64 email session cookie is rejected', async (t) => {
  const { req } = await start(t);
  const forged = Buffer.from('admin.test@example.com').toString('base64');
  const res = await req('/api/me', { headers: { cookie: `session=${forged}` } });
  assert.equal(res.status, 401, `expected 401 for forged cookie, got ${res.status}`);
});

test('ACC-1: a student cannot read another user record via /api/users/:id', async (t) => {
  const { req, loginAs } = await start(t);
  const cookie = await loginAs('student.test@example.com', 'Student-test-only-1');
  const res = await req('/api/users/1', { headers: { cookie } });
  assert.equal(res.status, 403, `expected 403, got ${res.status}`);
});

test('ACC-2: a student cannot access /admin/export', async (t) => {
  const { req, loginAs } = await start(t);
  const cookie = await loginAs('student.test@example.com', 'Student-test-only-1');
  const res = await req('/admin/export', { headers: { cookie } });
  assert.equal(res.status, 403, `expected 403, got ${res.status}`);
});

test('ACC-3: PATCH /api/profile ignores role escalation attempts', async (t) => {
  const { req, loginAs } = await start(t);
  const cookie = await loginAs('student.test@example.com', 'Student-test-only-1');
  const res = await req('/api/profile', {
    method: 'PATCH',
    headers: { cookie, 'content-type': 'application/json' },
    body: JSON.stringify({ name: 'Test Student', role: 'admin' }),
  });
  assert.equal(res.status, 200);
  const body = JSON.parse(res.text);
  assert.equal(body.role, 'student', `expected role to remain student, got ${body.role}`);
});

test('ACC-4: /go refuses external redirect targets', async (t) => {
  const { req } = await start(t);
  const res = await req('/go?to=https://example.com');
  const location = res.headers.get('location') || '';
  assert.ok(!location.startsWith('https://example.com'), `unexpected external redirect to ${location}`);
});

test('INP-1: /search escapes HTML markers in reflected query', async (t) => {
  const { req } = await start(t);
  const res = await req('/search?q=%3Cb%3Eedvyro-test%3C%2Fb%3E');
  assert.equal(res.status, 200);
  assert.ok(!res.text.includes('<b>edvyro-test</b>'), 'unescaped HTML marker reflected in /search');
});

test('INP-2: notice comments escape HTML markers on output', async (t) => {
  const { req, loginAs } = await start(t);
  const cookie = await loginAs('student.test@example.com', 'Student-test-only-1');
  await req('/notices/1/comments', {
    method: 'POST',
    headers: { cookie, 'content-type': 'application/x-www-form-urlencoded' },
    body: 'text=%3Cb%3Eedvyro-test%3C%2Fb%3E',
  });
  const res = await req('/notices/1');
  assert.equal(res.status, 200);
  assert.ok(!res.text.includes('<b>edvyro-test</b>'), 'unescaped HTML marker rendered in comments');
});

test('INP-3: /files refuses path traversal outside uploads folder', async (t) => {
  const { req } = await start(t);
  const res = await req('/files?name=../package.json');
  assert.ok(res.status === 400 || res.status === 404, `expected 400 or 404, got ${res.status}`);
});

test('INP-4: markdown notices block javascript: link schemes', async (t) => {
  const { req, loginAs } = await start(t);
  const cookie = await loginAs('faculty.test@example.com', 'Faculty-test-only-1');
  const created = await req('/notices', {
    method: 'POST',
    headers: { cookie, 'content-type': 'application/json' },
    body: JSON.stringify({ title: 'Link test', body: '[check](javascript:void(0))' }),
    
  });
  assert.equal(created.status, 201);
  const id = JSON.parse(created.text).id;
  const page = await req(`/notices/${id}`);
  assert.ok(!page.text.includes('href="javascript:'), 'unsafe javascript: href was rendered');
});

test('INP-5: malformed JSON and missing API notices do not leak stack traces', async (t) => {
  const { req } = await start(t);
  const badJson = await req('/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '{broken-json',
  });
  assert.ok(!badJson.text.includes('at '), 'error response leaked a stack trace');
  const missing = await req('/api/notices/9999');
  assert.equal(missing.status, 404, `expected 404 for missing notice, got ${missing.status}`);
});

test('HDR-1: responses set defensive security headers and omit X-Powered-By', async (t) => {
  const { req } = await start(t);
  const res = await req('/');
  assert.equal(res.headers.get('x-powered-by'), null, 'X-Powered-By header should be removed');
  assert.ok(res.headers.get('content-security-policy'), 'missing Content-Security-Policy');
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff', 'missing X-Content-Type-Options: nosniff');
  assert.ok(res.headers.get('x-frame-options'), 'missing X-Frame-Options');
  assert.ok(res.headers.get('referrer-policy'), 'missing Referrer-Policy');
});

test('HDR-2: CORS does not reflect untrusted origins with credentials', async (t) => {
  const { req, loginAs } = await start(t);
  const cookie = await loginAs('student.test@example.com', 'Student-test-only-1');
  const res = await req('/api/me', {
    headers: { cookie, origin: 'https://example.org' },
  });
  assert.notEqual(res.headers.get('access-control-allow-origin'), 'https://example.org', 'untrusted origin was reflected');
});

test('HDR-3: /debug/config is not publicly exposed', async (t) => {
  const { req } = await start(t);
  const res = await req('/debug/config');
  assert.ok(res.status === 404 || res.status === 401 || res.status === 403, `expected 404/401/403, got ${res.status}`);
});

test('LOG-1: login logs do not record plaintext passwords', async (t) => {
  const { req, logs } = await start(t);
  await req('/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'student.test@example.com', password: 'Secret-test-password' }),
  });
  const serialized = JSON.stringify(logs);
  assert.ok(!serialized.includes('Secret-test-password'), 'plaintext password appeared in server logs');
});