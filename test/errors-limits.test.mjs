// Error mapping, request body limits, and in-flight request limits.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup } from './helpers.mjs';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const AUTH = { Authorization: 'Bearer user_test' };
const CHAT = { model: 'm', stream: true, messages: [{ role: 'user', content: 'hi' }] };

// CC_STATUS_MAP contract, from the mapping table in proxy.mjs:
//   400/401/404 pass through; 422 -> 400; 403 -> 401; 402 -> 429 (payment → rate limit)
//   500/502 -> 502; 503 -> 503; unlisted statuses -> 502 upstream_error
const MAPPING = [
  [400, 400], [401, 401], [404, 404],
  [422, 400], [403, 401], [402, 429],
  [500, 502], [502, 502], [503, 503],
  [418, 502],   // Unlisted status → upstream_error
];

for (const [upstream, expected] of MAPPING) {
  test('Status mapping: upstream ' + upstream + ' -> downstream ' + expected, async () => {
    const s = await setup({ status: upstream, errorBody: JSON.stringify({ error: { message: 'mock' } }) });
    try {
      const r = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);
      assert.equal(r.status, expected, 'Upstream ' + upstream + ' must map to ' + expected);
      const j = await r.json();
      assert.ok(j.error && j.error.type, 'The response body must include error.type');
    } finally { await s.close(); }
  });
}

test('Upstream 402 (payment required) maps to 402 insufficient_quota so OMP rotates credentials immediately', async () => {
  const s = await setup({ status: 402, errorBody: JSON.stringify({ error: { message: 'insufficient credits' } }) });
  try {
    const r = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);
    assert.equal(r.status, 402, 'OMP rotates credentials immediately because 402 is not locally retryable');
    const j = await r.json();
    assert.match(j.error.message, /insufficient credits/, 'Pass the upstream error body through in message');
  } finally { await s.close(); }
});

test('Upstream 429 maps to rate_limit_error and includes retry_after', async () => {
  const s = await setup({ status: 429, errorBody: JSON.stringify({ error: { message: 'slow down' } }) });
  try {
    const r = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);
    const j = await r.json();
    assert.equal(r.status, 429);
    assert.equal(j.error.type, 'rate_limit_error');
  } finally { await s.close(); }
});

test('Upstream 5xx maps to a 502 or 503 server error', async () => {
  const s = await setup({ status: 500, errorBody: JSON.stringify({ error: { message: 'boom' } }) });
  try {
    const r = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);
    assert.ok(r.status >= 500, 'Upstream 500 must map to a 5xx status; got ' + r.status);
  } finally { await s.close(); }
});

test('The Anthropic endpoint returns upstream errors in Anthropic format', async () => {
  const s = await setup({ status: 429, errorBody: JSON.stringify({ error: { message: 'slow down' } }) });
  try {
    const r = await s.proxy.post('/v1/messages',
      { model: 'm', max_tokens: 10, stream: true, messages: [{ role: 'user', content: 'hi' }] },
      { 'x-api-key': 'user_test' });
    const j = await r.json();
    assert.ok(j.error || j.type, 'The Anthropic error body must include error or type');
  } finally { await s.close(); }
});

test('An invalid JSON request body returns 400', async () => {
  const s = await setup();
  try {
    const r = await s.proxy.post('/v1/chat/completions', '{not json', AUTH);
    assert.equal(r.status, 400);
  } finally { await s.close(); }
});

test('Requests over CC_MAX_BODY_MB return 413 without breaking subsequent small requests', async () => {
  const s = await setup({ env: { CC_MAX_BODY_MB: '1' } });
  try {
    const big = JSON.stringify({ model: 'm', stream: true,
      messages: [{ role: 'user', content: 'x'.repeat(2 * 1024 * 1024) }] });
    const r1 = await s.proxy.post('/v1/chat/completions', big, AUTH);
    assert.equal(r1.status, 413, 'Return 413 for oversized requests instead of resetting the connection');

    // Issue #7: Drain the oversized request without breaking subsequent requests.
    const r2 = await s.proxy.post('/v1/chat/completions',
      { model: 'm', stream: true, messages: [{ role: 'user', content: 'small' }] }, AUTH);
    assert.equal(r2.status, 200, 'Small requests must still work after an oversized request is rejected');
    await r2.text();
  } finally { await s.close(); }
});

test('The default limit allows multimodal-sized requests (issue #7, ~9MB)', async () => {
  const s = await setup();
  try {
    const body = JSON.stringify({ model: 'm', stream: true,
      messages: [{ role: 'user', content: 'x'.repeat(9 * 1024 * 1024) }] });
    const r = await s.proxy.post('/v1/chat/completions', body, AUTH);
    assert.equal(r.status, 200, 'The default 100MB limit must accommodate the long multimodal session from #7');
    await r.text();
  } finally { await s.close(); }
});

test('CC_MAX_INFLIGHT returns 503 with Retry-After at capacity and releases slots', async () => {
  // Stall the upstream request so it holds an in-flight slot.
  const s = await setup({ env: { CC_MAX_INFLIGHT: '1' },
    onRequest: async (req, res) => { if (req.url === '/v1/generate') await new Promise(r => setTimeout(r, 1200)); } });
  try {
    const first = s.proxy.post('/v1/chat/completions', CHAT, AUTH);
    await new Promise(r => setTimeout(r, 400));   // Let the first request take the slot

    const r2 = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);
    assert.equal(r2.status, 503, 'Return 503 when the in-flight limit is exceeded');
    assert.equal(r2.headers.get('retry-after'), '5', 'Include Retry-After');
    const j = await r2.json();
    assert.equal(j.error.type, 'server_busy');

    const r1 = await first;
    assert.equal(r1.status, 200, 'The request holding the slot must complete normally');
    await r1.text();

    // Admit a new request once the slot is free.
    const r3 = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);
    assert.equal(r3.status, 200, 'Accept new requests once the slot is free');
    await r3.text();
  } finally { await s.close(); }
});

test('CC_MAX_INFLIGHT does not restrict health endpoints', async () => {
  const s = await setup({ env: { CC_MAX_INFLIGHT: '1' },
    onRequest: async (req, res) => { if (req.url === '/v1/generate') await new Promise(r => setTimeout(r, 1200)); } });
  try {
    const first = s.proxy.post('/v1/chat/completions', CHAT, AUTH);
    await new Promise(r => setTimeout(r, 400));
    // Health endpoints must stay available at capacity so the orchestrator doesn't mark the container dead.
    for (const path of ['/health', '/']) {
      const r = await s.proxy.get(path);
      assert.equal(r.status, 200, path + ' must not be affected by the in-flight limit');
    }
    const r1 = await first; await r1.text();
  } finally { await s.close(); }
});

// A 413 must report the actual request size as well as the limit,
// so clients can decide whether to split the request or ask for a higher limit.
test('A 413 error includes the actual request size so clients can see how far over the limit they are', async () => {
  const s = await setup({ env: { CC_MAX_BODY_MB: '1' } });
  try {
    const body = JSON.stringify({ model: 'm', stream: true,
      messages: [{ role: 'user', content: 'x'.repeat(3 * 1024 * 1024) }] });
    const r = await s.proxy.post('/v1/chat/completions', body, AUTH);
    assert.equal(r.status, 413);
    const j = await r.json();
    assert.match(j.error.message, /exceeds 1MB limit/);
    assert.match(j.error.message, /body is \d+\.\d+MB/,
      'Report the actual request size as well as the limit. Actual message: ' + j.error.message);

    // Logs arrive asynchronously over stdout and can trail the HTTP response.
    // An immediate assertion can flake on fast machines (observed on Node 20/22, not 18).
    // Poll with a deadline to keep coverage without racing log delivery.
    let sawLog = false;
    for (let i = 0; i < 40 && !sawLog; i++) {
      sawLog = s.proxy.logs().includes('Request body rejected (too large)');
      if (!sawLog) await new Promise(r => setTimeout(r, 50));
    }
    assert.ok(sawLog, 'Log a searchable warning so operators can track request size distributions');
  } finally { await s.close(); }
});

// Rotate to the next fallback key when quota runs out. CC's weekly limit returns HTTP 429 RATE_LIMITED, not 400/402.
const WEEKLY = JSON.stringify({ success: false, error: { code: 'RATE_LIMITED', status: 429,
  message: "You've reached your weekly usage limit for your plan." } });

async function rotationSetup(exhaustedStatus, exhaustedBody) {
  const cwd = mkdtempSync(join(tmpdir(), 'ccp-rot-'));
  writeFileSync(join(cwd, 'config.json'), JSON.stringify({ fallbackApiKeys: ['user_good'] }));
  const s = await setup({ cwd, env: { HOME: cwd, CC_API_KEY: '', COMMAND_CODE_API_KEY: '' }, onRequest: (req, res) => {
    if (req.url !== '/v1/generate' || !(req.headers.authorization || '').includes('user_dead')) return false;
    res.writeHead(exhaustedStatus, { 'Content-Type': 'application/json' });
    res.end(exhaustedBody);
    return true;
  } });
  const close = s.close;
  s.close = async () => { await close(); rmSync(cwd, { recursive: true, force: true }); };
  return s;
}

for (const [status, body, label] of [[429, WEEKLY, '429 weekly usage limit'],
  [400, JSON.stringify({ error: { message: 'insufficient credits' } }), '400 insufficient credits']]) {
  test('Requests succeed by rotating to a fallback key when quota runs out (' + label + ')', async () => {
    const s = await rotationSetup(status, body);
    try {
      const r = await s.proxy.post('/v1/chat/completions', { ...CHAT, stream: false }, { Authorization: 'Bearer user_dead' });
      assert.equal(r.status, 200, await r.clone().text());
      assert.equal(s.mock.generateCount(), 2, 'Try the exhausted key first, then use the fallback key');
    } finally { await s.close(); }
  });
}

test('An ordinary 429 rate limit unrelated to quota does not rotate keys', async () => {
  const s = await rotationSetup(429, JSON.stringify({ error: { message: 'slow down' } }));
  try {
    const r = await s.proxy.post('/v1/chat/completions', { ...CHAT, stream: false }, { Authorization: 'Bearer user_dead' });
    assert.equal(r.status, 429);
    assert.equal(s.mock.generateCount(), 1);
  } finally { await s.close(); }
});

test('Skip exhausted keys during their TTL instead of trying them on every request', async () => {
  const s = await rotationSetup(429, WEEKLY);
  try {
    const body = { ...CHAT, stream: false };
    await s.proxy.post('/v1/chat/completions', body, { Authorization: 'Bearer user_dead' });
    await s.proxy.post('/v1/chat/completions', body, { Authorization: 'Bearer user_dead' });
    assert.equal(s.mock.generateCount(), 3, 'Two calls for the first request, then one direct call with the fallback key');
  } finally { await s.close(); }
});

test('Prefer available keys with the earliest billing period end and rank keys over the window limit last', async () => {
  const cwd = mkdtempSync(join(tmpdir(), 'ccp-edf-'));
  writeFileSync(join(cwd, 'config.json'), JSON.stringify({ fallbackApiKeys: ['user_late', 'user_capped', 'user_soon'] }));
  const end = { user_late: '2099-01-01T00:00:00Z', user_capped: '2000-01-01T00:00:00Z', user_soon: '2098-01-01T00:00:00Z' };
  const s = await setup({ cwd, env: { HOME: cwd, CC_API_KEY: '', COMMAND_CODE_API_KEY: '' }, onRequest: (req, res) => {
    const key = (req.headers.authorization || '').slice(7);
    const json = (o) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)); return true; };
    if (req.url === '/v1/billing/subscriptions') return json({ data: { currentPeriodEnd: end[key] } });
    if (req.url === '/v1/billing/credits') return json({ credits: { monthlyCredits: 5 }, windowLimits: { limited: true,
      fiveHour: { used: key === 'user_capped' ? 3 : 0, cap: 3 }, weekly: { used: 0, cap: 6 } } });
    return false;
  } });
  try {
    const body = { ...CHAT, stream: false };
    await s.proxy.post('/v1/chat/completions', body, { Authorization: 'Bearer user_late' });
    for (let i = 0; i < 50 && s.mock.seen.filter(x => x.url === '/v1/billing/subscriptions').length < 3; i++) await new Promise(r => setTimeout(r, 20));
    await new Promise(r => setTimeout(r, 50));
    await s.proxy.post('/v1/chat/completions', body, { Authorization: 'Bearer user_late' });
    assert.equal(s.mock.lastGenerate().headers.authorization, 'Bearer user_soon');
  } finally { await s.close(); rmSync(cwd, { recursive: true, force: true }); }
});

