// Regression tests for fork-only behavior that an upstream sync could silently overwrite.
// Each test covers a behavior contract rather than an implementation detail.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { setup, startProxy, startMockUpstream, allocPort } from './helpers.mjs';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const AUTH = { Authorization: 'Bearer user_test' };
const UUID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const CHAT = { model: 'm', stream: true, messages: [{ role: 'user', content: 'hi' }] };

// ── Match the official CLI: upstream User-Agent and threadId ──
// The CLI defines vy = "cli" and sets threadId to the same value as x-session-id
// (toWireThreadId passes valid UUIDs through unchanged).
test('fork: upstream requests use User-Agent: cli, matching the official CLI', async () => {
  const s = await setup();
  try {
    const r = await s.proxy.post('/v1/chat/completions', CHAT, { ...AUTH, 'x-session-id': UUID });
    await r.text();
    const g = s.mock.lastGenerate();
    assert.equal(g.headers['user-agent'], 'cli',
      'The official CLI sends User-Agent: cli; the Node default would identify a different client');
  } finally { await s.close(); }
});

test('fork: fingerprint and lifecycle requests also send User-Agent: cli', async () => {
  const s = await setup();
  try {
    const r = await s.proxy.post('/v1/chat/completions', CHAT, { ...AUTH, 'x-session-id': UUID });
    await r.text();
    for (const path of ['/v1/fingerprint/record', '/v1/lifecycle-events']) {
      const req = s.mock.seen.find(x => x.url === path);
      assert.ok(req, path + ' should be requested');
      assert.equal(req.headers['user-agent'], 'cli', path + ' must also use User-Agent: cli');
    }
  } finally { await s.close(); }
});

test('fork: threadId matches x-session-id', async () => {
  const s = await setup();
  try {
    const r = await s.proxy.post('/v1/chat/completions', CHAT, { ...AUTH, 'x-session-id': UUID });
    await r.text();
    const g = s.mock.lastGenerate();
    assert.equal(g.headers['x-session-id'], UUID, 'Pass through the session header');
    assert.equal(g.body.threadId, UUID,
      'For a valid UUID, threadId must match sessionId, as in the CLI toWireThreadId');
  } finally { await s.close(); }
});

test('fork: pass through a non-UUID session header but omit threadId', async () => {
  const s = await setup();
  try {
    // The two fields follow different rules:
    //   x-session-id header: getSessionId passes through any value at least 8 characters long
    //   body.threadId:       include only when sessionId is a valid UUID (isWireUuid);
    //                        otherwise omit it, matching the CLI's toWireThreadId
    const r = await s.proxy.post('/v1/chat/completions', CHAT,
      { ...AUTH, 'x-session-id': 'not-a-uuid-but-long-enough' });
    await r.text();
    const g = s.mock.lastGenerate();
    assert.equal(g.headers['x-session-id'], 'not-a-uuid-but-long-enough',
      'Pass the session header through unchanged, even if it is not a UUID');
    assert.equal(g.body.threadId, undefined,
      'Omit threadId for a non-UUID session because upstream UUID validation would fail');
  } finally { await s.close(); }
});

test('fork: without a session header, use the per-key session and match it in threadId', async () => {
  const s = await setup();
  try {
    const r = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);   // No session header
    await r.text();
    const g = s.mock.lastGenerate();
    const sid = g.headers['x-session-id'];
    assert.ok(sid, 'Fall back to the per-key session');
    assert.equal(g.body.threadId, sid, 'threadId and session ID must match on the fallback path too');
  } finally { await s.close(); }
});

test('fork: PR #29 derives the fallback session_id from the request prefix, stable across turns and distinct across sessions', async () => {
  const s = await setup();
  try {
    // Session A, first turn
    const r1 = await s.proxy.post('/v1/chat/completions', {
      model: 'm', stream: true,
      messages: [{ role: 'user', content: 'hello' }],
    }, AUTH);
    await r1.text();
    const sidA1 = s.mock.lastGenerate().headers['x-session-id'];
    assert.match(sidA1, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);

    // Session A, second turn: same prefix, with an assistant reply and a new question appended
    const r2 = await s.proxy.post('/v1/chat/completions', {
      model: 'm', stream: true,
      messages: [
        { role: 'user', content: 'hello' },
        { role: 'assistant', content: 'hi there' },
        { role: 'user', content: 'how are you?' },
      ],
    }, AUTH);
    await r2.text();
    const sidA2 = s.mock.lastGenerate().headers['x-session-id'];
    assert.equal(sidA2, sidA1, 'Reuse the same derived session_id across turns for caching, even without a session header');

    // Session B starts with a different question
    const r3 = await s.proxy.post('/v1/chat/completions', {
      model: 'm', stream: true,
      messages: [{ role: 'user', content: 'different topic' }],
    }, AUTH);
    await r3.text();
    const sidB = s.mock.lastGenerate().headers['x-session-id'];
    assert.notEqual(sidB, sidA1, 'Derive distinct session_id values for different conversations to avoid cache collisions');
  } finally { await s.close(); }
});

// ── Issue #18: Upstream HTTP(S) proxy (dependency-free CONNECT tunnel) ──
// Bun implements node:http over fetch, so CONNECT fails with "fetch() URL is invalid".
// It also ignores http.request's createConnection and connects directly, preventing tunneling.
// Run the two tunnel-required tests only on Node; the no-proxy assertions hold on both runtimes.
const IS_BUN = !!process.versions.bun;
const notOnBun = IS_BUN ? test.skip : test;

/** Record each CONNECT target and forward raw bytes. */
async function startRecordingProxy() {
  const port = await allocPort();
  const connects = [];
  const server = http.createServer((req, res) => { res.writeHead(405); res.end(); });
  server.on('connect', (req, clientSocket, head) => {
    connects.push(req.url);
    const [h, p] = req.url.split(':');
    const up = net.connect(Number(p || 443), h, () => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head?.length) up.write(head);
      up.pipe(clientSocket); clientSocket.pipe(up);
    });
    up.on('error', () => clientSocket.destroy());
    clientSocket.on('error', () => up.destroy());
  });
  await new Promise(r => server.listen(port, '127.0.0.1', r));
  return { port, connects, close: () => new Promise(r => server.close(r)) };
}

notOnBun('#18: upstream requests use a CONNECT tunnel when CC_UPSTREAM_PROXY is configured', async () => {
  const rec = await startRecordingProxy();
  const mock = await startMockUpstream();
  const proxy = await startProxy({ upstreamPort: mock.port,
    env: { CC_UPSTREAM_PROXY: 'http://127.0.0.1:' + rec.port } });
  try {
    const r = await proxy.post('/v1/chat/completions', CHAT, AUTH);
    await r.text();
    assert.ok(rec.connects.length >= 1, 'Expected a CONNECT tunnel; actual connections: ' + JSON.stringify(rec.connects));
    // Generate, fingerprint, and lifecycle requests must all use the proxy.
    assert.equal(mock.generateCount(), 1, 'The generate request must reach upstream through the tunnel');
    assert.equal(mock.lastGenerate().headers['user-agent'], 'cli', 'Keep User-Agent: cli when using the proxy');
  } finally {
    await proxy.kill(); await mock.close(); await rec.close();
  }
});

notOnBun('#18: preliminary requests also use the proxy to avoid registering one account from two IPs', async () => {
  const rec = await startRecordingProxy();
  const mock = await startMockUpstream();
  const proxy = await startProxy({ upstreamPort: mock.port,
    env: { CC_UPSTREAM_PROXY: 'http://127.0.0.1:' + rec.port } });
  try {
    const r = await proxy.post('/v1/chat/completions', CHAT, AUTH);
    await r.text();
    // Expect three CONNECT tunnels total: generate, fingerprint, and lifecycle.
    assert.ok(rec.connects.length >= 3,
      'Fingerprint and lifecycle requests must also use the proxy or the account will register from two IPs. Actual CONNECT count: ' + rec.connects.length);
  } finally {
    await proxy.kill(); await mock.close(); await rec.close();
  }
});

test('#18: no CONNECT tunnel when the upstream proxy is not configured', async () => {
  const rec = await startRecordingProxy();
  const mock = await startMockUpstream();
  const proxy = await startProxy({ upstreamPort: mock.port });   // Leave CC_UPSTREAM_PROXY unset
  try {
    const r = await proxy.post('/v1/chat/completions', CHAT, AUTH);
    await r.text();
    assert.equal(rec.connects.length, 0, 'Connect directly by default without a proxy');
  } finally {
    await proxy.kill(); await mock.close(); await rec.close();
  }
});

test('#18: health endpoints do not use the upstream proxy', async () => {
  const rec = await startRecordingProxy();
  const mock = await startMockUpstream();
  const proxy = await startProxy({ upstreamPort: mock.port,
    env: { CC_UPSTREAM_PROXY: 'http://127.0.0.1:' + rec.port } });
  try {
    const before = rec.connects.length;
    const r = await proxy.get('/health');
    assert.equal(r.status, 200);
    assert.equal(rec.connects.length, before, '/health is local and must not open an upstream CONNECT tunnel');
  } finally {
    await proxy.kill(); await mock.close(); await rec.close();
  }
});

// ── Device fingerprint derivation ───────────────────────────
test('fork: the same API key and salt produce the same thumbmark across restarts', async () => {
  const mock = await startMockUpstream();
  const env = { CC_FINGERPRINT_SALT: 'ci-salt' };
  const p1 = await startProxy({ upstreamPort: mock.port, env });
  let first;
  try {
    const r = await p1.post('/v1/chat/completions', CHAT, AUTH);
    await r.text();
    first = JSON.parse(mock.seen.find(x => x.url === '/v1/fingerprint/record').raw);
  } finally { await p1.kill(); }

  const p2 = await startProxy({ upstreamPort: mock.port, env });
  try {
    const r = await p2.post('/v1/chat/completions', CHAT, AUTH);
    await r.text();
    const fps = mock.seen.filter(x => x.url === '/v1/fingerprint/record');
    const second = JSON.parse(fps[fps.length - 1].raw);
    assert.equal(second.thumbmark, first.thumbmark,
      'In derived mode, the same key must keep its device identity after a restart');
  } finally { await p2.kill(); await mock.close(); }
});

test('fork: different API keys produce different thumbmarks', async () => {
  const mock = await startMockUpstream();
  const proxy = await startProxy({ upstreamPort: mock.port, env: { CC_FINGERPRINT_SALT: 'ci-salt' } });
  try {
    for (const k of ['user_a', 'user_b', 'user_c']) {
      const r = await proxy.post('/v1/chat/completions', CHAT, { Authorization: 'Bearer ' + k });
      await r.text();
    }
    const tms = mock.seen.filter(x => x.url === '/v1/fingerprint/record')
      .map(x => JSON.parse(x.raw).thumbmark);
    assert.equal(tms.length, 3, 'Report one thumbmark for each of the three keys');
    assert.equal(new Set(tms).size, 3, 'Different keys must have distinct device fingerprints rather than sharing hash buckets');
  } finally { await proxy.kill(); await mock.close(); }
});

test('fork: different salts produce different deployment fingerprints', async () => {
  const mock = await startMockUpstream();
  const grab = async (salt) => {
    const p = await startProxy({ upstreamPort: mock.port, env: { CC_FINGERPRINT_SALT: salt } });
    try {
      const r = await p.post('/v1/chat/completions', CHAT, AUTH);
      await r.text();
      const fps = mock.seen.filter(x => x.url === '/v1/fingerprint/record');
      return JSON.parse(fps[fps.length - 1].raw).thumbmark;
    } finally { await p.kill(); }
  };
  try {
    const a = await grab('salt-one');
    const b = await grab('salt-two');
    assert.notEqual(a, b, 'Deployments with different salts must not share device fingerprints');
  } finally { await mock.close(); }
});

test('fork: synthetic signals have the same shape as real device signals (MachineGuid/MAC/hostname)', async () => {
  const mock = await startMockUpstream();
  const proxy = await startProxy({ upstreamPort: mock.port, env: { CC_FINGERPRINT_SALT: 'ci-salt' } });
  try {
    // Raw signals never go over the wire, so check the counts and relationships of the hashes that do.
    // The test checks the shape of the component set because the outbound payload has no plaintext signals.
    const r = await proxy.post('/v1/chat/completions', CHAT, AUTH);
    await r.text();
    const fp = JSON.parse(mock.seen.find(x => x.url === '/v1/fingerprint/record').raw);
    const c = fp.components;
    assert.match(fp.thumbmark, /^[0-9a-f]{64}$/, 'thumbmark must be 64 hex characters (sha256)');
    assert.match(c.machineIdHash, /^[0-9a-f]{64}$/, 'machineIdHash must be sha256');
    assert.ok(Array.isArray(c.macHashes) && c.macHashes.length >= 2 && c.macHashes.length <= 5,
      'The macHashes count must be within FINGERPRINT_MAC_COUNT_RANGE');
    assert.equal(new Set(c.macHashes).size, c.macHashes.length, 'MAC addresses must be deduplicated');
    assert.match(c.hostnameHash, /^[0-9a-f]{64}$/);
    assert.match(c.gitEmailHash, /^[0-9a-f]{64}$/);
    assert.equal(c.collectorVersion, 1);
    assert.equal(c.runtime, 'cli', 'The CLI runtime is always cli');
  } finally { await proxy.kill(); await mock.close(); }
});

// ── Key hot reload: edit config.json without restarting ──────
// Adding a key should only require editing the file. A restart would cut off in-flight requests.
test('fork: adding a fallback key to config.json takes effect without restarting', async () => {
  const cwd = mkdtempSync(join(tmpdir(), 'ccp-hot-'));
  writeFileSync(join(cwd, 'config.json'), JSON.stringify({ fallbackApiKeys: [] }));
  const s = await setup({ cwd, env: { HOME: cwd, CC_API_KEY: '', COMMAND_CODE_API_KEY: '' }, onRequest: (req, res) => {
    if (!(req.headers.authorization || '').includes('user_dead')) return false;
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: { message: 'invalid api key' } }));
    return true;
  } });
  try {
    const body = { ...CHAT, stream: false };
    const before = await s.proxy.post('/v1/chat/completions', body, { Authorization: 'Bearer user_dead' });
    await before.text();
    assert.equal(before.status, 401, 'Without a fallback key, pass through the upstream 401');

    writeFileSync(join(cwd, 'config.json'), JSON.stringify({ fallbackApiKeys: ['user_new'] }));
    const after = await s.proxy.post('/v1/chat/completions', body, { Authorization: 'Bearer user_dead' });
    assert.equal(after.status, 200, 'A new config.json key joins the rotation without a restart');
    await after.text();
    assert.match(s.mock.lastGenerate().headers.authorization, /user_new/, 'Switch to the newly added key');
  } finally { await s.close(); rmSync(cwd, { recursive: true, force: true }); }
});

test('fork: malformed config.json preserves the previous key rotation', async () => {
  const cwd = mkdtempSync(join(tmpdir(), 'ccp-hot-bad-'));
  writeFileSync(join(cwd, 'config.json'), JSON.stringify({ fallbackApiKeys: ['user_new'] }));
  const s = await setup({ cwd, env: { HOME: cwd, CC_API_KEY: '', COMMAND_CODE_API_KEY: '' }, onRequest: (req, res) => {
    if (!(req.headers.authorization || '').includes('user_dead')) return false;
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: { message: 'invalid api key' } }));
    return true;
  } });
  try {
    const body = { ...CHAT, stream: false };
    const ok = await s.proxy.post('/v1/chat/completions', body, { Authorization: 'Bearer user_dead' });
    await ok.text();
    assert.equal(ok.status, 200, 'Precondition: the key is loaded');

    writeFileSync(join(cwd, 'config.json'), '{ not json');
    const r = await s.proxy.post('/v1/chat/completions', body, { Authorization: 'Bearer user_dead' });
    assert.equal(r.status, 200, 'A partially written file must not clear the key pool');
    await r.text();
  } finally { await s.close(); rmSync(cwd, { recursive: true, force: true }); }
});
