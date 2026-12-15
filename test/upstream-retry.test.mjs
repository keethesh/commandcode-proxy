// Transparent retries: under load, CC can reset a connection midstream and undici throws `TypeError: terminated`.
// If no bytes have reached the client, the proxy can retry without exposing the interruption.
// Otherwise the client would see a 502, back off, and resend the entire context.
//
// These tests enforce three rules: (1) retry disconnects only before the first downstream byte, transparently;
// (2) never retry after writing bytes, on idle timeout, or after a client disconnect, to avoid duplicates or hiding a 429;
// (3) honor the configured retry limit and toggle.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { setTimeout as sleep } from 'node:timers/promises';
import { allocPort, closeServer, startProxy } from './helpers.mjs';

const AUTH = { Authorization: 'Bearer user_test' };
const CHAT = { model: 'm', messages: [{ role: 'user', content: 'hi' }] };
const OK_LINES = [
  '{"type":"text-delta","text":"recovered"}',
  '{"type":"finish","finishReason":"stop","totalUsage":{"inputTokens":12,"outputTokens":7}}',
];

/**
 * A scriptable CC upstream mock.
 * Each script entry controls one /v1/generate call; later calls repeat the last entry:
 *   'ok'              Complete normally (client sees recovered)
 *   'cut-before-byte' Send an internal event, then reset before any downstream bytes
 *   'cut-after-byte'  Send a text-delta that reaches the client, then reset
 *   'fin-short'       Close cleanly with a FIN but no finish event
 *   'error-then-cut'  Send a semantic error event (429), then reset
 *   'hang'            Write no body to trigger the idle watchdog
 *   'destroy-before-headers'  Reset before headers so fetch throws (#55)
 *   'destroy-before-headers-delayed' Same, but give the client time to disconnect (#55)
 */
async function startFlakyUpstream(script) {
  const port = await allocPort();
  const state = { generateCalls: 0 };
  const server = http.createServer((req, res) => {
    req.on('data', () => {});
    req.on('end', () => {
      if (req.url !== '/v1/generate') {
        // Return empty success responses for fingerprint, lifecycle, models, and other auxiliary endpoints
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"data":[]}');
        return;
      }
      state.generateCalls++;
      const action = script[Math.min(state.generateCalls - 1, script.length - 1)];
      // Both actions must run before writeHead so the proxy's fetch fails before any response headers.
      // The existing actions call flushHeaders first, bypassing the listener registration gap in #55.
      if (action === 'destroy-before-headers') { res.socket?.destroy(); return; }
      if (action === 'destroy-before-headers-delayed') {
        setTimeout(() => res.socket?.destroy(), 250);
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/x-ndjson' });
      res.flushHeaders();                                  // Send headers so the proxy doesn't stay stuck in fetch
      if (action === 'hang') return;                       // Send no body; wait for the watchdog
      if (action === 'ok') {
        for (const line of OK_LINES) res.write(line + '\n');
        res.end();
        return;
      }
      if (action === 'fin-short') {                        // Clean FIN, incomplete response
        res.write('{"type":"start"}\n');
        res.end();
        return;
      }
      if (action === 'error-then-cut') {                   // Deliver the semantic error before dropping the connection
        res.write('{"type":"error","error":{"message":"providers are currently at capacity","statusCode":429}}\n');
        setTimeout(() => res.socket?.destroy(), 30);
        return;
      }
      if (action === 'cut-after-byte') res.write('{"type":"text-delta","text":"partial"}\n');
      else res.write('{"type":"start"}\n');
      // Send bytes so undici starts reading the body, then reset the connection to trigger terminated.
      setTimeout(() => res.socket?.destroy(), 30);
    });
  });
  await new Promise(r => server.listen(port, '127.0.0.1', r));
  return {
    port,
    state,
    close: () => closeServer(server),
  };
}

/** Start the mock upstream and proxy with a 20 ms backoff to keep tests fast. */
async function setupRetry(script, env = {}) {
  const mock = await startFlakyUpstream(script);
  const proxy = await startProxy({
    upstreamPort: mock.port,
    env: { CC_UPSTREAM_RETRY_BASE_MS: '20', ...env },
  });
  return {
    mock, proxy,
    chat: (stream = true) => proxy.post('/v1/chat/completions', { ...CHAT, stream }, AUTH),
    async close() { await proxy.kill(); await mock.close(); },
  };
}

/** Wait for asynchronous stdout logs to arrive before asserting. */
async function waitForLog(proxy, pattern, count = 1, timeoutMs = 3000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if ((proxy.logs().match(pattern) || []).length >= count) return;
    await sleep(25);
  }
  assert.fail(`Expected ${count} occurrences of ${pattern}\nActual logs:\n${proxy.logs()}`);
}

// ── 1. Retry disconnects before the first downstream byte transparently ──

test('Streaming: one upstream disconnect before the first byte yields a single 200 with the retry result', async () => {
  const s = await setupRetry(['cut-before-byte', 'ok']);
  try {
    const r = await s.chat(true);
    const text = await r.text();
    assert.equal(r.status, 200, 'The proxy handles the disconnect without exposing a 502');
    assert.match(text, /recovered/, 'The body must come from the successful retry');
    assert.doesNotMatch(text, /proxy_error/, 'The client must not see the upstream disconnect');
    assert.equal(s.mock.state.generateCalls, 2, 'Expected two upstream calls: one that disconnects and one retry');
    await waitForLog(s.proxy, /Upstream stream terminated before first byte - retrying/);
    await waitForLog(s.proxy, /Upstream retry recovered/);
  } finally { await s.close(); }
});

test('Non-streaming: the same disconnect is retried', async () => {
  const s = await setupRetry(['cut-before-byte', 'ok']);
  try {
    const r = await s.chat(false);
    const body = await r.json();
    assert.equal(r.status, 200);
    assert.match(JSON.stringify(body), /recovered/);
    assert.equal(s.mock.state.generateCalls, 2);
  } finally { await s.close(); }
});

// ── 2. When not to retry ─────────────────────────────────────

test('Never retry a disconnect after writing downstream bytes, or the client could see duplicate text', async () => {
  const s = await setupRetry(['cut-after-byte', 'ok']);
  try {
    const r = await s.chat(true);
    const text = await r.text();
    assert.match(text, /partial/, 'Preserve content already delivered to the client');
    assert.doesNotMatch(text, /recovered/, 'Do not append a retry result after committing the response');
    assert.equal(s.mock.state.generateCalls, 1, 'Report a disconnect after writing bytes without retrying');
  } finally { await s.close(); }
});

test('Do not retry a stream idle timeout: the 429 tells the client to reduce context', async () => {
  const s = await setupRetry(['hang'], { CC_STREAM_IDLE_MS: '300' });
  try {
    const r = await s.chat(true);
    const text = await r.text();
    assert.equal(r.status, 429, 'An idle timeout tells the client to reduce context');
    assert.equal(s.mock.state.generateCalls, 1, 'Do not hide the idle timeout with a retry');
    assert.doesNotMatch(s.proxy.logs(), /retrying/);
  } finally { await s.close(); }
});

test('Repeated disconnects return a 502 after reaching the retry limit', async () => {
  const s = await setupRetry(['cut-before-byte']);
  try {
    const r = await s.chat(true);
    const text = await r.text();
    assert.equal(r.status, 502, 'If retries fail, preserve the original 502 behavior');
    assert.match(text, /proxy_error/);
    assert.equal(s.mock.state.generateCalls, 3, 'Two retries by default means three total attempts');
    await waitForLog(s.proxy, /before first byte - retrying/g, 2);
    const retries = (s.proxy.logs().match(/before first byte - retrying/g) || []).length;
    assert.equal(retries, 2, 'Log each retry so production incidents can be investigated');
  } finally { await s.close(); }
});

// ── 3. Configuration toggle ─────────────────────────────────

// ── 4. A clean FIN without finish is retryable only before downstream bytes ──

test('Retry a clean upstream FIN without a finish event if no bytes were written downstream', async () => {
  const s = await setupRetry(['fin-short', 'ok']);
  try {
    const r = await s.chat(true);
    const text = await r.text();
    assert.equal(r.status, 200, 'A premature FIN should not immediately return a 502 to the client');
    assert.match(text, /recovered/);
    assert.equal(s.mock.state.generateCalls, 2);
    await waitForLog(s.proxy, /Upstream stream ended incomplete before first byte - retrying/);
  } finally { await s.close(); }
});

test('Repeated premature FINs exhaust the retry limit without logging recovery', async () => {
  const s = await setupRetry(['fin-short']);
  try {
    const r = await s.chat(true);
    assert.equal(r.status, 502);
    assert.equal(s.mock.state.generateCalls, 3);
    await waitForLog(s.proxy, /ended incomplete before first byte - retrying/g, 2);
    assert.doesNotMatch(s.proxy.logs(), /Upstream retry recovered/,
      'Both attempts failed; logging recovery would mislead incident investigations');
  } finally { await s.close(); }
});

// ── 5. Upstream semantic errors take precedence over transport errors ──

test('A disconnect after a semantic error returns its status instead of retrying or returning 502', async () => {
  const s = await setupRetry(['error-then-cut', 'ok']);
  try {
    const r = await s.chat(true);
    assert.equal(r.status, 429, 'Retrying would hide the upstream 429, and 502 would misreport it as a proxy failure');
    assert.equal(s.mock.state.generateCalls, 1, 'Do not let a retry override a semantic error');
    assert.doesNotMatch(s.proxy.logs(), /retrying/);
  } finally { await s.close(); }
});

test('Do not try upstream again if the client disconnects during backoff', async () => {
  const s = await setupRetry(['cut-before-byte', 'ok'], { CC_UPSTREAM_RETRY_BASE_MS: '900' });
  try {
    const ac = new AbortController();
    const pending = fetch(`${s.proxy.base}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...AUTH },
      body: JSON.stringify({ ...CHAT, stream: true }),
      signal: ac.signal,
    }).catch(() => null);
    for (let i = 0; i < 80 && s.mock.state.generateCalls === 0; i++) await sleep(25);
    await waitForLog(s.proxy, /before first byte - retrying/);   // Confirm backoff has started
    ac.abort();
    await pending;
    await sleep(1200);                                          // Let the 900 ms backoff elapse
    assert.equal(s.mock.state.generateCalls, 1, 'Do not call upstream after the client disconnects');
    await waitForLog(s.proxy, /Upstream retry abandoned \(client disconnected during backoff\)/);
  } finally { await s.close(); }
});

test('A valid CC_UPSTREAM_RETRY_BASE_MS takes effect and appears in the startup banner', async () => {
  const s = await setupRetry(['cut-before-byte', 'ok'], { CC_UPSTREAM_RETRY_BASE_MS: '1000' });
  try {
    const r = await s.chat(true);
    assert.equal(r.status, 200);
    assert.match(s.proxy.logs(), /upstreamRetry":"2 retries, base 1000ms/, 'The startup banner must show the configured value');
  } finally { await s.close(); }
});

test('CC_UPSTREAM_RETRY_MAX=0 disables retries and restores the original behavior', async () => {
  const s = await setupRetry(['cut-before-byte', 'ok'], { CC_UPSTREAM_RETRY_MAX: '0' });
  try {
    const r = await s.chat(true);
    assert.equal(r.status, 502);
    assert.equal(s.mock.state.generateCalls, 1);
  } finally { await s.close(); }
});

test('CC_UPSTREAM_RETRY_BASE_MS configures the base backoff and falls back to the default on invalid input', async () => {
  const s = await setupRetry(['cut-before-byte', 'ok'], {
    CC_UPSTREAM_RETRY_BASE_MS: 'abc',
  });
  try {
    const r = await s.chat(true);
    assert.equal(r.status, 200);
    assert.match(s.proxy.logs(), /base 400ms/, 'Invalid input must not turn the backoff into 0 or NaN');
  } finally { await s.close(); }
});

// Retrying after a client disconnect only wastes upstream quota.
test('A client disconnect aborts the upstream request without retrying', async () => {
  const s = await setupRetry(['hang'], { CC_STREAM_IDLE_MS: '5000' });
  try {
    const ac = new AbortController();
    const pending = fetch(`${s.proxy.base}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...AUTH },
      body: JSON.stringify({ ...CHAT, stream: true }),
      signal: ac.signal,
    }).catch(() => null);
    // Wait for the upstream request before disconnecting the client.
    for (let i = 0; i < 60 && s.mock.state.generateCalls === 0; i++) await sleep(25);
    assert.equal(s.mock.state.generateCalls, 1, 'Precondition: the proxy has started the upstream request');
    ac.abort();
    await pending;
    await sleep(300);
    assert.equal(s.mock.state.generateCalls, 1, 'Do not retry after the client disconnects');
    assert.doesNotMatch(s.proxy.logs(), /retrying/);
  } finally { await s.close(); }
});

// ── 6. Register the disconnect listener before the first attempt can fail (#55) ──
// The first version of #50 attached res.on('close') only when attempt===1 and after upstream headers arrived.
// If the first attempt failed before headers, the very case retries were meant to handle, the listener never attached.
// Later attempts could then keep calling upstream even after the client disconnected,
// and log a successful retry as recovered. Earlier mocks all called flushHeaders first and missed this case.

test('#55 first attempt resets before headers and client disconnects on the second: no further attempts or recovery log', async () => {
  const s = await setupRetry(['destroy-before-headers', 'destroy-before-headers-delayed', 'ok']);
  try {
    const ac = new AbortController();
    const pending = fetch(`${s.proxy.base}/v1/chat/completions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...AUTH },
      body: JSON.stringify({ ...CHAT, stream: true }),
      signal: ac.signal,
    }).catch(() => null);
    // Disconnect the client as soon as the second attempt starts after the first reset before headers.
    // The mock waits 250 ms before resetting the second attempt, giving the proxy time to see the disconnect.
    for (let i = 0; i < 80 && s.mock.state.generateCalls < 2; i++) await sleep(25);
    assert.equal(s.mock.state.generateCalls, 2, 'Precondition: the second attempt has started');
    ac.abort();
    await pending;
    await sleep(800);   // Without the listener, the reset would trigger a successful third attempt
    assert.equal(s.mock.state.generateCalls, 2,
      'A third upstream call after the client disconnects would mean the disconnect listener was not registered');
    await waitForLog(s.proxy, /Client disconnected/, 1, 5000);
    assert.doesNotMatch(s.proxy.logs(), /Upstream retry recovered/,
      'A response written after the client disconnects must not count as recovery');
    const retries = (s.proxy.logs().match(/before first byte - retrying/g) || []).length;
    assert.equal(retries, 1, 'Only the first reset should trigger a retry; failures after the client disconnects should not');
  } finally { await s.close(); }
});

test('#55 control: a reset before headers still retries and logs recovery if the client stays connected', async () => {
  const s = await setupRetry(['destroy-before-headers', 'ok']);
  try {
    const r = await s.chat(true);
    const text = await r.text();
    assert.equal(r.status, 200, 'The proxy must also handle a reset before headers internally');
    assert.match(text, /recovered/);
    assert.equal(s.mock.state.generateCalls, 2);
    await waitForLog(s.proxy, /Upstream error before first byte - retrying/);
    await waitForLog(s.proxy, /Upstream retry recovered/, 1, 5000);
    assert.doesNotMatch(s.proxy.logs(), /Client disconnected/, 'Do not log a disconnect when the client stays connected');
  } finally { await s.close(); }
});
