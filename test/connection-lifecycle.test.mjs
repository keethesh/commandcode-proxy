// Connection lifecycle and error observability.
// These cases came from a production incident with intermittent reverse-proxy 502s and client connection errors:
//   1. Dropping statusCode from upstream error events turned 429 and 503 into 502.
//   2. Incomplete ignore lists for content-free events flooded logs; non-streaming Responses had no list at all.
//   3. Calling res.destroy() on stream idle timeout broke the client connection instead of closing the stream cleanly.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { setup, startProxy, allocPort, closeServer } from './helpers.mjs';

const AUTH = { Authorization: 'Bearer user_test' };
const CHAT = { model: 'm', messages: [{ role: 'user', content: 'hi' }] };

// ── 1. Honor statusCode from the error event ─────────────────
// The CLI's readStreamErrorEvent reads error.statusCode and error.isRetryable.
// The lookup order is parseEmbeddedErrorJSON(message)?.status ?? error.statusCode ?? null.
// Previously, only the "<NNN>" message prefix was read, so statusCode was lost and errors fell back to 502.

test('An error event with statusCode=429 returns 429 and retry_after instead of 502', async () => {
  const s = await setup({ ndjson: [
    '{"type":"text-start"}',
    '{"type":"text-delta","text":"partial"}',
    '{"type":"error","error":{"message":"providers are currently at capacity","statusCode":429}}',
  ] });
  try {
    const r = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);
    const j = await r.json();
    assert.equal(r.status, 429, 'Honor the upstream statusCode rather than replacing it with a 502 server error');
    assert.equal(j.error.type, 'rate_limit_error');
    assert.equal(j.retry_after, 30, 'A 429 must tell the client how long to wait before retrying');
  } finally { await s.close(); }
});

test('An error event with statusCode=503 returns 503', async () => {
  const s = await setup({ ndjson: [
    '{"type":"text-start"}',
    '{"type":"error","error":{"message":"service unavailable","statusCode":503}}',
  ] });
  try {
    const r = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);
    assert.equal(r.status, 503);
  } finally { await s.close(); }
});

test('An error event without statusCode still falls back to 502', async () => {
  const s = await setup({ ndjson: [
    '{"type":"text-start"}',
    '{"type":"error","error":{"message":"something broke"}}',
  ] });
  try {
    const r = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);
    assert.equal(r.status, 502);
  } finally { await s.close(); }
});

test('The "<NNN>" message prefix takes precedence over statusCode, matching the CLI', async () => {
  const s = await setup({ ndjson: [
    '{"type":"text-start"}',
    '{"type":"error","error":{"message":"<400> bad request","statusCode":503}}',
  ] });
  try {
    const r = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);
    assert.equal(r.status, 400, 'The <NNN> prefix is the first source for the status');
  } finally { await s.close(); }
});

// ── 2. Content-free events must not trigger Unknown CC event type warnings ──
// Every upstream response includes content-free events (text-start / text-end / start /
// start-step / reasoning-start / reasoning-end / provider-metadata /
// tool-input-start|delta|end / tool-error). The non-streaming Responses path had no ignore list,
// so each response logged a dozen or so warnings that drowned out real errors.

test('Standard NDJSON emits no Unknown CC event type warnings in streaming or non-streaming mode across all three protocols', async () => {
  const s = await setup();
  try {
    const msg = { model: 'm', max_tokens: 50, messages: [{ role: 'user', content: 'hi' }] };
    await (await s.proxy.post('/v1/chat/completions', { ...CHAT, stream: true }, AUTH)).text();
    await (await s.proxy.post('/v1/chat/completions', CHAT, AUTH)).text();
    await (await s.proxy.post('/v1/messages', { ...msg, stream: true }, { 'x-api-key': 'user_test' })).text();
    await (await s.proxy.post('/v1/messages', msg, { 'x-api-key': 'user_test' })).text();
    await (await s.proxy.post('/v1/responses', { model: 'm', stream: true, input: 'hi' }, AUTH)).text();
    await (await s.proxy.post('/v1/responses', { model: 'm', input: 'hi' }, AUTH)).text();

    const logs = s.proxy.logs();
    assert.ok(!logs.includes('Unknown CC event type'),
      'Unexpected Unknown CC event type warnings:\n' +
      logs.split('\n').filter(l => l.includes('Unknown CC')).join('\n'));
  } finally { await s.close(); }
});

// ── 3. Use end(), not destroy(), on stream idle timeout ──────
// Previously res.destroy() immediately followed res.write(errEvent). Writes are async,
// so destroy drops buffered data and sends an RST. The reverse proxy sees "upstream prematurely closed
// connection": it returns 502 before forwarding headers, or the client sees a connection error afterward.
//
// The client must read the full delta and timeout error event.
// destroy breaks the read (ECONNRESET or terminated); end closes it cleanly.

/** An upstream that stalls mid-response on /v1/generate and answers other routes normally. */
async function startStallingUpstream() {
  const port = await allocPort();
  const server = http.createServer((req, res) => {
    req.on('data', () => {});
    req.on('end', () => {
      if (req.url !== '/v1/generate') {
        // Answer fingerprint and lifecycle requests normally so the proxy can initialize.
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{}');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      res.write('{"type":"text-start"}\n');
      res.write('{"type":"text-delta","text":"partial-content"}\n');
      // Send no more data to trigger the proxy's stream idle timeout.
    });
  });
  await new Promise(r => server.listen(port, '127.0.0.1', r));
  return { port, close: () => closeServer(server) };
}

test('Stream idle timeout uses end() to deliver all generated content and the error event', async () => {
  const upstream = await startStallingUpstream();
  const proxy = await startProxy({ upstreamPort: upstream.port, env: { CC_STREAM_IDLE_MS: '300' } });
  try {
    const r = await proxy.post('/v1/chat/completions', { ...CHAT, stream: true }, AUTH);
    const text = await r.text();
    assert.equal(r.status, 200);
    assert.ok(text.includes('partial-content'),
      'Closing the stream must not discard content already sent (destroy drops buffered data and sends RST)');
    assert.ok(text.includes('rate_limit_error'),
      'Deliver the full timeout error event so the client SDK can treat it as retryable');
  } finally { await proxy.kill(); await upstream.close(); }
});


// ── 4. Show keep-alive timing in the startup banner ──────────
// The reverse proxy's upstream keepalive_timeout must be shorter than the backend's keepAliveTimeout,
// or the proxy may reuse a closed connection and hit EPIPE while writing the body. POST isn't idempotent,
// and nginx won't retry it by default, so the client gets a 502. Node's 5 s default leaves only 1 s over the common 4 s proxy setting.
test('The startup banner shows keepAliveTimeout for reverse proxy configuration', async () => {
  const s = await setup();
  try {
    const logs = s.proxy.logs();
    assert.ok(/keepAliveTimeout[":\s]+65000ms/.test(logs),
      'The startup banner must show keepAliveTimeout. Actual logs:\n' +
      logs.split('\n').filter(l => l.includes('CC Proxy started')).join('\n'));
    assert.ok(logs.includes("the reverse proxy's keepalive_timeout must be lower than this"),
      'The banner must explain how to configure the corresponding reverse proxy setting');
  } finally { await s.close(); }
});

