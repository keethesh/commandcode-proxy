// Issue #38: Report all four forms of upstream non-completion without claiming success.
// Match the CLI (command-code@1.54.0 dist/cli.mjs):
//   normalizeStopReason2 maps max_output_tokens / model_context_window_exceeded to max_tokens
//   isNetworkFailureFinish treats network/connection/upstream-error as a retryable 502
//   No finish event → "Stream ended unexpectedly before completion (no finish event)"
//   pause_turn → the CLI auto-continues; the proxy must pass it through if it doesn't continue
//   finishReason=error (empty provider response) → report a retryable 502; not a valid OpenAI value
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup } from './helpers.mjs';

const AUTH = { Authorization: 'Bearer user_test' };
const CHAT = { model: 'm', messages: [{ role: 'user', content: 'hi' }] };

/** Build a CC NDJSON stream ending with the given finishReason. */
const withFinish = (reason) => [
  '{"type":"text-start"}',
  '{"type":"text-delta","text":"partial"}',
  '{"type":"text-end"}',
  `{"type":"finish","finishReason":"${reason}","totalUsage":{"inputTokens":9,"outputTokens":3}}`,
];

/** Build a CC NDJSON stream with no finish event to simulate an upstream disconnect. */
const NO_FINISH = [
  '{"type":"text-start"}',
  '{"type":"text-delta","text":"partial"}',
  '{"type":"text-end"}',
];

async function openaiNonStream(s, body = CHAT) {
  const r = await s.proxy.post('/v1/chat/completions', body, AUTH);
  return { status: r.status, json: await r.json() };
}
async function anthropicNonStream(s) {
  const r = await s.proxy.post('/v1/messages',
    { model: 'm', max_tokens: 100, messages: [{ role: 'user', content: 'hi' }] }, { 'x-api-key': 'user_test' });
  return { status: r.status, json: await r.json() };
}
async function responsesNonStream(s) {
  const r = await s.proxy.post('/v1/responses', { model: 'm', input: 'hi' }, AUTH);
  return { status: r.status, json: await r.json() };
}

// ── 1. Report truncation finish reasons as truncation ──────────

test('#38 chat: max_output_tokens maps to finish_reason=length instead of an invalid value', async () => {
  const s = await setup({ ndjson: withFinish('max_output_tokens') });
  try {
    const { json } = await openaiNonStream(s);
    assert.equal(json.choices[0].finish_reason, 'length',
      'max_output_tokens means truncated output and must map to length');
  } finally { await s.close(); }
});

test('#38 messages: model_context_window_exceeded maps to stop_reason=max_tokens instead of end_turn', async () => {
  const s = await setup({ ndjson: withFinish('model_context_window_exceeded') });
  try {
    const { json } = await anthropicNonStream(s);
    assert.equal(json.stop_reason, 'max_tokens',
      'Exceeding the context window cuts off the answer; end_turn would imply normal completion');
  } finally { await s.close(); }
});

test('#38 responses: max_output_tokens maps to status=incomplete', async () => {
  const s = await setup({ ndjson: withFinish('max_output_tokens') });
  try {
    const { json } = await responsesNonStream(s);
    assert.equal(json.status, 'incomplete');
    assert.deepEqual(json.incomplete_details, { reason: 'max_output_tokens' });
  } finally { await s.close(); }
});

// ── 2. Preserve the meaning of pause_turn ─────────────────────

test('#38 messages: pass through the native Anthropic pause_turn value to signal more content', async () => {
  const s = await setup({ ndjson: withFinish('pause_turn') });
  try {
    const { json } = await anthropicNonStream(s);
    assert.equal(json.stop_reason, 'pause_turn',
      'Mapping pause_turn to end_turn would mark an unfinished answer as complete');
  } finally { await s.close(); }
});

test('#38 chat: map pause_turn to length, not stop, since OpenAI has no equivalent', async () => {
  const s = await setup({ ndjson: withFinish('pause_turn') });
  try {
    const { json } = await openaiNonStream(s);
    assert.equal(json.choices[0].finish_reason, 'length',
      'OpenAI finish_reason only supports stop|length|tool_calls|content_filter|function_call; ' +
      'length signals incomplete output, while stop would imply normal completion');
  } finally { await s.close(); }
});

test('#38 responses: pause_turn maps to status=incomplete', async () => {
  const s = await setup({ ndjson: withFinish('pause_turn') });
  try {
    const { json } = await responsesNonStream(s);
    assert.equal(json.status, 'incomplete');
    assert.deepEqual(json.incomplete_details, { reason: 'pause_turn' });
  } finally { await s.close(); }
});

// ── 3. Provider reports a connection failure ──────────────────

test('#38 chat: network-error returns a retryable 502, matching isNetworkFailureFinish', async () => {
  const s = await setup({ ndjson: withFinish('network-error') });
  try {
    const { status, json } = await openaiNonStream(s);
    assert.equal(status, 502, 'The CLI treats this family of failures as retryable 502s');
    assert.equal(json.error.type, 'upstream_error');
    assert.equal(json.retry_after, 10);
  } finally { await s.close(); }
});

test('#38 messages: connection-error returns a retryable 502', async () => {
  const s = await setup({ ndjson: withFinish('connection_error') });
  try {
    const { status, json } = await anthropicNonStream(s);
    assert.equal(status, 502);
    assert.equal(json.error.type, 'upstream_error');
  } finally { await s.close(); }
});

// ── 4. No finish event at all ─────────────────────────────────

test('#38 chat: no finish event returns a 502 instead of a 200 with a silently shortened answer', async () => {
  const s = await setup({ ndjson: NO_FINISH });
  try {
    const { status, json } = await openaiNonStream(s);
    assert.equal(status, 502, 'When a stream is cut off, the CLI reports a retryable 502 with "no finish event"');
    assert.equal(json.error.type, 'upstream_error');
    assert.match(json.error.message, /no finish event/);
  } finally { await s.close(); }
});

test('#38 messages: no finish event returns a 502', async () => {
  const s = await setup({ ndjson: NO_FINISH });
  try {
    const { status, json } = await anthropicNonStream(s);
    assert.equal(status, 502);
    assert.equal(json.error.type, 'upstream_error');
  } finally { await s.close(); }
});

test('#38 responses: no finish event returns a 502', async () => {
  const s = await setup({ ndjson: NO_FINISH });
  try {
    const { status } = await responsesNonStream(s);
    assert.equal(status, 502);
  } finally { await s.close(); }
});

// ── 5. Streaming paths must not fake completion either ────────

test('#38 streaming messages: no finish event emits event: error without message_stop', async () => {
  const s = await setup({ ndjson: NO_FINISH });
  try {
    const r = await s.proxy.post('/v1/messages',
      { model: 'm', max_tokens: 100, stream: true, messages: [{ role: 'user', content: 'hi' }] },
      { 'x-api-key': 'user_test' });
    const text = await r.text();
    assert.ok(text.includes('event: error'), 'Report the error explicitly');
    assert.ok(!text.includes('event: message_stop'),
      'Do not send message_stop because it would signal normal completion');
  } finally { await s.close(); }
});

test('#38 streaming chat: no finish event emits an error object without [DONE]', async () => {
  const s = await setup({ ndjson: NO_FINISH });
  try {
    const r = await s.proxy.post('/v1/chat/completions', { ...CHAT, stream: true }, AUTH);
    const text = await r.text();
    assert.ok(text.includes('upstream_error'), 'Report the error explicitly');
    assert.ok(!text.includes('[DONE]'), 'Sending [DONE] would falsely signal normal completion');
  } finally { await s.close(); }
});

// ── 6. Preserve normal completion ─────────────────────────────

test('#38 regression: normal finish still completes across all three protocols', async () => {
  const s = await setup({ ndjson: withFinish('stop') });
  try {
    const o = await openaiNonStream(s);
    assert.equal(o.status, 200);
    assert.equal(o.json.choices[0].finish_reason, 'stop');

    const a = await anthropicNonStream(s);
    assert.equal(a.status, 200);
    assert.equal(a.json.stop_reason, 'end_turn');

    const resp = await responsesNonStream(s);
    assert.equal(resp.status, 200);
    assert.equal(resp.json.status, 'completed');
  } finally { await s.close(); }
});

test('#38 regression: tool-calls still maps to tool_use / tool_calls', async () => {
  const s = await setup({ ndjson: withFinish('tool-calls') });
  try {
    const o = await openaiNonStream(s);
    assert.equal(o.json.choices[0].finish_reason, 'tool_calls');
    const a = await anthropicNonStream(s);
    assert.equal(a.json.stop_reason, 'tool_use');
  } finally { await s.close(); }
});

// Regression from #38: every upstream response includes content-free events
// (text-start / text-end / start / start-step / reasoning-start / reasoning-end /
//  provider-metadata / tool-input-* / tool-error). All three non-streaming paths lacked an ignore list,
// so the default 'Unknown CC event type' warnings drowned out real errors in production.
test('Standard NDJSON emits no Unknown CC event type warnings in streaming or non-streaming mode across all three protocols', async () => {
  const s = await setup();
  try {
    const chat = { model: 'm', messages: [{ role: 'user', content: 'hi' }] };
    const msg = { model: 'm', max_tokens: 50, messages: [{ role: 'user', content: 'hi' }] };
    await (await s.proxy.post('/v1/chat/completions', { ...chat, stream: true }, AUTH)).text();
    await (await s.proxy.post('/v1/chat/completions', chat, AUTH)).text();
    await (await s.proxy.post('/v1/messages', { ...msg, stream: true }, { 'x-api-key': 'user_test' })).text();
    await (await s.proxy.post('/v1/messages', msg, { 'x-api-key': 'user_test' })).text();
    await (await s.proxy.post('/v1/responses', { model: 'm', stream: true, input: 'hi' }, AUTH)).text();
    await (await s.proxy.post('/v1/responses', { model: 'm', input: 'hi' }, AUTH)).text();

    const logs = s.proxy.logs();
    assert.ok(!logs.includes('Unknown CC event type'),
      'Unexpected Unknown CC event type warnings in logs:\n' +
      logs.split('\n').filter(l => l.includes('Unknown CC')).join('\n'));
  } finally { await s.close(); }
});


// Use statusCode when the upstream error event includes it, as the CLI's readStreamErrorEvent does.
// The lookup order is parseEmbeddedErrorJSON(message)?.status ?? error.statusCode ?? null.
// Previously only the "<NNN>" message prefix was read, turning 429 and 503 into 502.
test('#38 map statusCode from the error event to 429 instead of 502', async () => {
  const s = await setup({ ndjson: [
    '{"type":"text-start"}',
    '{"type":"text-delta","text":"partial"}',
    '{"type":"error","error":{"message":"providers are currently at capacity","statusCode":429}}',
  ] });
  try {
    const r = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);
    const j = await r.json();
    assert.equal(r.status, 429, 'Honor the upstream statusCode instead of replacing it with 502');
    assert.equal(j.error.type, 'rate_limit_error');
    assert.equal(j.retry_after, 30, 'A 429 must tell the client how long to wait before retrying');
  } finally { await s.close(); }
});

test('#38 map statusCode from the error event to 503 instead of 502', async () => {
  const s = await setup({ ndjson: [
    '{"type":"text-start"}',
    '{"type":"error","error":{"message":"service unavailable","statusCode":503}}',
  ] });
  try {
    const r = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);
    assert.equal(r.status, 503);
  } finally { await s.close(); }
});

test('#38 error events without statusCode still fall back to 502', async () => {
  const s = await setup({ ndjson: [
    '{"type":"text-start"}',
    '{"type":"error","error":{"message":"something broke"}}',
  ] });
  try {
    const r = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);
    assert.equal(r.status, 502);
  } finally { await s.close(); }
});

test('#38 the "<NNN>" message prefix takes precedence over statusCode, matching the CLI', async () => {
  const s = await setup({ ndjson: [
    '{"type":"text-start"}',
    '{"type":"error","error":{"message":"<400> bad request","statusCode":503}}',
  ] });
  try {
    const r = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);
    assert.equal(r.status, 400, 'The <NNN> prefix is the first source for the status');
  } finally { await s.close(); }
});


// Close idle streams with end(). Previously res.destroy() followed res.write(err):
// writes are async, so destroy drops buffered data and sends an RST. The reverse proxy reports
// "upstream prematurely closed connection" (502), or the client sees a connection error.
// The client must read the full delta and timeout error event. destroy breaks that read
// (ECONNRESET or truncation); end closes it cleanly.
test('Stream idle timeout delivers all generated content and the error event without destroying the client socket', async () => {
  const s = await setup({
    env: { CC_STREAM_IDLE_MS: '300' },
    onRequest: (req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      res.write('{"type":"text-start"}\n');
      res.write('{"type":"text-delta","text":"partial-content"}\n');
      return true;   // Stall without sending more data to trigger the idle timeout
    },
  });
  try {
    const r = await s.proxy.post('/v1/chat/completions', { ...CHAT, stream: true }, AUTH);
    const text = await r.text();
    assert.equal(r.status, 200);
    assert.ok(text.includes('partial-content'), 'Closing the stream must not discard content already sent');
    assert.ok(text.includes('rate_limit_error'), 'The stream must deliver the complete timeout error event');
  } finally { await s.close(); }
});


// Node's keepAliveTimeout must exceed the reverse proxy's upstream keepalive_timeout.
// Otherwise the proxy may reuse a closed connection and hit EPIPE while writing the body.
// POST is not idempotent and nginx won't retry it by default, so the client gets a 502.
test('Startup explicitly sets and logs keepAliveTimeout, which must exceed proxy keepalive_timeout', async () => {
  const s = await setup();
  try {
    const logs = s.proxy.logs();
    assert.ok(/keepAliveTimeout[":\s]+65000ms/.test(logs),
      'The startup banner must show keepAliveTimeout for reverse proxy configuration. Actual logs:\n' +
      logs.split('\n').filter(l => l.includes('CC Proxy started')).join('\n'));
    assert.ok(logs.includes('keepalive_timeout'), 'The banner must mention the corresponding reverse proxy setting');
  } finally { await s.close(); }
});

// ── 7. Empty provider response: never send finishReason='error' as OpenAI finish_reason ──
// Command Code emits a finish event with finishReason:"error" for an empty provider response.
// This isn't an OpenAI enum value, so strict clients reject the entire stream
// (GrokZen: unknown variant `error`), turning a retryable 502 into a non-retryable error.

test('Streaming chat: finishReason=error with an error event reports a retryable upstream error, not an invalid finish_reason', async () => {
  const s = await setup({ ndjson: [
    '{"type":"text-start"}',
    '{"type":"text-delta","text":"partial"}',
    '{"type":"finish-step","finishReason":"error","usage":{"inputTokens":9,"outputTokens":0}}',
    '{"type":"finish","finishReason":"error","totalUsage":{"inputTokens":9,"outputTokens":0}}',
    '{"type":"error","error":{"message":"Provider returned an empty response"}}',
  ] });
  try {
    const r = await s.proxy.post('/v1/chat/completions', { ...CHAT, stream: true }, AUTH);
    const text = await r.text();
    assert.equal(r.status, 200);
    assert.ok(!text.includes('"finish_reason":"error"'), 'SSE must not contain an invalid finish_reason');
    assert.ok(!text.includes('"finish_reason":"upstream_error"'), 'OpenAI finish_reason must not expose an internal normalized value');
    assert.ok(!text.includes('[DONE]'), 'An error stream must not signal normal completion with [DONE]');
    assert.ok(text.includes('Provider returned an empty response'), 'Expose the upstream error message for troubleshooting');
  } finally { await s.close(); }
});

test('Streaming chat: finish(error) without an error event still reports a retryable 502', async () => {
  const s = await setup({ ndjson: withFinish('error') });
  try {
    const r = await s.proxy.post('/v1/chat/completions', { ...CHAT, stream: true }, AUTH);
    const text = await r.text();
    assert.ok(!text.includes('"finish_reason":"error"'), 'SSE must not contain an invalid finish_reason');
    assert.ok(text.includes('upstream_error'), 'Report a retryable upstream error');
    assert.ok(!text.includes('[DONE]'), 'An error stream must not signal normal completion with [DONE]');
  } finally { await s.close(); }
});

test('Non-streaming chat: finishReason=error returns a retryable 502 instead of a non-retryable deserialization failure', async () => {
  const s = await setup({ ndjson: withFinish('error') });
  try {
    const { status, json } = await openaiNonStream(s);
    assert.equal(status, 502);
    assert.equal(json.error.type, 'upstream_error');
    assert.equal(json.retry_after, 10);
  } finally { await s.close(); }
});

test('Non-streaming messages: finishReason=error returns 502 instead of end_turn', async () => {
  const s = await setup({ ndjson: withFinish('error') });
  try {
    const { status, json } = await anthropicNonStream(s);
    assert.equal(status, 502);
    assert.equal(json.error.type, 'upstream_error');
  } finally { await s.close(); }
});

// ── 8. Unknown finish reason: the turn still completed ─────────
// The AI SDK maps unknown finish_reason values to other and a missing completion signal to
// error. We saw other once (session 01a0d884, 09-25). The chat path returned a retryable 502
// claiming "response was truncated", even though upstream had sent finish,
// and discarded a completed answer. If the provider consistently returns other for the same input
// (as Google's FinishReason.OTHER can), retries exhaust and the entire turn fails.
// /v1/messages (mapAnthropicStopReason defaults to end_turn) and /v1/responses
// (status=completed) already treat this as completion. All three endpoints should agree.
//
// Upstream connection failures must still return a retryable 502 (see the negative control below).
// Send only valid enum values: passing through other breaks GrokZen's strict
// FinishReason deserialization just like passing through error.

test('Streaming chat: finishReason=other maps to finish_reason=stop and emits [DONE] without reporting truncation', async () => {
  const s = await setup({ ndjson: withFinish('other') });
  try {
    const r = await s.proxy.post('/v1/chat/completions', { ...CHAT, stream: true }, AUTH);
    const text = await r.text();
    assert.equal(r.status, 200);
    assert.ok(text.includes('"finish_reason":"stop"'), 'Clients must see other as normal completion');
    assert.ok(!text.includes('"finish_reason":"other"'), 'SSE must not contain invalid enum values');
    assert.ok(!text.includes('response was truncated'), 'Do not report truncation when upstream sent finish');
    assert.ok(!text.includes('upstream_error'), 'Do not report a retryable error');
    assert.ok(text.includes('[DONE]'), 'Emit [DONE] on normal completion');
    // Keep the original reason in the logs even after mapping it.
    for (let i = 0; i < 20 && !s.proxy.logs().includes('Unrecognized upstream finish reason'); i++) {
      await new Promise(r2 => setTimeout(r2, 25));
    }
    assert.ok(s.proxy.logs().includes('Unrecognized upstream finish reason'),
      'Preserve the original reason in logs after mapping it to stop');
  } finally { await s.close(); }
});

test('Non-streaming chat: finishReason=other returns 200 and finish_reason=stop instead of an invalid value', async () => {
  const s = await setup({ ndjson: withFinish('other') });
  try {
    const { status, json } = await openaiNonStream(s);
    assert.equal(status, 200);
    assert.equal(json.choices[0].finish_reason, 'stop');
  } finally { await s.close(); }
});

test('Streaming messages: finishReason=other emits message_stop without event: error', async () => {
  const s = await setup({ ndjson: withFinish('other') });
  try {
    const r = await s.proxy.post('/v1/messages',
      { model: 'm', max_tokens: 100, stream: true, messages: [{ role: 'user', content: 'hi' }] },
      { 'x-api-key': 'user_test' });
    const text = await r.text();
    assert.ok(text.includes('event: message_stop'), 'An unknown finish reason still counts as normal completion');
    assert.ok(!text.includes('event: error'), 'Do not report an error');
  } finally { await s.close(); }
});

test('Non-streaming responses: finishReason=other maps to status=completed', async () => {
  const s = await setup({ ndjson: withFinish('other') });
  try {
    const { json } = await responsesNonStream(s);
    assert.equal(json.status, 'completed');
    assert.equal(json.incomplete_details, null);
  } finally { await s.close(); }
});

test('Negative control: streaming network-error remains a retryable 502 rather than mapping to stop', async () => {
  const s = await setup({ ndjson: withFinish('network-error') });
  try {
    const r = await s.proxy.post('/v1/chat/completions', { ...CHAT, stream: true }, AUTH);
    const text = await r.text();
    assert.ok(text.includes('upstream_error'), 'Connection failures must still report retryable errors');
    assert.ok(!text.includes('[DONE]'), 'An error stream must not signal normal completion with [DONE]');
  } finally { await s.close(); }
});
