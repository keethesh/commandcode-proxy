// Issue #56: #54 (2eccdbf) made streaming /v1/responses emit response.created as soon as upstream returned 200.
// That made translator.started (= createdSent) always true and left the zero-output guard
//   translator.outputTokens === 0 && !translator.started
// unreachable. finish() falsely reported empty responses as response.completed
// (cce214d returned HTTP 429 + rate_limit_error).
// The guard now checks whether an output item was actually emitted (hasOutput).
// Once HTTP 200 headers are sent, changing the status to 429 via sendResponsesError would throw
// ERR_HTTP_HEADERS_SENT, so use the existing response.failed path.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup } from './helpers.mjs';

const AUTH = { Authorization: 'Bearer user_test' };

// Same upstream output as in the issue: start + finish(outputTokens=0), with no content in between.
const EMPTY_STREAM = [
  '{"type":"start"}',
  '{"type":"finish","finishReason":"stop","totalUsage":{"inputTokens":5,"outputTokens":0,"cachedInputTokens":0}}',
];

test('#56 streaming: empty responses emit response.failed instead of response.completed', async () => {
  const s = await setup({ ndjson: EMPTY_STREAM });
  try {
    const r = await s.proxy.post('/v1/responses', { model: 'm', stream: true, input: 'hi' }, AUTH);
    assert.equal(r.status, 200, 'HTTP status stays 200 once response.created is sent');
    const text = await r.text();   // This hangs if res.end() is missing.
    assert.ok(text.includes('event: response.failed'), 'Must emit an explicit response.failed event');
    assert.ok(text.includes('"status":"failed"'), 'response.status must be failed');
    assert.ok(text.includes('"code":"upstream_error"'), 'Must use the existing upstream_error code');
    assert.ok(text.includes('Empty response from upstream (zero output tokens)'), 'The error must explain that the response was empty');
    assert.ok(!text.includes('response.completed'),
      'response.completed would falsely report success for zero output (as in #38 and #39)');
    assert.ok(!text.includes('Cannot write headers after they are sent'),
      'sendResponsesError would throw ERR_HTTP_HEADERS_SENT after headers are sent');
  } finally { await s.close(); }
});

test('#56 streaming: nonempty responses still emit response.completed', async () => {
  const s = await setup();   // Default NDJSON: hello + outputTokens 3
  try {
    const r = await s.proxy.post('/v1/responses', { model: 'm', stream: true, input: 'hi' }, AUTH);
    const text = await r.text();
    assert.equal(r.status, 200);
    assert.ok(text.includes('event: response.completed'), 'Nonempty output must still complete');
    assert.ok(text.includes('"status":"completed"'));
    assert.ok(!text.includes('response.failed'), 'A valid response must not fail');
  } finally { await s.close(); }
});

test('#56 non-streaming: empty responses still return HTTP 429 (#54 did not affect this guard)', async () => {
  const s = await setup({ ndjson: EMPTY_STREAM });
  try {
    const r = await s.proxy.post('/v1/responses', { model: 'm', input: 'hi' }, AUTH);
    assert.equal(r.status, 429, 'Non-streaming responses do not send headers early and must still return 429');
    const json = await r.json();
    assert.equal(json.error.type, 'rate_limit_error');
    assert.equal(json.error.message, 'Empty response from upstream (zero output tokens)');
  } finally { await s.close(); }
});
