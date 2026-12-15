// Regression guards: keep an assertion for each fixed issue.
// Read the linked issue before removing its guard.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup } from './helpers.mjs';

const AUTH = { Authorization: 'Bearer user_test' };

async function wire(s, path, body, headers = AUTH) {
  const r = await s.proxy.post(path, body, headers);
  await r.text();
  const g = s.mock.lastGenerate();
  return { status: r.status, params: g ? g.body.params : null };
}

// Issue #17: Without a system prompt, send a space to stop CC from injecting its ~7.5K-token default prompt.
// The CLI uses a toWireSystem block array (see wire.test.mjs), so the placeholder is a single-space text block.
test('#17 chat: without a system prompt, params.system contains a placeholder block', async () => {
  const s = await setup();
  try {
    const { params } = await wire(s, '/v1/chat/completions',
      { model: 'm', stream: true, messages: [{ role: 'user', content: 'hi' }] });
    assert.deepEqual(params.system, [{ type: 'text', text: ' ' }],
      'Omitting the prompt triggers the upstream default (#17); use a single-space text block');
  } finally { await s.close(); }
});

// Issue #7: Return 413 and drain oversized requests; resetting would show a connection error.
test('#7 oversized requests return 413 and leave the connection usable', async () => {
  const s = await setup({ env: { CC_MAX_BODY_MB: '1' } });
  try {
    const big = JSON.stringify({ model: 'm', stream: true,
      messages: [{ role: 'user', content: 'x'.repeat(2 * 1024 * 1024) }] });
    const r = await s.proxy.post('/v1/chat/completions', big, AUTH);
    assert.equal(r.status, 413, 'Must return HTTP 413 without resetting the connection');
    const j = await r.json();
    assert.ok(j.error, 'Clients should receive a structured error body');
  } finally { await s.close(); }
});

// Issue #25: Anthropic input_tokens counts only uncached tokens; add cache_read for the total.
test('#25 messages: Anthropic usage input_tokens excludes cached tokens', async () => {
  const s = await setup({ ndjson: [
    '{"type":"text-start"}',
    '{"type":"text-delta","text":"hi"}',
    '{"type":"text-end"}',
    // inputTokens includes cached tokens; cacheRead is a subset.
    '{"type":"finish-step","finishReason":"stop","usage":{"inputTokens":1000,"outputTokens":10,"cachedInputTokens":800,"inputTokenDetails":{"noCacheTokens":200,"cacheReadTokens":800,"cacheWriteTokens":0}}}',
  ] });
  try {
    const r = await s.proxy.post('/v1/messages',
      { model: 'm', max_tokens: 100, stream: true, messages: [{ role: 'user', content: 'hi' }] },
      { 'x-api-key': 'user_test' });
    const text = await r.text();
    // SSE format: event: <name>\ndata: <json>\n\n. Read by line; non-greedy \{.*?\} cuts off at the first }.
    const deltas = text.split('\n\n')
      .map(block => {
        const ev = /^event: (\S+)/m.exec(block)?.[1];
        const data = /^data: (.*)$/m.exec(block)?.[1];
        if (ev !== 'message_delta' || !data) return null;
        try { return JSON.parse(data); } catch { return null; }
      })
      .filter(Boolean);
    const usage = deltas.find(d => d.usage)?.usage;
    assert.ok(usage, 'message_delta should include usage');
    assert.equal(usage.input_tokens, 200,
      'input_tokens must count only uncached tokens (200), not the total (1000), or downstream totals nearly double');
    assert.equal(usage.cache_read_input_tokens, 800);
  } finally { await s.close(); }
});
