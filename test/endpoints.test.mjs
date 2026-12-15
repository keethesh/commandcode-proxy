// Endpoint contracts: success-path behavior for the four routes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup } from './helpers.mjs';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

test('POST /v1/chat/completions streaming: returns OpenAI SSE with the expected content', async () => {
  const s = await setup();
  try {
    const r = await s.proxy.post('/v1/chat/completions',
      { model: 'deepseek/deepseek-v4-flash', messages: [{ role: 'user', content: 'hi' }], stream: true },
      { Authorization: 'Bearer user_test' });
    assert.equal(r.status, 200);
    const text = await r.text();
    assert.match(text, /data: /);
    assert.ok(text.includes('hello'), 'SSE should include the upstream text-delta content');
    assert.match(text, /\[DONE\]/, 'The stream should end with [DONE]');
  } finally { await s.close(); }
});

test('POST /v1/chat/completions non-streaming: returns a chat.completion object', async () => {
  const s = await setup();
  try {
    const r = await s.proxy.post('/v1/chat/completions',
      { model: 'deepseek/deepseek-v4-flash', messages: [{ role: 'user', content: 'hi' }] },
      { Authorization: 'Bearer user_test' });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.object, 'chat.completion');
    assert.equal(j.choices[0].message.content, 'hello');
    assert.ok(j.usage, 'usage must be present');
  } finally { await s.close(); }
});

test('POST /v1/messages streaming: returns a sequence of Anthropic SSE events', async () => {
  const s = await setup();
  try {
    const r = await s.proxy.post('/v1/messages',
      { model: 'deepseek/deepseek-v4-flash', max_tokens: 100, messages: [{ role: 'user', content: 'hi' }], stream: true },
      { 'x-api-key': 'user_test' });
    assert.equal(r.status, 200);
    const text = await r.text();
    for (const ev of ['message_start', 'content_block_start', 'message_stop']) {
      assert.ok(text.includes(ev), 'Anthropic SSE should include ' + ev);
    }
  } finally { await s.close(); }
});

test('POST /v1/responses streaming: returns named SSE events', async () => {
  const s = await setup();
  try {
    const r = await s.proxy.post('/v1/responses',
      { model: 'deepseek/deepseek-v4-flash', input: 'hi', stream: true },
      { Authorization: 'Bearer user_test' });
    assert.equal(r.status, 200);
    const text = await r.text();
    assert.ok(text.includes('response.completed'), 'Should include response.completed');
    // The spec requires sequence_number on every event.
    assert.ok(text.includes('sequence_number'), 'Every event must include sequence_number');
  } finally { await s.close(); }
});

test('GET /v1/models uses /provider/v1/models?view=client', async () => {
  const s = await setup({ env: { CC_USE_PROVIDER_MODELS: 'true' }, onRequest: (req, res) => {
    if (req.url === '/provider/v1/models?view=client') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        data: [{
          id: 'test/model-1',
          object: 'model',
          context_length: 500000,
          inputModalities: ['text', 'image', 'audio'],
          maxOutputTokens: 32000,
          reasoningEfforts: ['off', 'low', 'high'],
        }],
      }));
    }
  }});
  try {
    const r = await s.proxy.get('/v1/models', { headers: { Authorization: 'Bearer user_test' } });
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.ok(Array.isArray(j.data));
    assert.equal(j.data[0].id, 'test/model-1');
    assert.equal(j.data[0].context_length, 500000);
    assert.deepEqual(j.data[0].input_modalities, ['text', 'image']);
    assert.equal(j.data[0].max_output_tokens, 32000);
    assert.equal(j.data[0].reasoning, true);
    assert.deepEqual(j.data[0].supported_reasoning_levels, ['none', 'low', 'high']);
  } finally { await s.close(); }
});

test('GET /health and / report liveness', async () => {
  const s = await setup();
  try {
    for (const path of ['/health', '/']) {
      const r = await s.proxy.get(path);
      assert.equal(r.status, 200, path + ' should return 200');
    }
  } finally { await s.close(); }
});

test('Unknown routes return 404', async () => {
  const s = await setup();
  try {
    const r = await s.proxy.get('/nope');
    assert.equal(r.status, 404);
  } finally { await s.close(); }
});

test('Returns 401 when no API key or fallback key is available', async () => {
  // Isolate the test from host keys in config.json, CC_API_KEY, and ~/.commandcode/auth.json.
  const dir = mkdtempSync(join(tmpdir(), 'ccp-nokey-'));
  writeFileSync(join(dir, 'config.json'), '{}');
  const s = await setup({ cwd: dir, env: { HOME: dir, CC_API_KEY: '', COMMAND_CODE_API_KEY: '' } });
  try {
    const r = await s.proxy.post('/v1/chat/completions',
      { model: 'deepseek/deepseek-v4-flash', messages: [{ role: 'user', content: 'hi' }] });
    assert.equal(r.status, 401);
  } finally { await s.close(); rmSync(dir, { recursive: true, force: true }); }
});
