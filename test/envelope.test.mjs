// Envelope and header contract: check **key order** and the set of headers for /v1/generate.
// Based on the official CLI source (unobfuscated command-code@1.54.0 dist/cli.mjs):
//   buildCommandAuthHeaders(e) → { 'Content-Type', 'User-Agent': "cli", [CLI_VERSION],
//     [CLI_ENVIRONMENT], [PROJECT_SLUG], [TASTE_LEARNING], [SESSION_ID], Authorization, ... }
//   The Sy constant table has 10 entries and **does not include x-co-flag**.
//   Envelope key order: config, memory, taste, skills, permissionMode, threadId, mode, params.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup } from './helpers.mjs';

const AUTH = { Authorization: 'Bearer user_test' };
const UUID = '3f2504e0-4f89-11d3-9a0c-0305e82c3301';

async function generate(proxy, mock, path, body, headers = AUTH) {
  const r = await proxy.post(path, body, headers);
  await r.text();
  const g = mock.lastGenerate();
  assert.ok(g, 'Expected at least one /v1/generate request');
  return { status: r.status, raw: g.raw, body: g.body, headers: g.headers };
}

test('Envelope keys follow CLI order: config…permissionMode, threadId, mode, params', async () => {
  const s = await setup();
  try {
    const { body } = await generate(s.proxy, s.mock, '/v1/chat/completions',
      { model: 'm', stream: true, messages: [{ role: 'user', content: 'hi' }] },
      { ...AUTH, 'x-session-id': UUID });
    assert.deepEqual(Object.keys(body),
      ['config', 'memory', 'taste', 'skills', 'permissionMode', 'threadId', 'mode', 'params']);
    assert.equal(body.threadId, UUID, 'threadId must match x-session-id');
  } finally { await s.close(); }
});

test('A non-UUID session omits threadId entirely and preserves CLI key order', async () => {
  const s = await setup();
  try {
    const { body } = await generate(s.proxy, s.mock, '/v1/chat/completions',
      { model: 'm', stream: true, messages: [{ role: 'user', content: 'hi' }] },
      { ...AUTH, 'x-session-id': 'my-cache-key-001' });
    assert.ok(!('threadId' in body), 'Do not send threadId for a non-UUID session');
    assert.deepEqual(Object.keys(body),
      ['config', 'memory', 'taste', 'skills', 'permissionMode', 'mode', 'params']);
  } finally { await s.close(); }
});

test('skills is null, matching the literal null sent by the CLI rather than an empty string', async () => {
  const s = await setup();
  try {
    const { body } = await generate(s.proxy, s.mock, '/v1/chat/completions',
      { model: 'm', stream: true, messages: [{ role: 'user', content: 'hi' }] });
    assert.equal(body.skills, null);
    assert.equal(body.memory, null);
    assert.equal(body.taste, null);
    assert.equal(body.mode, 'agent', 'Envelope mode defaults to agent');
  } finally { await s.close(); }
});

test('Request headers match CLI buildCommandAuthHeaders and omit x-co-flag', async () => {
  const s = await setup();
  try {
    const { headers } = await generate(s.proxy, s.mock, '/v1/chat/completions',
      { model: 'm', stream: true, messages: [{ role: 'user', content: 'hi' }] });
    assert.equal(headers['user-agent'], 'cli');
    assert.ok(!('x-co-flag' in headers), 'The CLI constant table Sy does not contain x-co-flag, so do not send it');
    assert.equal(headers['x-cli-environment'], 'production');
    assert.equal(headers['x-taste-learning'], 'false', 'toString() produces a string, not a boolean');
    assert.equal(headers['x-project-slug'], 'c-users-dev-projects-app',
      'x-project-slug = slugify(workingDir), with the drive letter preserved by @sindresorhus/slugify');
    assert.ok(headers['x-command-code-version']);
    assert.ok(headers.traceparent);
  } finally { await s.close(); }
});

test('config.workingDir and x-project-slug share a source without exposing the host cwd', async () => {
  const s = await setup();
  try {
    const { body, headers } = await generate(s.proxy, s.mock, '/v1/chat/completions',
      { model: 'm', stream: true, messages: [{ role: 'user', content: 'hi' }] });
    const slugify = p => p.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'root';
    assert.equal(headers['x-project-slug'], slugify(body.config.workingDir),
      'The slug must equal slugify(workingDir) so both values agree');
    assert.ok(!body.config.workingDir.includes(process.cwd()),
      'Do not send the actual host cwd upstream');
    assert.equal(body.config.environment, 'win32', 'environment is a platform name, not "win32-x64, Node.js v…"');
  } finally { await s.close(); }
});

test('tools is always sent, using an empty array when there are no tools, matching CLI toWireTools', async () => {
  const s = await setup();
  try {
    const { body } = await generate(s.proxy, s.mock, '/v1/chat/completions',
      { model: 'm', stream: true, messages: [{ role: 'user', content: 'hi' }] });
    assert.ok(Array.isArray(body.params.tools), 'params.tools must be present');
    assert.equal(body.params.tools.length, 0);
  } finally { await s.close(); }
});

test('Tool declarations contain only name, description, and input_schema, with no type field', async () => {
  const s = await setup();
  try {
    const { body } = await generate(s.proxy, s.mock, '/v1/chat/completions', {
      model: 'm', stream: true, messages: [{ role: 'user', content: 'hi' }],
      tools: [{ type: 'function', function: { name: 'get_weather', description: 'w', parameters: { type: 'object', properties: {} } } }],
    });
    assert.deepEqual(Object.keys(body.params.tools[0]), ['name', 'description', 'input_schema']);
    assert.equal(body.params.tools[0].name, 'get_weather');
  } finally { await s.close(); }
});

test('Multimodal image_url converts to a CC image block with a mimeType', async () => {
  const s = await setup();
  try {
    const { body } = await generate(s.proxy, s.mock, '/v1/chat/completions', {
      model: 'm', stream: true,
      messages: [{ role: 'user', content: [
        { type: 'text', text: 'what is this' },
        { type: 'image_url', image_url: { url: 'data:image/png;base64,iVBORw0KGgo=' } },
      ] }],
    });
    const img = body.params.messages[0].content.find(p => p.type === 'image');
    assert.ok(img, 'Expected an image block');
    assert.equal(img.mimeType, 'image/png', 'CLI toWireMessages adds mimeType');
    assert.equal(img.image, 'data:image/png;base64,iVBORw0KGgo=');
  } finally { await s.close(); }
});

test('Lifecycle metadata mode uses a different enum (CC_CLI_SESSION_MODE)', async () => {
  const s = await setup({ env: { CC_CLI_SESSION_MODE: 'non-interactive', CC_CLI_MODE: 'compact' } });
  try {
    const r = await s.proxy.post('/v1/chat/completions',
      { model: 'm', stream: true, messages: [{ role: 'user', content: 'hi' }] }, AUTH);
    await r.text();
    const lc = s.mock.seen.find(x => x.url === '/v1/lifecycle-events');
    assert.equal(JSON.parse(lc.raw).metadata.mode, 'non-interactive');
    assert.equal(s.mock.lastGenerate().body.mode, 'compact',
      'Envelope mode and lifecycle mode are configured independently');
  } finally { await s.close(); }
});
