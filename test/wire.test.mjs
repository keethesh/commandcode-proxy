// Wire protocol contract: check the request body sent to CC upstream at /v1/generate.
// These assertions catch silent message loss or semantic changes that HTTP status codes miss.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup } from './helpers.mjs';

const AUTH = { Authorization: 'Bearer user_test' };

/** Get the params.messages sent upstream for this request. */
async function wireMessages(proxy, mock, path, body, headers = AUTH) {
  const r = await proxy.post(path, body, headers);
  await r.text();
  const g = mock.lastGenerate();
  assert.ok(g, 'Expected at least one /v1/generate request (saw: ' + mock.seen.map(s => s.url).join(',') + ')');
  return { status: r.status, params: g.body.params, config: g.body.config, headers: g.headers };
}

// params.system is an **array of blocks**, not a string, matching the CLI's toWireSystem:
//   toWireSystem(e) { const t = e.length - 1;
//     return e.map((e, n) => ({ type: 'text', text: n < t ? e.text + '\n' : e.text,
//                               ...(e.cache ? { cache_control: { type: 'ephemeral' } } : {}) })); }
// The earlier claim that upstream rejects arrays was incorrect: string content caused the
// entire user message to be dropped (see the comment in convertAnthropicToOpenAI).
test('chat: system messages move to params.system as a CLI-style array of blocks', async () => {
  const s = await setup();
  try {
    const { params } = await wireMessages(s.proxy, s.mock, '/v1/chat/completions', {
      model: 'deepseek/deepseek-v4-flash', stream: true,
      messages: [{ role: 'system', content: 'you are terse' }, { role: 'user', content: 'hi' }],
    });
    assert.deepEqual(params.system, [{ type: 'text', text: 'you are terse' }],
      'A single system segment should serialize as one text block without a trailing \\n');
    assert.equal(params.messages.length, 1, 'System messages should not remain in messages');
    assert.equal(params.messages[0].role, 'user');
  } finally { await s.close(); }
});

test('chat: with multiple system segments, all but the last block get a trailing \\n, matching toWireSystem', async () => {
  const s = await setup();
  try {
    const { params } = await wireMessages(s.proxy, s.mock, '/v1/chat/completions', {
      model: 'm', stream: true,
      messages: [
        { role: 'system', content: 'first' },
        { role: 'system', content: 'second' },
        { role: 'user', content: 'hi' },
      ],
    });
    assert.deepEqual(params.system, [
      { type: 'text', text: 'first\n' },
      { type: 'text', text: 'second' },
    ]);
  } finally { await s.close(); }
});

test('chat: cache_control on system blocks is sent unchanged, matching CLI systemSections[].cache', async () => {
  const s = await setup();
  try {
    const { params } = await wireMessages(s.proxy, s.mock, '/v1/chat/completions', {
      model: 'm', stream: true,
      messages: [
        { role: 'system', content: [{ type: 'text', text: 'cached prefix', cache_control: { type: 'ephemeral' } }] },
        { role: 'user', content: 'hi' },
      ],
    });
    assert.deepEqual(params.system, [
      { type: 'text', text: 'cached prefix', cache_control: { type: 'ephemeral' } },
    ]);
  } finally { await s.close(); }
});

test('chat: user content is wrapped in a [{type:text}] array', async () => {
  const s = await setup();
  try {
    const { params } = await wireMessages(s.proxy, s.mock, '/v1/chat/completions', {
      model: 'm', stream: true, messages: [{ role: 'user', content: 'hello' }],
    });
    assert.deepEqual(params.messages[0], { role: 'user', content: [{ type: 'text', text: 'hello' }] });
  } finally { await s.close(); }
});

test('chat: assistant history is sent in [reasoning, text, tool-call] order', async () => {
  const s = await setup();
  try {
    const { params } = await wireMessages(s.proxy, s.mock, '/v1/chat/completions', {
      model: 'm', stream: true, messages: [
        { role: 'user', content: 'q' },
        { role: 'assistant', reasoning_content: 'thinking', content: 'answer',
          tool_calls: [{ id: 'c1', type: 'function', function: { name: 'f', arguments: '{"a":1}' } }] },
        { role: 'tool', tool_call_id: 'c1', content: 'result' },
      ],
    });
    const asst = params.messages.find(m => m.role === 'assistant');
    assert.deepEqual(asst.content.map(p => p.type), ['reasoning', 'text', 'tool-call'],
      'CC validates reasoning in message history, and the order must match the CLI');
    assert.equal(asst.content[0].text, 'thinking');
  } finally { await s.close(); }
});

test('chat: multimodal image_url converts to a CC image block', async () => {
  const s = await setup();
  try {
    const { params } = await wireMessages(s.proxy, s.mock, '/v1/chat/completions', {
      model: 'm', stream: true, messages: [{ role: 'user', content: [
        { type: 'text', text: 'look' },
        { type: 'image_url', image_url: { url: 'data:image/png;base64,AAA' } },
      ] }],
    });
    const parts = params.messages[0].content;
    assert.equal(parts.find(p => p.type === 'image').image, 'data:image/png;base64,AAA');
  } finally { await s.close(); }
});

test('messages: Anthropic thinking blocks are sent back as reasoning_content', async () => {
  const s = await setup();
  try {
    const { params } = await wireMessages(s.proxy, s.mock, '/v1/messages', {
      model: 'm', max_tokens: 100, stream: true, messages: [
        { role: 'user', content: 'q' },
        { role: 'assistant', content: [
          { type: 'thinking', thinking: 'pondering' },
          { type: 'text', text: 'answer' },
        ] },
        { role: 'user', content: 'again' },
      ],
    }, { 'x-api-key': 'user_test' });
    const asst = params.messages.find(m => m.role === 'assistant');
    assert.deepEqual(asst.content.map(p => p.type), ['reasoning', 'text'],
      'Anthropic thinking must be sent back as reasoning, or CC rejects multi-turn requests');
    assert.equal(asst.content[0].text, 'pondering');
  } finally { await s.close(); }
});

test('responses: typed input items are converted correctly', async () => {
  const s = await setup();
  try {
    const { params } = await wireMessages(s.proxy, s.mock, '/v1/responses', {
      model: 'm', stream: true,
      input: [{ type: 'message', role: 'user', content: 'hello' }],
    });
    assert.deepEqual(params.messages[0], { role: 'user', content: [{ type: 'text', text: 'hello' }] });
  } finally { await s.close(); }
});

test('responses: string input is equivalent to a single user message', async () => {
  const s = await setup();
  try {
    const { params } = await wireMessages(s.proxy, s.mock, '/v1/responses', {
      model: 'm', stream: true, input: 'hello',
    });
    assert.deepEqual(params.messages[0], { role: 'user', content: [{ type: 'text', text: 'hello' }] });
  } finally { await s.close(); }
});

test('responses: function_call_output maps to a tool message', async () => {
  const s = await setup();
  try {
    const { params } = await wireMessages(s.proxy, s.mock, '/v1/responses', {
      model: 'm', stream: true, input: [
        { type: 'message', role: 'user', content: 'q' },
        { type: 'function_call', call_id: 'c1', name: 'f', arguments: '{}' },
        { type: 'function_call_output', call_id: 'c1', output: 'out' },
      ],
    });
    assert.ok(params.messages.some(m => m.role === 'tool'), 'function_call_output should produce a tool message');
  } finally { await s.close(); }
});

// ── Preserve tool names verbatim (issues #36 and #37) ──────────────
// The wire protocol does not rename tools. The CLI's toWireToolName only replays old sessions
// with retired CLI tool names (tool_search has visible:()=>false and is never declared).
// The proxy has no catalog or retired names, so pass declarations and messages through unchanged.
// Renaming a tool anywhere prevents the downstream client from dispatching it by its declared name.
test('Tool declarations preserve their names, matching CLI toWireTools', async () => {
  const s = await setup();
  try {
    const { params } = await wireMessages(s.proxy, s.mock, '/v1/chat/completions', {
      model: 'm', stream: true, messages: [{ role: 'user', content: 'q' }],
      tools: ['bash_output', 'read_multiple_files', 'tool_search'].map(n => ({
        type: 'function', function: { name: n, description: '', parameters: { type: 'object', properties: {} } },
      })),
    });
    assert.deepEqual(params.tools.map(t => t.name), ['bash_output', 'read_multiple_files', 'tool_search'],
      'Names must be sent as declared so the client can look up the tools');
  } finally { await s.close(); }
});

test('tool_search stays unchanged in tool-call blocks without applying the CLI normalization for retired names', async () => {
  const s = await setup();
  try {
    const { params } = await wireMessages(s.proxy, s.mock, '/v1/chat/completions', {
      model: 'm', stream: true, messages: [
        { role: 'user', content: 'q' },
        { role: 'assistant', content: null,
          tool_calls: [{ id: 'c1', type: 'function', function: { name: 'tool_search', arguments: '{}' } }] },
        { role: 'tool', tool_call_id: 'c1', content: 'r' },
      ],
      tools: [{ type: 'function', function: { name: 'tool_search', parameters: { type: 'object', properties: {} } } }],
    });
    const call = params.messages.find(m => m.role === 'assistant').content.find(p => p.type === 'tool-call');
    assert.equal(call.toolName, 'tool_search',
      'The client declared tool_search, so the message must use that name; search_tools would fail to dispatch downstream');
    assert.equal(params.tools[0].name, 'tool_search', 'The declaration and message must use the same name');
  } finally { await s.close(); }
});

test('tool-result and tool-call use the same toolName, as the CLI uses one map for both', async () => {
  const s = await setup();
  try {
    const { params } = await wireMessages(s.proxy, s.mock, '/v1/chat/completions', {
      model: 'm', stream: true, messages: [
        { role: 'user', content: 'q' },
        { role: 'assistant', content: null,
          tool_calls: [{ id: 'c1', type: 'function', function: { name: 'tool_search', arguments: '{}' } }] },
        { role: 'tool', tool_call_id: 'c1', name: 'tool_search', content: 'r' },
      ],
    });
    const call = params.messages.find(m => m.role === 'assistant').content.find(p => p.type === 'tool-call');
    const res = params.messages.find(m => m.role === 'tool').content[0];
    assert.equal(res.toolName, call.toolName,
      'Upstream rejects tool results whose names do not match their calls');
    assert.equal(res.toolName, 'tool_search');
  } finally { await s.close(); }
});

test('Ordinary tool names stay unchanged in both declarations and messages', async () => {
  const s = await setup();
  try {
    const { params } = await wireMessages(s.proxy, s.mock, '/v1/chat/completions', {
      model: 'm', stream: true, messages: [
        { role: 'user', content: 'q' },
        { role: 'assistant', content: null,
          tool_calls: [{ id: 'c1', type: 'function', function: { name: 'get_weather', arguments: '{}' } }] },
        { role: 'tool', tool_call_id: 'c1', content: 'r' },
      ],
      tools: [{ type: 'function', function: { name: 'get_weather', parameters: { type: 'object', properties: {} } } }],
    });
    assert.equal(params.tools[0].name, 'get_weather');
    assert.equal(params.messages.find(m => m.role === 'assistant').content.find(p => p.type === 'tool-call').toolName, 'get_weather');
    assert.equal(params.messages.find(m => m.role === 'tool').content[0].toolName, 'get_weather');
  } finally { await s.close(); }
});

test('#47 tool_choice: none (OpenAI format) clears tools and omits tool_choice to avoid an upstream CC 400', async () => {
  const s = await setup();
  try {
    const { params } = await wireMessages(s.proxy, s.mock, '/v1/chat/completions', {
      model: 'm', stream: true, messages: [{ role: 'user', content: 'hi' }],
      tools: [{ type: 'function', function: { name: 'noop', parameters: { type: 'object', properties: {} } } }],
      tool_choice: 'none',
    });
    assert.deepEqual(params.tools, [], 'none disables tools for this turn, so send an empty tools list');
    assert.equal(params.tool_choice, undefined, 'CC accepts only auto, any, or tool, so do not send type=none');
  } finally { await s.close(); }
});

test('#47 tool_choice: { type: "none" } (Anthropic format) also clears tools and omits tool_choice', async () => {
  const s = await setup();
  try {
    const r = await s.proxy.post('/v1/messages', {
      model: 'm', max_tokens: 100, stream: true,
      messages: [{ role: 'user', content: 'hi' }],
      tools: [{ name: 'noop', description: 'noop', input_schema: { type: 'object', properties: {} } }],
      tool_choice: { type: 'none' },
    }, { 'x-api-key': 'user_test' });
    assert.equal(r.status, 200);
    await r.text();
    const params = s.mock.lastGenerate().body.params;
    assert.deepEqual(params.tools, []);
    assert.equal(params.tool_choice, undefined);
  } finally { await s.close(); }
});


