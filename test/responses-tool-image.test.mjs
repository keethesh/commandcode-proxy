// The Codex Desktop screenshot tool puts base64 PNGs directly in function_call_output.output:
//   output: [{ type: 'input_image', image_url: 'data:image/png;base64,…' }]
// Observed failure (2026-09-28): the proxy used JSON.stringify to put the image in a tool-result,
// and upstream tokenized it as **text**. One 2.76 MB screenshot took about 1.92M tokens, exceeding the 1M context window:
//   400 This model's maximum context length is 1048576 tokens. However, you requested 1986800 tokens
//       (1922800 in the messages, 64000 in the completion)
// Official CLI layout (convertUserMessage / tool_result in command-code@1.66.0 dist/cli.mjs):
//   Keep only text in the tool-result and move images to the **immediately following** user message.
//   Wire format: { type:'image', image:'data:<mime>;base64,…', mimeType:'<mime>' }.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup } from './helpers.mjs';

const AUTH = { Authorization: 'Bearer user_test' };
// Fake PNG with a configurable length: only whether it is sent as text matters.
const fakePng = (bytes) => 'data:image/png;base64,' + 'A'.repeat(bytes);

/** A Responses request with tool output. A null imageUrl means text-only output. */
function toolOutputRequest(output, { stream = false } = {}) {
  return {
    model: 'm', stream,
    input: [
      { type: 'message', role: 'user', content: [{ type: 'input_text', text: 'Take a look at the screenshot' }] },
      { type: 'function_call', call_id: 'call_1', name: 'screenshot', arguments: '{}' },
      { type: 'function_call_output', call_id: 'call_1', output },
    ],
  };
}
const wire = (s) => s.mock.lastGenerate().body.params.messages;
const toolMsg = (msgs) => msgs.find(m => m.role === 'tool');
const imageParts = (msgs) => msgs.flatMap(m =>
  Array.isArray(m.content) ? m.content.filter(c => c.type === 'image') : []);

test('Screenshots in tool results are not sent upstream as text', async () => {
  const s = await setup();
  try {
    await s.proxy.post('/v1/responses',
      toolOutputRequest([{ type: 'input_image', image_url: fakePng(300 * 1024) }]), AUTH);
    const msgs = wire(s);
    const tool = toolMsg(msgs);
    assert.ok(tool, 'The tool result itself must still be sent');
    assert.ok(!JSON.stringify(tool).includes('data:image'),
      'The tool-result must not contain base64: upstream tokenizes it as text, and 2.76 MB uses about 1.9M tokens, exceeding the 1M context window');
    const imgs = imageParts(msgs);
    assert.equal(imgs.length, 1, 'The image must be sent as a separate image block');
    assert.equal(imgs[0].mimeType, 'image/png', 'mimeType comes from the data URL');
    assert.ok(imgs[0].image.startsWith('data:image/png;base64,'), 'The CC wire format requires the original data URL');
  } finally { await s.close(); }
});

test('Images from tool results go in the immediately following user message, matching the CLI layout', async () => {
  const s = await setup();
  try {
    await s.proxy.post('/v1/responses',
      toolOutputRequest([{ type: 'input_image', image_url: fakePng(1000) }]), AUTH);
    const msgs = wire(s);
    const toolIdx = msgs.findIndex(m => m.role === 'tool');
    const imgMsgIdx = msgs.findIndex(m => imageParts([m]).length > 0);
    assert.equal(msgs[imgMsgIdx].role, 'user', 'The image must go in a user message, outside the tool-result');
    assert.equal(imgMsgIdx, toolIdx + 1, 'The image message must immediately follow the tool message, as in the CLI');
  } finally { await s.close(); }
});

test('Plain text tool output is unchanged (regression)', async () => {
  const s = await setup();
  try {
    const text = 'Chunk ID: 1\nProcess exited with code 0\nOutput:\nhello';
    await s.proxy.post('/v1/responses', toolOutputRequest(text), AUTH);
    const msgs = wire(s);
    assert.equal(msgs.map(m => m.role).join(','), 'user,assistant,tool',
      'No extra messages should be inserted for plain text output');
    assert.equal(toolMsg(msgs).content[0].output.value, text, 'Text passes through unchanged');
    assert.equal(imageParts(msgs).length, 0);
  } finally { await s.close(); }
});

test('Large data URLs are extracted from tool output text as well as structured image blocks', async () => {
  const s = await setup();
  try {
    const text = 'size 2.76MB\n' + fakePng(300 * 1024);
    await s.proxy.post('/v1/responses', toolOutputRequest(text), AUTH);
    const msgs = wire(s);
    const value = toolMsg(msgs).content[0].output.value;
    assert.ok(!value.includes('data:image'), 'Inline base64 must also be removed from the text');
    assert.ok(value.includes('[image]'), 'A placeholder tells the model where the image was');
    assert.equal(imageParts(msgs).length, 1);
  } finally { await s.close(); }
});

// ── Per-request screenshot budget (CC_MAX_TOOL_IMAGE_MB) ────────────────────────

test('When over budget, the newest images are kept and dropped older images get placeholders', async () => {
  const s = await setup({ env: { CC_MAX_TOOL_IMAGE_MB: '1' } });
  try {
    const img = fakePng(400 * 1024);           // About 0.39 MB each; three total 1.17 MB, over the 1 MB budget.
    const input = [];
    for (let i = 0; i < 3; i++) {
      input.push({ type: 'function_call', call_id: `call_${i}`, name: 'screenshot', arguments: '{}' });
      input.push({ type: 'function_call_output', call_id: `call_${i}`,
        output: [{ type: 'input_image', image_url: img }] });
    }
    await s.proxy.post('/v1/responses', { model: 'm', input }, AUTH);
    const msgs = wire(s);
    assert.equal(imageParts(msgs).length, 2, 'The 1 MB budget should keep the two newest images (0.39 + 0.39)');
    const placeholders = msgs.flatMap(m => Array.isArray(m.content) ? m.content : [])
      .filter(c => c.type === 'text' && String(c.text).includes('image budget exceeded'));
    assert.equal(placeholders.length, 1, 'The dropped image needs a placeholder so the model knows it was in the history');
  } finally { await s.close(); }
});

test('CC_MAX_TOOL_IMAGE_MB=0 disables image trimming', async () => {
  const s = await setup({ env: { CC_MAX_TOOL_IMAGE_MB: '0' } });
  try {
    const img = fakePng(400 * 1024);
    const input = [];
    for (let i = 0; i < 3; i++) {
      input.push({ type: 'function_call', call_id: `call_${i}`, name: 'screenshot', arguments: '{}' });
      input.push({ type: 'function_call_output', call_id: `call_${i}`,
        output: [{ type: 'input_image', image_url: img }] });
    }
    await s.proxy.post('/v1/responses', { model: 'm', input }, AUTH);
    assert.equal(imageParts(wire(s)).length, 3, 'No images should be dropped when the budget is disabled');
  } finally { await s.close(); }
});
