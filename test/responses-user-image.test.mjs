// /v1/responses must forward images from user messages in input to upstream.
// convertResponsesToChat used to call only responsesTextOf(), silently dropping input_image
// from user messages. Upstream still returned 200 even though the model never saw the image,
// so assert on the **CC request body sent to the mock upstream**, not the client response.
// splitToolOutput/trimToolImages handle tool images (see responses-tool-image.test.mjs).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup } from './helpers.mjs';

const AUTH = { Authorization: 'Bearer user_test' };
const DATA_URL = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==';
const img = { type: 'input_image', detail: 'auto', image_url: DATA_URL };
const txt = (text) => ({ type: 'input_text', text });
const userSlot = (...content) => ({ type: 'message', role: 'user', content });
const call = (id) => ({ type: 'function_call', call_id: id, name: 'read_file', arguments: '{"target_file":"a.png"}' });
const toolOut = (id, output) => ({ type: 'function_call_output', call_id: id, output });

const wire = (s) => s.mock.lastGenerate().body.params.messages;
const imagesOf = (msg) => (msg.content || []).filter(c => c && c.type === 'image');
const allImages = (msgs) => msgs.flatMap(imagesOf);

async function send(s, input) {
  const r = await s.proxy.post('/v1/responses', { model: 'm', input }, AUTH);
  assert.equal(r.status, 200);
  await r.text();
  return wire(s);
}

test('responses: user images are preserved as CC image blocks instead of being dropped', async () => {
  const s = await setup();
  try {
    const msgs = await send(s, [userSlot(txt('What is in this picture?'), img)]);
    const last = msgs.at(-1);
    assert.equal(last.role, 'user');
    assert.deepEqual(last.content, [
      { type: 'text', text: 'What is in this picture?' },
      { type: 'image', image: DATA_URL, mimeType: 'image/png' },
    ]);
  } finally { await s.close(); }
});

test('responses: image-only messages do not get an empty text part', async () => {
  const s = await setup();
  try {
    const msgs = await send(s, [userSlot(img)]);
    assert.deepEqual(msgs.at(-1).content, [{ type: 'image', image: DATA_URL, mimeType: 'image/png' }]);
  } finally { await s.close(); }
});

test('responses: images in multiple user messages are preserved in order', async () => {
  const s = await setup();
  try {
    const msgs = await send(s, [userSlot(txt('First picture'), img), userSlot(txt('Second picture'), img)]);
    assert.deepEqual(msgs.map(m => m.role), ['user', 'user']);
    assert.deepEqual(msgs.map(m => imagesOf(m).length), [1, 1]);
    assert.deepEqual(allImages(msgs).map(c => c.image), [DATA_URL, DATA_URL]);
  } finally { await s.close(); }
});

test('responses: user and tool images coexist without regressing tool image handling (#54)', async () => {
  const s = await setup();
  try {
    const msgs = await send(s, [
      userSlot(txt('Look at these two pictures'), img),
      call('call_1'),
      toolOut('call_1', [txt('Read image file: b.png'), img]),
    ]);
    assert.equal(allImages(msgs).length, 2, 'Expected one user image and one tool image');
    assert.equal(imagesOf(msgs[0]).length, 1, 'The user image stays in its original message');
    const iTool = msgs.findIndex(m => m.role === 'tool');
    assert.ok(!JSON.stringify(msgs[iTool]).includes('data:image'), 'The tool result must not retain base64 data');
    assert.equal(imagesOf(msgs[iTool + 1]).length, 1, 'The tool image still moves to the user message after the tool result');
  } finally { await s.close(); }
});

test('responses regression: plain-text input is preserved verbatim', async () => {
  const s = await setup();
  try {
    const msgs = await send(s, 'hi');
    assert.deepEqual(msgs, [{ role: 'user', content: [{ type: 'text', text: 'hi' }] }]);
  } finally { await s.close(); }
});

test('responses regression: an image-free input_text array remains a plain-text user message', async () => {
  const s = await setup();
  try {
    const msgs = await send(s, [userSlot(txt('a'), txt('b'))]);
    assert.deepEqual(msgs, [{ role: 'user', content: [{ type: 'text', text: 'ab' }] }]);
  } finally { await s.close(); }
});
