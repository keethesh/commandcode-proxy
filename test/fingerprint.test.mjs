// Protocol contract for fingerprint and lifecycle initialization requests.
// CC uses these three requests to identify devices; field shape and order are observable.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { setup } from './helpers.mjs';

const AUTH = { Authorization: 'Bearer user_fp' };
const CHAT = { model: 'm', stream: true, messages: [{ role: 'user', content: 'hi' }] };

// All FINGERPRINT_IB components fields from the command-code CLI.
const CLI_FIELDS = ['arch', 'collectorVersion', 'cpuCount', 'cpuModel', 'gitEmailHash',
  'hostnameHash', 'isContainer', 'macHashes', 'machineIdHash', 'memGiB', 'osRelease',
  'osUserHash', 'platform', 'runtime', 'timezone'];

async function firstRequest(s) {
  const r = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);
  await r.text();
  return s.mock.seen;
}

test('Initialization sends two preliminary requests: fingerprint/record and lifecycle-events', async () => {
  const s = await setup();
  try {
    const seen = await firstRequest(s);
    const paths = seen.map(x => x.url);
    assert.ok(paths.includes('/v1/fingerprint/record'), 'Expected a fingerprint/record request');
    assert.ok(paths.includes('/v1/lifecycle-events'), 'Expected a lifecycle-events request');
    assert.ok(paths.includes('/v1/generate'), 'Expected a generate request');
  } finally { await s.close(); }
});

test('The lifecycle event type is cli_session_exists', async () => {
  const s = await setup();
  try {
    await firstRequest(s);
    const lc = s.mock.seen.find(x => x.url === '/v1/lifecycle-events');
    const body = JSON.parse(lc.raw);
    assert.equal(body.eventType, 'cli_session_exists');
  } finally { await s.close(); }
});

test('Fingerprint components contain exactly the same fields as the CLI', async () => {
  const s = await setup();
  try {
    await firstRequest(s);
    const fp = s.mock.seen.find(x => x.url === '/v1/fingerprint/record');
    const body = JSON.parse(fp.raw);
    const actual = Object.keys(body.components).sort();
    assert.deepEqual(actual, [...CLI_FIELDS].sort(),
      'A different set of fields is a telltale sign of a non-CLI fingerprint');
  } finally { await s.close(); }
});

test('The fingerprint has runtime=cli, collectorVersion=1, and 64-character hex values for thumbmark and machineIdHash', async () => {
  const s = await setup();
  try {
    await firstRequest(s);
    const body = JSON.parse(s.mock.seen.find(x => x.url === '/v1/fingerprint/record').raw);
    assert.equal(body.components.runtime, 'cli', 'runtime must identify itself as cli');
    assert.equal(body.components.collectorVersion, 1);
    assert.match(body.thumbmark, /^[0-9a-f]{64}$/, 'thumbmark should be a hex-encoded SHA-256 hash');
    assert.match(body.components.machineIdHash, /^[0-9a-f]{64}$/);
    assert.match(body.components.hostnameHash, /^[0-9a-f]{64}$/);
    assert.match(body.components.osUserHash, /^[0-9a-f]{64}$/);
  } finally { await s.close(); }
});

test('macHashes contains two to five hex strings, matching the CLI range', async () => {
  const s = await setup();
  try {
    await firstRequest(s);
    const body = JSON.parse(s.mock.seen.find(x => x.url === '/v1/fingerprint/record').raw);
    const macs = body.components.macHashes;
    assert.ok(Array.isArray(macs));
    assert.ok(macs.length >= 2 && macs.length <= 5, 'Expected two to five macHashes entries, got ' + macs.length);
    for (const m of macs) assert.match(m, /^[0-9a-f]+$/);
  } finally { await s.close(); }
});

test('Each fingerprint is reported only once per process', async () => {
  const s = await setup();
  try {
    await firstRequest(s);
    // The second request should not repeat initialization.
    const r2 = await s.proxy.post('/v1/chat/completions', CHAT, AUTH);
    await r2.text();
    const fpCount = s.mock.seen.filter(x => x.url === '/v1/fingerprint/record').length;
    assert.equal(fpCount, 1, 'Expected one fingerprint report per process, got ' + fpCount);
  } finally { await s.close(); }
});

test('Different API keys initialize independently without sharing fingerprint state', async () => {
  const s = await setup();
  try {
    const r1 = await s.proxy.post('/v1/chat/completions', CHAT, { Authorization: 'Bearer user_a' });
    await r1.text();
    const r2 = await s.proxy.post('/v1/chat/completions', CHAT, { Authorization: 'Bearer user_b' });
    await r2.text();
    const fpCount = s.mock.seen.filter(x => x.url === '/v1/fingerprint/record').length;
    assert.equal(fpCount, 2, 'Expected one initialization per key, got ' + fpCount);
  } finally { await s.close(); }
});

// components.cpuCount and cpuModel are both sent in plaintext and can be cross-checked.
// The CLI's gatherRawSignals uses os.cpus().length: logical processors, not physical cores.
// Keep these expected values in sync when CPU models or counts change.
const EXPECTED_THREADS = {
  '12th Gen Intel(R) Core(TM) i7-12650H': 16,
  '12th Gen Intel(R) Core(TM) i5-12400F': 12,
  '12th Gen Intel(R) Core(TM) i9-12900K': 24,
  '13th Gen Intel(R) Core(TM) i7-13700K': 24,
  '13th Gen Intel(R) Core(TM) i5-13600K': 20,
  '13th Gen Intel(R) Core(TM) i9-13900K': 32,
  'Intel(R) Core(TM) Ultra 7 155H': 22,
  'Intel(R) Core(TM) Ultra 9 285H': 16,   // Arrow Lake dropped Hyper-Threading, so cores equal threads.
  'Intel(R) Core(TM) i9-14900K': 32,
  'Intel(R) Core(TM) i7-14700K': 28,
  'AMD Ryzen 7 7800X3D': 16,
  'AMD Ryzen 9 7950X': 32,
  'AMD Ryzen 5 7600': 12,
  'AMD Ryzen 9 7900X': 24,
  'AMD Ryzen 7 5800X3D': 16,
};

test('cpuCount is the logical processor count (os.cpus().length) and matches cpuModel', async () => {
  const s = await setup();
  try {
    const keys = ['user_a', 'user_b', 'user_c', 'user_d', 'user_e', 'user_f', 'user_g', 'user_h'];
    for (const k of keys) {
      const r = await s.proxy.post('/v1/chat/completions', CHAT, { Authorization: 'Bearer ' + k });
      await r.text();
    }
    const fps = s.mock.seen.filter(x => x.url === '/v1/fingerprint/record')
      .map(x => JSON.parse(x.raw).components);
    assert.ok(fps.length >= 6, 'Expected enough fingerprint samples to check');
    for (const c of fps) {
      const expected = EXPECTED_THREADS[c.cpuModel];
      assert.ok(expected !== undefined, 'cpuModel must be in the list of known models: ' + c.cpuModel);
      assert.equal(c.cpuCount, expected,
        `For ${c.cpuModel}, cpuCount should be the logical processor count ${expected} (the CLI uses os.cpus().length). ` +
        'Reporting physical cores implies hyperthreading is disabled, and cpuModel and cpuCount are both sent in plain text, so they can be cross-checked');
    }
  } finally { await s.close(); }
});

