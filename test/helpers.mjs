// Mock upstream and proxy process management for tests.
// Everything runs over loopback, with no real key or access to Command Code or the npm registry.
import http from 'node:http';
import { spawn } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';
import { mkdtempSync, copyFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

export const REPO = dirname(fileURLToPath(import.meta.url)).replace(/[/\\]test$/, '');

// ── Hang guard ──────────────────────────────────────────────
// --test-timeout was added in Node 20.11 and would break tests on Node 18,
// the minimum supported version. Use an unref'ed timer instead: if leaked
// sockets or unawaited handles block shutdown, report the timeout and force exit.
// The unref'ed timer does not prevent normal shutdown.
const HANG_GUARD_MS = Number(process.env.CC_TEST_HANG_GUARD_MS ?? 120000);
const hangGuard = setTimeout(() => {
  console.error('[test] Timed out waiting for the process to exit. A server or socket may still be open. ' +
    'Check that every test uses await close() in its finally block. Forcing exit.');
  process.exit(1);
}, HANG_GUARD_MS);
hangGuard.unref?.();

// Get a free port by letting the kernel assign one (listen 0), then releasing it.
// Avoid PID-derived ranges: node --test runs files in parallel, and PID modulo can map
// different PIDs to the same range (e.g. 100 and 600), causing intermittent EADDRINUSE.
// Kernel allocation limits collisions to the gap between release and reuse; callers retry if needed.
import net from 'node:net';
export async function allocPort() {
  return await new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

/**
 * Close an HTTP server within a **bounded time**.
 * server.close() stops accepting new connections but waits for existing ones to finish.
 * Keep-alive sockets or sockets the peer never closes can hang CI until the job times out.
 * This happened when a missing await in a fork test leaked a mock: all three matrix jobs
 * timed out after 10 minutes. Force connections closed first, then call close with a fallback timeout.
 */
export async function closeServer(server, timeoutMs = 3000) {
  if (!server || !server.listening) return;
  try { server.closeAllConnections?.(); } catch {}
  await Promise.race([new Promise(r => server.close(r)), sleep(timeoutMs)]);
  try { server.closeAllConnections?.(); } catch {}
}

/** Start a mock upstream. ndjson contains the CC NDJSON lines to return to the proxy. */
export async function startMockUpstream(opts = {}) {
  const port = await allocPort();
  const seen = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', async () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      seen.push({ url: req.url, method: req.method, headers: req.headers, raw });
      // When onRequest returns true, it handles the response itself. It can write part
      // of the response and then stall to trigger the proxy's idle timeout.
      const handled = opts.onRequest ? await opts.onRequest(req, res, seen[seen.length - 1]) : false;
      if (handled === true) return;
      if (res.writableEnded) return;
      const status = opts.status ?? 200;
      if (status !== 200) {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(opts.errorBody || JSON.stringify({ error: { message: 'mock error' } }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/event-stream' });
      for (const line of opts.ndjson ?? [
        '{"type":"text-start"}',
        '{"type":"text-delta","text":"hello"}',
        '{"type":"text-end"}',
        '{"type":"finish-step","finishReason":"stop","usage":{"inputTokens":9,"outputTokens":3}}',
        '{"type":"finish","finishReason":"stop","totalUsage":{"inputTokens":9,"outputTokens":3,"cachedInputTokens":0}}',
      ]) res.write(line + '\n');
      res.end();
    });
  });
  await new Promise(r => server.listen(port, '127.0.0.1', r));
  return { port, seen, close: () => closeServer(server),
    // The latest /v1/generate request body, used by most wire assertions.
    lastGenerate: () => {
      const g = seen.filter(s => s.url === '/v1/generate').pop();
      return g ? { raw: g.raw, body: JSON.parse(g.raw), headers: g.headers } : null;
    },
    generateCount: () => seen.filter(s => s.url === '/v1/generate').length };
}

/** Start the proxy in a temporary cwd with proxy.mjs and config.json together, as in production. */
export async function startProxy({ upstreamPort, env = {}, cwd } = {}) {
  const port = await allocPort();
  const logs = [];
  // Remove the temporary directory we create; the caller owns any cwd it passes in.
  const ownWorkdir = cwd === undefined;
  const workdir = cwd ?? mkdtempSync(join(tmpdir(), 'ccp-test-'));
  copyFileSync(join(REPO, 'proxy.mjs'), join(workdir, 'proxy.mjs'));
  if (!existsSync(join(workdir, 'config.json'))) {
    copyFileSync(join(REPO, 'config.json'), join(workdir, 'config.json'));
  }
  const child = spawn(process.execPath, ['proxy.mjs'], {
    cwd: workdir,
    env: { ...process.env, PORT: String(port), HOST: '127.0.0.1',
      CC_API_BASE: 'http://127.0.0.1:' + upstreamPort,
      CC_USE_PROVIDER_MODELS: 'false',   // Do not call /provider/v1/models.
      ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout.on('data', d => logs.push(d.toString()));
  child.stderr.on('data', d => logs.push(d.toString()));

  const base = 'http://127.0.0.1:' + port;
  let up = false;
  for (let i = 0; i < 80; i++) {
    if (child.exitCode !== null) break;
    try { const r = await fetch(base + '/health'); if (r.ok) { up = true; break; } } catch {}
    await sleep(125);
  }
  if (!up) { child.kill(); throw new Error('proxy did not start:\n' + logs.join('')); }

  return {
    port, base, child, logs: () => logs.join(''),
    get: (path, init) => fetch(base + path, init),
    post: (path, body, headers = {}) => fetch(base + path, {
      method: 'POST', headers: { 'Content-Type': 'application/json', ...headers },
      body: typeof body === 'string' ? body : JSON.stringify(body),
    }),
    kill: () => new Promise(r => {
      child.once('exit', () => {
        if (ownWorkdir) { try { rmSync(workdir, { recursive: true, force: true }); } catch {} }
        r();
      });
      child.kill();
      setTimeout(() => {
        if (ownWorkdir) { try { rmSync(workdir, { recursive: true, force: true }); } catch {} }
        r();
      }, 2000);
    }),
  };
}

/** Start both the mock upstream and the proxy. */
export async function setup(opts = {}) {
  const mock = await startMockUpstream(opts);
  const proxy = await startProxy({ upstreamPort: mock.port, env: opts.env, cwd: opts.cwd });
  return { mock, proxy, async close() { await proxy.kill(); await mock.close(); } };
}
