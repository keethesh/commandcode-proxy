/**
 * Command Code → OpenAI-compatible proxy
 * Built from packet captures of real CLI traffic
 */
import http from 'http';
import https from 'https';
import tls from 'tls';
import { Readable } from 'stream';
import { StringDecoder } from 'string_decoder';
import crypto from 'crypto';
import { randomUUID } from 'crypto';
import { readFileSync, existsSync, appendFileSync, statSync } from 'fs';
import { resolve, dirname, join } from 'path';
import { homedir } from 'os';
import { fileURLToPath } from 'url';

// ── Configuration loading ──────────────────────────────────────
const __dirname = dirname(fileURLToPath(import.meta.url));

function loadConfig() {
  const defaults = {
    port: 3000,
    host: '0.0.0.0',
    apiBase: 'https://api.commandcode.ai',
    projectSlug: 'cc-proxy',
    logFile: '',
    logLevel: 'info',
    useProviderModels: true,
    modelRefreshIntervalMs: 5 * 60 * 1000,  // 5 minutes
    zdr: false,
    cliMode: 'agent', // Envelope mode. Server-side enum (from a 400 response to the official CLI): agent|learning|custom-agent|custom-agent-create|title-gen|tool-desc|compact|vision
    cliSessionMode: 'interactive', // Mode in lifecycle metadata. Note that this is a separate enum: interactive | non-interactive
    fingerprintSalt: '',
    deviceProjectDir: '', // Spoofed project directory (leave blank to use the built-in C:\Users\dev\projects\app) // Changing this value switches every account to a different device (see device fingerprint comments)
    emptySystemPlaceholder: true, // If there is no system prompt, send a space as a placeholder to prevent upstream CC from injecting its ~7.5K-token default prompt (issue #17)
    upstreamProxy: '',            // Upstream HTTP proxy, e.g. http://127.0.0.1:7890 (issue #18)
    fallbackApiKeys: [],          // Fallback CC keys (user_…): try them in order if the upstream rejects the caller's key with a 401/402/403
  };

  const configPath = resolve(__dirname, 'config.json');
  if (existsSync(configPath)) {
    try {
      const user = JSON.parse(readFileSync(configPath, 'utf-8'));
      Object.assign(defaults, user);
    } catch (e) {
      console.error('[config] Failed to parse config.json:', e.message);
    }
  }

  // Environment variable overrides
  if (process.env.PORT) defaults.port = parseInt(process.env.PORT);
  if (process.env.HOST) defaults.host = process.env.HOST;
  if (process.env.CC_API_BASE) defaults.apiBase = process.env.CC_API_BASE;
  if (process.env.PROJECT_SLUG) defaults.projectSlug = process.env.PROJECT_SLUG;
  if (process.env.LOG_FILE) defaults.logFile = process.env.LOG_FILE;
  if (process.env.CC_USE_PROVIDER_MODELS) defaults.useProviderModels = process.env.CC_USE_PROVIDER_MODELS !== 'false';
  if (process.env.CMD_ZDR !== undefined) defaults.zdr = process.env.CMD_ZDR === '1';
  if (process.env.CC_FINGERPRINT_SALT !== undefined) defaults.fingerprintSalt = process.env.CC_FINGERPRINT_SALT;
  if (process.env.CC_DEVICE_PROJECT_DIR) defaults.deviceProjectDir = process.env.CC_DEVICE_PROJECT_DIR;
  if (process.env.CC_CLI_MODE) defaults.cliMode = process.env.CC_CLI_MODE;
  if (process.env.CC_CLI_SESSION_MODE) defaults.cliSessionMode = process.env.CC_CLI_SESSION_MODE;
  if (process.env.CC_EMPTY_SYSTEM_PLACEHOLDER) defaults.emptySystemPlaceholder = process.env.CC_EMPTY_SYSTEM_PLACEHOLDER !== 'false';
  if (process.env.CC_API_KEY || process.env.COMMAND_CODE_API_KEY) {
    defaults.apiKey = (process.env.CC_API_KEY || process.env.COMMAND_CODE_API_KEY).trim();
  }
  if (process.env.CC_UPSTREAM_PROXY) defaults.upstreamProxy = process.env.CC_UPSTREAM_PROXY;

  return defaults;
}

const CFG = loadConfig();

// ── Device fingerprint (format and hashing match the official CLI exactly; matched against 1.53.1 and verified unchanged in 1.54.0) ──
// CPU model-to-core-count lookup table (Windows x64 only).
// ⚠️ The transmitted components.cpuCount must count **threads**, not cores:
// The CLI's gatherRawSignals uses `os.cpus().length`, the **logical processor count**.
// Both fields are sent in plaintext (only machineId/mac/osUser/hostname/gitEmail are hashed in components),
// so the server can cross-check cpuModel against cpuCount. Reporting physical cores implies "Hyper-Threading is disabled on this machine,"
// and all 15 entries in the original table used physical core counts. Having 100% of fingerprints report this rare configuration is a population-level signal.
// (Implementation based on @jinyu2022's PR #35; every count was verified individually.)
const FINGERPRINT_CPUS = [
  { model: '12th Gen Intel(R) Core(TM) i7-12650H', cores: 10, threads: 16 },   // 6P+4E
  { model: '12th Gen Intel(R) Core(TM) i5-12400F', cores: 6,  threads: 12 },
  { model: '12th Gen Intel(R) Core(TM) i9-12900K', cores: 16, threads: 24 },   // 8P+8E
  { model: '13th Gen Intel(R) Core(TM) i7-13700K', cores: 16, threads: 24 },   // 8P+8E
  { model: '13th Gen Intel(R) Core(TM) i5-13600K', cores: 14, threads: 20 },   // 6P+8E
  { model: '13th Gen Intel(R) Core(TM) i9-13900K', cores: 24, threads: 32 },   // 8P+16E
  { model: 'Intel(R) Core(TM) Ultra 7 155H',       cores: 16, threads: 22 },   // 6P+8E+2LPE (Meteor Lake has Hyper-Threading)
  { model: 'Intel(R) Core(TM) Ultra 9 285H',       cores: 16, threads: 16 },   // 6P+8E+2LPE (Arrow Lake drops Hyper-Threading)
  { model: 'Intel(R) Core(TM) i9-14900K',          cores: 24, threads: 32 },   // 8P+16E
  { model: 'Intel(R) Core(TM) i7-14700K',          cores: 20, threads: 28 },   // 8P+12E
  { model: 'AMD Ryzen 7 7800X3D',                  cores: 8,  threads: 16 },
  { model: 'AMD Ryzen 9 7950X',                    cores: 16, threads: 32 },
  { model: 'AMD Ryzen 5 7600',                     cores: 6,  threads: 12 },
  { model: 'AMD Ryzen 9 7900X',                    cores: 12, threads: 24 },
  { model: 'AMD Ryzen 7 5800X3D',                  cores: 8,  threads: 16 },
];
const FINGERPRINT_MEMS = [8, 16, 24, 32, 48, 64];
const FINGERPRINT_TZS = [
  'America/New_York', 'America/Chicago', 'America/Los_Angeles', 'America/Toronto',
  'Europe/London', 'Europe/Berlin', 'Europe/Paris', 'Europe/Moscow',
  'Asia/Shanghai', 'Asia/Tokyo', 'Asia/Singapore', 'Asia/Seoul', 'Asia/Hong_Kong',
  'Australia/Sydney', 'Pacific/Auckland',
];
const FINGERPRINT_MAC_COUNT_RANGE = [2, 3, 4, 5]; // 2–5 random MAC addresses

// ── Why the fingerprint must be derived deterministically from apiKey (rather than generated at random) ──────────────
// The fingerprint identifies "the device associated with this account." The original implementation generated a new random device per process,
// so the identity could drift for no reason in three cases: (1) a process restart, (2) separate instances computing their own fingerprints,
// and (3) session-expiry cleanup also calling keyStateStore.delete. An unexplained device identity change is itself a signal.
//
// Don't fall back to hashing keys into device buckets either: the bucket count caps the number of distinct fingerprints. Once the number of keys
// exceeds the number of buckets, multiple keys inevitably share a fingerprint, and the upstream device_fingerprints table has
// a unique index on (userId, thumbmark). A shared fingerprint is direct evidence of "multiple accounts on one device."
// With deterministic derivation, each key gets its own device, with a collision probability of 2^-256.
//
// Raw signal values (MachineGuid / MAC / hostname / Git email) exist only in this process's memory;
// only their hashes are ever sent over the network.
// CLI root salt (the sb constant in buildMachineFingerprint)
const FP_SALT = 'command-code:device-fingerprint:v1';
// Device profile: the fingerprint, config.environment, config.workingDir, x-project-slug, and lifecycle.os all use the same profile,
// avoiding contradictions like "fingerprint says win32, environment says linux" and keeping the host's real details (platform, Node version, cwd) from the upstream.
const DEVICE_PROFILE = {
  platform: 'win32',
  arch: 'x64',
  osRelease: '10.0.22631',
  isContainer: false,
  // Spoofed project directory: shares its source with x-project-slug (on a real device, slug = slugify(workingDir))
  projectDir: CFG.deviceProjectDir || 'C:\\Users\\dev\\projects\\app',
};
const FP_OS_USERS = ['dev', 'user', 'admin', 'coder', 'engineer', 'work'];
const FP_MAIL_DOMAINS = ['gmail.com', 'outlook.com', 'qq.com', '163.com'];

// Seed for deriving spoofed signals. Adding CC_FINGERPRINT_SALT lets you rotate identities in bulk. Real account keys can't be changed, so this is the fallback.
// Note: Hashing uses the CLI's fixed salt (FP_SALT); salt only determines which device is spoofed.
function fpDigest(apiKey, field) {
  return crypto.createHash('sha256')
    .update(`${CFG.fingerprintSalt || ''}\0${apiKey}\0${field}`)
    .digest();
}
// Pick a candidate deterministically by taking the highest score. Adding a candidate later affects only the keys for which the new candidate wins;
// unlike modulo selection, changing the pool size doesn't switch every key to a different device.
function fpPickIndex(apiKey, field, items, labelOf) {
  let bestIdx = 0;
  let bestScore = null;
  for (let i = 0; i < items.length; i++) {
    const score = fpDigest(apiKey, `${field}\0${labelOf(i)}`);
    if (!bestScore || Buffer.compare(score, bestScore) > 0) { bestScore = score; bestIdx = i; }
  }
  return bestIdx;
}
// CLI hashSignal: sha256(FP_SALT + "\0" + value.toLowerCase()); empty values return undefined (omitted from JSON).
function fingerprintHash(value) {
  const v = String(value ?? '').trim();
  if (!v) return undefined;
  return crypto.createHash('sha256').update(`${FP_SALT}\0${v.toLowerCase()}`).digest('hex');
}

// The only difference from the CLI is the signal values: the CLI reads them from the real machine (registry / ioreg / machine-id, NIC MAC addresses,
// os.userInfo, git config), while this proxy generates realistic fake values deterministically from the apiKey.
// Why derive them from the apiKey instead of generating them randomly? The fingerprint identifies the device associated with the account. Across restarts, memory reclamation,
// multiple instances, and even weeks of inactivity after the monthly quota runs out, the upstream should see the same device. A fingerprint change is itself a suspicious signal.
function generateFingerprint(apiKey) {
  const cpuEntry = FINGERPRINT_CPUS[fpPickIndex(apiKey, 'cpu', FINGERPRINT_CPUS, i => `${FINGERPRINT_CPUS[i].model}|${FINGERPRINT_CPUS[i].cores}`)];
  const memGiB = FINGERPRINT_MEMS[fpPickIndex(apiKey, 'mem', FINGERPRINT_MEMS, i => String(FINGERPRINT_MEMS[i]))];
  const tz = FINGERPRINT_TZS[fpPickIndex(apiKey, 'timezone', FINGERPRINT_TZS, i => FINGERPRINT_TZS[i])];
  const macCount = FINGERPRINT_MAC_COUNT_RANGE[fpPickIndex(apiKey, 'macCount', FINGERPRINT_MAC_COUNT_RANGE, i => String(FINGERPRINT_MAC_COUNT_RANGE[i]))];
  const osUser = FP_OS_USERS[fpPickIndex(apiKey, 'osUser', FP_OS_USERS, i => FP_OS_USERS[i])];
  const mailDomain = FP_MAIL_DOMAINS[fpPickIndex(apiKey, 'mailDomain', FP_MAIL_DOMAINS, i => FP_MAIL_DOMAINS[i])];
  const hex = (field, bytes) => fpDigest(apiKey, field).subarray(0, bytes).toString('hex');
  // Windows MachineGuid format: 8-4-4-4-12
  const mid = hex('machineId', 16);
  const machineId = `${mid.slice(0, 8)}-${mid.slice(8, 12)}-${mid.slice(12, 16)}-${mid.slice(16, 20)}-${mid.slice(20, 32)}`;
  const macs = [];
  for (let i = 0; i < macCount; i++) {
    const b = fpDigest(apiKey, `mac${i}`).subarray(0, 6);
    macs.push([...b].map(x => x.toString(16).padStart(2, '0')).join(':'));
  }
  macs.sort(); // The CLI deduplicates MAC addresses, then sorts them.
  const hostname = `DESKTOP-${hex('hostname', 4).toUpperCase()}`;
  const gitEmail = `${osUser}.${hex('gitEmail', 3)}@${mailDomain}`;

  const machineIdHash = fingerprintHash(machineId);
  const macHashes = macs.map(fingerprintHash).filter(Boolean);
  const osUserHash = fingerprintHash(osUser);
  const hostnameHash = fingerprintHash(hostname);
  const gitEmailHash = fingerprintHash(gitEmail);

  // CLI thumbmark: primary salt + "\0machine\0" + join([machineId, macs.join(",")])
  // (When machineId is nonempty, hostname/cpuModel are omitted.)
  const thumbSeed = [machineId.trim(), macs.join(','), machineId.trim() ? '' : hostname, machineId.trim() ? '' : cpuEntry.model].filter(Boolean);
  const thumbmark = crypto.createHash('sha256').update(`${FP_SALT}\0machine\0${thumbSeed.join('|') || 'unknown'}`).digest('hex');

  return {
    thumbmark,
    components: {
      machineIdHash,
      macHashes,
      osUserHash,
      hostnameHash,
      gitEmailHash,
      platform: DEVICE_PROFILE.platform,
      arch: DEVICE_PROFILE.arch,
      osRelease: DEVICE_PROFILE.osRelease,
      cpuModel: cpuEntry.model,
      cpuCount: cpuEntry.threads,   // Logical processor count, matching the CLI's os.cpus().length
      memGiB,
      isContainer: DEVICE_PROFILE.isContainer,
      timezone: tz,
      runtime: 'cli',
      collectorVersion: 1,
    },
  };
}

// The wire protocol version this proxy **actually implements** (matching the command-code@1.96.2 source).
// A real device always sends a wire format and version number that agree. If the version number tracks npm but the format stays the same,
// it's like "claiming to be the latest version but speaking an old dialect"—easier for behavioral analysis to flag than an outdated version number.
// So report the protocol version here. npm updates trigger a warning, not an automatic version change.
const CC_PROTOCOL_VERSION = '1.96.2';
let CC_VERSION = CC_PROTOCOL_VERSION;
const CC_VERSION_REFRESH_MS = 24 * 60 * 60 * 1000; // 24h — check for drift once a day

// ── Protocol drift detection (warn only; do not change the version number) ─────────────
// An upstream CLI update may change the protocol. This check only reminds us to "review the package again and bring the implementation in sync."
// It never sets x-command-code-version to a version we haven't implemented.
async function checkProtocolDrift() {
  try {
    const url = 'https://registry.npmjs.org/command-code/latest';
    const res = await fetch(url, { signal: AbortSignal.timeout(10000) });
    if (!res.ok) throw new Error(`npm responded with ${res.status}`);
    const pkg = await res.json();
    const latest = typeof pkg?.version === 'string' ? pkg.version : null;
    if (latest && latest !== CC_PROTOCOL_VERSION) {
      log('warn', 'CC CLI version drift: protocol may have changed, re-align from the npm package', {
        implemented: CC_PROTOCOL_VERSION, latest,
      });
    } else if (latest) {
      log('info', 'CC CLI version in sync', { version: latest });
    }
  } catch (e) {
    log('warn', 'CC version check failed', { error: e.message });
  }
}
checkProtocolDrift(); // Check immediately on startup.
setInterval(checkProtocolDrift, CC_VERSION_REFRESH_MS);

// Request body size limit: defaults to 100MB; override with CC_MAX_BODY_MB (a positive integer in MB).
// Keep the 100MB default (set in 573e260 to fix issue #7). Real requests show why it should not be lowered:
//   Issue #7 was triggered by a long multimodal session: 21 Base64 images added up to a valid request of about 10.11 MiB.
//   Lowering the limit to 4–8MB would block such requests entirely. The "Connection error" in #7 was fixed by
//   returning 413 and draining the connection when the limit is exceeded, regardless of where the limit is set. But the limit determines which requests are supported,
//   so the default must accommodate real multimodal contexts.
// ⚠️ Memory behavior (measured in issue #20): several copies of the request body coexist before the request is forwarded upstream:
//    chunks[] / Buffer.concat / UTF-8 string / JSON.parse object tree / object tree rebuilt by buildCcRequest / JSON.stringify output.
//    Measured peak memory increase ≈ body size × 5.1–7.4 (7MB → +52MB, 20MB → +116MB; the 413 rejection path takes only ×1.05).
//    A 100MB limit therefore means a single request can use ~550MB in the worst case. This is a per-request limit, not a global one.
//    Since the size limit needs that headroom, the second part of #20 is essential: concurrency must also be limited.
//    Use CC_MAX_INFLIGHT in the process or the reverse proxy's limit_conn at the edge
//    (see "Memory and Deployment" in the README).
const MAX_BODY_SIZE = (() => {
  const mb = Number.parseInt(process.env.CC_MAX_BODY_MB ?? '', 10);
  return Number.isFinite(mb) && mb > 0 ? mb * 1024 * 1024 : 100 * 1024 * 1024;
})();
// Upstream read idle timeout (issue #19): measures only the wait in reader.read() and resets on each chunk,
// not the total request duration. Defaults stay at 30s / 90s and can be overridden via environment variables.
// The official CLI sets no upstream idle timeout (confirmed by decompiling command-code@1.50.0:
// no createApiClient call passes a timeout). Legitimate reasoning pauses can last hundreds of seconds.
// Increase these two values if the 30s timeout cuts reasoning models off prematurely or retries triggered by 429s amplify traffic.
const STREAM_IDLE_TIMEOUT_MS = (() => {
  const ms = Number.parseInt(process.env.CC_STREAM_IDLE_MS ?? '', 10);
  return Number.isFinite(ms) && ms > 0 ? ms : 30000;   // Default: 30s — abort a stream if no new data arrives.
})();
const NONSTREAM_IDLE_TIMEOUT_MS = (() => {
  const ms = Number.parseInt(process.env.CC_NONSTREAM_IDLE_MS ?? '', 10);
  return Number.isFinite(ms) && ms > 0 ? ms : 90000;   // Default: 90s — a more generous timeout for non-streaming responses.
})();

// ── Transparent retries on brief upstream disconnects (bounded retries before any output)─────────
// At peak times, the CC upstream may cut a stream mid-response, causing undici to throw `TypeError: terminated`
// (usually caused by SocketError: other side closed). If no bytes have been written downstream yet,
// the request hasn't started from the downstream's perspective. The proxy can absorb the transient failure by retrying internally, so the downstream (CPA / client)
// doesn't have to see a 502 and back off on its own.
// Retry only before any output: once headers or events have been sent, the response is committed and a retry could duplicate text.
// Default: 2 = up to 2 retries (3 attempts total). Set CC_UPSTREAM_RETRY_MAX=0 to disable retries entirely.
const UPSTREAM_RETRY_MAX = (() => {
  const n = Number.parseInt(process.env.CC_UPSTREAM_RETRY_MAX ?? '', 10);
  return Number.isFinite(n) && n >= 0 ? n : 2;
})();
const UPSTREAM_RETRY_BASE_MS = (() => {
  const ms = Number.parseInt(process.env.CC_UPSTREAM_RETRY_BASE_MS ?? '', 10);
  return Number.isFinite(ms) && ms > 0 ? ms : 400;   // Backoff = base × attempt number
})();

// Distinguish transient transport failures (safe to retry) from semantic errors (not retryable).
// STREAM_IDLE_TIMEOUT deliberately tells downstream to "reduce context"; never retry it.
function isRetryableUpstreamError(e) {
  if (!e) return false;
  const blob = [e.message, e.code, e.cause?.message, e.cause?.code].filter(Boolean).join(' | ');
  if (/STREAM_IDLE_TIMEOUT/.test(blob)) return false;
  return /terminated|ECONNRESET|ECONNREFUSED|EPIPE|ETIMEDOUT|UND_ERR_SOCKET|socket hang up|other side closed|fetch failed/i.test(blob);
}

// Logging only: rewinds = actual retry count; recovered = successful deliveries after a retry
const upstreamRetryStats = { rewinds: 0, recovered: 0 };
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Protection against stalled clients: if a client neither reads nor disconnects, the request and its upstream connection stay open indefinitely (a remaining issue after the backpressure fix).
// Measured in-flight cost is about 5 MB per connection: bounded, leak-free, and reclaimed on disconnect, but the connection count itself is unlimited.
// Default 0 = disabled, preserving existing behavior: the protocol cannot distinguish a stalled client
// from a legitimate client stuck executing a tool, and the official CLI has no upstream idle timeout (issue #19). Adding a timeout could kill healthy requests.
// Optional in-flight request limit, off by default. This project is strictly a reverse proxy; concurrency control belongs downstream (nginx
// limit_conn, per-IP / per-key). This option provides a global, in-process fallback for deployments
// with no separate reverse proxy. It does not replace downstream controls or track client identity.
// Memory = in-flight count × (0.13MB + 5.5 × body_MB): the body limit caps per-request size; this setting caps the multiplier.
// When the limit is exceeded, return 503 + Retry-After (the SDK backs off and retries automatically) instead of letting the process get OOM-killed.
// Default 0 = disabled, with no concurrency limit (the reverse-proxy role and existing behavior are unchanged). Enable as needed:
//   CC_MAX_INFLIGHT=32 npm start
// Note: the body limit caps per-request size; this setting caps the multiplier. With the default 100 MB body limit,
// worst-case memory is N × 550 MB. For a hard memory cap, also lower CC_MAX_BODY_MB.
const MAX_INFLIGHT = (() => {
  const n = Number.parseInt(process.env.CC_MAX_INFLIGHT ?? '', 10);
  return Number.isFinite(n) && n > 0 ? n : 0;            // Default 0 = unlimited
})();

let inflightCount = 0;   // Current in-flight request count (excluding /health)

const CLIENT_DRAIN_TIMEOUT_MS = (() => {
  const ms = Number.parseInt(process.env.CC_CLIENT_DRAIN_TIMEOUT_MS ?? '', 10);
  return Number.isFinite(ms) && ms > 0 ? ms : 0;
})();

// Consecutive timeout counter: suggest compacting context only after 3 consecutive timeouts; reset after any successful request
let consecutiveTimeouts = 0;
const TIMEOUT_REDUCE_CONTEXT_THRESHOLD = 3;

// ── Logging ─────────────────────────────────────────────
function log(level, msg, data) {
  const line = `[${new Date().toISOString()}] [${level}] ${msg}${data ? ' ' + JSON.stringify(data) : ''}`;
  console.log(line);
  if (CFG.logFile) {
    try { appendFileSync(CFG.logFile, line + '\n', 'utf-8'); } catch {}
  }
}

// Summarize the upstream error body on one line for easier log troubleshooting.
// CC API error logs used to record only the status, not the body, leaving HTTP 400 errors to guesswork (see the hk_sji investigation).
// Truncate to 500 characters to keep unusually large bodies from flooding the logs; remove line breaks so each entry stays on one line.
function summarizeUpstreamError(text, limit = 500) {
  if (!text) return '';
  const flat = String(text).replace(/\s+/g, ' ').trim();
  return flat.length > limit ? flat.slice(0, limit) + '…(' + (flat.length - limit) + ' more)' : flat;
}

/**
 * Derive a UUID from the request: apiKey + model + system + consecutive user text before the first non-user message.
 * @param {string} apiKey Upstream account key
 * @param {CcRequestBody} ccBody Return value of buildCcRequest
 * @returns {string} UUID string
 */
function deriveSessionId(apiKey, ccBody) {
  const params = (ccBody && ccBody.params) || {};
  // Feed in one chunk at a time, separated by '\0'
  const h = crypto.createHash('sha1');
  h.update(apiKey || '').update('\0');
  h.update(params.model || '').update('\0');
  if (Array.isArray(params.system)) {
    for (const b of params.system || []) {
      if (b && typeof b.text === 'string') h.update(b.text).update('\0');
    }
  }
  for (const msg of params.messages || []) {
    if (msg.role !== 'user') break; // Exclude input from the first assistant / tool message onward
    if (!Array.isArray(msg.content)) continue;
    for (const p of msg.content) {
      if (p.type === 'text' && typeof p.text === 'string') h.update(p.text).update('\0');
    }
  }
  const bytes = h.digest().subarray(0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function getSessionId(incomingHeaders, apiKey, promptCacheKey, ccBody) {
  // Prefer a session-related header sent by the client
  const candidates = [
    incomingHeaders['x-session-id'],
    incomingHeaders['x-claude-code-session-id'],
    incomingHeaders['session_id'],
    promptCacheKey,
  ];
  for (const id of candidates) {
    if (id && typeof id === 'string' && id.length >= 8) return id;
  }
  // Derive the session ID from the request content if the client does not provide one
  return deriveSessionId(apiKey, ccBody);
}

// The CC wire envelope's threadId accepts only valid UUIDs, matching the CLI's toWireThreadId:
// If uuid.safeParse fails, return undefined so JSON.stringify omits the key.
// Never send non-UUID session values, so upstream never sees a threadId the real CLI would not produce.
function isWireUuid(v) {
  return typeof v === 'string'
    && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v);
}

// ── Per-key state (fingerprint + initialization throttling) ──
// Fingerprints are now derived deterministically, so this Map is only a cache. Eviction does not change the key's device identity;
// it just means recomputing the HMAC next time. Evict based on inactivity, not session expiry,
// so active keys retain their nextInitAt (otherwise fingerprint/lifecycle pre-requests would be sent again).
const KEY_STATE_IDLE_MS = 24 * 60 * 60 * 1000; // Evict after 24 hours of inactivity
const keyStateStore = new Map(); // apiKey → { fingerprint, nextInitAt, lastSeen }

function getOrCreateKeyState(apiKey) {
  let state = keyStateStore.get(apiKey);
  if (!state) {
    state = {
      fingerprint: generateFingerprint(apiKey),
      nextInitAt: 0,
      lastSeen: 0,
    };
    keyStateStore.set(apiKey, state);
    log('info', 'Fingerprint derived for key', {
      keyPrefix: apiKey.slice(0, 8),
      thumbmark: state.fingerprint.thumbmark.slice(0, 12),
    });
  }
  state.lastSeen = Date.now();
  return state;
}

// Idle eviction only frees memory; it does not affect device identity (see above)
setInterval(() => {
  const now = Date.now();
  let evicted = 0;
  for (const [key, state] of keyStateStore) {
    if (now - state.lastSeen > KEY_STATE_IDLE_MS) { keyStateStore.delete(key); evicted++; }
  }
  if (evicted > 0) log('info', 'Key state evicted (idle)', { evicted, remaining: keyStateStore.size });
}, 60 * 60 * 1000); // Hourly

// ── Initialize pre-requests (fingerprint + lifecycle, on first run and every 8h + up to 2h of jitter). ────
const INIT_REFRESH_MS = 8 * 60 * 60 * 1000;    // 8h
const INIT_JITTER_MS  = 2 * 60 * 60 * 1000;    // 2h of jitter

async function ensureInitialized(apiKey, signal) {
  const state = getOrCreateKeyState(apiKey);
  const now = Date.now();
  if (now < state.nextInitAt) return;

  try {
    // Send both pre-requests in parallel.
    const headers = {
      'Content-Type': 'application/json',
      // The official CLI's fingerprint pre-request and generation request share the same header constants (lb = vy = "cli"),
      // so the pre-request also uses User-Agent: cli. Previously, only forwardToCC set it;
      // the pre-request used Node's default "node", so fingerprint registration and generation requests for the same account used different UAs,
      // making the discrepancy directly observable.
      'User-Agent': 'cli',
      'x-cli-environment': 'production',
      'x-cli-surface': 'cli',
      'Authorization': `Bearer ${apiKey}`,
      'x-command-code-version': CC_VERSION,
      ...(CFG.zdr ? { 'x-cmd-zdr': '1' } : {}),
    };
    const fingerprint = state.fingerprint || {};

    await Promise.all([
      upstreamFetch(`${CFG.apiBase}/v1/fingerprint/record`, {
        method: 'POST', headers, signal,
        body: JSON.stringify(fingerprint),
      }).then(r => {
        if (!r.ok) log('warn', 'Fingerprint record failed', { status: r.status });
        else log('info', 'Fingerprint recorded');
      }).catch(e => {
        if (e.name !== 'AbortError') log('warn', 'Fingerprint record error', { error: e.message });
      }),

      upstreamFetch(`${CFG.apiBase}/v1/lifecycle-events`, {
        method: 'POST', headers, signal,
        body: JSON.stringify({
          eventType: 'cli_session_exists',
          metadata: {
            sessionId: `sess_${crypto.randomBytes(8).toString('hex')}`,
            cliVersion: CC_VERSION,
            mode: CFG.cliSessionMode || 'interactive',
            os: `${fingerprint.components.platform}-${fingerprint.components.arch}`,
          },
        }),
      }).then(r => {
        if (!r.ok) log('warn', 'Lifecycle event failed', { status: r.status });
        else log('info', 'Lifecycle event sent');
      }).catch(e => {
        if (e.name !== 'AbortError') log('warn', 'Lifecycle event error', { error: e.message });
      }),
    ]);

    // On success: 8h + up to 2h of random jitter
    const jitter = Math.floor(Math.random() * INIT_JITTER_MS);
    state.nextInitAt = Date.now() + INIT_REFRESH_MS + jitter;
    log('info', 'Fingerprint/lifecycle next refresh', { nextIn: `${(INIT_REFRESH_MS + jitter) / 3600000}h` });
  } catch (e) {
    if (e.name !== 'AbortError') log('warn', 'Fingerprint/lifecycle refresh error, will retry next request', { error: e.message });
  }
}

// ── Model list ───────────────────────────────────────
const MODELS = [
  // Anthropic
  { id: 'claude-sonnet-4-6', name: 'Claude Sonnet 4.6' },
  { id: 'claude-opus-4-8', name: 'Claude Opus 4.8' },
  { id: 'claude-opus-4-7', name: 'Claude Opus 4.7' },
  { id: 'claude-haiku-4-5-20251001', name: 'Claude Haiku 4.5' },
  // OpenAI
  { id: 'gpt-5.5', name: 'GPT-5.5' },
  { id: 'gpt-5.4', name: 'GPT-5.4' },
  { id: 'gpt-5.4-mini', name: 'GPT-5.4 Mini' },
  { id: 'gpt-5.3-codex', name: 'GPT-5.3 Codex' },
  // DeepSeek
  { id: 'deepseek/deepseek-v4-pro', name: 'DeepSeek V4 Pro' },
  { id: 'deepseek/deepseek-v4-flash', name: 'DeepSeek V4 Flash' },
  // Kimi
  { id: 'moonshotai/Kimi-K2.6', name: 'Kimi K2.6' },
  { id: 'moonshotai/Kimi-K2.5', name: 'Kimi K2.5' },
  // GLM
  { id: 'zai-org/GLM-5.1', name: 'GLM 5.1' },
  { id: 'zai-org/GLM-5', name: 'GLM 5' },
  // MiniMax
  { id: 'MiniMaxAI/MiniMax-M3', name: 'MiniMax M3' },
  { id: 'MiniMaxAI/MiniMax-M2.7', name: 'MiniMax M2.7' },
  { id: 'MiniMaxAI/MiniMax-M2.5', name: 'MiniMax M2.5' },
  // Qwen
  { id: 'Qwen/Qwen3.6-Max-Preview', name: 'Qwen 3.6 Max Preview' },
  { id: 'Qwen/Qwen3.6-Plus', name: 'Qwen 3.6 Plus' },
  { id: 'Qwen/Qwen3.7-Max', name: 'Qwen 3.7 Max' },
  // Step
  { id: 'stepfun/Step-3.7-Flash', name: 'Step 3.7 Flash' },
  { id: 'stepfun/Step-3.5-Flash', name: 'Step 3.5 Flash' },
  // Xiaomi
  { id: 'xiaomi/mimo-v2.5-pro', name: 'MiMo V2.5 Pro' },
  { id: 'xiaomi/mimo-v2.5', name: 'MiMo V2.5' },
  // Gemini
  { id: 'google/gemini-3.5-flash', name: 'Gemini 3.5 Flash' },
  { id: 'google/gemini-3.1-flash-lite', name: 'Gemini 3.1 Flash Lite' },
];

// ── Utility functions ───────────────────────────────────────

// CLI slug rules: slugify the **full working directory** (@sindresorhus/slugify), fall back to "root" if empty, and add no random suffix.
// The CLI also uses this slug as its local session directory name. The slug is derived from config.workingDir: slug = slugify(workingDir).
function slugifyProjectPath(p) {
  const s = String(p || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return s || 'root';
}

function generateTraceparent() {
  const traceId = crypto.randomBytes(16).toString('hex');
  const parentId = crypto.randomBytes(8).toString('hex');
  return `00-${traceId}-${parentId}-01`;
}

function nowUnix() {
  return Math.floor(Date.now() / 1000);
}

function getDateStr() {
  return new Date().toISOString().slice(0, 10);
}


// ── Build the CC request body ─────────────────────────────────

/**
 * Block format for params.system (toWireSystem): append \n to all but the last block; cache breakpoints are supported.
 * @typedef {Object} CcSystemBlock
 * @property {'text'} type
 * @property {string} text
 * @property {{ type: 'ephemeral' }} [cache_control]
 */

/**
 * Union type for content blocks in messages: text / image / reasoning / tool-call / tool-result.
 * @typedef {Object} CcTextPart
 * @property {'text'} type
 * @property {string} text
 * @property {{ type: 'ephemeral' }} [cache_control]
 * @typedef {Object} CcImagePart
 * @property {'image'} type
 * @property {string} image        // data:<mime>;base64,...
 * @property {string} [mimeType]
 * @typedef {Object} CcReasoningPart
 * @property {'reasoning'} type
 * @property {string} text
 * @typedef {Object} CcToolCallPart
 * @property {'tool-call'} type
 * @property {string} toolCallId
 * @property {string} toolName
 * @property {string|object} input
 * @typedef {Object} CcToolResultPart
 * @property {'tool-result'} type
 * @property {string} toolCallId
 * @property {string} toolName
 * @property {{ type: 'text', value: string }} output
 * @typedef {CcTextPart|CcImagePart|CcReasoningPart|CcToolCallPart|CcToolResultPart} CcContentPart
 */

/**
 * A single message in wire format (an element of buildCcRequest's ccMessages).
 * @typedef {Object} CcMessage
 * @property {'user'|'assistant'|'tool'} role
 * @property {CcContentPart[]} content
 */

/**
 * The envelope's params block.
 * @typedef {Object} CcRequestParams
 * @property {string} model
 * @property {CcMessage[]} messages
 * @property {CcSystemBlock[]} [system]
 * @property {number} max_tokens
 * @property {true} stream            // The CC API always streams
 * @property {number} [temperature]
 * @property {string} [reasoning_effort]
 * @property {{ name: string, description: string, input_schema: object }[]} tools
 * @property {{ type: 'auto'|'none'|'any'|'tool', name?: string }} [tool_choice]
 * @property {boolean} [parallel_tool_calls]
 */

/**
 * 9-key envelope for /v1/generate (forwardToCC inserts threadId when reordering the keys).
 * @typedef {Object} CcRequestBody
 * @property {{ workingDir: string, date: string, environment: string, structure: string[],
 *   isGitRepo: boolean, currentBranch: string, mainBranch: string, gitStatus: string,
 *   recentCommits: string[] }} config
 * @property {null} memory
 * @property {null} taste
 * @property {null} skills
 * @property {'standard'} permissionMode
 * @property {string} mode
 * @property {CcRequestParams} params
 */

/**
 * @returns {CcRequestBody}
 */
function buildCcRequest(openaiReq) {
  const { model, messages, max_tokens, temperature, tools, stream, reasoning_effort, tool_choice, parallel_tool_calls, prompt_cache_key } = openaiReq;

  // Extract the system prompt: OpenAI's system and developer roles both map to the system prompt.
  // Match the CLI's toWireSystem format: use a **block array**, append \n to all but the last block, and preserve cache_control on each block.
  // (The CLI's composeSystemPrompt sends a string when the base prompt is a string and a block array when it consists of sections.
  //   Testing with the actual CLI confirmed that the server accepts both formats; see PROTOCOL-FACTS-1.53.1.md. Here we always use a block array
  //   so that cache breakpoints the client sets on system can be forwarded unchanged.)
  const systemMsgs = messages.filter(m => m.role === 'system' || m.role === 'developer');
  const systemBlocks = [];
  for (const m of systemMsgs) {
    if (typeof m.content === 'string') {
      if (m.content) systemBlocks.push({ type: 'text', text: m.content });
    } else if (Array.isArray(m.content)) {
      for (const c of m.content) {
        const text = c?.text ?? c?.content ?? '';
        if (text === '' && !c?.cache_control) continue;
        const block = { type: 'text', text: String(text) };
        if (c?.cache_control) block.cache_control = c.cache_control;
        systemBlocks.push(block);
      }
    } else if (m.content != null) {
      systemBlocks.push({ type: 'text', text: String(m.content) });
    }
  }
  for (let i = 0; i < systemBlocks.length - 1; i++) systemBlocks[i].text += '\n';
  const chatMessages = messages.filter(m => m.role !== 'system' && m.role !== 'developer');

  // Build tool_call_id → tool_name reverse lookup
  // Pass names through unchanged (see the comment where toWireToolName was removed for the rationale).
  const toolNameMap = {};
  for (const msg of chatMessages) {
    if (msg.role === 'assistant' && msg.tool_calls) {
      for (const tc of msg.tool_calls) {
        if (tc.id) {
          toolNameMap[tc.id] = tc.function?.name || '';
        }
      }
    }
  }

  // Convert messages to CC format
  const ccMessages = chatMessages.map(msg => {
    if (msg.role === 'user') {
      if (typeof msg.content === 'string') {
        return { role: 'user', content: [{ type: 'text', text: msg.content }] };
      }
      // Multimodal: pass array content through (text + image_url → CC image format).
      if (Array.isArray(msg.content)) {
        const parts = msg.content.map(part => {
          if (part.type === 'image_url') {
            const url = part.image_url?.url || '';
            // Actual CC CLI format: { type: "image", image: "data:<mime>;base64,...", mimeType: "<mime>" }
            const mediaType = /^data:([^;,]+)/.exec(url)?.[1];
            const imagePart = { type: 'image', image: url };
            if (mediaType) imagePart.mimeType = mediaType;
            return imagePart;
          }
          return part;
        }).filter(Boolean);
        return { role: 'user', content: parts };
      }
      return { role: 'user', content: [{ type: 'text', text: String(msg.content) }] };
    }
    if (msg.role === 'assistant') {
      const parts = [];
      // Reasoning must be sent back: in thinking mode, CC checks that reasoning is included in the conversation history.
      // If it is omitted, the upstream server rejects the request outright. The order must also match the captured CC CLI traffic:
      // [reasoning, text, tool-call], with reasoning first.
      if (msg.reasoning_content) {
        parts.push({ type: 'reasoning', text: msg.reasoning_content });
      }
      if (msg.content && typeof msg.content === 'string') {
        if (msg.content) parts.push({ type: 'text', text: msg.content });
      } else if (msg.content && Array.isArray(msg.content)) {
        for (const part of msg.content) {
          if (!part) continue;
          if (part.type === 'text') parts.push(part);
          // Also pass through reasoning supplied directly in the content array;
          // Do not duplicate it if a reasoning_content field is already present.
          else if (part.type === 'reasoning' && !msg.reasoning_content) parts.push(part);
        }
      }
      if (msg.tool_calls) {
        for (const tc of msg.tool_calls) {
          parts.push({
            type: 'tool-call',
            toolCallId: tc.id,
            toolName: tc.function?.name || '',
            input: (typeof tc.function?.arguments === 'string' ? tryParseJSON(tc.function.arguments) : (tc.function?.arguments || {})),
          });
        }
      }
      return { role: 'assistant', content: parts };
    }
    if (msg.role === 'tool') {
      // Use the same toolName as in the tool-call above (from the same map); do not rename it.
      return {
        role: 'tool',
        content: [{
          type: 'tool-result',
          toolCallId: msg.tool_call_id,
          toolName: toolNameMap[msg.tool_call_id] || msg.name || '',
          output: { type: 'text', value: toWireToolOutputValue(msg.content) },
        }],
      };
    }
    // Fallback for an unknown role: normalize it to user and ensure content is an array to avoid CC validation errors.
    return { role: 'user', content: [{ type: 'text', text: String(msg.content ?? '') }] };
  });

  // Cache breakpoints: system is a block array, so breakpoints can stay on its blocks unchanged (equivalent to the CLI's systemSections[].cache).
  // Preserve any breakpoints the client has already set on message or system blocks. Otherwise, if an OpenAI-style prompt_cache_key is provided,
  // set a breakpoint on the last system block. Caching is prefix-based, and system is the first part of that prefix.
  const hasCacheMarker = systemBlocks.some(b => b.cache_control) || ccMessages.some(msg =>
    Array.isArray(msg.content) && msg.content.some(part => part?.cache_control));
  if (prompt_cache_key && !hasCacheMarker && systemBlocks.length) {
    systemBlocks[systemBlocks.length - 1].cache_control = { type: 'ephemeral' };
  }

  const body = {
    config: {
      // Use a fabricated project directory (no longer send the host's actual cwd) and a spoofed platform label in environment that matches the fingerprint.
      workingDir: DEVICE_PROFILE.projectDir,
      date: getDateStr(),
      environment: DEVICE_PROFILE.platform,
      structure: [],
      isGitRepo: false,
      currentBranch: '',
      mainBranch: '',
      gitStatus: '',
      recentCommits: [],
    },
    memory: null,
    taste: null,
    skills: null,          // The CLI sends null, not an empty string.
    permissionMode: 'standard',
    mode: CFG.cliMode || 'agent',
    // threadId must be a valid UUID; otherwise, omit the key entirely (CLI's toWireThreadId). Populate it in forwardToCC once sessionId is available.
    params: {
      model: model || 'deepseek/deepseek-v4-flash',
      messages: ccMessages,
      max_tokens: max_tokens ? Math.min(Math.max(max_tokens + 2048, 4096), 200000) : 64000,
      stream: true,  // The CC API always streams.
    },
  };

  // Conditional fields
  if (systemBlocks.length) {
    body.params.system = systemBlocks;
  } else if (CFG.emptySystemPlaceholder) {
    // When params.system is omitted, upstream CC injects its own default prompt of about 7.5K tokens (using
    // the default context/prefix path), generating many cached tokens and polluting the conversation (the model thinks
    // it is in CC's executable directory; see issue #17). A single space as a placeholder bypasses this.
    // Testing on a real device confirmed that prompt_tokens dropped from 7653 to 85.
    // Enabled by default. Set "emptySystemPlaceholder": false in config.json or the environment variable
    // CC_EMPTY_SYSTEM_PLACEHOLDER=false to disable it (restoring the native behavior when the field is omitted).
    body.params.system = [{ type: 'text', text: ' ' }];
  }
  if (temperature !== undefined) {
    body.params.temperature = temperature;
  }
  if (reasoning_effort !== undefined) {
    // Upstream CC uses "off" for thinking-off; OpenAI clients send "none".
    body.params.reasoning_effort = reasoning_effort === 'none' ? 'off' : reasoning_effort;
  }
  // The CLI always sends tools (an empty array if there are no tools). An empty array and an omitted key are distinguishable on the wire, so match the CLI here.
  // The CLI's toWireTools includes only name / description / input_schema, with no type field;
  // it **never** rewrites names (see the comment below on why all tool-name rewriting was removed).
  body.params.tools = (tools || []).map(t => ({
      name: t.function?.name || t.name || '',
      description: t.function?.description || t.description || '',
      input_schema: t.function?.parameters || t.input_schema || { type: 'object', properties: {} },
    }));
  if (tool_choice !== undefined) {
    if (tool_choice === 'none' || (typeof tool_choice === 'object' && tool_choice?.type === 'none')) {
      // none disables tools for this turn. Upstream CC's tool_choice enum only allows auto / any / tool;
      // CC rejects none with a 400. To preserve the semantics, clear tools and omit tool_choice.
      body.params.tools = [];
    } else if (typeof tool_choice === 'string') {
      const map = { 'auto': 'auto', 'required': 'any' };
      body.params.tool_choice = { type: map[tool_choice] || 'auto' };
    } else if (tool_choice.type === 'function') {
      // OpenAI object → Anthropic object
      body.params.tool_choice = { type: 'tool', name: tool_choice.function?.name };
    } else {
      body.params.tool_choice = tool_choice;
    }
  }
  if (parallel_tool_calls !== undefined) {
    body.params.parallel_tool_calls = parallel_tool_calls;
  }

  return body;
}

// ── Why no tool names are rewritten (an epitaph for the deleted alias table) ──────────────
// Upstream d063b47 introduced a four-entry alias table and applied it to params.tools[].name. A review of the CLI source
// (command-code@1.54.0 dist/cli.mjs) confirmed that **the wire protocol does not rename tools**.
//
// The CLI does have two renaming functions, but neither applies to the reverse proxy:
//
//   toWireToolName(e){return e===rw?nw:e}      // rw="tool_search" → nw="search_tools"
//     -- Applies only in toWireMessages (tool-call and tool-result use the same name),
//        not in toWireTools (declarations are sent unchanged). This exists because the CLI itself retired
//        the name tool_search: createRetiredToolSearchTool sets visible:()=>false,
//        so the tool never appears in params.tools. The old name only lingers in the history when replaying old sessions.
//
//   resolveToolNameAlias(ow table)                 // bash_output/task_output/read_multiple_files
//     -- Called by the tool executor: when the model calls a retired name, it runs the tool locally under the new name, sends the model a
//        "Repair note", and fills in missing arguments from defaults (task_output gets wait:"exit").
//        This is execution behavior, not a wire transformation.
//
// The reverse proxy has no such premise: params.tools comes from the downstream client, and the proxy has no catalog or retired names.
// Every name in the request is current as far as the proxy is concerned. If names are forcibly rewritten and a client happens to declare
// a tool named tool_search, the declaration will say tool_search while the messages say search_tools.
// The downstream client then cannot dispatch the call using the name it declared (the root cause of issues #36 / #37).
//
// So pass names through unchanged in both directions. If replay of actual legacy CLI sessions is ever needed, use **inbound**
// normalization behind an explicit switch and fill in defaults as well, matching the semantics of resolveToolNameAlias;
// never rewrite names upstream but leave them unchanged downstream.

// The CLI's toWireToolOutput keeps only text blocks and joins them with '\n'.
function toWireToolOutputValue(content) {
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content.filter(c => c && c.type === 'text').map(c => c.text ?? '').join('\n');
  }
  return content == null ? '' : String(content);
}

function tryParseJSON(str) {
  try { return JSON.parse(str); } catch { return {}; }
}

// ── CC NDJSON to OpenAI SSE conversion ────────────────────

function createSseTranslator(model, completionId, created) {
  // Whether a terminal finish event has been seen. The CLI uses the same flag to detect a truncated stream.
  let sawFinish = false;
  let chunkIndex = 0;
  let sentRole = false;
  let finishReason = null;
  let unsupportedFinishReason = null;
  // Only holds finishReason values for upstream connection failures (see the toOpenAIFinishReason comment):
  // Unrecognized finish reasons map to stop and end the stream normally without reaching this branch.
  let usage = null;
  let toolCallIndex = 0;
  const chunkHead = `data: {"id":${JSON.stringify(completionId)},"object":"chat.completion.chunk","created":${created},"model":${JSON.stringify(model)},"choices":[{"index":0,"delta":`;
  const chunkTail = ',"finish_reason":null}]}\n\n';

  return {
    lastCcEvent: '',
    upstreamError: null,
    inputTokens: 0,
    outputTokens: 0,
    cachedInputTokens: 0,
    /** Parse one NDJSON line and return an array of OpenAI chunks. */
    parseLine(line) {
      const trimmed = line.trim();
      if (!trimmed || trimmed === '[DONE]' || trimmed.startsWith(':')) return null;

      let event;
      try { event = JSON.parse(trimmed); } catch { return null; }
      if (!event.type) return null;
      this.lastCcEvent = event.type;

      const out = [];

      switch (event.type) {
        case 'text-start':
        case 'reasoning-start':
        case 'start':
        case 'start-step':
          // Ignore; no user-visible content.
          break;

        case 'text-delta': {
          const text = event.text || event.delta || '';
          if (!text) break;
          const delta = chunkIndex === 0
            ? `{"role":"assistant","content":${JSON.stringify(text)}}`
            : `{"content":${JSON.stringify(text)}}`;
          chunkIndex++;
          sentRole = true;
          out.push(chunkHead + delta + chunkTail);
          break;
        }

        case 'reasoning-delta': {
          const text = event.text || '';
          if (!text) break;
          const delta = chunkIndex === 0
            ? `{"role":"assistant","reasoning_content":${JSON.stringify(text)}}`
            : `{"reasoning_content":${JSON.stringify(text)}}`;
          chunkIndex++;
          out.push(chunkHead + delta + chunkTail);
          break;
        }

        case 'tool-call': {
          const id = event.toolCallId || `call_${Date.now()}_${toolCallIndex}`;
          const name = event.toolName || '';
          const args = typeof event.input === 'string' ? event.input : JSON.stringify(event.input || {});
          const tcEntry = { index: toolCallIndex, id, type: 'function', function: { name, arguments: args } };
          const delta = chunkIndex === 0
            ? { role: 'assistant', content: null, tool_calls: [tcEntry] }
            : { tool_calls: [tcEntry] };
          chunkIndex++;
          toolCallIndex++;
          out.push(makeChunk(completionId, created, model, delta, null, null));
          break;
        }

        case 'finish-step': {
          sawFinish = true;
          if (event.finishReason) finishReason = mapFinishReason(event.finishReason);
          if (event.usage) {
            usage = event.usage;
            this.inputTokens = event.usage.inputTokens ?? 0;
            this.outputTokens = event.usage.outputTokens ?? 0;
            this.cachedInputTokens = event.usage.cachedInputTokens ?? 0;
          }
          break;
        }

        case 'finish': {
          sawFinish = true;
          const fr = toOpenAIFinishReason(finishReason || mapFinishReason(event.finishReason || 'stop'));
          const u = event.totalUsage || usage || {};
          normalizeUsage(u);
          this.inputTokens = u.inputTokens ?? 0;
          this.outputTokens = u.outputTokens ?? 0;
          this.cachedInputTokens = u.cachedInputTokens ?? 0;
          const openaiUsage = u ? {
            prompt_tokens: u.inputTokens ?? 0,
            completion_tokens: u.outputTokens ?? 0,
            total_tokens: (u.inputTokens ?? 0) + (u.outputTokens ?? 0),
            prompt_tokens_details: { cached_tokens: u.cachedInputTokens ?? 0 },
          } : undefined;
          if (OPENAI_FINISH_REASONS.has(fr)) {
            out.push(makeChunk(completionId, created, model, {}, fr, openaiUsage));
          } else {
            // Only the upstream connection failure family remains here (upstream_error; the bare 'error' CC emits when a provider returns an empty
            // response is already mapped to it by mapFinishReason). Writing it to SSE verbatim would make
            // strict clients fail to deserialize the entire stream (GrokZen: unknown variant `error`)
            // and lose the retryable signal. Leave it to incompleteDetail() at the end of the stream to report it as a retryable error.
            // Unrecognized finish reasons ('other' was observed in testing) do not reach this point. toOpenAIFinishReason already maps them
            // to stop because they mean "this turn ended," not "the turn did not complete."
            unsupportedFinishReason = fr;
          }
          break;
        }

        case 'error': {
          const msg = event.error?.message || event.message || 'Unknown error';
          this.upstreamError = mapCcEventError(event);
          // Map before logging, and include the status and retryability supplied by upstream.
          // These are the two fields that matter when diagnosing capacity or rate-limit issues.
          log('warn', 'CC stream error', {
            message: msg,
            upstreamStatus: this.upstreamError.reportedStatus,
            upstreamRetryable: event.error?.isRetryable,
            code: this.upstreamError.code,
            mappedTo: this.upstreamError.status,
          });
          // Don't emit a finish_reason chunk — let the natural stream termination
          // handle it. Otherwise a subsequent finish(tool_calls) would be ignored
          // by downstream agent loops that stop at the first finish_reason.
          break;
        }

        case 'reasoning-end': case 'provider-metadata': case 'tool-input-start': case 'tool-input-delta': case 'tool-input-end': case 'tool-error': case 'text-end':
          // Silent - no user-visible content
          break;
        default:
          log('warn', 'Unknown CC event type', { type: event.type });
          break;
      }

      return out.length > 0 ? out : null;
    },

    /** Return a readable reason if the upstream stream did not finish normally; otherwise return null. */
    incompleteDetail() {
      const standard = incompleteUpstreamDetail(sawFinish, finishReason);
      if (standard) return standard;
      if (!unsupportedFinishReason) return null;
      // Only the upstream connection failure family ('upstream_error') remains here. Use the same wording as for network/connection-error.
      // Keep the last sentence as a safeguard: toOpenAIFinishReason already maps unrecognized finish reasons to stop,
      // so they no longer take this path.
      return unsupportedFinishReason === 'upstream_error'
        ? 'provider reported an upstream connection failure'
        : `provider reported an unsupported finish reason (${unsupportedFinishReason})`;
    },

    /** Get the SSE end marker. */
    getDoneEvent() {
      return 'data: [DONE]\n\n';
    },
  };
}

function makeChunk(id, created, model, delta, finishReason, usage) {
  const chunk = {
    id,
    object: 'chat.completion.chunk',
    created,
    model,
    choices: [{ index: 0, delta, finish_reason: finishReason || null }],
  };
  if (usage) chunk.usage = usage;
  return `data: ${JSON.stringify(chunk)}\n\n`;
}

// normalize CC usage stats:
// - outputTokens=0 → zero everything (anti false billing)
function normalizeUsage(u) {
  if (!u) return;
  const ot = Number(u.outputTokens);
  if (!ot) {  // 0, null, undefined, NaN → zero input + cached (anti false billing)
    u.inputTokens = 0;
    u.cachedInputTokens = 0;
  }
}

// CC's inputTokens is the total, including cache hits, while Anthropic's input_tokens counts only
// uncached tokens. The official SDK comment reads: Total input tokens in a request is the summation of
// `input_tokens`, `cache_creation_input_tokens`, and `cache_read_input_tokens`.
// Forwarding CC's inputTokens directly as input_tokens makes downstream consumers treat the two counts as non-overlapping,
// so adding them yields roughly twice the actual input count (issue #25).
//
// CC already computes inputTokenDetails.noCacheTokens (tests confirmed noCacheTokens + cacheReadTokens
// === inputTokens). Prefer this field and fall back to subtraction if it is missing, so older upstream versions still yield the correct count.
function anthropicInputTokens(usage, noCacheOverride) {
  const u = usage || {};
  if (typeof noCacheOverride === 'number' && noCacheOverride >= 0) return noCacheOverride;
  const noCache = u.inputTokenDetails && u.inputTokenDetails.noCacheTokens;
  if (typeof noCache === 'number' && noCache >= 0) return noCache;
  const cacheRead = u.cachedInputTokens || (u.inputTokenDetails && u.inputTokenDetails.cacheReadTokens) || 0;
  const cacheWrite = (u.inputTokenDetails && u.inputTokenDetails.cacheWriteTokens) || 0;
  return Math.max(0, (u.inputTokens || 0) - cacheRead - cacheWrite);
}

// Upstream finishReason → normalized internal proxy value.
// Match the CLI's normalizeStopReason2 / isNetworkFailureFinish (command-code@1.54.0):
//   tool_use | tool-calls | tool_calls                    → tool_calls
//   length | max_tokens | max_output_tokens
//          | model_context_window_exceeded                → length
//   error | /^(network|connection|upstream)[-_\s]?error$/i → upstream_error
//   pause_turn                                            → pause_turn (unchanged)
// Key point: the 'length' family **includes more than just 'length'**. Both max_output_tokens and
// model_context_window_exceeded mean the output was truncated. Mapping either to stop/end_turn
// misreports a partial answer as complete. Return unknown values unchanged rather than silently mapping them to stop.
// This vocabulary is **internal** only. toOpenAIFinishReason handles those values before they go out (connection failures
// retain their values and become retryable 502s; everything else maps to stop), so clients never see an invalid finish_reason.
//
// Exception: bare 'error' must be mapped to upstream_error. When a provider returns an empty response, Command Code
// emits `finish` + `finishReason:"error"`. This is not a valid passthrough value: returning it unchanged produces an invalid
// OpenAI finish_reason (strict clients fail to deserialize the entire stream) and loses the retryable signal.
function mapFinishReason(reason) {
  const r = String(reason ?? '').trim().toLowerCase();
  if (!r) return 'stop';
  if (r === 'tool-calls' || r === 'tool_calls' || r === 'tool_use') return 'tool_calls';
  if (r === 'length' || r === 'max_tokens'
      || r === 'max_output_tokens' || r === 'model_context_window_exceeded') return 'length';
  if (r === 'error' || /^(?:network|connection|upstream)[-_\s]?error$/.test(r)) return 'upstream_error';
  return r;
}

// The CLI treats both ways an upstream stream can fail to finish normally as retryable 502s:
//   - No finish event in the stream at all: "Stream ended unexpectedly before completion
//     (no finish event) — response was truncated"
//   - The provider reports network/connection/upstream-error: isNetworkFailureFinish
// A null return means the stream ended normally.
//
// sawFinish means upstream sent any completion signal: either a terminal finish or
// finish-step, which this proxy has always handled. ('finish-step' is not in the CLI's event set; see comments throughout proxy.mjs.
// But since the proxy recognizes it, treating it as incomplete would misclassify a valid response as a 502.
// Only flag streams that end without any completion signal.)
function incompleteUpstreamDetail(sawFinish, finishReason) {
  if (!sawFinish) return 'no finish event';
  if (finishReason === 'upstream_error') return 'provider reported an upstream connection failure';
  return null;
}

function incompleteUpstreamError(detail) {
  return {
    status: 502,
    // Include retry_after both in the body and at the top level: sendJSON sends only the body,
    // while sendAnthropicError / sendResponsesError require it as a separate parameter.
    body: {
      error: {
        message: `Upstream stream ended without a completion finish (${detail}) — response was truncated`,
        type: 'upstream_error',
      },
      retry_after: 10,
    },
    retry_after: 10,
  };
}

// ── Error mapping ───────────────────────────────────────
const CC_STATUS_MAP = {
  400: { status: 400, type: 'invalid_request_error' },
  401: { status: 401, type: 'authentication_error' },
  402: { status: 429, type: 'rate_limit_error' },       // payment required → rate limit
  403: { status: 401, type: 'authentication_error' },
  404: { status: 404, type: 'not_found' },
  422: { status: 400, type: 'invalid_request_error' },
  429: { status: 429, type: 'rate_limit_error' },
  500: { status: 502, type: 'upstream_error' },
  502: { status: 502, type: 'upstream_error' },
  503: { status: 503, type: 'temporarily_unavailable' },
};

function mapCcError(ccStatus, ccBody) {
  const mapped = CC_STATUS_MAP[ccStatus] || { status: 502, type: 'upstream_error' };
  let message = `CC API error (${ccStatus})`;
  let rawType = null;
  let rawCode = null;
  let code = null;

  if (ccBody) {
    try {
      const parsed = JSON.parse(ccBody);
      message = parsed.error?.message || parsed.message || message;
      rawType = parsed.error?.type || parsed.type || null;
      rawCode = parsed.error?.code || parsed.code || null;
      // Upstream error body: {"success":false,"error":{"code":"BAD_REQUEST"|"USAGE_EXCEEDED",...}}
      // code is the upstream machine-readable error category (BAD_REQUEST / USAGE_EXCEEDED, etc.). Expose it so downstream SDKs and operators can classify the error.
      code = parsed.error?.code || parsed.code || null;
    } catch {
      message = ccBody.slice(0, 200) || message;
    }
  }

  // Quota / balance / rate limits -> HTTP 429 insufficient_quota for OMP credential rotation
  const isQuota = /insufficient\s+(?:credits|balance)|weekly usage limit|usage_limit_reached|quota\s+(?:exceeded|reached)|free.?usage.?limit|go.?usage.?limit/i.test(message)
    || rawCode === 'insufficient_quota'
    || rawType === 'insufficient_quota';

  if (isQuota) {
    // 402, not 429: OMP's transport (fetchWithRetry) treats 429/408/5xx as
    // locally retryable and sleeps+resends with the SAME key up to 6x before
    // ever trying a sibling credential (~150s wasted hammering a dead key
    // for a 30s retry-after). 402 isn't in that retryable set, so it skips
    // local retry and goes straight to auth-storage credential rotation.
    // OMP's is402BillingCapBody() already recognizes "insufficient_quota"/
    // "quota exceeded" wording on a 402 as a rotatable usage-limit outcome.
    // retry-after-ms still sizes the exclusion window on the credential
    // (30s, not OMP's 30min default) once markUsageLimitReached runs.
    return {
      status: 402,
      body: {
        error: {
          message: `${message} (retry-after-ms=30000)`,
          type: 'insufficient_quota',
          code: 'insufficient_quota',
        },
        retry_after: 30,
      },
    };
  }

  // CC 429 responses may include retry-after.
  if (ccStatus === 429) {
    return {
      status: 429,
      code,
      body: {
        error: { message: `${message} (retry-after-ms=30000)`, type: 'rate_limit_error', ...(code ? { code } : {}) },
        retry_after: 30,
      },
    };
  }

  return { status: mapped.status, code, body: { error: { message, type: mapped.type, ...(code ? { code } : {}) } } };
}

function mapCcEventError(event) {
  const message = event.error?.message || event.message || 'Unknown CC error';
  const code = event.error?.code || event.code || null;
  // In addition to message, upstream error events may carry statusCode / isRetryable.
  // The CLI's readStreamErrorEvent reads these two fields using the following lookup chain:
  //   parseEmbeddedErrorJSON(message)?.status ?? error.statusCode ?? null
  // The original implementation checked only the "<NNN>" prefix in message and always discarded statusCode,
  // so the proxy turned signals to back off and retry, such as 429 / 503, into generic 502 "server errors":
  // clients no longer backed off in response to rate limits, and monitoring misclassified them as backend failures.
  const statusMatch = message.match(/^<(\d{3})>/);
  const reportedStatus = statusMatch
    ? Number(statusMatch[1])
    : (Number.isInteger(event.error?.statusCode) ? event.error.statusCode : null);
  const ccStatus = reportedStatus ?? 502;
  const mapped = CC_STATUS_MAP[ccStatus] || { status: 502, type: 'upstream_error' };

  // Match mapCcError: return 402 when the account balance is exhausted (the OMP transport retries locally only for
  // 429/408/5xx, so 402 goes straight to credential rotation instead of waiting locally and
  // retrying the same depleted key up to 6 times).
  const isQuota = /insufficients+(?:credits|balance)|weekly usage limit|usage_limit_reached|quotas+(?:exceeded|reached)|free.?usage.?limit|go.?usage.?limit/i.test(message)
    || ccStatus === 402;
  if (isQuota) {
    return {
      status: 402,
      body: {
        error: { message: `${message} (retry-after-ms=30000)`, type: 'insufficient_quota', code: 'insufficient_quota' },
        retry_after: 30,
      },
    };
  }

  if (mapped.status === 429) {
    return {
      status: 429,
      code,
      reportedStatus,
      body: { error: { message: `${message} (retry-after-ms=30000)`, type: 'rate_limit_error', ...(code ? { code } : {}) }, retry_after: 30 },
    };
  }

  return { status: mapped.status, code, reportedStatus,
    body: { error: { message, type: mapped.type, ...(code ? { code } : {}) } } };
}

// ── HTTP request handling ──────────────────────────────────

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    const decoder = new StringDecoder('utf8');
    let totalSize = 0;
    let settled = false;
    let drained = 0;
    // After rejecting with 413, switch to drain mode: keep reading and discarding the remaining request body so the keep-alive connection can be reused
    // and the client receives a 413 rather than Connection reset (issue #7).
    // If the client ignores the 413 and keeps uploading past DRAIN_LIMIT, forcibly close the connection rather than consuming bandwidth indefinitely.
    const DRAIN_LIMIT = 32 * 1024 * 1024;
    req.on('data', c => {
      if (settled) {
        drained += c.length;
        if (drained > DRAIN_LIMIT) { try { req.destroy(); } catch {} }
        return;
      }
      totalSize += c.length;
      if (totalSize > MAX_BODY_SIZE) {
        settled = true;
        chunks.length = 0;
        const mb = Math.round(MAX_BODY_SIZE / 1024 / 1024);
        // Reporting only the limit leaves clients guessing how far over it they are. They need that information to decide whether to "split the request" or "request a higher limit".
        // When nginx has proxy_request_buffering enabled, it sends Content-Length, which gives the actual size.
        // Without that header (chunked), report the amount received so far and label it as a lower bound.
        const declared = Number.parseInt(req.headers['content-length'] ?? '', 10);
        const known = Number.isFinite(declared) && declared > 0;
        const bytes = known ? declared : totalSize;
        const sizeNote = ` (body is ${(bytes / 1048576).toFixed(1)}MB${known ? '' : '+'})`;
        log('warn', 'Request body rejected (too large)', {
          path: req.url,
          limitMB: mb,
          bodyMB: +(bytes / 1048576).toFixed(1),
          exact: known,
        });
        const err = new Error(`Request body exceeds ${mb}MB limit${sizeNote}`);
        err.statusCode = 413;
        err.bodyBytes = bytes;
        reject(err);
        return;
      }
      chunks.push(decoder.write(c));
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      try {
        const text = (chunks.length === 1 ? chunks[0] : chunks.join('')) + decoder.end();
        resolve(JSON.parse(text));
      } catch { reject(new Error('Invalid JSON')); }
    });
    req.on('error', e => { if (!settled) { settled = true; reject(e); } });
  });
}

// Downstream backpressure: res.write() returning false means the socket write buffer has exceeded highWaterMark (the consumer cannot keep up).
// Ignoring it lets the upstream stream accumulate in memory without bound. If the client stops reading, RSS grows as upstream data arrives (issue #20).
// Listen for both close and error; otherwise, a client disconnect can leave the request coroutine suspended indefinitely.
// If CLIENT_DRAIN_TIMEOUT_MS > 0, add an idle watchdog that destroys the response on timeout,
// triggering the existing res 'close' handler, which sets aborted=true and aborts the upstream CC request without changes at the call sites.
function waitDrain(res) {
  if (!res.writableNeedDrain) return Promise.resolve();
  return new Promise((resolve) => {
    let timer = null;
    const done = () => {
      res.off('drain', done); res.off('close', done); res.off('error', done);
      if (timer) { clearTimeout(timer); timer = null; }
      resolve();
    };
    res.once('drain', done); res.once('close', done); res.once('error', done);
    if (CLIENT_DRAIN_TIMEOUT_MS > 0) {
      timer = setTimeout(() => {
        log('warn', 'Client stalled on backpressure, dropping connection', {
          path: res.req?.url || '(unknown)',
          timeoutMs: CLIENT_DRAIN_TIMEOUT_MS,
          bufferedBytes: res.writableLength,
        });
        try { res.destroy(); } catch {}
        done();
      }, CLIENT_DRAIN_TIMEOUT_MS);
    }
  });
}

// Upstream read-idle watchdog: reuse a single timer instead of creating a new setTimeout for every chunk and never clearing it.
// Each pending timer retains about 225B in practice. Steady-state retained memory = throughput × timeout window × chunks per response × 225B
// (50 rps × 2000 chunks × 30s ≈ 644MB; the 90s non-streaming window retains about three times as much).
// arm() uses refresh() to restart the window at the start of the current read, preserving the original behavior: the timeout covers only the wait for reader.read().
function createIdleWatchdog(timeoutMs) {
  let rejectFn = null;
  const expired = new Promise((_, reject) => { rejectFn = reject; });
  expired.catch(() => {}); // Avoid unhandledRejection if the timer fires after the read loop exits.
  const timer = setTimeout(() => rejectFn(new Error('STREAM_IDLE_TIMEOUT')), timeoutMs);
  return {
    arm() { timer.refresh(); return expired; },
    dispose() { clearTimeout(timer); },
  };
}

function sendJSON(res, status, data) {
  const headers = { 'Content-Type': 'application/json' };
  if (data && data.retry_after !== undefined) {
    headers['Retry-After'] = String(data.retry_after);
  }
  res.writeHead(status, headers);
  res.end(JSON.stringify(data));
}

// ── Hot-reloading keys ──────────────────────────────────────
// Reload apiKey / fallbackApiKeys from config.json when its mtime changes. Adding a key requires neither a service restart
// nor waiting for a restart window. Other settings are still read only at startup (port changes, for example, still require a restart).
// If parsing fails, keep the last successfully loaded key set so a partially written file cannot wipe the key pool.
const CONFIG_FILE = resolve(__dirname, 'config.json');
let hotKeyCfg = { mtime: -1, apiKey: null, fallback: [] };

function hotKeys() {
  let mtime;
  try { mtime = statSync(CONFIG_FILE).mtimeMs; } catch { return hotKeyCfg; } // No config.json: keep the startup result.
  if (mtime === hotKeyCfg.mtime) return hotKeyCfg;
  try {
    const user = JSON.parse(readFileSync(CONFIG_FILE, 'utf8'));
    hotKeyCfg = {
      mtime,
      apiKey: typeof user.apiKey === 'string' && user.apiKey.trim() ? user.apiKey.trim() : null,
      fallback: Array.isArray(user.fallbackApiKeys) ? user.fallbackApiKeys : [],
    };
  } catch (e) {
    log('warn', 'config.json reload failed, keeping previous keys', { error: e.message });
  }
  return hotKeyCfg;
}

// Ordered fallback key chain: configuration, environment variables, local CLI login, and finally the
// fallbackApiKeys pool from config.json. getFallbackApiKey() returns the first key to preserve behavior for existing callers.
// forwardWithKeyRotation() rotates through the full chain when the upstream rejects a key.
function getFallbackKeyChain() {
  const chain = [];
  const keys = hotKeys();
  const push = (k) => {
    const t = typeof k === 'string' ? k.trim() : '';
    if (t && !chain.includes(t)) chain.push(t);
  };
  push(keys.apiKey);
  push(process.env.CC_API_KEY);
  push(process.env.COMMAND_CODE_API_KEY);
  try {
    const authPath = join(homedir(), '.commandcode', 'auth.json');
    if (existsSync(authPath)) {
      const auth = JSON.parse(readFileSync(authPath, 'utf8'));
      push(auth.apiKey);
    }
  } catch {}
  for (const k of keys.fallback) push(k);
  return chain;
}

function getFallbackApiKey() {
  return getFallbackKeyChain()[0] || null;
}

function getApiKey(headers) {
  // Try Authorization: Bearer header (OpenAI SDK style)
  const auth = headers['authorization'] || headers['Authorization'] || '';
  if (auth.startsWith('Bearer ')) {
    const match = auth.slice(7).match(/user_[a-zA-Z0-9_-]+/);
    if (match) return match[0];
  }
  // Fall back to x-api-key header (Anthropic SDK style)
  const xKey = headers['x-api-key'] || headers['X-Api-Key'] || '';
  if (xKey) {
    const match = xKey.match(/user_[a-zA-Z0-9_-]+/);
    if (match) return match[0];
  }
  return getFallbackApiKey();
}

// ── Fallback key rotation ─────────────────────────────────────
// 401/402/403 are explicit auth/quota statuses. CommandCode also returns
// HTTP 400 (and 429 RATE_LIMITED for the weekly plan limit) for quota exhaustion, so inspect only 400/429 bodies for
// quota markers; ordinary validation 400s must pass through unchanged.
const KEY_ERROR_STATUSES = new Set([401, 402, 403]);
const QUOTA_ERROR_PATTERN = /insufficient[_ ](?:credits|quota)|(?:credits|quota)[ _-]?(?:exhausted|exceeded)|usage[_ ]limit/i;

async function isKeyRejection(response) {
  if (KEY_ERROR_STATUSES.has(response.status)) return true;
  if (response.status !== 400 && response.status !== 429) return false; // 429 RATE_LIMITED = weekly plan limit
  const body = await response.clone().text().catch(() => '');
  return QUOTA_ERROR_PATTERN.test(body);
}

async function forwardWithKeyRotation(ccBody, firstKey, incomingHeaders, signal, promptCacheKey) {
  // requested key, then config fallbackApiKeys, then the OMP credential DB pool (bun only)
  const all = [firstKey];
  for (const k of [...getFallbackKeyChain(), ...poolKeys()]) {
    if (k && !all.includes(k)) all.push(k);
  }
  refreshQuota(all);
  // skip keys recently rejected for quota; if every key is marked dead, just try the requested one
  const now = Date.now();
  const live = orderByQuota(all.filter(k => (exhaustedUntil.get(k) || 0) <= now));
  const chain = live.length ? live : [firstKey];
  let resp = null;
  let key = firstKey;
  for (let i = 0; i < chain.length; i++) {
    key = chain[i];
    await ensureInitialized(key, signal);
    resp = await forwardToCC(ccBody, key, incomingHeaders, signal, promptCacheKey);
    if (resp.ok) { exhaustedUntil.delete(key); break; }
    if (!(await isKeyRejection(resp))) break;
    exhaustedUntil.set(key, Date.now() + KEY_EXHAUSTED_TTL_MS);
    if (i === chain.length - 1) break;
    log('warn', 'Upstream rejected key, rotating to next fallback key', {
      failedKeyPrefix: key.slice(0, 12),
      nextKeyPrefix: chain[i + 1].slice(0, 12),
      status: resp.status,
    });
    await resp.text().catch(() => ''); // Drain discarded responses to keep sockets from hanging.
  }
  return { resp, key };
}

// ── Upstream HTTP(S) proxy (issue #18)────────────────────
// Applies only to requests to the CC upstream (/v1/generate, /provider/v1/models?view=client).
// The local listener, /health, and npm registry version checks bypass the proxy.
//
// Zero dependencies: open a CONNECT tunnel directly, then reuse the same socket with node:https,
// so neither undici nor https-proxy-agent is needed, and engines >=18 is supported.
// Note that Node's native fetch ignores HTTPS_PROXY/HTTP_PROXY. Official support for these environment variables requires
// Node >= 22.21 / 24.5 and NODE_USE_ENV_PROXY=1 (see the README).
const UPSTREAM_PROXY = CFG.upstreamProxy || '';
const PROXY_CONNECT_TIMEOUT_MS = 15000;

// The proxy URL may contain user:pass. Show only host:port in logs and error messages.
// (The README promises "privacy-preserving logs"; printing a password in the startup banner directly violates that promise.)
function redactProxyUrl(raw) {
  if (!raw) return '(direct)';
  try {
    const u = new URL(raw);
    return `${u.protocol}//${u.hostname}${u.port ? ':' + u.port : ''}`;
  } catch {
    return '(invalid upstreamProxy)';
  }
}

function parseProxyUrl(raw) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    // Do not echo the original string: it may contain a password.
    throw new Error('upstreamProxy is not a valid URL (expected http://host:port)');
  }
  if (u.protocol !== 'http:') {
    throw new Error(`upstreamProxy only supports http:// (CONNECT) proxies, got ${u.protocol}//`);
  }
  const auth = u.username
    ? 'Basic ' + Buffer.from(`${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}`).toString('base64')
    : null;
  return { host: u.hostname, port: Number.parseInt(u.port || '80', 10), auth };
}

// Validate at startup: an invalid proxy address should prevent startup rather than cause a 502 on every request.
if (UPSTREAM_PROXY) {
  try {
    parseProxyUrl(UPSTREAM_PROXY);
  } catch (e) {
    log('error', 'Invalid upstreamProxy, refusing to start', {
      error: e.message, value: redactProxyUrl(UPSTREAM_PROXY),
    });
    process.exit(1);
  }
  log('info', 'Upstream requests will go through the configured proxy', {
    proxy: redactProxyUrl(UPSTREAM_PROXY),
  });
}

/** Response headers require string values; Node's set-cookie is an array, so emit each value on a separate line. */
function headersToInit(raw) {
  const out = [];
  for (const [k, v] of Object.entries(raw)) {
    if (Array.isArray(v)) { for (const item of v) out.push([k, String(item)]); }
    else if (v !== undefined) out.push([k, String(v)]);
  }
  return out;
}

/** Send the upstream request through the HTTP proxy and return a fetch-compatible Response (.ok/.status/.text()/.body). */
async function proxyFetch(urlStr, options = {}) {
  const proxy = parseProxyUrl(UPSTREAM_PROXY);
  const u = new URL(urlStr);
  const isTls = u.protocol === 'https:';
  const port = Number.parseInt(u.port || (isTls ? '443' : '80'), 10);
  const target = `${u.hostname}:${port}`;
  const { signal, body } = options;
  const onAbort = (fn) => { if (signal) signal.addEventListener('abort', fn, { once: true }); };

  // 1. CONNECT tunnel: the proxy only forwards raw bytes; this client handles TLS end to end.
  const rawSocket = await new Promise((resolve, reject) => {
    const connectReq = http.request({
      host: proxy.host,
      port: proxy.port,
      method: 'CONNECT',
      path: target,
      headers: { Host: target, ...(proxy.auth ? { 'Proxy-Authorization': proxy.auth } : {}) },
      timeout: PROXY_CONNECT_TIMEOUT_MS,
    });
    connectReq.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        reject(new Error(`upstream proxy CONNECT ${target} failed: HTTP ${res.statusCode}`));
        return;
      }
      resolve(socket);
    });
    connectReq.on('timeout', () => connectReq.destroy(new Error('upstream proxy CONNECT timeout')));
    connectReq.on('error', reject);
    onAbort(() => { try { connectReq.destroy(); } catch {} });
    connectReq.end();
  });

  // 2. Establish TLS over the tunnel, verifying the certificate against the target hostname without downgrading.
  let socket = rawSocket;
  if (isTls) {
    socket = tls.connect({ socket: rawSocket, servername: u.hostname });
    await new Promise((resolve, reject) => {
      socket.once('secureConnect', resolve);
      socket.once('error', reject);
      onAbort(() => { try { socket.destroy(); } catch {} });
    });
  }

  // 3. Reuse the tunnel socket to send the request.
  return await new Promise((resolve, reject) => {
    const mod = isTls ? https : http;
    const req = mod.request({
      host: u.hostname,
      port,
      path: u.pathname + u.search,
      method: options.method || 'GET',
      headers: options.headers || {},
      createConnection: () => socket,
    }, (res) => {
      // Per spec, 204/205/304 cannot have a body, and the Response constructor will throw if given one. Pass null for these two statuses,
      // and drain the connection to keep the tunnel socket from hanging.
      const nullBodyStatus = res.statusCode === 204 || res.statusCode === 205 || res.statusCode === 304;
      if (nullBodyStatus) { try { res.resume(); } catch {} }
      resolve(new Response(nullBodyStatus ? null : Readable.toWeb(res), {
        status: res.statusCode,
        statusText: res.statusMessage,
        headers: headersToInit(res.headers),
      }));
    });
    req.on('error', reject);
    onAbort(() => { try { req.destroy(); } catch {} });
    if (body !== undefined && body !== null) req.write(body);
    req.end();
  });
}

/** Upstream request entry point: use the tunnel if a proxy is configured; otherwise use native fetch (default behavior is unchanged). */
function upstreamFetch(urlStr, options) {
  return UPSTREAM_PROXY ? proxyFetch(urlStr, options) : fetch(urlStr, options);
}

// ── Streaming passthrough ────────────────────────────────────────

// ── Multi-key pool: add keys from the OMP credential store to the rotation. ─────────────────
// The client (OMP) sends only one bearer token. The key pool comes from OMP's credential store (`/login command-code`, one key per line),
// so the process for adding keys is unchanged. Available only under Bun (bun:sqlite); under Node, silently skip the store and use only fallbackApiKeys from config.json.
// Do not retry keys with exhausted quota for KEY_EXHAUSTED_TTL_MS, so requests do not keep trying depleted keys first.
const KEY_POOL_DB = process.env.CC_KEY_POOL_DB || resolve(process.env.HOME || '', '.omp/agent/agent.db');
const KEY_POOL_PROVIDER = process.env.CC_KEY_POOL_PROVIDER || 'command-code';
const KEY_EXHAUSTED_TTL_MS = 30 * 60 * 1000; // ponytail: fixed TTL; credits may refill earlier, we retry after 30min
const exhaustedUntil = new Map(); // key → epoch ms
let poolCache = { at: 0, keys: [] };

function poolKeys() {
  if (!process.versions.bun) return [];
  if (Date.now() - poolCache.at < 30000) return poolCache.keys;
  let keys = [];
  try {
    const { Database } = require('bun:sqlite');
    const db = new Database(KEY_POOL_DB, { readonly: true });
    try {
      keys = db.query("SELECT data FROM auth_credentials WHERE provider = ? AND credential_type = 'api_key' AND disabled_cause IS NULL ORDER BY id").all(KEY_POOL_PROVIDER)
        .map(r => JSON.parse(r.data).key).filter(Boolean);
    } finally { db.close(); }
  } catch (e) {
    if (!poolCache.warned) log('warn', 'Key pool unavailable (single-key mode)', { error: e.message });
    poolCache.warned = true;
  }
  poolCache = { at: Date.now(), keys, warned: poolCache.warned };
  return keys;
}

// ── Quota-aware key selection: use the earliest-expiring quota first (EDF).──────────────
// Subscription quota resets at the end of each billing period with no rollover; purchased quota never expires. The 5h/weekly windows only limit the rate and do not reset balances.
// To minimize waste, use the account whose billing period ends first among those still usable (within window limits and with quota remaining).
// Accounts with only purchased quota go last. The same account stays first until its quota runs out, so the prompt cache does not keep switching.
// Refresh quota information in the background without blocking requests. Keys with unknown quota retain their original order, after usable keys and before unusable ones.
const QUOTA_TTL_MS = 60_000;
const quota = new Map(); // key → { usable, expiresAt }
let quotaAt = 0;
let quotaRefreshing = null;
let lastTopKey = null;

async function fetchQuota(key) {
  const get = (p) => upstreamFetch(`${CFG.apiBase}${p}`, {
    headers: { Authorization: `Bearer ${key}`, 'User-Agent': 'cli', 'x-command-code-version': CC_VERSION, 'x-cli-environment': 'production', 'x-cli-surface': 'cli' },
    signal: AbortSignal.timeout(10000),
  }).then(r => r.ok ? r.json() : null);
  const [c, s] = await Promise.all([get('/v1/billing/credits'), get('/v1/billing/subscriptions')]);
  if (!c?.credits) return null;
  const w = c.windowLimits || {};
  const over = (x) => x && (x.exceeded || x.used >= x.cap);
  const capped = w.limited && (w.exceeded || over(w.fiveHour) || over(w.weekly));
  const plan = (c.credits.monthlyCredits || 0) + (c.credits.freeCredits || 0);
  const periodEnd = Date.parse(s?.data?.currentPeriodEnd) || Infinity;
  if (plan > 0 && !capped) return { usable: true, expiresAt: periodEnd };
  return { usable: (c.credits.purchasedCredits || 0) > 0, expiresAt: Infinity };
}

function refreshQuota(keys) {
  if (quotaRefreshing || Date.now() - quotaAt < QUOTA_TTL_MS) return;
  quotaRefreshing = Promise.all(keys.map(async (k) => {
    const q = await fetchQuota(k).catch(() => null);
    if (q) quota.set(k, q); else quota.delete(k);
  })).finally(() => { quotaAt = Date.now(); quotaRefreshing = null; });
}

function orderByQuota(keys) {
  const rank = (k) => { const q = quota.get(k); return q ? (q.usable ? 0 : 2) : 1; };
  const sorted = [...keys].sort((a, b) =>
    rank(a) - rank(b) || (rank(a) === 0 ? quota.get(a).expiresAt - quota.get(b).expiresAt : 0) || 0);
  if (sorted[0] && sorted[0] !== lastTopKey) {
    lastTopKey = sorted[0];
    const q = quota.get(sorted[0]);
    log('info', 'Preferred key', { keyPrefix: sorted[0].slice(0, 12), expiresAt: q && Number.isFinite(q.expiresAt) ? new Date(q.expiresAt).toISOString() : null });
  }
  return sorted;
}

async function forwardToCC(body, apiKey, incomingHeaders = {}, signal, promptCacheKey) {
  const url = `${CFG.apiBase}/v1/generate`;
  const traceparent = generateTraceparent();
  const sessionId = getSessionId(incomingHeaders, apiKey, promptCacheKey, body);
  // Match the CLI's toWireThreadId: include threadId in the envelope only if it is a valid UUID; otherwise omit the key entirely.
  // Also match the CLI's key order: config, memory, taste, skills, permissionMode, threadId, mode, params
  if (isWireUuid(sessionId)) {
    const ordered = {};
    for (const k of ['config', 'memory', 'taste', 'skills', 'permissionMode']) ordered[k] = body[k];
    ordered.threadId = sessionId;
    for (const k of ['mode', 'promptCache', 'params']) if (k in body) ordered[k] = body[k];
    body = ordered;
  }

  // Match the CLI's buildCommandAuthHeaders: no x-co-flag, and User-Agent is always "cli".
  const headers = {
    'Content-Type': 'application/json',
    'User-Agent': 'cli',
    'x-command-code-version': CC_VERSION,
    'x-cli-environment': 'production',
    'x-cli-surface': 'cli',
    'x-project-slug': slugifyProjectPath(DEVICE_PROFILE.projectDir),
    'x-taste-learning': 'false',
    'x-session-id': sessionId,
    'Authorization': `Bearer ${apiKey}`,
    'traceparent': traceparent,
  };

  if (CFG.zdr || incomingHeaders['x-cmd-zdr'] === '1') {
    headers['x-cmd-zdr'] = '1';
  }

  const response = await upstreamFetch(url, {
    method: 'POST',
    headers,
    body: JSON.stringify(body),
    signal,
  });

  return response;
}

// ── Routing ────────────────────────────────────────────

async function handleChatCompletions(req, res) {
  let openaiReq;
  try {
    openaiReq = await readBody(req);
  } catch (e) {
    if (e.statusCode === 413) {
      sendJSON(res, 413, { error: { message: e.message, type: 'invalid_request_error' } });
      return;
    }
    sendJSON(res, 400, { error: { message: 'Invalid JSON body', type: 'invalid_request_error' } });
    return;
  }

  const apiKey = getApiKey(req.headers);
  const authHdr = req.headers['authorization'] || req.headers['Authorization'] || '';
  log('info', 'Chat completion request received', {
    authHeaderPresent: !!authHdr,
    authHeaderPrefix: authHdr.slice(0, 17),
    resolvedKeyPrefix: apiKey ? apiKey.slice(0, 12) : 'none',
    stream: openaiReq.stream === true,
    model: openaiReq.model,
  });

  if (!apiKey) {
    sendJSON(res, 401, { error: { message: 'Missing API key. Send in Authorization: Bearer <key> or x-api-key header', type: 'auth_error' } });
    return;
  }

  const stream = openaiReq.stream === true;
  const model = openaiReq.model || 'deepseek/deepseek-v4-flash';
  const completionId = `chatcmpl-${randomUUID().slice(0, 12)}`;
  log('info', 'chat request', { key: apiKey.slice(0, 9), model, stream, session: req.headers['x-session-id'] });
  const created = nowUnix();

  // Build the CC request body.
  const ccBody = buildCcRequest(openaiReq);
  // Issue #20: once ccBody is built, prompt_cache_key is the only part of the roughly 20 MB openaiReq object tree still in use.
  // Extract that value, then drop the reference so GC can reclaim this copy sooner. Previously, it stayed alive for the entire request.
  const promptCacheKey = openaiReq.prompt_cache_key;
  openaiReq = null;

  // Use AbortController to actually cancel the CC upstream request when the client disconnects (pi-commandcode-provider mode).
  // Create a new controller for each attempt; an aborted signal cannot be reused.
  let abortController = new AbortController();
  let aborted = false;
  // Initialize it early so the disconnect callback and timeout catch block can reference it safely without a block-scope ReferenceError.
  const startTime = Date.now();
  let bytesReceived = 0; let lastCcEvent = ''; let keepaliveCount = 0; let fullText = '';
  let reader = null;
  let translator = null;
  let attempt = 0;
  let upstreamError = null;   // Upstream semantic error (error event) parsed on the non-streaming path
  let delivered = false;      // Whether this attempt actually delivered a normal response downstream (for post-retry logging and counts)

  // Clean up and account for this attempt's upstream connection before starting the next attempt.
  // Call only if the downstream has not received any bytes. Retries are lossless only before delivery starts.
  const rewindAttempt = async (message, fields) => {
    try { reader?.cancel().catch(() => {}); } catch {}
    try { abortController.abort(); } catch {}
    upstreamRetryStats.rewinds++;
    log('warn', message, {
      path: '/v1/chat/completions',
      model,
      attempt,
      maxAttempts: UPSTREAM_RETRY_MAX + 1,
      elapsedMs: Date.now() - startTime,
      ...fields,
    });
    await sleep(UPSTREAM_RETRY_BASE_MS * attempt);
  };

  // Detect downstream disconnects: abort the CC upstream and log the disconnect. Register the listener unconditionally, exactly once, **before** the retry loop.
  // The initial version of #50 registered it only when attempt === 1 and upstream response headers had arrived. But the first attempt can drop
  // before the headers arrive (the very case retries are meant to handle). That branch is then never reached, leaving all later attempts
  // without a disconnect listener. Upstream calls continue after the client disconnects (wasting quota and driving up QPS), and
  // "delivery to nobody" is incorrectly logged as retry recovered (issue #55).
  // The callback reads abortController, a let binding reassigned on each attempt, so the closure always sees the current attempt's controller.
  // Register it once; retries do not need to reattach it.
  res.on('close', () => {
    if (res.writableEnded) return; // Normal completion, not a disconnect
    aborted = true;
    const reason = lastCcEvent?.startsWith('tool-input') ? 'tool-input-silent-timeout'
      : lastCcEvent?.includes('delta') ? 'streaming-active-disconnect'
      : 'client-hangup';
    abortController.signal.aborted || log('warn', 'Client disconnected', {
      path: '/v1/chat/completions',
      model, completionId, reason,
      streaming: stream,
      elapsedMs: Date.now() - startTime,
      bytesSent: bytesReceived,
      lastCcEvent: lastCcEvent || '(none)',
      keepaliveCount,
      inputTokens: translator?.inputTokens ?? 0,
      outputTokens: translator?.outputTokens ?? 0,
      cachedInputTokens: translator?.cachedInputTokens ?? 0,
    });
    if (!abortController.signal.aborted) {
      // Try to send a final usage=0 chunk before disconnecting so the downstream does not estimate token usage itself.
      try {
        res.write(`data: ${JSON.stringify({
          id: completionId,
          object: 'chat.completion.chunk',
          created,
          model,
          choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
          usage: { prompt_tokens: 0, completion_tokens: 0, total_tokens: 0, prompt_tokens_details: { cached_tokens: 0 } },
        })}\n\n`);
        res.write('data: [DONE]\n\n');
      } catch {}
      try { abortController.abort(); } catch {}
    }
  });

  // Retry loop for transient upstream disconnects: retry only on a transport-layer disconnect and only if no bytes have been written
  // downstream. The normal path hits break on the first iteration. Keep the loop body's original indentation and layout to minimize the diff.
  attemptLoop: for (attempt = 1; attempt <= UPSTREAM_RETRY_MAX + 1; attempt++) {
  // The client disconnected during backoff. With the downstream gone, another upstream call would just waste quota.
  if (attempt > 1 && aborted) {
    log('info', 'Upstream retry abandoned (client disconnected during backoff)', {
      path: '/v1/chat/completions', model, attempt, elapsedMs: Date.now() - startTime,
    });
    return;
  }
  // At the start of each attempt, reset the request state (the previous attempt may have been interrupted or failed midway).
  abortController = new AbortController();
  bytesReceived = 0; lastCcEvent = ''; keepaliveCount = 0; fullText = '';
  reader = null; translator = null; upstreamError = null; delivered = false;

  try {
    // Forward to the CC API, passing client headers to extract the session ID. Initialize the fingerprint
    // for each candidate key in the rotation helper. Automatically move to the next key if the upstream rejects it with 401/402/403.
    const { resp: ccResponse, key: activeKey } = await forwardWithKeyRotation(ccBody, apiKey, req.headers, abortController.signal, promptCacheKey);

    if (!ccResponse.ok) {
      const errorText = await ccResponse.text().catch(() => '');
      log('error', 'CC API error', {
        keyPrefix: activeKey ? activeKey.slice(0, 12) : 'none',
        status: ccResponse.status,
        body: summarizeUpstreamError(errorText),
      });
      const mapped = mapCcError(ccResponse.status, errorText);
      log('error', 'CC API error', { status: ccResponse.status, key: apiKey.slice(0, 9), bodyBytes: JSON.stringify(ccBody).length, code: mapped.code, body: summarizeUpstreamError(errorText) });
      sendJSON(res, mapped.status, mapped.body);
      return;
    }

    if (stream) {
      // ── Streaming response ──
      translator = createSseTranslator(model, completionId, created);
      let buffer = '';
      let started = false; // Defer sending the 200 headers. On timeout or output=0, return a JSON 429/502 response so the SDK retries automatically.
      const decoder = new TextDecoder();
      reader = ccResponse.body.getReader();

      const idle = createIdleWatchdog(STREAM_IDLE_TIMEOUT_MS);
      try {
        while (true) {
          const result = await Promise.race([reader.read(), idle.arm()]);
          const { done, value } = result;
          if (done) break;
          if (aborted) break;
          bytesReceived += value.length;

          const chunkText = decoder.decode(value, { stream: true });
          buffer += chunkText;
          // Split only if the new data contains a newline: the buffer never retains a '\n', so no newline means no complete line.
          // Avoid repeatedly splitting the entire buffer as a very long single line grows (a large tool-call or tool_result): O(n²) → O(n).
          let lines = [];
          if (chunkText.indexOf('\n') !== -1) {
            lines = buffer.split('\n');
            buffer = lines.pop() || '';
          }

          let hadOutput = false;
          let pending = '';
          for (const line of lines) {
            const events = translator.parseLine(line);
            if (events) {
              if (!started) {
                res.writeHead(200, {
                  'Content-Type': 'text/event-stream',
                  'Cache-Control': 'no-cache',
                  'Connection': 'keep-alive',
                  'X-Accel-Buffering': 'no',
                });
                started = true;
              }
              for (const evt of events) pending += evt;
              hadOutput = true;
            }
            if (translator.lastCcEvent) lastCcEvent = translator.lastCcEvent;
          }
          if (pending && !res.write(pending)) await waitDrain(res);
          // Send keepalives during silent events to prevent the client from timing out and disconnecting.
          if (started && !hadOutput) {
            try { if (!res.write(': keepalive\n\n')) await waitDrain(res); keepaliveCount++; } catch {}
          }
        }

        if (!aborted) {
          // Reset the consecutive timeout count after a successful request.
          consecutiveTimeouts = 0;
          // Process the remaining buffer.
          if (buffer.trim()) {
            const events = translator.parseLine(buffer);
            if (events) {
              if (!started) started = true;
              if (!res.write(events.join(''))) await waitDrain(res);
            }
          }
          if (translator.upstreamError) {
            if (!started) {
              sendJSON(res, translator.upstreamError.status, translator.upstreamError.body);
              return;
            }
            try { res.write(`data: ${JSON.stringify(translator.upstreamError.body)}\n\n`); } catch {}
          // The upstream did not finish normally (no finish event or the provider reported a connection failure):
          // Do not invent a finish_reason and send [DONE]. That would misreport a truncated response as complete.
          // Match the CLI: treat all such cases as retryable 502 errors.
          // Check this before checking for zero output. If the upstream never sent finish, "no finish event" is the root cause.
          // Zero output is just a symptom, and reporting 429 would mask the real cause.
          } else if (translator.incompleteDetail()) {
            const detail = translator.incompleteDetail();
            // A peer FIN (clean close without a finish event) is the same kind of transient disconnect as an RST. If no bytes have been sent
            // downstream, retry internally first rather than returning 502 and making the downstream resend the entire context.
            if (!started && !aborted && attempt <= UPSTREAM_RETRY_MAX) {
              await rewindAttempt('Upstream stream ended incomplete before first byte - retrying', { reason: detail });
              continue attemptLoop;
            }
            log('warn', 'Upstream stream incomplete', { path: '/v1/chat/completions', reason: detail });
            const err = incompleteUpstreamError(detail);
            try { if (!abortController.signal.aborted) abortController.abort(); } catch {}
            if (!started) { sendJSON(res, err.status, err.body); return; }
            try { res.write(`data: ${JSON.stringify(err.body)}\n\n`); } catch {}
          // Treat zero output tokens as an error to prevent incorrect downstream billing.
          } else if (translator.outputTokens === 0) {
            try { if (!abortController.signal.aborted) abortController.abort(); } catch {}
            if (!started) {
              sendJSON(res, 429, { error: { message: 'Empty response from upstream (zero output tokens)', type: 'rate_limit_error' }, retry_after: 10 });
              return;
            }
            try { res.write(`data: ${JSON.stringify({ error: { message: 'Empty response from upstream (zero output tokens)', type: 'rate_limit_error' }, retry_after: 10 })}\n\n`); } catch {}
          } else {
            if (!started) {
              res.writeHead(200, {
                'Content-Type': 'text/event-stream',
                'Cache-Control': 'no-cache',
                'Connection': 'keep-alive',
                'X-Accel-Buffering': 'no',
              });
              started = true;
            }
            res.write(translator.getDoneEvent());
            delivered = true;
          }
        }
      } catch (e) {
        if (aborted) {
          // The client has disconnected. Only clean up (the close handler already called abortController.abort()).
          // cancel() returns a promise. If its rejection is not handled, a connection already closed by the peer can cause an UnhandledPromiseRejection.
          try { reader.cancel().catch(() => {}); } catch {}
        } else if (e.message === 'STREAM_IDLE_TIMEOUT') {
          log('warn', 'Stream idle timeout', {
            path: '/v1/chat/completions',
            model,
            streaming: true,
            timeoutMs: STREAM_IDLE_TIMEOUT_MS,
            elapsedMs: Date.now() - startTime,
            id: completionId,
            bytesReceived,
            lastCcEvent: lastCcEvent || '(none)',
            inputTokens: translator.inputTokens,
            outputTokens: translator.outputTokens,
            cachedInputTokens: translator.cachedInputTokens,
          });
          try { reader.cancel().catch(() => {}); } catch {}
          try { abortController.abort(); } catch {} // Abort the CC upstream to avoid wasting tokens.
          consecutiveTimeouts++;
          const timeoutMsg = consecutiveTimeouts >= TIMEOUT_REDUCE_CONTEXT_THRESHOLD
            ? 'Response timeout - try reducing context length (summarize earlier messages)'
            : 'Response timeout - request timed out';
          if (!started) {
            sendJSON(res, 429, { error: { message: timeoutMsg, type: 'rate_limit_error', input_tokens: 0 }, retry_after: 5 });
            return;
          }
          if (!res.writableEnded) {
            // Use end(), not destroy(): res.write is asynchronous, and calling destroy immediately afterward discards any unflushed
            // data and sends an RST. When the reverse proxy sees the upstream connection reset, it either returns 502 or lets
            // the client see a connection error. This is one cause of "slow streaming + intermittent 502s".
            // end() sends the error event through the SSE stream before sending FIN, so the client SDK can treat it as retryable.
            // If the downstream has stalled (neither reading nor disconnecting), the CLIENT_DRAIN_TIMEOUT_MS path handles it.
            try { res.end(`data: ${JSON.stringify({ error: { message: timeoutMsg, type: 'rate_limit_error' }, retry_after: 5 })}\n\n`); } catch {}
          }
        // Do not retry once an upstream semantic error (429/503, etc.) has been parsed: it was passed down intentionally, and retrying would swallow it.
        } else if (!started && !aborted && !translator?.upstreamError
                   && attempt <= UPSTREAM_RETRY_MAX && isRetryableUpstreamError(e)) {
          // Transient transport disconnect before any bytes have been written downstream -> retry silently inside the proxy, with no visible effect downstream.
          await rewindAttempt('Upstream stream terminated before first byte - retrying', {
            message: e.message,
            cause: e.cause?.code || e.cause?.message || '(none)',
          });
          continue attemptLoop;
        } else {
          // Do not let a transport error override a parsed semantic error: reporting "insufficient upstream capacity" as "proxy down" is misleading.
          if (translator?.upstreamError && !started) {
            log('warn', 'Upstream terminated after a parsed semantic error', { message: e.message });
            try { abortController.abort(); } catch {}
            sendJSON(res, translator.upstreamError.status, translator.upstreamError.body);
            return;
          }
          log('error', 'Stream error', { message: e.message });
          try { abortController.abort(); } catch {} // Abort the upstream CC request.
          if (!started) {
            sendJSON(res, 502, { error: { message: `Upstream error: ${e.message}`, type: 'proxy_error', input_tokens: 0 }, retry_after: 10 });
            return;
          }
          if (!res.writableEnded) {
            try { res.write(`data: ${JSON.stringify({ error: { message: e.message, type: 'proxy_error' } })}\n\n`); } catch {}
          }
        }
      } finally {
        idle.dispose();
      }

      if (!res.writableEnded) res.end();
    } else {
      // ── Non-streaming response (buffer the full NDJSON).──
      let reasoningContent = '';
      let finishReason = 'stop';
      let sawFinish = false;
      let usage = null;
      let toolCalls = null;

      reader = ccResponse.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';

      const processLines = () => {
        const lines = buf.split('\n');
        buf = lines.pop() || '';
        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed || trimmed === '[DONE]' || trimmed.startsWith(':')) continue;
          try {
            const event = JSON.parse(trimmed);
            switch (event.type) {
              case 'text-delta': lastCcEvent = event.type; fullText += event.text || ''; break;
              case 'reasoning-delta': lastCcEvent = event.type; reasoningContent += event.text || ''; break;
              case 'tool-call':
                lastCcEvent = event.type;
                toolCalls = toolCalls || [];
                toolCalls.push({
                  id: event.toolCallId || ('call_' + randomUUID().slice(0, 8)),
                  type: 'function',
                  function: {
                    name: event.toolName || '',
                    arguments: typeof event.input === 'string' ? event.input : JSON.stringify(event.input || {}),
                  },
                });
                break;
              case 'finish-step':
              case 'finish':
                lastCcEvent = event.type;
                sawFinish = true;
                finishReason = mapFinishReason(event.finishReason || 'stop');
                if (event.totalUsage) usage = event.totalUsage;
                break;
              case 'error':
                lastCcEvent = event.type;
                upstreamError = mapCcEventError(event);
                log('warn', 'CC stream error (non-stream)', {
                  message: event.error?.message || event.message,
                  upstreamStatus: upstreamError.reportedStatus,
                  upstreamRetryable: event.error?.isRetryable,
                  code: upstreamError.code,
                  mappedTo: upstreamError.status,
                });
                break;
              // Events with no content: keep this list in sync with the streaming translator's ignore list.
              // text-start / start / start-step / reasoning-start were previously recognized only on the streaming path.
              // On the non-streaming path, they fell through to default and logged 'Unknown CC event type'. The upstream sends them in every response,
              // so they flooded production logs. They carry no content of their own (content is in text-delta) and are just noise.
              case 'text-start': case 'text-end': case 'start': case 'start-step':
              case 'reasoning-start': case 'reasoning-end':
              case 'provider-metadata': case 'tool-input-start': case 'tool-input-delta': case 'tool-input-end':
              case 'tool-error':
                // Silent - no user-visible content
                break;
              default:
                log('warn', 'Unknown CC event type', { type: event.type });
                break;
            }
          } catch {}
        }
      };

      const idle = createIdleWatchdog(NONSTREAM_IDLE_TIMEOUT_MS);
      // Disarm the watchdog even if the read loop throws (transient disconnect); otherwise each failed attempt leaves an armed timer behind,
      // and those timers pile up during retries (the streaming path's finally block already handles this).
      try {
        while (true) {
          const result = await Promise.race([reader.read(), idle.arm()]);
          const { done, value } = result;
          if (done) break;
          bytesReceived += value.length;
          const chunkText = decoder.decode(value, { stream: true });
          buf += chunkText;
          // No newline means no complete line, so skip the full split (see the corresponding comment in the streaming section of handleChatCompletions).
          if (chunkText.indexOf('\n') !== -1) processLines();
        }
      } finally {
        idle.dispose();
      }
      processLines();

      if (upstreamError) {
        sendJSON(res, upstreamError.status, upstreamError.body);
        return;
      }

      // The upstream did not reach finish normally. Match the CLI: treat this as a retryable 502 instead of reporting success.
      const incomplete = incompleteUpstreamDetail(sawFinish, finishReason);
      if (incomplete) {
        // No bytes have been written downstream yet (headers have not been sent on the non-streaming path) -> treat it like a transient transport disconnect and retry first.
        if (!aborted && !upstreamError && attempt <= UPSTREAM_RETRY_MAX) {
          await rewindAttempt('Upstream stream ended incomplete before first byte - retrying', { reason: incomplete });
          continue attemptLoop;
        }
        log('warn', 'Upstream stream incomplete', { path: '/v1/chat/completions', reason: incomplete });
        const err = incompleteUpstreamError(incomplete);
        try { if (!abortController.signal.aborted) abortController.abort(); } catch {}
        sendJSON(res, err.status, err.body);
        return;
      }

      // Record zero output tokens as an error to prevent incorrect downstream billing.
      if ((usage?.outputTokens ?? 0) === 0) {
        try { if (!abortController.signal.aborted) abortController.abort(); } catch {}
        sendJSON(res, 429, { error: { message: 'Empty response from upstream (zero output tokens)', type: 'rate_limit_error' }, retry_after: 10 });
        return;
      }

      consecutiveTimeouts = 0;
      sendJSON(res, 200, {
        id: completionId,
        object: 'chat.completion',
        created,
        model,
        choices: [{
          index: 0,
          message: Object.assign(
            { role: 'assistant', content: fullText || null },
            toolCalls ? { tool_calls: toolCalls } : {},
            reasoningContent ? { reasoning_content: reasoningContent } : {},
          ),
          finish_reason: toOpenAIFinishReason(finishReason),
        }],
    usage: (() => {
      if (!usage) usage = {};
      normalizeUsage(usage);
      return {
        prompt_tokens: usage.inputTokens ?? 0,
        completion_tokens: usage.outputTokens ?? 0,
        total_tokens: (usage.inputTokens ?? 0) + (usage.outputTokens ?? 0),
        prompt_tokens_details: { cached_tokens: usage.cachedInputTokens ?? 0 },
      };
    })(),
      });
      delivered = true;
    }
    // Count the retry as recovered only if this attempt actually delivered a valid response.
    // An attempt that sent an error downstream (502/429) must not be counted as recovered.
    if (attempt > 1 && delivered) {
      upstreamRetryStats.recovered++;
      log('info', 'Upstream retry recovered', {
        path: '/v1/chat/completions', model, attempt, elapsedMs: Date.now() - startTime,
      });
    }
    break attemptLoop;   // This attempt has been fully handled, either successfully or by returning the appropriate semantic error.
  } catch (e) {
    if (abortController.signal.aborted) {
      log('warn', 'Request cancelled (client disconnected before CC response)', {
        path: '/v1/chat/completions',
        model,
        completionId,
      });
      return; // The downstream client disconnected: do not retry (res is closed).
    } else if (e.message === 'STREAM_IDLE_TIMEOUT') {
      log('warn', 'Stream idle timeout', {
        path: '/v1/chat/completions',
        model,
        streaming: false,
        timeoutMs: NONSTREAM_IDLE_TIMEOUT_MS,
        elapsedMs: Date.now() - startTime,
        id: completionId,
        bytesReceived,
        lastCcEvent: lastCcEvent || '(none)',
        partialLen: fullText ? fullText.length : 0,
      });
      try { reader?.cancel().catch(() => {}); } catch {}
      try { abortController.abort(); } catch {} // Abort the upstream CC request.
      consecutiveTimeouts++;
      const timeoutMsg = consecutiveTimeouts >= TIMEOUT_REDUCE_CONTEXT_THRESHOLD
        ? 'Response timeout - try reducing context length (summarize earlier messages)'
        : 'Response timeout - request timed out';
      res.setHeader('Retry-After', '5');
      sendJSON(res, 429, { error: { message: timeoutMsg, type: 'rate_limit_error', input_tokens: 0 }, retry_after: 5 });
      return; // The timeout has already been reported as such downstream. The downstream client decides whether to retry; the proxy does not.
    // Do not retry once an upstream semantic error (429/503, etc.) has been parsed: it was passed down intentionally, and retrying would swallow it.
    } else if (!res.headersSent && !aborted && !upstreamError && !translator?.upstreamError
               && attempt <= UPSTREAM_RETRY_MAX && isRetryableUpstreamError(e)) {
      // Transient transport disconnect before any bytes have been written downstream -> retry silently inside the proxy, with no visible effect downstream.
      await rewindAttempt('Upstream error before first byte - retrying', {
        message: e.message,
        cause: e.cause?.code || e.cause?.message || '(none)',
      });
      continue attemptLoop;
    } else {
      // Do not let a transport error override a parsed semantic error: reporting "insufficient upstream capacity" as "proxy down" is misleading.
      const semantic = upstreamError || translator?.upstreamError;
      if (semantic && !res.headersSent) {
        log('warn', 'Upstream terminated after a parsed semantic error', { message: e.message });
        try { abortController.abort(); } catch {}
        sendJSON(res, semantic.status, semantic.body);
        return;
      }
      log('error', 'Upstream error', { message: e.message });
      try { abortController.abort(); } catch {} // Abort the upstream CC request.
      sendJSON(res, 502, { error: { message: `Upstream error: ${e.message}`, type: 'proxy_error', input_tokens: 0 }, retry_after: 10 });
      return;
    }
  }
  }   // ← end of attemptLoop
}

// ── Anthropic /v1/messages protocol translation. ─────────────────

function mapAnthropicStopReason(finishReason) {
  switch (finishReason) {
    case 'tool_calls': return 'tool_use';
    case 'length': return 'max_tokens';
    case 'stop': return 'end_turn';
    // Pass Anthropic's native enum value through unchanged: it means "this turn is paused, and more content is coming."
    // Mapping it to end_turn would make the downstream client treat a partial answer as complete (the CLI handles this by automatically continuing,
    // but the proxy does not, so it must pass the signal through rather than swallow it).
    case 'pause_turn': return 'pause_turn';
    case 'refusal': return 'refusal';
    default: return 'end_turn';
  }
}

// OpenAI's finish_reason only supports stop | length | tool_calls | content_filter | function_call.
// pause_turn has no equivalent: mapping it to 'stop' falsely reports completion (the very issue being fixed).
// Mapping it to 'length' at least conveys that the output is incomplete, so downstream truncation handling works as intended.
const OPENAI_FINISH_REASONS = new Set(['stop', 'length', 'tool_calls', 'content_filter', 'function_call']);

// Map normalized internal values to OpenAI finish_reason values safe to expose. This must be a **total function**: if any nonstandard value
// is written as-is to an SSE / JSON body, strict clients (GrokZen's FinishReason is an enum with no fallback)
// will reject the entire stream as a deserialization failure and discard the answer that has already been streamed.
//
// Three unknown values, handled two ways:
//   - upstream_error: the upstream connection failure family. Preserve the value: at the end of the stream, incompleteDetail() /
//     incompleteUpstreamDetail() report it as a retryable 502, preserving its semantics.
//   - All other unrecognized values ('other' in testing): the upstream **did send** finish, but the reason is outside the standard
//     vocabulary. The AI SDK maps unrecognized finish_reason values to other, whereas "no completion signal received"
//     is classified as error in the same implementation. These are distinct cases. The proxy's other two protocol endpoints already
//     make this distinction (mapAnthropicStopReason in /v1/messages defaults to end_turn, and
//     /v1/responses at line 3152 rejects only no finish / upstream_error; everything else goes through
//     response.completed). Map these values to stop here for consistency. The chat path previously mapped them to a retryable 502 and
//     wrote response was truncated, misreporting "completed with an unknown reason" as "incomplete" and needlessly discarding
//     an entire answer (if the provider consistently returns other, the turn fails once the retry limit is reached).
function toOpenAIFinishReason(finishReason) {
  if (finishReason === 'pause_turn') return 'length';
  if (finishReason === 'upstream_error') return finishReason;
  if (OPENAI_FINISH_REASONS.has(finishReason)) return finishReason;
  log('warn', 'Unrecognized upstream finish reason', { reason: String(finishReason), mappedTo: 'stop' });
  return 'stop';
}

// Generate a Claude-format fake signature for thinking blocks.
// Anthropic validates thinking signatures cryptographically; third-party
// proxies cannot mint valid ones. Claude Code's shallow check only requires
// base64 starting with 'E' (single-layer) / 'R' (double-layer) with payload
// first byte 0x12 — this satisfies that, letting CC display thinking.
// The payload is derived from the thinking text so each block's signature
// differs (closer to spec, avoids identical-signature quirks).
function fakeThinkingSignature(thinkingText) {
  const seed = crypto.createHash('sha256').update(thinkingText || 'dsh-proxy-thinking').digest().subarray(0, 64);
  const raw = Buffer.concat([Buffer.from([0x12, seed.length]), seed]);
  return raw.toString('base64');
}

function buildAnthropicResponse(model, fullText, toolCalls, finishReason, usage, thinkingText) {
  const content = [];
  if (thinkingText) content.push({ type: 'thinking', thinking: thinkingText, signature: fakeThinkingSignature(thinkingText) });
  if (fullText) content.push({ type: 'text', text: fullText });
  if (toolCalls) {
    for (const tc of toolCalls) {
      let input = {};
      try { input = JSON.parse(tc.function.arguments); } catch { input = {}; }
      content.push({ type: 'tool_use', id: tc.id, name: tc.function.name, input });
    }
  }
  return {
    id: `msg_${randomUUID().slice(0, 12)}`,
    type: 'message',
    role: 'assistant',
    model,
    content,
    stop_reason: mapAnthropicStopReason(finishReason || 'stop'),
    stop_sequence: null,
    usage: (() => {
      normalizeUsage(usage || {});
      // If CC doesn't report usage, estimate output tokens from content length so the client doesn't display or record 0.
      const estOut = Math.max(1,
        Math.ceil(((fullText || '').length + (thinkingText || '').length) / 4) + (toolCalls ? toolCalls.length * 20 : 0));
      return {
        // input_tokens counts only uncached input (Anthropic semantics). Add cache_* to get total input.
        input_tokens: anthropicInputTokens(usage),
        output_tokens: usage?.outputTokens || estOut,
        cache_creation_input_tokens: usage?.inputTokenDetails?.cacheWriteTokens ?? 0,
        cache_read_input_tokens: usage?.cachedInputTokens ?? 0,
      };
    })(),
  };
}

function convertAnthropicToOpenAI(anthropicReq) {
  // 1. Extract system prompt (top-level, not in messages array)
  let systemPrompt = '';
  let systemBlocks = null;
  if (anthropicReq.system) {
    if (typeof anthropicReq.system === 'string') {
      systemPrompt = anthropicReq.system;
    } else if (Array.isArray(anthropicReq.system)) {
      // Preserve cache_control: buildCcRequest needs a block array to pass along cache breakpoints (the CLI's params.system is a block array).
      systemBlocks = anthropicReq.system
        .filter(b => b && b.type === 'text')
        .map(b => {
          const blk = { type: 'text', text: b.text ?? '' };
          if (b.cache_control) blk.cache_control = b.cache_control;
          return blk;
        });
      systemPrompt = systemBlocks.map(b => b.text).join('\n');
    }
  }

  // 2. Build tool name map + convert messages
  const toolNameFromId = {};
  const openaiMessages = [];

  if (systemPrompt) {
    openaiMessages.push({ role: 'system', content: systemBlocks && systemBlocks.length ? systemBlocks : systemPrompt });
  }

  const messages = anthropicReq.messages || [];
  for (const msg of messages) {
    if (msg.role === 'assistant') {
      let textContent = '';
      // Anthropic thinking blocks carry reasoning and must be converted to reasoning_content
      // for buildCcRequest to send back; otherwise CC rejects the request because reasoning is missing.
      let thinkingContent = '';
      const textParts = [];
      let textHasCache = false;
      const toolCalls = [];
      const blocks = Array.isArray(msg.content) ? msg.content : [{ type: 'text', text: msg.content || '' }];
      for (const block of blocks) {
        if (block.type === 'text') {
          textContent += block.text || '';
          const part = { type: 'text', text: block.text || '' };
          if (block.cache_control) { part.cache_control = block.cache_control; textHasCache = true; }
          textParts.push(part);
        } else if (block.type === 'thinking') {
          thinkingContent += block.thinking || '';
        } else if (block.type === 'tool_use') {
          toolNameFromId[block.id] = block.name;
          toolCalls.push({
            id: block.id,
            type: 'function',
            function: {
              name: block.name,
              arguments: JSON.stringify(block.input || {}),
            },
          });
        }
      }
      const assistantMsg = { role: 'assistant', content: (textParts.length > 1 || textHasCache) ? textParts : (textContent || null) };
      if (thinkingContent) assistantMsg.reasoning_content = thinkingContent;
      if (toolCalls.length > 0) assistantMsg.tool_calls = toolCalls;
      openaiMessages.push(assistantMsg);
    } else if (msg.role === 'user') {
      let textContent = '';
      // Keep parts in their original order (text / image_url), matching the CLI's toWireMessages.
      const parts = [];
      let textHasCache = false;
      const toolResults = [];
      if (typeof msg.content === 'string') {
        textContent = msg.content;
      } else if (Array.isArray(msg.content)) {
        for (const block of msg.content) {
          if (block.type === 'text') {
            textContent += block.text || '';
            const part = { type: 'text', text: block.text || '' };
            if (block.cache_control) { part.cache_control = block.cache_control; textHasCache = true; }
            parts.push(part);
          } else if (block.type === 'image') {
            // Anthropic image blocks: { type:'image', source:{ type:'base64', media_type, data } } or source.url
            const s = block.source || {};
            const url = s.type === 'base64' && s.data
              ? `data:${s.media_type || 'image/png'};base64,${s.data}`
              : (s.url || '');
            if (url) parts.push({ type: 'image_url', image_url: { url } });
          } else if (block.type === 'tool_result') {
            toolResults.push(block);
          }
        }
      }
      if (textContent) {
        // Buffer the text and enqueue tool_result first: OpenAI requires tool messages to immediately follow the assistant's
        // tool_calls, so text from the same user message must come after the tool results.
      }
      for (const tr of toolResults) {
        const toolContent = typeof tr.content === 'string' ? tr.content
          : Array.isArray(tr.content) ? tr.content.map(c => c.text || '').join('\n')
          : String(tr.content || '');
        // In OpenAI semantics, name is optional on tool messages. When resuming a session, for example, tool_use_id may
        // have no matching assistant tool_use (the client trimmed the history). Don't force an empty name,
        // so upstream CC doesn't report "Tool result is missing" (issue #15).
        const toolMsg = { role: 'tool', tool_call_id: tr.tool_use_id, content: toolContent };
        if (toolNameFromId[tr.tool_use_id]) toolMsg.name = toolNameFromId[tr.tool_use_id];
        openaiMessages.push(toolMsg);
      }
      if (parts.length || textContent) {
        // Keep a single plain-text block as a string (wire format unchanged). Use a block array for multiple blocks, cache breakpoints, or images (matching the CLI).
        // Note: When content is a string, parts is empty. Check textContent for emptiness or the entire message will be dropped.
        const singleText = parts.length <= 1 && (parts.length === 0 || parts[0].type === 'text') && !textHasCache;
        openaiMessages.push({ role: 'user', content: singleText ? textContent : parts });
      }
    }
  }

  // 3. Build OpenAI request
  const openaiReq = {
    model: anthropicReq.model || 'deepseek/deepseek-v4-flash',
    messages: openaiMessages,
    max_tokens: anthropicReq.max_tokens || 64000,
    stream: anthropicReq.stream === true,
  };

  // 4. Map tools
  if (anthropicReq.tools && anthropicReq.tools.length > 0) {
    openaiReq.tools = anthropicReq.tools.map(t => ({
      type: 'function',
      function: {
        name: t.name,
        description: t.description || '',
        parameters: t.input_schema || { type: 'object', properties: {} },
      },
    }));
  }

  // 5. Map tool_choice
  if (anthropicReq.tool_choice) {
    const tc = anthropicReq.tool_choice;
    if (tc.type === 'auto' || tc.type === undefined) {
      openaiReq.tool_choice = 'auto';
    } else if (tc.type === 'any') {
      openaiReq.tool_choice = 'required';
    } else if (tc.type === 'tool') {
      openaiReq.tool_choice = { type: 'function', function: { name: tc.name } };
    } else if (tc.type === 'none') {
      openaiReq.tool_choice = 'none';
    }
  }

  // 6. Optional params
  if (anthropicReq.temperature !== undefined) openaiReq.temperature = anthropicReq.temperature;
  if (anthropicReq.top_p !== undefined) openaiReq.top_p = anthropicReq.top_p;
  if (anthropicReq.stop_sequences) openaiReq.stop = anthropicReq.stop_sequences;
  if (anthropicReq.metadata?.user_id) openaiReq.user = anthropicReq.metadata.user_id;

  // 7. Anthropic thinking → reasoning_effort (standard LiteLLM mapping)
  if (anthropicReq.thinking) {
    const t = anthropicReq.thinking;
    if (t.type === 'disabled' || t.type === 'none') {
      // Do not send reasoning_effort.
    } else if (t.type === 'adaptive') {
      openaiReq.reasoning_effort = t.effort ?? 'medium';
    } else if (t.budget_tokens !== undefined) {
      if (t.budget_tokens >= 10000) openaiReq.reasoning_effort = 'high';
      else if (t.budget_tokens >= 5000) openaiReq.reasoning_effort = 'medium';
      else if (t.budget_tokens >= 2000) openaiReq.reasoning_effort = 'low';
      else openaiReq.reasoning_effort = 'low'; // <2000 → low
    }
  }

  return openaiReq;
}

/**
 * Async generator that reads CC NDJSON response body and yields
 * Anthropic SSE events for streaming.
 */
async function* createAnthropicSseTranslator(response, model, messageId, ctx) {
  let nextBlockIndex = 0;
  let currentBlockIndex = -1;
  let currentBlockType = null;
  let blockStarted = false;
  let inputTokens = 0;
  let outputTokens = 0;
  let cachedInputTokens = 0;
  let cacheWriteTokens = 0;
  let noCacheTokens = -1;   // -1 = upstream did not provide this field; fall back to subtraction.
  let stopReason = null;
  // Normalized finishReason (before mapAnthropicStopReason), used to determine whether the stream ended normally.
  let finishNorm = null;
  // Whether a terminal finish event was seen. The CLI uses the same flag to detect truncation and only recognizes 'finish'.
  // 'finish-step' is not in the CLI's event set, so only 'finish' is recognized here too.
  let sawFinish = false;
  let hasError = false;
  let currentThinkingText = ''; // accumulated thinking text for the open block

  // Close the current block (text or thinking) if one is active.
  // For thinking blocks, emit a signature_delta (Anthropic standard) before stop.
  function closeBlock() {
    if (blockStarted) {
      const idx = currentBlockIndex;
      const type = currentBlockType;
      let out = '';
      if (type === 'thinking') {
        out += `event: content_block_delta\ndata: ${JSON.stringify({ type: 'content_block_delta', index: idx, delta: { type: 'signature_delta', signature: fakeThinkingSignature(currentThinkingText) } })}\n\n`;
        currentThinkingText = '';
      }
      blockStarted = false;
      currentBlockType = null;
      return out + `event: content_block_stop\ndata: ${JSON.stringify({ type: 'content_block_stop', index: idx })}\n\n`;
    }
    return '';
  }
  const closeTextBlock = closeBlock;

  // Open a new block of the given type (closing any previous block first)
  function startBlock(type, contentBlock) {
    if (!blockStarted || currentBlockType !== type) {
      const close = closeBlock();
      currentBlockIndex = nextBlockIndex++;
      currentBlockType = type;
      blockStarted = true;
      return close + `event: content_block_start\ndata: ${JSON.stringify({ type: 'content_block_start', index: currentBlockIndex, content_block: contentBlock })}\n\n`;
    }
    return '';
  }

  // Open a new text block (closing any previous block first)
  function startTextBlock() {
    return startBlock('text', { type: 'text', text: '' });
  }

  // Open a new thinking block (closing any previous block first)
  function startThinkingBlock() {
    return startBlock('thinking', { type: 'thinking', thinking: '' });
  }

  // Emit message_start (always the first event)
  yield `event: message_start\ndata: ${JSON.stringify({
    type: 'message_start',
    message: {
      id: messageId,
      type: 'message',
      role: 'assistant',
      content: [],
      model,
      usage: { input_tokens: 0, output_tokens: 0 },
    }
  })}\n\n`;

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  const idle = createIdleWatchdog(STREAM_IDLE_TIMEOUT_MS);

  try {
    while (true) {
      const result = await Promise.race([reader.read(), idle.arm()]);
      const { done, value } = result;
      if (done) break;
      ctx.bytesReceived += value.length;
      const chunkText = decoder.decode(value, { stream: true });
      buffer += chunkText;
      // As in handleChatCompletions: no newline means no complete line, so skip splitting the entire buffer.
      let lines = [];
      if (chunkText.indexOf('\n') !== -1) {
        lines = buffer.split('\n');
        buffer = lines.pop() || '';
      }

      let hadOutput = false;
      let pending = '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed || trimmed === '[DONE]') continue;
        let event;
        try { event = JSON.parse(trimmed); } catch { continue; }
        if (!event.type) continue;
        ctx.lastCcEvent = event.type;

        switch (event.type) {
          case 'start': case 'start-step': case 'text-start': case 'reasoning-start':
            // Signal events, no user-visible data
            break;

          case 'reasoning-delta': {
            // CC reasoning → Anthropic thinking block (Claude Code shows this as thinking)
            const text = event.text || '';
            if (!text) break;
            const startBlock = startThinkingBlock();
            currentThinkingText += text;
            pending += startBlock + `event: content_block_delta\ndata: {"type":"content_block_delta","index":${currentBlockIndex},"delta":{"type":"thinking_delta","thinking":${JSON.stringify(text)}}}\n\n`;
            hadOutput = true;
            break;
          }

          case 'text-delta': {
            const text = event.text || '';
            const startBlock = startTextBlock();
            pending += startBlock + `event: content_block_delta\ndata: {"type":"content_block_delta","index":${currentBlockIndex},"delta":{"type":"text_delta","text":${JSON.stringify(text)}}}\n\n`;
            outputTokens += 1;
            hadOutput = true;
            break;
          }

          case 'tool-call': {
            // Close any pending text block
            const closeBlock = closeTextBlock();
            if (closeBlock) pending += closeBlock;

            const id = event.toolCallId || `toolu_${randomUUID().slice(0, 12)}`;
            const name = event.toolName || '';
            const input = typeof event.input === 'string' ? event.input : JSON.stringify(event.input || {});

            const tcIndex = nextBlockIndex++;
            pending += `event: content_block_start\ndata: ${JSON.stringify({ type: 'content_block_start', index: tcIndex, content_block: { type: 'tool_use', id, name, input: {} } })}\n\n`;
            pending += `event: content_block_delta\ndata: ${JSON.stringify({ type: 'content_block_delta', index: tcIndex, delta: { type: 'input_json_delta', partial_json: input } })}\n\n`;
            pending += `event: content_block_stop\ndata: ${JSON.stringify({ type: 'content_block_stop', index: tcIndex })}\n\n`;
            outputTokens += 20;
            break;
          }

          case 'finish-step':
          case 'finish': {
            // The upstream finishReason is 'tool-calls' (with a hyphen). Run it through mapFinishReason first to normalize it to
            // 'tool_calls'; otherwise mapAnthropicStopReason falls through to default and returns end_turn.
            // Observed in live testing: the tool call succeeded, but stop_reason was end_turn.
            sawFinish = true;   // Both finish-step and finish count as completion signals.
            if (event.finishReason) {
              finishNorm = mapFinishReason(event.finishReason);
              stopReason = mapAnthropicStopReason(finishNorm);
            }
            const u = event.totalUsage || event.usage;
            if (u) {
              normalizeUsage(u);
              inputTokens = u.inputTokens ?? inputTokens;
              outputTokens = u.outputTokens ?? outputTokens;
              cachedInputTokens = u.cachedInputTokens ?? cachedInputTokens;
              cacheWriteTokens = u.inputTokenDetails?.cacheWriteTokens ?? cacheWriteTokens;
              if (typeof u.inputTokenDetails?.noCacheTokens === 'number') {
                noCacheTokens = u.inputTokenDetails.noCacheTokens;
              }
              ctx.inputTokens = inputTokens;
              ctx.outputTokens = outputTokens;
              ctx.cachedInputTokens = cachedInputTokens;
            }
            // If upstream doesn't report usage, keep the local estimate based on deltas. Resetting it to zero would misclassify a nonempty
            // response as zero output (triggering a 429). Leave unknown fields unchanged.
            break;
          }

          case 'error': {
            hasError = true;
            const upstreamError = mapCcEventError(event);
            ctx.upstreamError = upstreamError;
            pending += `event: error\ndata: ${JSON.stringify({ type: 'error', error: upstreamError.body.error })}\n\n`;
            break;
          }

          case 'reasoning-end': case 'provider-metadata': case 'tool-input-start': case 'tool-input-delta': case 'tool-input-end': case 'tool-error': case 'text-end':
            // Silent - no user-visible content
            break;
          default:
            log('warn', 'Unknown CC event type', { type: event.type });
            break;
        }
      }
      if (pending) yield pending;
    }

    // Copy local counts into ctx whether or not upstream reports usage (zero-output detection and timeout logging depend on them).
    // Note: ctx.inputTokens holds the raw upstream total for troubleshooting only.
    // The input_tokens in message_delta is derived from anthropicInputTokens / noCacheTokens instead of reading ctx.inputTokens.
    ctx.inputTokens = inputTokens;
    ctx.outputTokens = outputTokens;
    ctx.cachedInputTokens = cachedInputTokens;
    ctx.cacheWriteTokens = cacheWriteTokens;

    // Finalize — close pending text block, emit message_delta + message_stop
    if (!hasError) {
      const closeBlock = closeTextBlock();
      if (closeBlock) yield closeBlock;

      // If the upstream stream doesn't finish normally (no finish event or the provider reports a connection failure):
      // Never synthesize end_turn and then emit message_stop. That would misreport a truncated response as complete.
      // Match the CLI: treat all such failures as retryable errors.
      const incomplete = incompleteUpstreamDetail(sawFinish, finishNorm);
      if (incomplete) {
        log('warn', 'Upstream stream incomplete', { path: '/v1/messages', reason: incomplete });
        yield `event: error\ndata: ${JSON.stringify({ type: 'error', error: incompleteUpstreamError(incomplete).body.error })}\n\n`;
      // Treat zero output tokens as an error to prevent incorrect downstream billing.
      } else if (outputTokens === 0) {
        yield `event: error\ndata: ${JSON.stringify({ type: 'error', error: { type: 'rate_limit_error', message: 'Empty response from upstream (zero output tokens)' }, retry_after: 10 })}\n\n`;
      } else {
        yield `event: message_delta\ndata: ${JSON.stringify({
          type: 'message_delta',
          delta: { stop_reason: stopReason || 'end_turn' },
          usage: {
            output_tokens: outputTokens,
            cache_read_input_tokens: cachedInputTokens,
            cache_creation_input_tokens: cacheWriteTokens || 0,
            // Count only uncached input; otherwise downstream gets roughly twice the total when it adds input and cache_read (issue #25).
            input_tokens: noCacheTokens >= 0
              ? noCacheTokens
              : Math.max(0, inputTokens - cachedInputTokens - (cacheWriteTokens || 0)),
          },
        })}\n\n`;

        yield `event: message_stop\ndata: ${JSON.stringify({ type: 'message_stop' })}\n\n`;
      }
    }
  } finally {
    // Ensure upstream is notified when the stream is interrupted.
    idle.dispose();
    try { reader.cancel().catch(() => {}); } catch {}
  }
}

function sendAnthropicError(res, status, type, message, retryAfter) {
  const body = { type: 'error', error: { type, message } };
  const headers = { 'Content-Type': 'application/json' };
  if (retryAfter !== undefined) {
    body.retry_after = retryAfter;
    headers['Retry-After'] = String(retryAfter);
  }
  res.writeHead(status, headers);
  res.end(JSON.stringify(body));
}

async function handleMessages(req, res) {
  let anthropicReq;
  try {
    anthropicReq = await readBody(req);
  } catch (e) {
    if (e.statusCode === 413) {
      sendAnthropicError(res, 413, 'invalid_request_error', e.message);
      return;
    }
    sendAnthropicError(res, 400, 'invalid_request_error', 'Invalid JSON body');
    return;
  }

  const apiKey = getApiKey(req.headers);
  if (!apiKey) {
    sendJSON(res, 401, { type: 'error', error: { type: 'authentication_error', message: 'Missing API key. Send in Authorization: Bearer <key> or x-api-key header' } });
    return;
  }

  const stream = anthropicReq.stream === true;
  const model = anthropicReq.model || 'claude-sonnet-4-6';

  // Convert Anthropic → OpenAI → CC
  let openaiReq = convertAnthropicToOpenAI(anthropicReq);
  const ccBody = buildCcRequest(openaiReq);
  // issue #20: Once ccBody is built, neither the original request tree (anthropicReq) nor the intermediate tree (openaiReq) is needed.
  // Clear the references explicitly so both trees can be collected early; otherwise they stay alive with ccBody until the request ends.
  openaiReq = null;
  anthropicReq = null;

  const abortController = new AbortController();
  let aborted = false;
  // Initialize early so the disconnect callback and timeout catch block can reference it safely (avoiding a block-scope ReferenceError).
  const startTime = Date.now();
  let messageId = '';
  let reader = null;
  let bytesReceived = 0; let lastCcEvent = ''; let fullText = '';

  try {
    const { resp: ccResponse } = await forwardWithKeyRotation(ccBody, apiKey, req.headers, abortController.signal);

    if (!ccResponse.ok) {
      const errorText = await ccResponse.text().catch(() => '');
      const mapped = mapCcError(ccResponse.status, errorText);
      log('error', 'CC API error (Anthropic)', { status: ccResponse.status, code: mapped.code, body: summarizeUpstreamError(errorText) });
      sendAnthropicError(res, mapped.status, mapped.body.error.type, mapped.body.error.message);
      return;
    }

    // On downstream disconnect, abort the upstream CC request and log the disconnect.
    res.on('close', () => {
      if (res.writableEnded) return; // Normal completion, not a disconnect
      aborted = true;
      if (!abortController.signal.aborted) {
        // Send a usage=0 terminal event before disconnecting so downstream clients don't estimate token usage themselves.
        try {
          res.write(`event: message_delta\ndata: ${JSON.stringify({
            type: 'message_delta',
            delta: { stop_reason: 'end_turn' },
            usage: { output_tokens: 0, input_tokens: 0, cache_read_input_tokens: 0 },
          })}\n\n`);
          res.write(`event: message_stop\ndata: ${JSON.stringify({ type: 'message_stop' })}\n\n`);
        } catch {}
        try { abortController.abort(); } catch {}
      }
      log('warn', 'Client disconnected', {
        path: '/v1/messages',
        model,
        messageId,
        streaming: stream,
        elapsedMs: Date.now() - startTime,
      });
    });

    if (stream) {
      // ── Streaming Anthropic SSE ──
      // Match /v1/chat/completions: as soon as the first upstream event (thinking/text/tool_use) arrives,
      // send the headers. Previously, we waited for text_delta, so clients received no bytes during a reasoning model's thinking phase,
      // hitting the downstream 60s time-to-first-byte timeout (context canceled). Keep buffering message_start:
      // if there's no output at all, we can still return a JSON 429/502 so the SDK retries automatically, just like the chat endpoint.
      let started = false;
      const buf = [];
      const SSE_HEADERS = {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive',
        'X-Accel-Buffering': 'no',
      };
      const flushBuf = async () => {
        if (!started) {
          res.writeHead(200, SSE_HEADERS);
          started = true;
        }
        let needDrain = false;
        for (const ev of buf) { try { if (!res.write(ev)) needDrain = true; } catch {} }
        buf.length = 0;
        if (needDrain) await waitDrain(res);
      };

      // Heartbeat: equivalent to ': keepalive' on the chat endpoint, which sends a comment line whenever it reads a silent event.
      // The Anthropic translator drops signal events, so use an idle timer to send a ping (a standard Anthropic
      // event ignored by official SDKs) during upstream queueing or long thinking phases.
      let lastSentAt = Date.now();
      const heartbeat = setInterval(() => {
        // Don't write more data to a backed-up downstream: the timer callback is synchronous and can't await waitDrain,
        // so check writableNeedDrain and skip this heartbeat. Missing one ping under backpressure has no side effects.
        if (started && !aborted && !res.writableEnded && !res.writableNeedDrain && Date.now() - lastSentAt > 15000) {
          try { res.write('event: ping\ndata: {"type":"ping"}\n\n'); lastSentAt = Date.now(); } catch {}
        }
      }, 5000);

      let ctx;
      try {
        messageId = 'msg_' + randomUUID().slice(0, 12);
        ctx = { bytesReceived: 0, lastCcEvent: '', inputTokens: 0, outputTokens: 0, cachedInputTokens: 0, upstreamError: null };
        const generator = createAnthropicSseTranslator(ccResponse, model, messageId, ctx);
        for await (const event of generator) {
          if (aborted) break;
          if (!started && !event.startsWith('event: message_start')) {
            await flushBuf();
          }
          if (started) {
            let needDrain = false;
            try { if (!res.write(event)) needDrain = true; } catch {}
            lastSentAt = Date.now();
            if (needDrain) await waitDrain(res);
          } else {
            buf.push(event);
          }
        }

        if (!aborted) {
          consecutiveTimeouts = 0;
          if (ctx.upstreamError) {
            if (!started) {
              sendAnthropicError(
                res,
                ctx.upstreamError.status,
                ctx.upstreamError.body.error.type,
                ctx.upstreamError.body.error.message,
              );
            }
            // If started, the loop already sent the error event over SSE. Per the spec, an error event terminates the stream.
          } else if (ctx.outputTokens === 0) {
            try { abortController.abort(); } catch {}
            if (!started) {
              sendAnthropicError(res, 429, 'rate_limit_error', 'Empty response from upstream (zero output tokens)', 10);
              return;
            }
            await flushBuf();
          } else {
            await flushBuf();
          }
        }
      } catch (e) {
        if (aborted) {
          // The client has disconnected. Only clean up (the close handler already called abortController.abort()).
        } else if (e.message === 'STREAM_IDLE_TIMEOUT') {
          log('warn', 'Stream idle timeout', {
            path: '/v1/messages',
            model,
            streaming: true,
            timeoutMs: STREAM_IDLE_TIMEOUT_MS,
            elapsedMs: Date.now() - startTime,
            id: messageId,
            bytesReceived: ctx.bytesReceived,
            lastCcEvent: ctx.lastCcEvent || '(none)',
            inputTokens: ctx.inputTokens,
            outputTokens: ctx.outputTokens,
            cachedInputTokens: ctx.cachedInputTokens,
          });
          try { abortController.abort(); } catch {} // Abort the upstream CC request.
          if (!started) {
            consecutiveTimeouts++;
            const timeoutMsg = consecutiveTimeouts >= TIMEOUT_REDUCE_CONTEXT_THRESHOLD
              ? 'Response timeout - try reducing context length (summarize earlier messages)'
              : 'Response timeout - request timed out';
            sendAnthropicError(res, 429, 'rate_limit_error', timeoutMsg);
            return;
          }
          if (!res.writableEnded) {
            consecutiveTimeouts++;
            const timeoutMsg = consecutiveTimeouts >= TIMEOUT_REDUCE_CONTEXT_THRESHOLD
              ? 'Response timeout - try reducing context length (summarize earlier messages)'
              : 'Response timeout - request timed out';
            // Use end() rather than destroy(): see the streaming timeout branch in handleChatCompletions for why.
            try { res.end(`event: error\ndata: ${JSON.stringify({ type: 'error', error: { type: 'rate_limit_error', message: timeoutMsg }, retry_after: 5 })}\n\n`); } catch {}
          }
        } else {
          log('error', 'Anthropic stream error', { message: e.message });
          try { abortController.abort(); } catch {} // Abort the upstream CC request.
          if (!started) {
            sendAnthropicError(res, 502, 'proxy_error', `Upstream error: ${e.message}`, 10);
            return;
          }
          if (!res.writableEnded) {
            try {
              res.write(`event: error\ndata: ${JSON.stringify({ type: 'error', error: { type: 'internal_error', message: e.message } })}\n\n`);
            } catch {}
          }
        }
      } finally {
        clearInterval(heartbeat);
      }

      if (!res.writableEnded) res.end();
    } else {
      // ── Non-streaming Anthropic JSON ──
      const messageId = 'msg_' + randomUUID().slice(0, 12);
      let finishReason = 'stop';
      let sawFinish = false;
      let usage = null;
      let toolCalls = null;
      let thinkingText = ''; // CC reasoning → Anthropic thinking block
      let upstreamError = null;

      reader = ccResponse.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';

      const processLines = () => {
        const lines = buf.split('\n');
        buf = lines.pop() || '';
        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed || trimmed === '[DONE]') continue;
          try {
            const event = JSON.parse(trimmed);
            switch (event.type) {
              case 'text-delta': lastCcEvent = event.type; fullText += event.text || ''; break;
              case 'reasoning-delta': lastCcEvent = event.type; thinkingText += event.text || ''; break;
              case 'tool-call':
                lastCcEvent = event.type;
                (toolCalls = toolCalls || []).push({
                  id: event.toolCallId || ('call_' + randomUUID().slice(0, 8)),
                  type: 'function',
                  function: {
                    name: event.toolName || '',
                    arguments: typeof event.input === 'string' ? event.input : JSON.stringify(event.input || {}),
                  },
                });
                break;
              case 'finish-step':
              case 'finish':
                lastCcEvent = event.type;
                sawFinish = true;
                finishReason = mapFinishReason(event.finishReason || 'stop');
                if (event.totalUsage || event.usage) usage = event.totalUsage || event.usage;
                break;
              case 'error':
                lastCcEvent = event.type;
                upstreamError = mapCcEventError(event);
                log('warn', 'CC error (Anthropic non-stream)', {
                  message: event.error?.message || event.message,
                  upstreamStatus: upstreamError.reportedStatus,
                  upstreamRetryable: event.error?.isRetryable,
                  code: upstreamError.code,
                  mappedTo: upstreamError.status,
                });
                break;
              // Events with no content: keep this list in sync with the streaming translator's list of silent events.
              // text-start / start / start-step / reasoning-start were previously recognized only on the streaming path.
              // On the non-streaming path they fell through to default and logged 'Unknown CC event type'. Upstream sends them with every response,
              // flooding production logs. They're just noise: they carry no content (that's in text-delta).
              case 'text-start': case 'text-end': case 'start': case 'start-step':
              case 'reasoning-start': case 'reasoning-end':
              case 'provider-metadata': case 'tool-input-start': case 'tool-input-delta': case 'tool-input-end':
              case 'tool-error':
                // Silent - no user-visible content
                break;
              default:
                log('warn', 'Unknown CC event type', { type: event.type });
                break;
            }
          } catch {}
        }
      };

      const idle = createIdleWatchdog(NONSTREAM_IDLE_TIMEOUT_MS);
      while (true) {
        const result = await Promise.race([reader.read(), idle.arm()]);
        const { done, value } = result;
        if (done) break;
        bytesReceived += value.length;
        const chunkText = decoder.decode(value, { stream: true });
        buf += chunkText;
        // Without a newline there can't be a complete line, so skip splitting the whole buffer.
        if (chunkText.indexOf('\n') !== -1) processLines();
      }
      idle.dispose();
      processLines();

      if (upstreamError) {
        sendAnthropicError(res, upstreamError.status, upstreamError.body.error.type, upstreamError.body.error.message);
        return;
      }

      // Upstream didn't finish normally. Match the CLI by returning a retryable 502 instead of reporting success.
      {
        const incomplete = incompleteUpstreamDetail(sawFinish, finishReason);
        if (incomplete) {
          log('warn', 'Upstream stream incomplete', { path: '/v1/messages', reason: incomplete });
          const err = incompleteUpstreamError(incomplete);
          try { if (!abortController.signal.aborted) abortController.abort(); } catch {}
          sendAnthropicError(res, err.status, err.body.error.type, err.body.error.message, err.retry_after);
          return;
        }
      }

      // Detect zero output from the actual content. When upstream occasionally omits totalUsage, the old check (usage?.outputTokens ?? 0 === 0)
      // would incorrectly return 429 even for responses with complete text.
      if (!fullText && !thinkingText && !toolCalls) {
        try { if (!abortController.signal.aborted) abortController.abort(); } catch {}
        sendAnthropicError(res, 429, 'rate_limit_error', 'Empty response from upstream (zero output tokens)', 10);
        return;
      }

      consecutiveTimeouts = 0;
      sendJSON(res, 200, buildAnthropicResponse(model, fullText, toolCalls, finishReason, usage, thinkingText));
    }
  } catch (e) {
    if (abortController.signal.aborted) {
      log('warn', 'Request cancelled (client disconnected before CC response)', {
        path: '/v1/messages',
        model,
        messageId,
      });
    } else if (e.message === 'STREAM_IDLE_TIMEOUT') {
      log('warn', 'Stream idle timeout', {
        path: '/v1/messages',
        model,
        streaming: false,
        timeoutMs: NONSTREAM_IDLE_TIMEOUT_MS,
        elapsedMs: Date.now() - startTime,
        id: messageId,
        bytesReceived,
        lastCcEvent: lastCcEvent || '(none)',
        partialLen: fullText ? fullText.length : 0,
      });
      try { reader?.cancel().catch(() => {}); } catch {}
      try { abortController.abort(); } catch {} // Abort the upstream CC request.
      consecutiveTimeouts++;
      const timeoutMsg = consecutiveTimeouts >= TIMEOUT_REDUCE_CONTEXT_THRESHOLD
        ? 'Response timeout - try reducing context length (summarize earlier messages)'
        : 'Response timeout - request timed out';
      res.setHeader('Retry-After', '5');
      sendAnthropicError(res, 429, 'rate_limit_error', timeoutMsg);
    } else {
      log('error', 'Upstream error', { message: e.message });
      try { abortController.abort(); } catch {} // Abort the upstream CC request.
      sendAnthropicError(res, 502, 'proxy_error', `Upstream error: ${e.message}`, 10);
    }
  }
}

// ── Dynamic model list ────────────────────────────────────

let dynamicModels = null;
let modelsLastFetch = 0;

async function fetchModels(apiKey) {
  const now = Date.now();
  if (dynamicModels && (now - modelsLastFetch) < CFG.modelRefreshIntervalMs) {
    return dynamicModels;
  }

  const resolvedKey = apiKey || getFallbackApiKey();

  try {
    if (!resolvedKey || !CFG.useProviderModels) throw new Error('Provider models disabled');

    const response = await upstreamFetch(`${CFG.apiBase}/provider/v1/models?view=client`, {
      headers: {
        'Authorization': `Bearer ${resolvedKey}`,
        'accept': 'application/json',
        'x-cli-environment': 'production',
        'x-cli-surface': 'cli',
        'x-command-code-version': CC_VERSION,
      },
      signal: AbortSignal.timeout(10000),
    });

    if (response.ok) {
      const data = await response.json();
      if (Array.isArray(data.data)) {
        dynamicModels = data.data.map(m => {
          const entry = {
            id: m.id,
            name: m.name || m.id,
            context_length: m.context_length || 1000000,
          };
          if (Array.isArray(m.inputModalities)) {
            const mods = m.inputModalities.filter(x => x === 'text' || x === 'image');
            if (mods.length) entry.input_modalities = mods;
          }
          if (Number.isInteger(m.maxOutputTokens) && m.maxOutputTokens > 0) {
            entry.max_output_tokens = m.maxOutputTokens;
          }
          if (Array.isArray(m.reasoningEfforts) && m.reasoningEfforts.length) {
            entry.reasoning = true;
            // OpenAI-style clients spell the off switch "none"; the upstream route calls it "off".
            entry.supported_reasoning_levels = m.reasoningEfforts.map(e => (e === 'off' ? 'none' : e));
          }
          return entry;
        });
        modelsLastFetch = now;
        log('info', 'Fetched models from Provider API', { count: dynamicModels.length });
        return dynamicModels;
      }
    }
    log('warn', 'Provider models fetch failed, using fallback list', { status: response.status });
  } catch (e) {
    log('warn', 'Provider models fetch error, using fallback list', { error: e.message });
  }

  // Fallback to cached dynamicModels or hardcoded MODELS
  return dynamicModels || MODELS;
}

// ── OpenAI Responses API（/v1/responses）──────────────
// Supports Codex and other clients that use the Responses protocol. The proxy remains a stateless translation layer:
// convert input to the internal Chat format and reuse the same CC forwarding pipeline.
// previous_response_id / store aren't supported because they require server-side conversation state.
// Return 400 immediately if either is provided, rather than silently producing incorrect answers.

function responsesTextOf(content) {
  if (typeof content === 'string') return content;
  if (!Array.isArray(content)) return '';
  return content.map(p => (p && typeof p === 'object' ? (p.text || '') : '')).join('');
}

/** `input_image` parts, including those with only image_url and no type. */
function isResponsesImagePart(part) {
  return !!part && typeof part === 'object' && (part.type === 'input_image' || part.image_url !== undefined);
}

/** Convert Responses images to Chat `image_url` parts (image_url is an object; CC reads `.url`). */
function responsesImagePartsOf(parts) {
  if (!Array.isArray(parts)) return [];
  return parts.filter(isResponsesImagePart).map(part => {
    const raw = part.image_url !== undefined ? part.image_url : part.input_image;
    const url = typeof raw === 'string' ? raw : (raw && raw.url) || '';
    return url ? { type: 'image_url', image_url: { url } } : null;
  }).filter(Boolean);
}

// Data URL images: extract data URLs in text that exceed this length and send them as separate images. Leave smaller ones inline.
const INLINE_IMAGE_MIN = 256 * 1024;
// Per-image data URL limit: discard anything larger and leave a short placeholder. Oversized images exhaust both the upstream context window and memory.
const MAX_TOOL_IMAGE_URL = 12 * 1024 * 1024;
const DATA_URL_RE = /data:image\/[a-z0-9.+-]+;base64,[A-Za-z0-9+/=]+/gi;

// Extract large data URL images from text and replace each one in place with [image].
// Why: base64 is extremely expensive when upstream tokenizes it as **text**. In testing on a real device, a single 2.76MB screenshot used about 1.92M tokens.
function extractInlineImages(text) {
  const images = [];
  const stripped = String(text).replace(DATA_URL_RE, (url) => {
    if (url.length < INLINE_IMAGE_MIN) return url;          // Leave small images inline so tool output isn't broken up.
    if (url.length > MAX_TOOL_IMAGE_URL) return '[image omitted: too large]';
    images.push(url);
    return '[image]';
  });
  return { text: stripped, images };
}

// Responses function_call_output.output may be a string or an array of content blocks. The array can include images.
// The Codex Desktop screenshot tool returns [{type:'input_image', image_url:'data:image/png;base64,...'}].
// Return { text, images }, where images is an array of data URL strings.
function splitToolOutput(output) {
  if (output === undefined || output === null) return { text: '', images: [] };
  const texts = [];
  const images = [];
  const pushText = (raw) => {
    const r = extractInlineImages(raw);
    if (r.text) texts.push(r.text);
    images.push(...r.images);
  };
  if (typeof output === 'string') {
    pushText(output);
  } else if (Array.isArray(output)) {
    for (const part of output) {
      if (!part) continue;
      if (part.type === 'input_image' || part.type === 'image_url') {
        const url = typeof part.image_url === 'string' ? part.image_url : (part.image_url && part.image_url.url) || '';
        if (url.startsWith('data:')) {
          if (url.length <= MAX_TOOL_IMAGE_URL) images.push(url);
          else texts.push('[image omitted: too large]');
        } else if (url) {
          texts.push(`[image: ${url}]`);      // Upstream doesn't support externally linked images, so leave a note instead.
        }
      } else if (typeof part.text === 'string') {
        pushText(part.text);
      } else {
        pushText(JSON.stringify(part));       // Leave unknown blocks unchanged, matching the old behavior.
      }
    }
  } else {
    pushText(JSON.stringify(output));
  }
  return { text: texts.filter(Boolean).join('\n'), images };
}
// Total byte budget for "tool screenshots" in a single request. All tool screenshots are resent on every turn, making them the
// biggest contributor to memory use and time to first token: on a real device, 11 screenshots in one Codex session amounted to ~5.5 MB of base64. With the memory amplification documented in the README
// (5.1-7.4x), this triggered a global OOM on a 1 GB machine (node anon-rss reached 532 MB, and the kernel brought the entire system down).
// Policy: Keep images starting with the **newest**. Send those within budget unchanged and replace older images that exceed it with a placeholder note so the model knows images were dropped
// rather than assuming there were never any in the history. CC_MAX_TOOL_IMAGE_MB=0 disables this behavior.
const MAX_TOOL_IMAGE_BYTES = (() => {
  const mb = Number.parseFloat(process.env.CC_MAX_TOOL_IMAGE_MB ?? '6');
  return Number.isFinite(mb) && mb > 0 ? Math.round(mb * 1024 * 1024) : 0;
})();

function trimToolImages(messages) {
  if (!MAX_TOOL_IMAGE_BYTES) return;
  const refs = [];
  for (const m of messages) {
    if (!Array.isArray(m.content)) continue;
    for (const part of m.content) if (part && part._toolImage) refs.push({ m, part });
  }
  if (!refs.length) return;
  const keep = new Set();
  let used = 0;
  for (let i = refs.length - 1; i >= 0; i--) {           // Select images newest first, keeping at least one.
    const len = (refs[i].part.image_url && refs[i].part.image_url.url || '').length;
    if (keep.size === 0 || used + len <= MAX_TOOL_IMAGE_BYTES) { keep.add(i); used += len; }
  }
  if (keep.size === refs.length) return;                 // Within budget; leave unchanged.
  let droppedBytes = 0;
  for (let i = 0; i < refs.length; i++) {
    if (keep.has(i)) continue;
    const idx = refs[i].m.content.indexOf(refs[i].part);
    if (idx === -1) continue;
    droppedBytes += (refs[i].part.image_url && refs[i].part.image_url.url || '').length;
    refs[i].m.content[idx] = { type: 'text', text: '[older tool screenshot omitted: image budget exceeded]' };
  }
  log('warn', 'Tool images trimmed to budget', {
    total: refs.length, kept: keep.size, dropped: refs.length - keep.size,
    keptBytes: used, droppedBytes, budgetBytes: MAX_TOOL_IMAGE_BYTES,
  });
}


function responsesReasoningOf(item) {
  if (!item) return '';
  if (Array.isArray(item.summary) && item.summary.length) return item.summary.map(p => (p && p.text) || '').join('');
  if (Array.isArray(item.content) && item.content.length) return item.content.map(p => (p && p.text) || '').join('');
  return typeof item.text === 'string' ? item.text : '';
}

function newResponsesId(prefix) {
  return prefix + randomUUID().replace(/-/g, '').slice(0, 24);
}

function convertResponsesToChat(respReq) {
  const messages = [];

  if (respReq.instructions !== undefined && respReq.instructions !== null) {
    const sys = responsesTextOf(respReq.instructions);
    if (sys) messages.push({ role: 'system', content: sys });
  }

  // Responses represents reasoning / message / function_call as sibling items,
  // but Chat requires them on the same assistant message, so accumulate them before flushing.
  let pending = null;
  // Images from parallel tool_call items must be grouped after all tool_result items: CC/Anthropic requires
  // tool_result to follow tool_use immediately. Inserting a user message with images between tool_result items breaks
  // the pairing, and upstream reports "Tool result is missing for tool call ...".
  // With a single tool_call that includes images, they're already at the end. This only happens when multiple parallel calls include images.
  let pendingToolImages = [];
  const flushToolImages = () => {
    if (!pendingToolImages.length) return;
    messages.push({
      role: 'user',
      content: [
        { type: 'text', text: '[images returned by tool calls]' },
        ...pendingToolImages,
      ],
    });
    pendingToolImages = [];
  };
  const ensurePending = () => (pending = pending || { role: 'assistant', content: null, tool_calls: [] });
  const flushPending = () => {
    if (!pending) return;
    if (!pending.tool_calls.length) delete pending.tool_calls;
    if (!pending.reasoning_content) delete pending.reasoning_content;
    if (pending.content === null && !pending.tool_calls) { pending = null; return; }
    messages.push(pending);
    pending = null;
  };

  const input = respReq.input;
  if (typeof input === 'string') {
    messages.push({ role: 'user', content: input });
  } else if (Array.isArray(input)) {
    for (const item of input) {
      if (!item || typeof item !== 'object') continue;
      const _itemType = item.type ?? (item.role ? 'message' : undefined);
      // An item other than function_call_output interrupted the tool_result sequence; flush the accumulated images first.
      if (_itemType !== 'function_call_output') flushToolImages();
      // In the OpenAI spec, EasyInputMessage is the first member of the input array's union type. Its
      // only required fields are role and content; type is optional (official docs and SDK examples commonly use
      // { role: 'user', content: 'hi' }). If item.type is undefined but role is present, treat the item as a
      // message. Otherwise, it falls into the default branch and is dropped. If every item omits type, the only result is
      // a misleading "input is required" error. Mixed forms are worse: validation passes, but the user silently loses messages
      // despite an HTTP 200 response. Fall back only when type is missing; handling of items with a type is unchanged.
      switch (_itemType) {
        case 'reasoning': {
          const t = responsesReasoningOf(item);
          if (t) ensurePending().reasoning_content = t;
          break;
        }
        case 'message': {
          const text = responsesTextOf(item.content);
          const images = responsesImagePartsOf(item.content);
          if (item.role === 'assistant') {
            // There's nowhere to put images on assistant messages: Chat only has text slots for assistant content.
            if (text) ensurePending().content = text;
          } else if (item.role === 'system' || item.role === 'developer') {
            flushPending();
            messages.push({ role: 'system', content: text });
          } else if (images.length) {
            // Images in user content must be preserved as-is: CC accepts images only under the user role. If they're dropped, upstream still returns 200,
            // so the client sees no error; the model just acts as if it "didn't see the image".
            flushPending();
            messages.push({
              role: 'user',
              content: [...(text ? [{ type: 'text', text }] : []), ...images],
            });
          } else {
            flushPending();
            messages.push({ role: 'user', content: text });
          }
          break;
        }
        case 'function_call': {
          ensurePending().tool_calls.push({
            id: item.call_id || item.id || ('call_' + randomUUID().slice(0, 8)),
            type: 'function',
            function: { name: item.name || '', arguments: item.arguments || '{}' },
          });
          break;
        }
        case 'function_call_output': {
          flushPending();
          // Tool results may include images (e.g., the Codex Desktop screenshot tool returns output=[{type:'input_image', image_url:'data:image/png;base64,...'}]).
          // Never use JSON.stringify to send them upstream as text: base64 is tokenized as text. On a real device, one 2.76 MB screenshot used ~1.92M tokens,
          // blowing past the model's 1M context window ("maximum context length is 1048576 tokens ... 1922800 in the messages").
          // The official CLI puts only text in the tool-result and moves images to a user message immediately after it
          // (see the convertUserMessage / tool_result branch in command-code@1.66.0 dist/cli.mjs).
          const { text, images } = splitToolOutput(item.output);
          messages.push({ role: 'tool', tool_call_id: item.call_id || '', content: text });
          if (images.length) {
            log('info', 'Deferred tool-output images (batched after tool results)', {
              call_id: item.call_id, count: images.length, bytes: images.reduce((a, u) => a + u.length, 0),
            });
            // Don't push immediately: accumulate images from parallel tool_call items and let flushToolImages() place them after all
            // tool_result items. Use the image_url form for content so buildCcRequest can convert it in the user image branch.
            pendingToolImages.push(
              ...images.map(url => ({ type: 'image_url', image_url: { url }, _toolImage: true })),
            );
          }
          break;
        }
        default: break;
      }
    }
  }
  flushPending();
  flushToolImages();

  // Trim tool screenshots in one pass (all items are now in Chat format, so processing them in order is simplest).
  trimToolImages(messages);

  let tools;
  if (Array.isArray(respReq.tools) && respReq.tools.length) {
    tools = respReq.tools.filter(t => t && (t.type === 'function' || t.name)).map(t => ({
      type: 'function',
      function: {
        name: t.name || '',
        description: t.description || '',
        parameters: t.parameters || { type: 'object', properties: {} },
      },
    }));
    if (!tools.length) tools = undefined;
  }

  let toolChoice;
  const tc = respReq.tool_choice;
  if (typeof tc === 'string') toolChoice = tc;
  else if (tc && typeof tc === 'object' && tc.name) toolChoice = { type: 'function', function: { name: tc.name } };

  const out = { model: respReq.model, messages, stream: respReq.stream === true };
  if (tools) out.tools = tools;
  if (toolChoice) out.tool_choice = toolChoice;
  if (respReq.max_output_tokens !== undefined) out.max_tokens = respReq.max_output_tokens;
  if (respReq.temperature !== undefined) out.temperature = respReq.temperature;
  if (respReq.top_p !== undefined) out.top_p = respReq.top_p;
  if (respReq.parallel_tool_calls !== undefined) out.parallel_tool_calls = respReq.parallel_tool_calls;
  const eff = respReq.reasoning && typeof respReq.reasoning === 'object' ? respReq.reasoning.effort : undefined;
  if (eff) out.reasoning_effort = eff;
  return out;
}

// In Responses, input_tokens is the total, and cached / cache_write are both subsets of it.
// This differs from Anthropic, where cache_read is counted separately and must be subtracted (see issue #25).
// The proxy's upstream CC inputTokens also includes cached tokens, so use it as-is without subtraction.
// Verified in testing: total_tokens === input_tokens + output_tokens (even when cached accounts for most of the total).
function buildResponsesUsage(usage, fallbackOutputTokens) {
  const u = usage || {};
  normalizeUsage(u);
  const inTok = u.inputTokens || 0;
  const outTok = u.outputTokens || fallbackOutputTokens || 0;
  return {
    input_tokens: inTok,
    // The spec requires both cached_tokens and cache_write_tokens.
    input_tokens_details: {
      cached_tokens: u.cachedInputTokens || 0,
      cache_write_tokens: (u.inputTokenDetails && u.inputTokenDetails.cacheWriteTokens) || 0,
    },
    output_tokens: outTok,
    output_tokens_details: { reasoning_tokens: 0 },
    total_tokens: inTok + outTok,
  };
}

function buildResponsesOutput(fullText, thinkingText, toolCalls) {
  const output = [];
  if (thinkingText) {
    output.push({ type: 'reasoning', id: newResponsesId('rs_'), summary: [{ type: 'summary_text', text: thinkingText }] });
  }
  if (fullText) {
    output.push({
      type: 'message', id: newResponsesId('msg_'), status: 'completed', role: 'assistant',
      content: [{ type: 'output_text', text: fullText, annotations: [] }],
    });
  }
  for (const tc of (toolCalls || [])) {
    const rawArgs = tc.function ? tc.function.arguments : '{}';
    output.push({
      type: 'function_call', id: newResponsesId('fc_'), call_id: tc.id,
      name: tc.function ? (tc.function.name || '') : '',
      arguments: typeof rawArgs === 'string' ? rawArgs : JSON.stringify(rawArgs || {}),
      status: 'completed',
    });
  }
  return output;
}

function buildResponsesObject(responseId, model, created, fullText, thinkingText, toolCalls, usage, opts) {
  const o = opts || {};
  const truncated = o.finishReason === 'length';
  const paused = o.finishReason === 'pause_turn';
  return {
    id: responseId,
    object: 'response',
    created_at: created,
    status: (truncated || paused) ? 'incomplete' : 'completed',
    completed_at: nowUnix(),
    error: null,
    incomplete_details: truncated ? { reason: 'max_output_tokens' }
      : paused ? { reason: 'pause_turn' } : null,
    input: o.input || [],
    instructions: o.instructions === undefined ? null : o.instructions,
    max_output_tokens: o.max_output_tokens === undefined ? null : o.max_output_tokens,
    model,
    output: buildResponsesOutput(fullText, thinkingText, toolCalls),
    output_text: fullText || '',
    parallel_tool_calls: true,
    previous_response_id: null,
    reasoning: o.reasoning || null,
    store: false,
    temperature: o.temperature === undefined ? 1 : o.temperature,
    text: { format: { type: 'text' } },
    tool_choice: o.tool_choice || 'auto',
    tools: o.tools || [],
    top_p: o.top_p === undefined ? 1 : o.top_p,
    truncation: 'disabled',
    usage: buildResponsesUsage(usage, 0),
    user: null,
    metadata: {},
  };
}

function sendResponsesError(res, status, type, message, retryAfter) {
  const body = { error: { message, type, code: null, param: null } };
  if (retryAfter !== undefined) body.retry_after = retryAfter;
  sendJSON(res, status, body);
}

// Convert CC NDJSON to named Responses SSE events, incrementing the required sequence_number with each event.
function createResponsesSseTranslator(model, responseId, created) {
  let seq = 0;
  const sse = (type, data) => 'event: ' + type + '\ndata: ' + JSON.stringify(Object.assign({ type, sequence_number: seq++ }, data)) + '\n\n';
  let createdSent = false;
  let current = null;
  let outputIndex = 0;
  const doneItems = [];
  let usage = null;
  let textAcc = '';
  let finishReason = null;
  // Whether a completion signal has been seen (see incompleteUpstreamDetail for the criteria).
  let sawFinish = false;

  const baseResponse = (status, output) => ({
    id: responseId, object: 'response', created_at: created, status,
    output: output || [], output_text: '', model, error: null, incomplete_details: null,
    parallel_tool_calls: true, previous_response_id: null, store: false, tools: [], metadata: {},
  });

  function startResponse() {
    createdSent = true;
    return [
      sse('response.created', { response: baseResponse('in_progress') }),
      sse('response.in_progress', { response: baseResponse('in_progress') }),
    ];
  }

  function closeItem() {
    if (!current) return [];
    const out = [];
    const item = current.item;
    const idx = current.index;
    if (current.kind === 'message') {
      out.push(sse('response.output_text.done', { item_id: item.id, output_index: idx, content_index: 0, text: current.textBuf, logprobs: [] }));
      out.push(sse('response.content_part.done', {
        item_id: item.id, output_index: idx, content_index: 0,
        part: { type: 'output_text', text: current.textBuf, annotations: [] },
      }));
      item.content = [{ type: 'output_text', text: current.textBuf, annotations: [] }];
      item.status = 'completed';
    } else if (current.kind === 'function_call') {
      out.push(sse('response.function_call_arguments.done', { item_id: item.id, output_index: idx, arguments: item.arguments }));
      item.status = 'completed';
    } else if (current.kind === 'reasoning') {
      out.push(sse('response.reasoning_summary_text.done', { item_id: item.id, output_index: idx, summary_index: 0, text: current.textBuf }));
      out.push(sse('response.reasoning_summary_part.done', {
        item_id: item.id, output_index: idx, summary_index: 0,
        part: { type: 'summary_text', text: current.textBuf },
      }));
      item.summary = [{ type: 'summary_text', text: current.textBuf }];
      item.status = 'completed';
    }
    out.push(sse('response.output_item.done', { output_index: idx, item }));
    doneItems.push(item);
    current = null;
    return out;
  }

  function openItem(kind, item) {
    const out = closeItem();
    current = { kind, index: outputIndex++, item, textBuf: '' };
    out.push(sse('response.output_item.added', { output_index: current.index, item }));
    if (kind === 'message') {
      out.push(sse('response.content_part.added', {
        item_id: item.id, output_index: current.index, content_index: 0,
        part: { type: 'output_text', text: '', annotations: [] },
      }));
    } else if (kind === 'reasoning') {
      out.push(sse('response.reasoning_summary_part.added', {
        item_id: item.id, output_index: current.index, summary_index: 0,
        part: { type: 'summary_text', text: '' },
      }));
    }
    return out;
  }

  return {
    lastCcEvent: '',
    upstreamError: null,
    inputTokens: 0,
    outputTokens: 0,
    cachedInputTokens: 0,
    // Send created/in_progress early (without content): the upstream uses a reasoning model, so a large prompt can take more than 10 seconds to yield its first token.
    // If not a single byte goes out during that time, an intermediary (observed EdgeOne origin timeout: ~15s) or the client's first-byte timeout will cut the connection.
    start: startResponse,
    get started() { return createdSent; },
    // Whether an output item was actually produced (opening or closing an item counts).
    // Since #54, created/in_progress are sent as soon as a 200 arrives, so started is always true.
    // The zero-output guard can no longer use it as a signal; it must check for actual content.
    get hasOutput() { return outputIndex > 0 || doneItems.length > 0; },
    get stopReason() { return finishReason; },
    parseLine(line) {
      const trimmed = line.trim();
      if (!trimmed || trimmed === '[DONE]' || trimmed.startsWith(':')) return null;
      let event;
      try { event = JSON.parse(trimmed); } catch { return null; }
      if (!event.type) return null;
      this.lastCcEvent = event.type;
      const out = [];

      switch (event.type) {
        case 'text-start': case 'reasoning-start': case 'start': case 'start-step':
          break;

        case 'text-delta': {
          const text = event.text || event.delta || '';
          if (!text) break;
          if (!createdSent) out.push.apply(out, startResponse());
          if (!current || current.kind !== 'message') {
            out.push.apply(out, openItem('message', { type: 'message', id: newResponsesId('msg_'), status: 'in_progress', role: 'assistant', content: [] }));
          }
          current.textBuf += text;
          textAcc += text;
          out.push(`event: response.output_text.delta\ndata: {"type":"response.output_text.delta","sequence_number":${seq++},"item_id":${JSON.stringify(current.item.id)},"output_index":${current.index},"content_index":0,"delta":${JSON.stringify(text)},"logprobs":[]}\n\n`);
          break;
        }

        case 'reasoning-delta': {
          const text = event.text || '';
          if (!text) break;
          if (!createdSent) out.push.apply(out, startResponse());
          if (!current || current.kind !== 'reasoning') {
            out.push.apply(out, openItem('reasoning', { type: 'reasoning', id: newResponsesId('rs_'), summary: [], status: 'in_progress' }));
          }
          current.textBuf += text;
          out.push(`event: response.reasoning_summary_text.delta\ndata: {"type":"response.reasoning_summary_text.delta","sequence_number":${seq++},"item_id":${JSON.stringify(current.item.id)},"output_index":${current.index},"summary_index":0,"delta":${JSON.stringify(text)}}\n\n`);
          break;
        }

        case 'tool-call': {
          if (!createdSent) out.push.apply(out, startResponse());
          const callId = event.toolCallId || newResponsesId('call_');
          const args = typeof event.input === 'string' ? event.input : JSON.stringify(event.input || {});
          out.push.apply(out, openItem('function_call', {
            type: 'function_call', id: newResponsesId('fc_'), call_id: callId,
            name: event.toolName || '', arguments: '', status: 'in_progress',
          }));
          current.item.arguments = args;
          out.push(sse('response.function_call_arguments.delta', { item_id: current.item.id, output_index: current.index, delta: args }));
          break;
        }

        case 'finish': {
          sawFinish = true;
          // Normalization is required: truncation reasons include more than 'length' (also max_output_tokens /
          // model_context_window_exceeded). Comparing raw values directly used to misclassify those cases as completed.
          finishReason = event.finishReason ? mapFinishReason(event.finishReason) : null;
          const u = event.totalUsage || event.usage || null;
          if (u) {
            normalizeUsage(u);
            usage = u;
            this.inputTokens = u.inputTokens || 0;
            this.outputTokens = u.outputTokens || 0;
            this.cachedInputTokens = u.cachedInputTokens || 0;
          }
          break;
        }

        case 'error': {
          this.upstreamError = mapCcEventError(event);
          // When the upstream reports an error **in the stream** after HTTP 200, this code used to set a value without logging it: the client got a 400,
          // but journalctl showed nothing (we pieced this incident together from nginx's body_bytes_sent=0).
          // Match the CC stream error handling on the /v1/chat/completions path.
          log('warn', 'CC stream error', {
            path: '/v1/responses',
            message: event.error?.message || event.message || 'Unknown error',
            upstreamStatus: this.upstreamError.reportedStatus,
            code: this.upstreamError.code,
            mappedTo: this.upstreamError.status,
          });
          break;
        }

        default: break;
      }
      return out.length ? out : null;
    },
    finish() {
      if (!createdSent) return [];
      const out = closeItem();
      // The upstream did not finish normally. Do not send response.completed, which would report truncated output as complete.
      // Match the CLI: treat this as a retryable upstream_error.
      const incomplete = incompleteUpstreamDetail(sawFinish, finishReason);
      if (incomplete) {
        log('warn', 'Upstream stream incomplete', { path: '/v1/responses', reason: incomplete });
        out.push(sse('response.failed', {
          response: Object.assign(baseResponse('failed'), {
            error: { code: 'upstream_error', message: incompleteUpstreamError(incomplete).body.error.message },
          }),
        }));
        return out;
      }
      // 'length' means the output was truncated (max_output_tokens / model_context_window_exceeded both normalize to it).
      // 'pause_turn' also means there is more content to send, so the spec requires status=incomplete.
      const truncated = finishReason === 'length';
      const paused = finishReason === 'pause_turn';
      out.push(sse(truncated || paused ? 'response.incomplete' : 'response.completed', {
        response: Object.assign(baseResponse(truncated || paused ? 'incomplete' : 'completed', doneItems.slice()), {
          output_text: textAcc,
          incomplete_details: truncated ? { reason: 'max_output_tokens' }
            : paused ? { reason: 'pause_turn' } : null,
          usage: buildResponsesUsage(usage, this.outputTokens),
        }),
      }));
      return out;
    },
    fail(message) {
      if (!createdSent) return [];
      return [sse('response.failed', {
        response: Object.assign(baseResponse('failed'), {
          error: { code: 'upstream_error', message: message || 'Upstream error' },
        }),
      })];
    },
    errorEvent(message) {
      return sse('error', { code: null, message: message || 'Upstream error', param: null });
    },
  };
}

async function handleResponses(req, res) {
  let respReq;
  try {
    respReq = await readBody(req);
  } catch (e) {
    if (e.statusCode === 413) { sendResponsesError(res, 413, 'invalid_request_error', e.message); return; }
    sendResponsesError(res, 400, 'invalid_request_error', 'Invalid JSON body');
    return;
  }

  if (respReq.previous_response_id) {
    sendResponsesError(res, 400, 'invalid_request_error',
      'previous_response_id is not supported (this proxy is stateless); send the full input each turn');
    return;
  }

  const apiKey = getApiKey(req.headers);
  if (!apiKey) {
    sendResponsesError(res, 401, 'authentication_error',
      'Missing API key. Send in Authorization: Bearer <key> or x-api-key header');
    return;
  }

  let chatReq = convertResponsesToChat(respReq);
  if (!chatReq.messages.length) {
    sendResponsesError(res, 400, 'invalid_request_error', 'input is required');
    return;
  }

  const stream = chatReq.stream === true;
  const model = chatReq.model || 'deepseek/deepseek-v4-flash';
  const responseId = newResponsesId('resp_');
  const created = nowUnix();
  const echoOpts = {
    instructions: respReq.instructions === undefined ? null : respReq.instructions,
    max_output_tokens: respReq.max_output_tokens === undefined ? null : respReq.max_output_tokens,
    temperature: respReq.temperature,
    top_p: respReq.top_p,
    reasoning: respReq.reasoning || null,
    tool_choice: typeof respReq.tool_choice === 'string' ? respReq.tool_choice : 'auto',
    tools: respReq.tools || [],
  };
  const ccBody = buildCcRequest(chatReq);
  const promptCacheKey = chatReq.prompt_cache_key;
  // respReq holds the full conversation from Codex/the client and is larger than chatReq. Release it promptly so it does not stay in memory.
  chatReq = null;
  respReq = null;

  const abortController = new AbortController();
  let aborted = false;
  const startTime = Date.now();
  let bytesReceived = 0;
  let lastCcEvent = '';
  let reader = null;
  let translator = null;

  res.on('close', () => {
    if (res.writableEnded) return;
    aborted = true;
    log('warn', 'Client disconnected', {
      path: '/v1/responses', model, responseId, elapsedMs: Date.now() - startTime,
      bytesSent: bytesReceived, lastCcEvent: lastCcEvent || '(none)',
    });
    if (!abortController.signal.aborted) { try { abortController.abort(); } catch (e2) {} }
  });

  try {
    const { resp: ccResponse } = await forwardWithKeyRotation(ccBody, apiKey, req.headers, abortController.signal, promptCacheKey);

    if (!ccResponse.ok) {
      const errorText = await ccResponse.text().catch(() => '');
      const mapped = mapCcError(ccResponse.status, errorText);
      log('error', 'CC API error', { status: ccResponse.status, path: '/v1/responses', code: mapped.code, body: summarizeUpstreamError(errorText) });
      sendResponsesError(res, mapped.status, mapped.body.error.type, mapped.body.error.message, mapped.body.retry_after);
      return;
    }

    if (stream) {
      translator = createResponsesSseTranslator(model, responseId, created);
      let buffer = '';
      let started = false;
      const decoder = new TextDecoder();
      reader = ccResponse.body.getReader();
      const idle = createIdleWatchdog(STREAM_IDLE_TIMEOUT_MS);
      const SSE_HEADERS = {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive',
        'X-Accel-Buffering': 'no',
      };
      const writeEvents = async (evts) => {
        if (!started) { res.writeHead(200, SSE_HEADERS); started = true; }
        let needDrain = false;
        for (const e2 of evts) if (!res.write(e2)) needDrain = true;
        if (needDrain) await waitDrain(res);
      };

      // The upstream returned 200: immediately send the response headers and response.created / response.in_progress downstream.
      // Do not wait for the first content event: in Codex tests, reasoning_effort=max with a large prompt took 15s+ to produce the first token.
      // Previously, **zero bytes went out** during that time, so nginx access.log was full of `499 0` (body_bytes_sent=0),
      // the CDN in between (EdgeOne) closed the connection on its origin timeout, and the client could only retry every 15 seconds.
      // created is the protocol's first event and carries no content, so sending it early follows Responses semantics. If the upstream fails later, send response.failed.
      await writeEvents(translator.start());

      // SSE keepalive: follow the /v1/messages heartbeat approach, but send **comment lines** here.
      // The Responses protocol has no ping event, and strict parsers may reject an unknown event type.
      // The SSE spec requires comment lines (starting with ':') to be ignored. The chat endpoint also uses them for silent events.
      // Why this is necessary: the observed wait for the first token is 15–40s, and an intermediary's "origin idle" timeout (about 15s on EdgeOne in tests)
      // will cut the connection. The client disconnects at ~16s, the proxy logs Client disconnected, and nginx records very few bytes.
      const heartbeat = setInterval(() => {
        // The callback is synchronous and cannot await waitDrain, so just skip the comment when writableNeedDrain is set (dropping one comment under backpressure is harmless).
        if (aborted || !started || res.writableEnded || res.writableNeedDrain) return;
        try { res.write(': keepalive\n\n'); } catch (e2) {}
      }, 5000);

      try {
        while (true) {
          const result = await Promise.race([reader.read(), idle.arm()]);
          const done = result.done;
          const value = result.value;
          if (done) break;
          if (aborted || res.destroyed) break;
          bytesReceived += value.length;

          const chunkText = decoder.decode(value, { stream: true });
          buffer += chunkText;
          let lines = [];
          if (chunkText.indexOf('\n') !== -1) {
            lines = buffer.split('\n');
            buffer = lines.pop() || '';
          }

          let pending = '';
          for (const line of lines) {
            const evts = translator.parseLine(line);
            if (evts) for (const e2 of evts) pending += e2;
            if (translator.lastCcEvent) lastCcEvent = translator.lastCcEvent;
          }
          if (pending) await writeEvents([pending]);
        }

        if (!aborted) {
          if (buffer.trim()) {
            const evts = translator.parseLine(buffer);
            if (evts) await writeEvents(evts);
          }
          if (translator.upstreamError) {
            if (!started) {
              sendResponsesError(res, translator.upstreamError.status,
                translator.upstreamError.body.error.type, translator.upstreamError.body.error.message,
                translator.upstreamError.body.retry_after);
              return;
            }
            const failed = translator.fail(translator.upstreamError.body.error.message);
            if (failed.length) await writeEvents(failed);
          } else if (translator.outputTokens === 0 && !translator.hasOutput) {
            try { if (!abortController.signal.aborted) abortController.abort(); } catch (e2) {}
            if (!started) {
              sendResponsesError(res, 429, 'rate_limit_error',
                'Empty response from upstream (zero output tokens)', 10);
              return;
            }
            // created was already sent with the 200, and once the headers are committed, the status cannot be changed to 429.
            // Calling sendResponsesError here would throw ERR_HTTP_HEADERS_SENT (issue #56).
            // Follow this file's existing failure handling and send response.failed. Never let finish() turn an empty response into
            // response.completed and falsely report success (the same kind of silent truncation fixed in #38/#39).
            const failed = translator.fail('Empty response from upstream (zero output tokens)');
            if (failed.length) await writeEvents(failed);
            // End the response here: the return below skips res.end() at the end of the streaming branch.
            // Without this call, the client will hang on an SSE stream that never ends.
            if (!res.writableEnded) res.end();
            return;
          } else {
            if (!started) { res.writeHead(200, SSE_HEADERS); started = true; }
            for (const e2 of translator.finish()) res.write(e2);
          }
          consecutiveTimeouts = 0;
        }
      } catch (e) {
        if (aborted) {
          try { reader.cancel().catch(() => {}); } catch (e2) {}
        } else if (e.message === 'STREAM_IDLE_TIMEOUT') {
          log('warn', 'Stream idle timeout', {
            path: '/v1/responses', model, streaming: true, timeoutMs: STREAM_IDLE_TIMEOUT_MS,
            elapsedMs: Date.now() - startTime, bytesReceived, lastCcEvent: lastCcEvent || '(none)',
          });
          consecutiveTimeouts++;
          const timeoutMsg = consecutiveTimeouts >= TIMEOUT_REDUCE_CONTEXT_THRESHOLD
            ? 'Response timeout - try reducing context length (summarize earlier messages)'
            : 'Response timeout - request timed out';
          if (!started) { sendResponsesError(res, 429, 'rate_limit_error', timeoutMsg, 5); return; }
          if (!res.writableEnded) {
            // Use end(), not destroy(): see the streaming timeout branch in handleChatCompletions for why.
            try { res.end(translator.errorEvent(timeoutMsg)); } catch (e2) {}
          }
        } else {
          log('error', 'Stream error', { message: e.message, path: '/v1/responses' });
          try { abortController.abort(); } catch (e2) {}
          if (!started) {
            sendResponsesError(res, 502, 'proxy_error', 'Upstream error: ' + e.message, 10);
            return;
          }
          if (!res.writableEnded) {
            try { res.write(translator.errorEvent(e.message)); } catch (e2) {}
          }
        }
      } finally {
        clearInterval(heartbeat);
        idle.dispose();
      }

      if (!res.writableEnded) res.end();
    } else {
      // ── Non-streaming: buffer the full NDJSON, then build the Responses object in one pass. ──
      let fullText = '';
      let thinkingText = '';
      let usage = null;
      let finishReason = 'stop';
      let sawFinish = false;
      let upstreamError = null;
      const toolCalls = [];
      reader = ccResponse.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';

      const processLines = () => {
        const lines = buf.split('\n');
        buf = lines.pop() || '';
        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed || trimmed === '[DONE]' || trimmed.startsWith(':')) continue;
          let event;
          try { event = JSON.parse(trimmed); } catch (e2) { continue; }
          switch (event.type) {
            case 'text-delta': lastCcEvent = event.type; fullText += event.text || ''; break;
            case 'reasoning-delta': lastCcEvent = event.type; thinkingText += event.text || ''; break;
            case 'tool-call': {
              lastCcEvent = event.type;
              toolCalls.push({
                id: event.toolCallId || ('call_' + randomUUID().slice(0, 8)),
                type: 'function',
                function: {
                  name: event.toolName || '',
                  arguments: typeof event.input === 'string' ? event.input : JSON.stringify(event.input || {}),
                },
              });
              break;
            }
            case 'finish-step':
            case 'finish':
              lastCcEvent = event.type;
              sawFinish = true;
              finishReason = mapFinishReason(event.finishReason || 'stop');
              if (event.totalUsage || event.usage) usage = event.totalUsage || event.usage;
              break;
            case 'error':
              lastCcEvent = event.type;
              upstreamError = mapCcEventError(event);
              log('warn', 'CC stream error (non-stream)', {
                message: event.error ? event.error.message : event.message,
                upstreamStatus: upstreamError.reportedStatus,
                upstreamRetryable: event.error?.isRetryable,
                code: upstreamError.code,
                mappedTo: upstreamError.status,
              });
              break;
            // Events without content: handle them consistently with the streaming translator and the other two non-streaming paths.
            // This path used to have **no list of events to ignore**, so the series of content-free events sent with every upstream response
            //（text-start / text-end / start / start-step / reasoning-start / reasoning-end /
            //  provider-metadata / tool-input-* / tool-error) all fell through to default and were logged as
            // 'Unknown CC event type', flooding production logs and burying real errors.
            case 'text-start': case 'text-end': case 'start': case 'start-step':
            case 'reasoning-start': case 'reasoning-end':
            case 'provider-metadata': case 'tool-input-start': case 'tool-input-delta': case 'tool-input-end':
            case 'tool-error':
              // Silent - no user-visible content
              break;
            default:
              log('warn', 'Unknown CC event type', { type: event.type });
              break;
          }
        }
      };

      const idle = createIdleWatchdog(NONSTREAM_IDLE_TIMEOUT_MS);
      while (true) {
        const result = await Promise.race([reader.read(), idle.arm()]);
        const done = result.done;
        const value = result.value;
        if (done) break;
        bytesReceived += value.length;
        const chunkText = decoder.decode(value, { stream: true });
        buf += chunkText;
        if (chunkText.indexOf('\n') !== -1) processLines();
      }
      idle.dispose();
      processLines();

      if (upstreamError) {
        sendResponsesError(res, upstreamError.status, upstreamError.body.error.type,
          upstreamError.body.error.message, upstreamError.body.retry_after);
        return;
      }

      // The upstream did not finish normally. Match the CLI and return a retryable 502 rather than reporting success.
      {
        const incomplete = incompleteUpstreamDetail(sawFinish, finishReason);
        if (incomplete) {
          log('warn', 'Upstream stream incomplete', { path: '/v1/responses', reason: incomplete });
          const err = incompleteUpstreamError(incomplete);
          try { if (!abortController.signal.aborted) abortController.abort(); } catch {}
          sendResponsesError(res, err.status, err.body.error.type, err.body.error.message, err.retry_after);
          return;
        }
      }

      if (!fullText && !thinkingText && !toolCalls.length) {
        try { if (!abortController.signal.aborted) abortController.abort(); } catch (e2) {}
        sendResponsesError(res, 429, 'rate_limit_error',
          'Empty response from upstream (zero output tokens)', 10);
        return;
      }

      consecutiveTimeouts = 0;
      echoOpts.finishReason = finishReason;
      sendJSON(res, 200, buildResponsesObject(
        responseId, model, created, fullText, thinkingText, toolCalls, usage, echoOpts));
    }
  } catch (e) {
    if (e.name === 'AbortError' || e.code === 'ABORT_ERR') return;
    log('error', 'Responses handler error', { message: e.message });
    if (!res.headersSent) {
      sendResponsesError(res, 502, 'proxy_error', 'Upstream error: ' + e.message, 10);
    } else if (!res.writableEnded) {
      try { res.write(translator ? translator.errorEvent(e.message) : ''); } catch (e2) {}
      try { res.end(); } catch (e2) {}
    }
  }
}

async function handleModels(req, res) {
  const apiKey = getApiKey(req.headers);
  const models = await fetchModels(apiKey);
  const now = nowUnix();
  sendJSON(res, 200, {
    object: 'list',
    data: models.map(m => ({
      id: m.id,
      name: m.name || m.id,
      object: 'model',
      created: now,
      owned_by: 'command-code',
      context_length: m.context_length || 1000000,
      max_model_len: m.context_length || 1000000,
      ...(m.input_modalities ? { input_modalities: m.input_modalities } : {}),
      ...(m.max_output_tokens ? { max_output_tokens: m.max_output_tokens } : {}),
      ...(m.reasoning ? { reasoning: true, supported_reasoning_levels: m.supported_reasoning_levels } : {}),
    })),
  });
}

function handleHealth(req, res) {
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end('OK');
}

// ── Server ──────────────────────────────────────────

const server = http.createServer(async (req, res) => {
  // CORS
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', '*');
  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return;
  }

  const host = req.headers.host || 'localhost';
  const url = new URL(req.url, `http://${host}`);

  // Enforce the in-flight request limit, except for /health and /: health checks and orchestrators should not receive 503s when the service is busy.
  const isLiveness = url.pathname === '/health' || url.pathname === '/';
  if (!isLiveness && MAX_INFLIGHT > 0) {
    if (inflightCount >= MAX_INFLIGHT) {
      log('warn', 'In-flight limit reached, rejecting request', {
        maxInflight: MAX_INFLIGHT, inflight: inflightCount, path: url.pathname,
      });
      sendJSON(res, 503, {
        error: { message: `Too many concurrent requests (limit ${MAX_INFLIGHT}), retry shortly`, type: 'server_busy' },
        retry_after: 5,
      });
      return;
    }
    inflightCount++;
    // Release the slot when the response is fully written (finish) or the connection closes (close), whichever comes first. Release is idempotent,
    // so no exit path (success, error, client disconnect, or timeout) leaks a slot.
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      if (inflightCount > 0) inflightCount--;
    };
    res.once('finish', release);
    res.once('close', release);
  }

  try {
    if (url.pathname === '/v1/chat/completions' && req.method === 'POST') {
      await handleChatCompletions(req, res);
    } else if (url.pathname === '/v1/messages' && req.method === 'POST') {
      await handleMessages(req, res);
    } else if (url.pathname === '/v1/responses' && req.method === 'POST') {
      await handleResponses(req, res);
    } else if (url.pathname === '/v1/models' && req.method === 'GET') {
      await handleModels(req, res);
    } else if (url.pathname === '/health' || url.pathname === '/') {
      handleHealth(req, res);
    } else {
      sendJSON(res, 404, { error: { message: 'Not found', type: 'not_found' } });
    }
  } catch (e) {
    sendJSON(res, 500, { error: { message: e.message, type: 'internal_error' } });
  }
});

// Global fallback: asynchronous rejections triggered by abort do not crash the process.
process.on('unhandledRejection', (reason) => {
  if (reason?.name === 'AbortError' || reason?.code === 'ABORT_ERR') {
    // An abort triggered by a client disconnect is expected and handled silently.
    log('info', 'Aborted request cleaned up');
  } else if (isRetryableUpstreamError(reason)) {
    // Asynchronous rejections caused by transient upstream transport failures (e.g., socket terminated) are already handled by retries or a higher layer.
    log('info', 'Upstream socket terminated asynchronously (handled)');
  } else {
    log('error', 'Unhandled rejection', { message: reason?.message || String(reason), stack: reason?.stack?.split('\n')[0] });
  }
});

server.on('error', (err) => {
  if (err?.code === 'EADDRINUSE') {
    log('info', `Port ${CFG.port} is already active (EADDRINUSE), exiting cleanly.`);
    process.exit(0);
  }
  log('error', 'Server error', { message: err?.message || String(err) });
  process.exit(1);
});
// ── Keep-alive timing (must be tuned when running behind a reverse proxy) ──────────────
// The reverse proxy's (nginx/OpenResty) upstream keepalive_timeout must be **less than** this value.
// Otherwise, the proxy may reuse a connection the backend has already closed: it writes the request body after the backend has sent FIN,
// so the write fails with EPIPE. On the nginx side, this appears as
//   sendfile() failed (32: Broken pipe) while sending request to upstream
// Because this is a POST (non-idempotent), nginx does not retry it by default, so the client gets a 502.
//
// Node defaults to keepAliveTimeout=5s. If the reverse proxy uses the common 4s setting, there is only one second of headroom. Even a small difference between when the proxy
// and the backend start counting idle time (when the proxy finishes reading a large response body vs. when the backend finishes writing it) can trigger the race.
// Explicitly raise the timeout to 65s so a second or two of jitter no longer determines which side closes first. This follows Node's official
// recommendation for deployments behind a reverse proxy (keepAliveTimeout > frontend idle timeout).
// Still, keep the reverse proxy's keepalive_timeout at 60s or less.
const KEEPALIVE_TIMEOUT_MS = (() => {
  const ms = Number.parseInt(process.env.CC_KEEPALIVE_TIMEOUT_MS ?? '', 10);
  return Number.isFinite(ms) && ms > 0 ? ms : 65000;
})();
server.keepAliveTimeout = KEEPALIVE_TIMEOUT_MS;
server.headersTimeout = KEEPALIVE_TIMEOUT_MS + 1000;   // Node requires headersTimeout > keepAliveTimeout.

server.listen(CFG.port, CFG.host, () => {
  log('info', 'CC Proxy started', {
    url: `http://${CFG.host}:${CFG.port}`,
    api: CFG.apiBase,
    models: MODELS.length,
    session: 'content-derived x-session-id',
    zdr: CFG.zdr ? 'enabled (x-cmd-zdr: 1 on generation/init requests)' : 'off (CMD_ZDR=1 or per-request x-cmd-zdr: 1 to enable)',
    emptySystemPlaceholder: CFG.emptySystemPlaceholder ? 'on (space placeholder for requests without system prompt, issue #17)' : 'off',
    logFile: CFG.logFile || '(console only)',
    clientDrainTimeout: CLIENT_DRAIN_TIMEOUT_MS > 0 ? `${CLIENT_DRAIN_TIMEOUT_MS}ms` : 'disabled',
    keepAliveTimeout: `${KEEPALIVE_TIMEOUT_MS}ms (the reverse proxy's keepalive_timeout must be lower than this)`,
    idleTimeouts: `stream ${STREAM_IDLE_TIMEOUT_MS}ms / nonstream ${NONSTREAM_IDLE_TIMEOUT_MS}ms`,
    maxInflight: MAX_INFLIGHT > 0 ? `${MAX_INFLIGHT} (global, /health exempt)` : 'unlimited (CC_MAX_INFLIGHT=0)',
    upstreamProxy: redactProxyUrl(UPSTREAM_PROXY),
    upstreamRetry: UPSTREAM_RETRY_MAX > 0
      ? `${UPSTREAM_RETRY_MAX} retries, base ${UPSTREAM_RETRY_BASE_MS}ms (only before first byte)`
      : 'disabled (CC_UPSTREAM_RETRY_MAX=0)',
    fingerprint: `derived from API key (salt: ${CFG.fingerprintSalt ? 'set' : 'unset'})`,
  });
  if (CLIENT_DRAIN_TIMEOUT_MS > 0) {
    log('info', 'Client drain timeout enabled', { timeoutMs: CLIENT_DRAIN_TIMEOUT_MS });
  }
  // Memory note: worst-case memory implied by the body size limit = limit × measured amplification factor (see the MAX_BODY_SIZE comment / issue #20).
  const bodyCapMB = Math.round(MAX_BODY_SIZE / 1048576);
  const worstCaseMB = Math.round(bodyCapMB * 5.5);
  if (worstCaseMB >= 500) {
    log('warn', 'Request body limit implies high per-request worst-case memory', {
      maxBodyMB: bodyCapMB,
      worstCaseRSSPerRequestMB: worstCaseMB,
      hint: 'lower CC_MAX_BODY_MB, set CC_MAX_INFLIGHT, and/or cap in-flight requests at the reverse proxy (see README)',
    });
  }
  if (!CFG.apiKey) {
    log('info', 'No API key in config. API key must be sent in Authorization: Bearer <key> header per request.');
  }
});
