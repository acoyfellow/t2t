import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import vm from 'node:vm';

export const DEFAULT_POLICY_PATH = join(homedir(), '.config', 't2t', 't2t.config.mjs');
const HEX_API_PATH = join(homedir(), 'Library', 'Application Support', 'hex', 'local-api.json');
const PURE_TIMEOUT_MS = 1000;

export const DEFAULT_POLICY = {
  wakeWords: ['t2t', 'blue'],
  ambientLatchMs: 45_000,
  endpoint: { completeMs: 350, continuationMs: 1600, neutralMs: 700 },
  ttsEngine: 'aura-2',
  ttsSpeaker: 'luna',
  voiceModel: 'gpt-6-luna',
  transforms: [],
};

const TEMPLATE_CONFIG = `({
  wakeWords: ['t2t', 'blue'],
  ambientLatchMs: 45000,
  endpoint: { completeMs: 350, continuationMs: 1600, neutralMs: 700 },
  ttsEngine: 'aura-2',
  ttsSpeaker: 'luna',
  voiceModel: 'gpt-6-luna',
  transforms: [
    {
      id: 'trim-filler',
      apply: (text) => text.replace(/^\\s*(?:um+|uh+)[,\\s]+/i, '').trim(),
    },
  ],
})
`;

export function detectHexLocalApi() {
  const path = process.env.HEX_LOCAL_API ?? HEX_API_PATH;
  if (!existsSync(path)) return { available: false, path };
  try {
    const raw = JSON.parse(readFileSync(path, 'utf8'));
    return {
      available: Boolean(raw.url || raw.port),
      path,
      url: raw.url ?? (raw.port ? `http://127.0.0.1:${raw.port}` : null),
      pid: raw.pid ?? null,
    };
  } catch (error) {
    return { available: false, path, error: error.message };
  }
}

function sha256(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function normalizePolicy(raw) {
  if (!raw || typeof raw !== 'object') throw new Error('policy config must evaluate to an object');
  const transforms =
    raw.transforms && typeof raw.transforms.length === 'number'
      ? Array.from(raw.transforms).filter((entry) => entry && typeof entry.id === 'string' && typeof entry.apply === 'function')
      : [];
  const wakeWords =
    raw.wakeWords && typeof raw.wakeWords.length === 'number' && raw.wakeWords.length > 0
      ? Array.from(raw.wakeWords, String)
      : [...DEFAULT_POLICY.wakeWords];
  return {
    wakeWords,
    ambientLatchMs: typeof raw.ambientLatchMs === 'number' && raw.ambientLatchMs >= 5000 ? raw.ambientLatchMs : DEFAULT_POLICY.ambientLatchMs,
    endpoint: {
      completeMs: typeof raw.endpoint?.completeMs === 'number' ? raw.endpoint.completeMs : DEFAULT_POLICY.endpoint.completeMs,
      continuationMs: typeof raw.endpoint?.continuationMs === 'number' ? raw.endpoint.continuationMs : DEFAULT_POLICY.endpoint.continuationMs,
      neutralMs: typeof raw.endpoint?.neutralMs === 'number' ? raw.endpoint.neutralMs : DEFAULT_POLICY.endpoint.neutralMs,
    },
    ttsEngine: raw.ttsEngine === 'say' ? 'say' : 'aura-2',
    ttsSpeaker: typeof raw.ttsSpeaker === 'string' && raw.ttsSpeaker.trim() ? raw.ttsSpeaker.trim() : DEFAULT_POLICY.ttsSpeaker,
    voiceModel: typeof raw.voiceModel === 'string' && raw.voiceModel.trim() ? raw.voiceModel.trim() : DEFAULT_POLICY.voiceModel,
    transforms,
  };
}

export class PolicyHost {
  constructor(configPath = DEFAULT_POLICY_PATH) {
    this.configPath = configPath;
    this.current = { ...DEFAULT_POLICY };
    this.lastGoodHash = null;
    this.lastError = null;
    this.reloads = 0;
  }

  ensureTemplate() {
    if (existsSync(this.configPath)) return false;
    mkdirSync(dirname(this.configPath), { recursive: true });
    writeFileSync(this.configPath, TEMPLATE_CONFIG, 'utf8');
    return true;
  }

  reload() {
    if (!existsSync(this.configPath)) {
      this.current = { ...DEFAULT_POLICY };
      this.lastError = null;
      return { ok: true, usedFallback: false, hash: null };
    }
    const source = readFileSync(this.configPath, 'utf8');
    const hash = sha256(source);
    try {
      const cleaned = source.replace(/^\s*export\s+default\s+/, '');
      const sandbox = Object.create(null);
      const evaluated = vm.runInNewContext(`(${cleaned})`, sandbox, { timeout: PURE_TIMEOUT_MS, filename: this.configPath });
      this.current = normalizePolicy(evaluated);
      this.lastGoodHash = hash;
      this.lastError = null;
      this.reloads += 1;
      return { ok: true, usedFallback: false, hash };
    } catch (error) {
      this.lastError = String(error.message ?? error);
      return { ok: false, usedFallback: true, hash: this.lastGoodHash, error: this.lastError };
    }
  }

  applyTransforms(text, context = {}) {
    let out = String(text ?? '');
    const applied = [];
    for (const transform of this.current.transforms) {
      try {
        const sandbox = { fn: transform.apply, input: out, ctx: context };
        const next = vm.runInNewContext('String(fn(input, ctx))', sandbox, { timeout: PURE_TIMEOUT_MS });
        if (next !== out) applied.push(transform.id);
        out = next;
      } catch (error) {
        this.lastError = `transform ${transform.id}: ${error.message}`;
      }
    }
    return { text: out, applied };
  }

  status() {
    return {
      configPath: this.configPath,
      exists: existsSync(this.configPath),
      hash: this.lastGoodHash,
      reloads: this.reloads,
      lastError: this.lastError,
      hexLocalApi: detectHexLocalApi(),
      policy: {
        ...this.current,
        transforms: this.current.transforms.map((t) => t.id),
      },
    };
  }
}
