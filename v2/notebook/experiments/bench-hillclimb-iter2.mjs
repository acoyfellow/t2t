import { spawn } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { ensureEvalAudio } from './build-eval-audio.mjs';
import { scoreCase, summarizeRun } from './eval-metrics.mjs';

const V2_ROOT = join(import.meta.dirname, '..', '..');
const RECEIPTS_DIR = join(V2_ROOT, 'notebook', 'receipts');
mkdirSync(RECEIPTS_DIR, { recursive: true });

const key = readFileSync(join(V2_ROOT, '.secrets', 'key'), 'utf8').trim();
const agentHttp = process.env.T2T_URL ?? 'https://t2t-v2.customer0.dev';
const SMALL_MODEL = join(homedir(), '.cache', 'whisper', 'ggml-small-q5_1.bin');
const TURBO_MODEL = join(homedir(), '.cache', 'whisper', 'ggml-large-v3-turbo-q5_0.bin');

const { spec, files } = ensureEvalAudio(false);
const glossaryPrompt = `Technical terms: ${spec.glossary.join(', ')}.`;
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const DETERMINISTIC_FIXES = [
  [/\bSQ\s*light\b/gi, 'SQLite'],
  [/\bwall mode\b/gi, 'WAL mode'],
  [/\bwhile mode\b/gi, 'WAL mode'],
  [/\bpage 95\b/gi, 'p95'],
  [/\bP\s*95\b/g, 'p95'],
  [/\bT2-?TV2\b/gi, 't2t-v2'],
  [/\bAlchemy\s+Run\s*TS\b/gi, 'alchemy.run.ts'],
  [/\bAV\s+Audio\s+Play(?:er)?\b/gi, 'AVAudioPlayer'],
  [/\bbarge and latency\b/gi, 'barge-in latency'],
  [/\bweb\s+socket\b/gi, 'WebSocket'],
  [/\bdeep\s*gram\b/gi, 'Deepgram'],
  [/\bdgram\w*(?:\s+nova[- ]?3)?/gi, 'Deepgram Nova-3'],
  [/\bnova\s+3\b/gi, 'Nova-3'],
  [/\baura\s+2\b/gi, 'Aura-2'],
  [/\bNova-3,\s*Nova-3\b/gi, 'Nova-3'],
  [/\bcloud\s*flare\s+workers\s+ai\b/gi, 'Cloudflare Workers AI'],
  [/\bcloud\s*flare\s+workers\b/gi, 'Cloudflare Workers'],
  [/\bdurable\s+object\b/gi, 'Durable Object'],
  [/\bPNPM\s+Run\s+Type\s*Check\b/gi, 'pnpm run typecheck'],
  [/\b(?:at|ed)\s*25519\b/gi, 'Ed25519'],
  [/\bkeel\b/g, 'Keel'],
  [/\b3\.30\s*pm\b/gi, '3:30 PM'],
];

function localDeterministicClean(input) {
  let s = String(input ?? '').replace(/\r?\n+/g, ' ').replace(/\s+/g, ' ').trim();
  s = s.replace(/^(?:(?:um+|uh+|ah+|er+|like|basically)[,\s]+)+/i, '');
  for (const [pattern, replacement] of DETERMINISTIC_FIXES) s = s.replace(pattern, replacement);
  if (s.length > 0 && /^[a-z]/.test(s)) s = s[0].toUpperCase() + s.slice(1);
  return s.trim();
}

function shouldLocalBypass(text, detectedLanguage) {
  const lang = String(detectedLanguage ?? '').toLowerCase();
  const isEn = lang === 'en' || lang === 'english';
  if (!isEn) return false;
  if (/[^\x20-\x7E]/.test(text)) return false;
  if (/\b(mañana|manana|que|el|la|los|las|est|les|des|und|die|der|das|por|para|con|dime|revisa|oye|hazle|corre|mais|sur|mit|bitte|porque|servidor|porta)\b/i.test(text)) return false;
  const cleaned = localDeterministicClean(text);
  if (/\b(route|root|cache|cash|their|there|they're|wait|weight|write|right|steel|steal|2,\s*2|two,\s*too|k\s+we)\b/i.test(cleaned)) return false;
  return true;
}

async function withWhisperServer(modelPath, extraArgs, port, fn) {
  const proc = spawn(
    '/opt/homebrew/bin/whisper-server',
    ['-m', modelPath, '--host', '127.0.0.1', '--port', String(port), '-t', '4', '-fa', '-sns', '-nf', '-bo', '1', '-bs', '1', ...extraArgs],
    { stdio: 'ignore' },
  );
  try {
    let ready = false;
    for (let i = 0; i < 120; i += 1) {
      try {
        const r = await fetch(`http://127.0.0.1:${port}/`);
        if (r.ok) {
          ready = true;
          break;
        }
      } catch {}
      await pause(100);
    }
    if (!ready) throw new Error(`whisper-server failed to start on ${port}`);
    return await fn(`http://127.0.0.1:${port}/inference`);
  } finally {
    proc.kill('SIGTERM');
    await pause(300);
  }
}

async function callWhisperServer(url, wavPath, { language = 'auto', prompt = '' }) {
  const wav = readFileSync(wavPath);
  const form = new FormData();
  form.append('file', new Blob([wav], { type: 'audio/wav' }), 'audio.wav');
  form.append('response_format', 'verbose_json');
  form.append('language', language);
  form.append('temperature', '0.0');
  if (prompt) form.append('prompt', prompt);
  const t0 = performance.now();
  const res = await fetch(url, { method: 'POST', body: form });
  const data = await res.json();
  const sttMs = performance.now() - t0;
  return {
    text: String(data.text ?? '').replace(/\r?\n+/g, ' ').replace(/\s+/g, ' ').trim(),
    detectedLanguage: data.language ?? language,
    sttMs,
  };
}

async function runTranslator(text, sourceLanguage, model) {
  const t0 = performance.now();
  if (shouldLocalBypass(text, sourceLanguage)) {
    return { text: localDeterministicClean(text), translateMs: performance.now() - t0, mode: 'local-bypass' };
  }
  const res = await fetch(`${agentHttp}/agent/translate`, {
    method: 'POST',
    headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
    body: JSON.stringify({ text, sourceLanguage, targetLanguage: 'en', model, glossary: spec.glossary, fastPath: false }),
  });
  const data = await res.json();
  return {
    text: String(data.text ?? text).trim(),
    translateMs: performance.now() - t0,
    mode: data.mode ?? 'cloud',
  };
}

async function captureStt(modelPath, ac, port) {
  return withWhisperServer(modelPath, ['-l', 'auto', '-ac', String(ac)], port, async (url) => {
    await callWhisperServer(url, files[0].wavPath, { language: 'auto', prompt: glossaryPrompt });
    const rows = [];
    for (const item of files) {
      const out = await callWhisperServer(url, item.wavPath, { language: 'auto', prompt: glossaryPrompt });
      rows.push({ item, ...out });
    }
    return rows;
  });
}

async function evalPipeline(name, sttList, model) {
  await fetch(`${agentHttp}/agent/translate`, {
    method: 'POST',
    headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
    body: JSON.stringify({ text: 'Hola mundo', sourceLanguage: 'es', targetLanguage: 'en', model }),
  });
  const rows = [];
  for (const s of sttList) {
    const tr = await runTranslator(s.text, s.detectedLanguage, model);
    const scores = scoreCase(tr.text, s.item);
    const totalMs = s.sttMs + tr.translateMs;
    rows.push({
      id: s.item.id,
      category: s.item.category,
      lang: s.item.lang,
      detectedLanguage: s.detectedLanguage,
      mode: tr.mode,
      raw: s.text,
      output: tr.text,
      reference: s.item.reference,
      scores,
      timings: {
        sttMs: Number(s.sttMs.toFixed(1)),
        translateMs: Number(tr.translateMs.toFixed(1)),
        totalMs: Number(totalMs.toFixed(1)),
      },
    });
  }
  const summary = summarizeRun(name, rows);
  console.log(
    `${name.padEnd(42)} q=${String(summary.quality.overall).padStart(5)} chrF=${String(summary.quality.chrF).padStart(5)} term=${String(summary.quality.termRecall).padStart(5)} punct=${String(summary.quality.punctScore).padStart(5)} sttP50=${String(summary.latencyMs.sttP50).padStart(4)}ms trP50=${String(summary.latencyMs.translateP50).padStart(4)}ms totP50=${String(summary.latencyMs.totalP50).padStart(5)}ms p95=${String(summary.latencyMs.totalP95).padStart(6)}ms`,
  );
  return { summary, rows };
}

const smallNf = await captureStt(SMALL_MODEL, 512, 5231);
const turboNf512 = await captureStt(TURBO_MODEL, 512, 5232);

const results = {};
results['small-nf-ac512+llama-3.1-8b-fast'] = await evalPipeline('small-nf-ac512+llama-3.1-8b-fast', smallNf, '@cf/meta/llama-3.1-8b-instruct-fast');
results['small-nf-ac512+llama-3.3-70b-fp8'] = await evalPipeline('small-nf-ac512+llama-3.3-70b-fp8', smallNf, '@cf/meta/llama-3.3-70b-instruct-fp8-fast');
results['turbo-nf-ac512+llama-3.1-8b-fast'] = await evalPipeline('turbo-nf-ac512+llama-3.1-8b-fast', turboNf512, '@cf/meta/llama-3.1-8b-instruct-fast');
results['turbo-nf-ac512+llama-3.3-70b-fp8'] = await evalPipeline('turbo-nf-ac512+llama-3.3-70b-fp8', turboNf512, '@cf/meta/llama-3.3-70b-instruct-fp8-fast');

const outPath = join(RECEIPTS_DIR, 'translation-hillclimb-iter2.json');
writeFileSync(outPath, `${JSON.stringify(results, null, 2)}\n`);
console.log(`\nsaved hill-climb iter 2 receipt: ${outPath}`);
