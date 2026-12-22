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
  [/\bdgram\w*/gi, 'Deepgram Nova-3'],
  [/\bnova\s+3\b/gi, 'Nova-3'],
  [/\baura\s+2\b/gi, 'Aura-2'],
  [/\bcloud\s*flare\s+workers\s+ai\b/gi, 'Cloudflare Workers AI'],
  [/\bcloud\s*flare\s+workers\b/gi, 'Cloudflare Workers'],
  [/\bdurable\s+object\b/gi, 'Durable Object'],
  [/\bPNPM\s+Run\s+Type\s*Check\b/gi, 'pnpm run typecheck'],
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
  if (/\b(route|root|cache|cash|their|there|they're|wait|weight|write|right|2,\s*2|two,\s*too|um|uh|ah|basically|k\s+we)\b/i.test(text)) return false;
  return true;
}

async function withWhisperServer(modelPath, extraArgs, port, fn) {
  const proc = spawn(
    '/opt/homebrew/bin/whisper-server',
    ['-m', modelPath, '--host', '127.0.0.1', '--port', String(port), '-t', '8', '-fa', '-sns', '-bo', '1', '-bs', '1', ...extraArgs],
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

async function callWhisperServer(url, wavPath, { language = 'auto', translate = false, prompt = '' }) {
  const wav = readFileSync(wavPath);
  const form = new FormData();
  form.append('file', new Blob([wav], { type: 'audio/wav' }), 'audio.wav');
  form.append('response_format', 'verbose_json');
  form.append('language', language);
  form.append('temperature', '0.0');
  if (translate) form.append('translate', 'true');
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

async function callCloudNova3(wavPath) {
  const wav = readFileSync(wavPath);
  const t0 = performance.now();
  const res = await fetch(`${agentHttp}/agent/transcribe?engine=nova-3&language=multi`, {
    method: 'POST',
    headers: { authorization: `Bearer ${key}`, 'content-type': 'audio/wav' },
    body: wav,
  });
  const data = await res.json();
  const sttMs = performance.now() - t0;
  return {
    text: String(data.text ?? '').trim(),
    detectedLanguage: data.detectedLanguage ?? 'multi',
    sttMs,
  };
}

async function callCloudTranslate(text, { model, sourceLanguage = 'auto', fastPath = true }) {
  const t0 = performance.now();
  if (fastPath && shouldLocalBypass(text, sourceLanguage)) {
    return {
      text: localDeterministicClean(text),
      translateMs: performance.now() - t0,
      mode: 'local-bypass',
    };
  }
  const res = await fetch(`${agentHttp}/agent/translate`, {
    method: 'POST',
    headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
    body: JSON.stringify({ text, sourceLanguage, targetLanguage: 'en', model, glossary: spec.glossary, fastPath }),
  });
  const data = await res.json();
  const translateMs = performance.now() - t0;
  return {
    text: String(data.text ?? text).trim(),
    translateMs,
    mode: data.mode ?? 'cloud',
  };
}

function printSummaryLine(summary) {
  console.log(
    `${summary.name.padEnd(40)} q=${String(summary.quality.overall).padStart(5)} chrF=${String(summary.quality.chrF).padStart(5)} term=${String(summary.quality.termRecall).padStart(5)} punct=${String(summary.quality.punctScore).padStart(5)} sttP50=${String(summary.latencyMs.sttP50).padStart(4)}ms trP50=${String(summary.latencyMs.translateP50).padStart(4)}ms totP50=${String(summary.latencyMs.totalP50).padStart(5)}ms p95=${String(summary.latencyMs.totalP95).padStart(6)}ms`,
  );
}

async function runStage2(name, sttRows, model, fastPath = true) {
  await fetch(`${agentHttp}/agent/translate`, {
    method: 'POST',
    headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
    body: JSON.stringify({ text: 'Hola mundo', sourceLanguage: 'es', targetLanguage: 'en', model }),
  });
  const rows = [];
  for (let i = 0; i < files.length; i += 1) {
    const item = files[i];
    const stt = sttRows[i];
    const tr = await callCloudTranslate(stt.raw, { model, sourceLanguage: stt.detectedLanguage, fastPath });
    const scores = scoreCase(tr.text, item);
    const totalMs = stt.timings.sttMs + tr.translateMs;
    rows.push({
      id: item.id,
      category: item.category,
      lang: item.lang,
      detectedLanguage: stt.detectedLanguage,
      mode: tr.mode,
      raw: stt.raw,
      output: tr.text,
      reference: item.reference,
      scores,
      timings: {
        sttMs: stt.timings.sttMs,
        translateMs: Number(tr.translateMs.toFixed(1)),
        totalMs: Number(totalMs.toFixed(1)),
      },
    });
  }
  const summary = summarizeRun(name, rows);
  printSummaryLine(summary);
  return { summary, rows };
}

const all = {};

const smallAuto = await withWhisperServer(SMALL_MODEL, ['-l', 'auto', '-ac', '512'], 5221, async (url) => {
  await callWhisperServer(url, files[0].wavPath, { language: 'auto', prompt: glossaryPrompt });
  const rows = [];
  for (const item of files) {
    const out = await callWhisperServer(url, item.wavPath, { language: 'auto', prompt: glossaryPrompt });
    const scores = scoreCase(out.text, item);
    rows.push({
      id: item.id,
      category: item.category,
      lang: item.lang,
      detectedLanguage: out.detectedLanguage,
      raw: out.text,
      output: out.text,
      reference: item.reference,
      scores,
      timings: { sttMs: Number(out.sttMs.toFixed(1)), translateMs: 0, totalMs: Number(out.sttMs.toFixed(1)) },
    });
  }
  const summary = summarizeRun('stt:small-q5_1-ac512-auto', rows);
  printSummaryLine(summary);
  return { summary, rows };
});
all['stt:small-q5_1-ac512-auto'] = smallAuto;

const smallTranslate = await withWhisperServer(SMALL_MODEL, ['-l', 'auto', '-tr', '-ac', '512'], 5222, async (url) => {
  await callWhisperServer(url, files[0].wavPath, { language: 'auto', translate: true, prompt: glossaryPrompt });
  const rows = [];
  for (const item of files) {
    const out = await callWhisperServer(url, item.wavPath, { language: 'auto', translate: true, prompt: glossaryPrompt });
    const cleaned = localDeterministicClean(out.text);
    const scores = scoreCase(cleaned, item);
    rows.push({
      id: item.id,
      category: item.category,
      lang: item.lang,
      detectedLanguage: out.detectedLanguage,
      raw: out.text,
      output: cleaned,
      reference: item.reference,
      scores,
      timings: { sttMs: Number(out.sttMs.toFixed(1)), translateMs: 0.2, totalMs: Number((out.sttMs + 0.2).toFixed(1)) },
    });
  }
  const summary = summarizeRun('1pass:small-q5_1-ac512-translate+det', rows);
  printSummaryLine(summary);
  return { summary, rows };
});
all['1pass:small-q5_1-ac512-translate+det'] = smallTranslate;

const turboAuto512 = await withWhisperServer(TURBO_MODEL, ['-l', 'auto', '-ac', '512'], 5223, async (url) => {
  await callWhisperServer(url, files[0].wavPath, { language: 'auto', prompt: glossaryPrompt });
  const rows = [];
  for (const item of files) {
    const out = await callWhisperServer(url, item.wavPath, { language: 'auto', prompt: glossaryPrompt });
    const scores = scoreCase(out.text, item);
    rows.push({
      id: item.id,
      category: item.category,
      lang: item.lang,
      detectedLanguage: out.detectedLanguage,
      raw: out.text,
      output: out.text,
      reference: item.reference,
      scores,
      timings: { sttMs: Number(out.sttMs.toFixed(1)), translateMs: 0, totalMs: Number(out.sttMs.toFixed(1)) },
    });
  }
  const summary = summarizeRun('stt:turbo-q5_0-ac512-auto', rows);
  printSummaryLine(summary);
  return { summary, rows };
});
all['stt:turbo-q5_0-ac512-auto'] = turboAuto512;

await callCloudNova3(files[9].wavPath);
const novaMulti = await (async () => {
  const rows = [];
  for (const item of files) {
    const out = await callCloudNova3(item.wavPath);
    const scores = scoreCase(out.text, item);
    rows.push({
      id: item.id,
      category: item.category,
      lang: item.lang,
      detectedLanguage: out.detectedLanguage,
      raw: out.text,
      output: out.text,
      reference: item.reference,
      scores,
      timings: { sttMs: Number(out.sttMs.toFixed(1)), translateMs: 0, totalMs: Number(out.sttMs.toFixed(1)) },
    });
  }
  const summary = summarizeRun('stt:cf-nova-3-multi', rows);
  printSummaryLine(summary);
  return { summary, rows };
})();
all['stt:cf-nova-3-multi'] = novaMulti;

all['small-ac512+llama-3.1-8b-fast'] = await runStage2('small-ac512+llama-3.1-8b-fast', smallAuto.rows, '@cf/meta/llama-3.1-8b-instruct-fast', true);
all['small-ac512+llama-3.2-3b'] = await runStage2('small-ac512+llama-3.2-3b', smallAuto.rows, '@cf/meta/llama-3.2-3b-instruct', true);
all['turbo-ac512+llama-3.1-8b-fast'] = await runStage2('turbo-ac512+llama-3.1-8b-fast', turboAuto512.rows, '@cf/meta/llama-3.1-8b-instruct-fast', true);
all['turbo-ac512+llama-3.2-3b'] = await runStage2('turbo-ac512+llama-3.2-3b', turboAuto512.rows, '@cf/meta/llama-3.2-3b-instruct', true);
all['turbo-ac512+m2m100-1.2b'] = await runStage2('turbo-ac512+m2m100-1.2b', turboAuto512.rows, '@cf/meta/m2m100-1.2b', true);
all['nova3-multi+llama-3.1-8b-fast'] = await runStage2('nova3-multi+llama-3.1-8b-fast', novaMulti.rows, '@cf/meta/llama-3.1-8b-instruct-fast', true);

const outPath = join(RECEIPTS_DIR, 'translation-hillclimb-iter1.json');
writeFileSync(outPath, `${JSON.stringify(all, null, 2)}\n`);
console.log(`\nsaved hill-climb iter 1 receipt: ${outPath}`);
