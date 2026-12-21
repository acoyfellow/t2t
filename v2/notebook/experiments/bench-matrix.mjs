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
const BASE_EN_MODEL = join(homedir(), '.cache', 'whisper', 'ggml-base.en.bin');
const TURBO_MODEL = join(homedir(), '.cache', 'whisper', 'ggml-large-v3-turbo-q5_0.bin');

const { spec, files } = ensureEvalAudio(false);
const glossaryPrompt = `Technical terms: ${spec.glossary.join(', ')}.`;
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function withWhisperServer(modelPath, extraArgs, port, fn) {
  const proc = spawn(
    '/opt/homebrew/bin/whisper-server',
    ['-m', modelPath, '--host', '127.0.0.1', '--port', String(port), '-t', '8', '-fa', '-sns', ...extraArgs],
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
    text: String(data.text ?? '').trim(),
    detectedLanguage: data.language ?? language,
    sttMs,
  };
}

async function callCloudStt(wavPath, { engine, language, task, prompt, keyterms }) {
  const wav = readFileSync(wavPath);
  const qs = new URLSearchParams({ engine });
  if (language) qs.set('language', language);
  if (task) qs.set('task', task);
  if (prompt) qs.set('prompt', prompt);
  if (keyterms) qs.set('keyterms', keyterms);
  const t0 = performance.now();
  const res = await fetch(`${agentHttp}/agent/transcribe?${qs}`, {
    method: 'POST',
    headers: { authorization: `Bearer ${key}`, 'content-type': 'audio/wav' },
    body: wav,
  });
  const data = await res.json();
  const wallMs = performance.now() - t0;
  return {
    ok: Boolean(data.ok),
    text: String(data.text ?? '').trim(),
    detectedLanguage: data.detectedLanguage ?? 'unknown',
    sttMs: wallMs,
    edgeSttMs: data.sttMs ?? wallMs,
    error: data.error,
  };
}

async function callCloudTranslate(text, { model, sourceLanguage = 'auto', glossary = spec.glossary }) {
  const t0 = performance.now();
  const res = await fetch(`${agentHttp}/agent/translate`, {
    method: 'POST',
    headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
    body: JSON.stringify({ text, sourceLanguage, targetLanguage: 'en', model, glossary }),
  });
  const data = await res.json();
  const wallMs = performance.now() - t0;
  return {
    ok: Boolean(data.ok),
    text: String(data.text ?? text).trim(),
    translateMs: wallMs,
    edgeTranslateMs: data.translateMs ?? wallMs,
    error: data.error,
  };
}

async function evalStt(name, runner) {
  const rows = [];
  for (const item of files) {
    const out = await runner(item);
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
      timings: {
        sttMs: Number(out.sttMs.toFixed(1)),
        translateMs: 0,
        totalMs: Number(out.sttMs.toFixed(1)),
      },
    });
  }
  const summary = summarizeRun(name, rows);
  console.log(
    `${name.padEnd(36)} q=${String(summary.quality.overall).padStart(5)} chrF=${String(summary.quality.chrF).padStart(5)} term=${String(summary.quality.termRecall).padStart(5)} p50=${String(summary.latencyMs.totalP50).padStart(5)}ms p95=${String(summary.latencyMs.totalP95).padStart(6)}ms`,
  );
  return { summary, rows };
}

const results = {};

console.log('=== PART A: STT ENGINES (18 deterministic audio fixtures) ===');

results['local-warm-base-en-glossary'] = await withWhisperServer(BASE_EN_MODEL, ['-l', 'en', '-bo', '1', '-bs', '1'], 5201, async (url) => {
  await callWhisperServer(url, files[0].wavPath, { language: 'en', prompt: glossaryPrompt });
  return evalStt('local-warm-base-en-glossary', (item) =>
    callWhisperServer(url, item.wavPath, { language: 'en', prompt: glossaryPrompt }),
  );
});

results['local-warm-turbo-auto-glossary'] = await withWhisperServer(TURBO_MODEL, ['-l', 'auto', '-bo', '1', '-bs', '1'], 5202, async (url) => {
  await callWhisperServer(url, files[0].wavPath, { language: 'auto', prompt: glossaryPrompt });
  return evalStt('local-warm-turbo-auto-glossary', (item) =>
    callWhisperServer(url, item.wavPath, { language: 'auto', prompt: glossaryPrompt }),
  );
});

results['local-warm-turbo-translate'] = await withWhisperServer(TURBO_MODEL, ['-l', 'auto', '-tr', '-bo', '1', '-bs', '1'], 5203, async (url) => {
  await callWhisperServer(url, files[0].wavPath, { language: 'auto', translate: true, prompt: glossaryPrompt });
  return evalStt('local-warm-turbo-translate', (item) =>
    callWhisperServer(url, item.wavPath, { language: 'auto', translate: true, prompt: glossaryPrompt }),
  );
});

await callCloudStt(files[9].wavPath, { engine: 'nova-3', language: 'multi' });
results['cf-nova-3-multi-keyterms'] = await evalStt('cf-nova-3-multi-keyterms', (item) =>
  callCloudStt(item.wavPath, {
    engine: 'nova-3',
    language: 'multi',
    keyterms: spec.glossary.slice(0, 20).join(','),
  }),
);

results['cf-whisper-turbo-transcribe'] = await evalStt('cf-whisper-turbo-transcribe', (item) =>
  callCloudStt(item.wavPath, {
    engine: 'whisper-turbo',
    task: 'transcribe',
    prompt: glossaryPrompt,
  }),
);

results['cf-whisper-turbo-translate'] = await evalStt('cf-whisper-turbo-translate', (item) =>
  callCloudStt(item.wavPath, {
    engine: 'whisper-turbo',
    task: 'translate',
    prompt: glossaryPrompt,
  }),
);

console.log('\n=== PART B: TRANSLATION + CLEANUP MODELS (over local-warm-turbo-auto-glossary STT) ===');
const sttBaseRows = results['local-warm-turbo-auto-glossary'].rows;
const translationModels = [
  '@cf/meta/llama-3.1-8b-instruct-fast',
  '@cf/meta/llama-3.2-3b-instruct',
  '@cf/meta/llama-3.2-1b-instruct',
  '@cf/google/gemma-3-12b-it',
];

for (const model of translationModels) {
  await callCloudTranslate('Hola mundo', { model, sourceLanguage: 'es' });
  const rows = [];
  for (let i = 0; i < files.length; i += 1) {
    const item = files[i];
    const sttRow = sttBaseRows[i];
    const tr = await callCloudTranslate(sttRow.raw, {
      model,
      sourceLanguage: sttRow.detectedLanguage ?? 'auto',
      glossary: spec.glossary,
    });
    const scores = scoreCase(tr.text, item);
    const totalMs = sttRow.timings.sttMs + tr.translateMs;
    rows.push({
      id: item.id,
      category: item.category,
      lang: item.lang,
      detectedLanguage: sttRow.detectedLanguage,
      raw: sttRow.raw,
      output: tr.text,
      reference: item.reference,
      scores,
      timings: {
        sttMs: sttRow.timings.sttMs,
        translateMs: Number(tr.translateMs.toFixed(1)),
        totalMs: Number(totalMs.toFixed(1)),
      },
    });
  }
  const shortName = `turbo+${model.split('/').pop()}`;
  const summary = summarizeRun(shortName, rows);
  results[shortName] = { summary, rows };
  console.log(
    `${shortName.padEnd(36)} q=${String(summary.quality.overall).padStart(5)} chrF=${String(summary.quality.chrF).padStart(5)} term=${String(summary.quality.termRecall).padStart(5)} sttP50=${String(summary.latencyMs.sttP50).padStart(4)}ms trP50=${String(summary.latencyMs.translateP50).padStart(4)}ms totP50=${String(summary.latencyMs.totalP50).padStart(5)}ms p95=${String(summary.latencyMs.totalP95).padStart(6)}ms`,
  );
}

console.log('\n=== PART C: CLOUD NOVA-3 + WINNING FAST TRANSLATOR ===');
const novaRows = results['cf-nova-3-multi-keyterms'].rows;
{
  const model = '@cf/meta/llama-3.1-8b-instruct-fast';
  const rows = [];
  for (let i = 0; i < files.length; i += 1) {
    const item = files[i];
    const sttRow = novaRows[i];
    const tr = await callCloudTranslate(sttRow.raw, {
      model,
      sourceLanguage: sttRow.detectedLanguage ?? 'multi',
      glossary: spec.glossary,
    });
    const scores = scoreCase(tr.text, item);
    const totalMs = sttRow.timings.sttMs + tr.translateMs;
    rows.push({
      id: item.id,
      category: item.category,
      lang: item.lang,
      detectedLanguage: sttRow.detectedLanguage,
      raw: sttRow.raw,
      output: tr.text,
      reference: item.reference,
      scores,
      timings: {
        sttMs: sttRow.timings.sttMs,
        translateMs: Number(tr.translateMs.toFixed(1)),
        totalMs: Number(totalMs.toFixed(1)),
      },
    });
  }
  const summary = summarizeRun('nova3+llama-3.1-8b-fast', rows);
  results['nova3+llama-3.1-8b-fast'] = { summary, rows };
  console.log(
    `${'nova3+llama-3.1-8b-fast'.padEnd(36)} q=${String(summary.quality.overall).padStart(5)} chrF=${String(summary.quality.chrF).padStart(5)} term=${String(summary.quality.termRecall).padStart(5)} sttP50=${String(summary.latencyMs.sttP50).padStart(4)}ms trP50=${String(summary.latencyMs.translateP50).padStart(4)}ms totP50=${String(summary.latencyMs.totalP50).padStart(5)}ms p95=${String(summary.latencyMs.totalP95).padStart(6)}ms`,
  );
}

const outPath = join(RECEIPTS_DIR, 'translation-matrix.json');
writeFileSync(outPath, `${JSON.stringify(results, null, 2)}\n`);
console.log(`\nsaved full matrix receipt: ${outPath}`);
