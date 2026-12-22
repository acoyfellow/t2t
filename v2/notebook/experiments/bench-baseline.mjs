import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { ensureEvalAudio } from './build-eval-audio.mjs';
import { scoreCase, summarizeRun } from './eval-metrics.mjs';

const V2_ROOT = join(import.meta.dirname, '..', '..');
const RECEIPTS_DIR = join(V2_ROOT, 'notebook', 'receipts');
mkdirSync(RECEIPTS_DIR, { recursive: true });

const WHISPER_CLI = process.env.T2T_WHISPER ?? '/opt/homebrew/bin/whisper-cli';
const WHISPER_MODEL = process.env.T2T_WHISPER_MODEL ?? join(homedir(), '.cache', 'whisper', 'ggml-base.en.bin');
const NOISE = new Set(['', 'you', 'you.', 'thank you.', 'thanks for watching!', '(silence)', '[silence]', '[blank_audio]']);

function cleanSegment(text) {
  const trimmed = text.trim();
  return NOISE.has(trimmed.toLowerCase()) ? '' : trimmed;
}

function runCurrentWhisperCli(wavPath) {
  const t0 = performance.now();
  const out = execFileSync(WHISPER_CLI, ['-m', WHISPER_MODEL, '-f', wavPath, '-nt', '-np', '-l', 'en'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const sttMs = performance.now() - t0;
  const raw = out
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('['))
    .join(' ');
  const t1 = performance.now();
  const finalText = cleanSegment(raw);
  const translateMs = performance.now() - t1;
  return { raw, finalText, sttMs, translateMs, totalMs: sttMs + translateMs };
}

const { files } = ensureEvalAudio(false);
const rows = [];
for (const item of files) {
  const res = runCurrentWhisperCli(item.wavPath);
  const scores = scoreCase(res.finalText, item);
  rows.push({
    id: item.id,
    category: item.category,
    lang: item.lang,
    durationSec: item.durationSec,
    raw: res.raw,
    output: res.finalText,
    reference: item.reference,
    scores,
    timings: {
      sttMs: Number(res.sttMs.toFixed(1)),
      translateMs: Number(res.translateMs.toFixed(1)),
      totalMs: Number(res.totalMs.toFixed(1)),
    },
  });
  console.log(
    `${item.id.padEnd(10)} q=${String(scores.quality).padStart(5)} term=${String(scores.termRecall).padStart(5)} stt=${String(res.sttMs.toFixed(0)).padStart(4)}ms | ${res.finalText.slice(0, 72)}`,
  );
}

const summary = summarizeRun('baseline-whisper-cli-base-en', rows);
const outPath = join(RECEIPTS_DIR, 'translation-baseline.json');
writeFileSync(outPath, `${JSON.stringify({ summary, rows }, null, 2)}\n`);
console.log('\n=== BASELINE SUMMARY ===');
console.log(JSON.stringify(summary, null, 2));
console.log(`saved receipt: ${outPath}`);
