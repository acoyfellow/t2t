import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ensureEvalAudio } from './build-eval-audio.mjs';
import { percentile, scoreCase, summarizeRun } from './eval-metrics.mjs';

const V2_ROOT = join(import.meta.dirname, '..', '..');
const RECEIPTS_DIR = join(V2_ROOT, 'notebook', 'receipts');
mkdirSync(RECEIPTS_DIR, { recursive: true });

const SHELL = process.env.T2T_SHELL_URL ?? 'http://127.0.0.1:5198';
const { files } = ensureEvalAudio(false);

const health = await (await fetch(`${SHELL}/health`)).json();
if (!health.ok || !health.whisperServerReady) {
  throw new Error(`T2T shell or whisper-server not ready: ${JSON.stringify(health)}`);
}

await fetch(`${SHELL}/transcribe-file?path=${encodeURIComponent(files[0].wavPath)}`);

const rows = [];
for (const item of files) {
  const t0 = performance.now();
  const res = await (await fetch(`${SHELL}/transcribe-file?path=${encodeURIComponent(item.wavPath)}`)).json();
  const wallMs = performance.now() - t0;
  const output = String(res.text ?? '').trim();
  const scores = scoreCase(output, item);
  rows.push({
    id: item.id,
    category: item.category,
    lang: item.lang,
    detectedLanguage: res.detectedLanguage,
    engine: res.engine,
    mode: res.mode,
    model: res.model,
    raw: res.raw,
    output,
    reference: item.reference,
    scores,
    timings: {
      sttMs: Number((res.sttMs ?? 0).toFixed(1)),
      translateMs: Number((res.translateMs ?? 0).toFixed(1)),
      totalMs: Number((res.totalMs ?? wallMs).toFixed(1)),
      wallMs: Number(wallMs.toFixed(1)),
    },
  });
  console.log(
    `${item.id.padEnd(11)} q=${String(scores.quality).padStart(5)} term=${String(scores.termRecall).padStart(5)} ${String(res.mode ?? '').padEnd(19)} stt=${String((res.sttMs ?? 0).toFixed(0)).padStart(4)}ms tr=${String((res.translateMs ?? 0).toFixed(0)).padStart(4)}ms tot=${String((res.totalMs ?? 0).toFixed(0)).padStart(4)}ms | ${output.slice(0, 68)}`,
  );
}

const liveSummary = summarizeRun('live-t2t-v2-upgraded', rows);
const baseline = JSON.parse(readFileSync(join(RECEIPTS_DIR, 'translation-baseline.json'), 'utf8'));

const enRows = rows.filter((r) => r.lang === 'en');
const multiRows = rows.filter((r) => r.lang !== 'en');

const scorecard = {
  at: new Date().toISOString(),
  shellHealth: {
    pid: health.pid,
    revision: health.revision,
    whisperModel: health.whisperModel,
    whisperServerReady: health.whisperServerReady,
  },
  baseline: {
    name: baseline.summary.name,
    pauseWindowMs: 550,
    quality: baseline.summary.quality,
    latencyMs: baseline.summary.latencyMs,
    perceivedEndOfSpeechMs: {
      p50: Number((550 + baseline.summary.latencyMs.totalP50).toFixed(1)),
      p95: Number((550 + baseline.summary.latencyMs.totalP95).toFixed(1)),
    },
    categories: baseline.summary.categories,
  },
  upgraded: {
    name: liveSummary.name,
    pauseWindowMs: 380,
    quality: liveSummary.quality,
    latencyMs: liveSummary.latencyMs,
    perceivedEndOfSpeechMs: {
      overallP50: Number((380 + liveSummary.latencyMs.totalP50).toFixed(1)),
      overallP95: Number((380 + liveSummary.latencyMs.totalP95).toFixed(1)),
      englishP50: Number((380 + percentile(enRows.map((r) => r.timings.totalMs), 50)).toFixed(1)),
      englishP95: Number((380 + percentile(enRows.map((r) => r.timings.totalMs), 95)).toFixed(1)),
      multilingualP50: Number((380 + percentile(multiRows.map((r) => r.timings.totalMs), 50)).toFixed(1)),
      multilingualP95: Number((380 + percentile(multiRows.map((r) => r.timings.totalMs), 95)).toFixed(1)),
    },
    categories: liveSummary.categories,
  },
  deltas: {
    overallQuality: Number((liveSummary.quality.overall - baseline.summary.quality.overall).toFixed(2)),
    chrF: Number((liveSummary.quality.chrF - baseline.summary.quality.chrF).toFixed(2)),
    termRecall: Number((liveSummary.quality.termRecall - baseline.summary.quality.termRecall).toFixed(2)),
    punctScore: Number((liveSummary.quality.punctScore - baseline.summary.quality.punctScore).toFixed(2)),
    perceivedP95Ms: Number(((380 + liveSummary.latencyMs.totalP95) - (550 + baseline.summary.latencyMs.totalP95)).toFixed(1)),
  },
  rows,
};

const outPath = join(RECEIPTS_DIR, 'translation-live-scorecard.json');
writeFileSync(outPath, `${JSON.stringify(scorecard, null, 2)}\n`);
console.log('\n=== BEFORE vs AFTER LIVE SCORECARD ===');
console.log(JSON.stringify({ baseline: scorecard.baseline.quality, upgraded: scorecard.upgraded.quality, deltas: scorecard.deltas, latency: { baselinePerceived: scorecard.baseline.perceivedEndOfSpeechMs, upgradedPerceived: scorecard.upgraded.perceivedEndOfSpeechMs, upgradedProcessing: scorecard.upgraded.latencyMs } }, null, 2));
console.log(`saved live scorecard receipt: ${outPath}`);
