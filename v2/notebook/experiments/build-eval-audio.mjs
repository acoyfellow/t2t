import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { join } from 'node:path';

const V2_ROOT = join(import.meta.dirname, '..', '..');
const EVAL_PATH = join(V2_ROOT, 'notebook', 'evals', 'translation-eval.json');
const AUDIO_DIR = join(V2_ROOT, '.tmp', 'eval-audio');

export function ensureEvalAudio(force = false) {
  mkdirSync(AUDIO_DIR, { recursive: true });
  const spec = JSON.parse(readFileSync(EVAL_PATH, 'utf8'));
  const files = [];
  for (const item of spec.cases) {
    const wavPath = join(AUDIO_DIR, `${item.id}.wav`);
    if (force || !existsSync(wavPath) || statSync(wavPath).size < 1000) {
      const cleanPath = item.noisy ? join(AUDIO_DIR, `${item.id}.clean.wav`) : wavPath;
      execFileSync('say', [
        '-v', item.voice,
        '-r', String(item.rate ?? 185),
        '-o', cleanPath,
        '--file-format=WAVE',
        '--data-format=LEI16@16000',
        '--channels=1',
        item.spoken,
      ]);
      if (item.noisy) {
        execFileSync('ffmpeg', [
          '-y', '-loglevel', 'error',
          '-i', cleanPath,
          '-filter_complex', 'anoisesrc=c=pink:r=16000:a=0.025[n];[0:a][n]amix=inputs=2:duration=first:dropout_transition=0',
          '-ar', '16000', '-ac', '1', '-c:a', 'pcm_s16le',
          wavPath,
        ]);
        rmSync(cleanPath, { force: true });
      }
    }
    const bytes = statSync(wavPath).size;
    const durationSec = Math.max(0.1, (bytes - 44) / 32000);
    files.push({ ...item, wavPath, bytes, durationSec: Number(durationSec.toFixed(2)) });
  }
  return { spec, files };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { files } = ensureEvalAudio(process.argv.includes('--force'));
  console.log(`prepared ${files.length} deterministic 16kHz WAV fixtures in ${AUDIO_DIR}`);
  for (const f of files) {
    console.log(`  ${f.id.padEnd(10)} ${f.category.padEnd(23)} ${String(f.durationSec).padStart(4)}s ${f.noisy ? 'noisy' : 'clean'} ${f.bytes}B`);
  }
}
