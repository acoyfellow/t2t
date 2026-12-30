// System-0 voice: instant, offline, $0 local TTS for short English readbacks (s0-voice, 53 KB sanoTTS cartridge).
// Anything S0 should not serve (long-form, non-English, call mode, load/audio failure) goes to the shell's S2 path
// (worker /agent/tts, then `say`). Lazy-loaded on first use; never blocks the overlay.
//
// Rollback without a rebuild: localStorage.setItem('t2t.s0voice', 'off') in the overlay, then reload.

type S0Module = {
  speak: (text: string, opts?: { rate?: number; gain?: number; warmth?: number; onStart?: (e: { firstChunkMs: number }) => void }) => Promise<{ completed: boolean; unspoken?: string[]; firstChunkMs?: number | null; seconds?: number }>;
  stop: () => void;
};

export const S0_MAX_CHARS = 240;
const START_TIMEOUT_MS = 1500;

let mod: Promise<S0Module | null> | undefined;
let epoch = 0;
let queue: Promise<void> = Promise.resolve();
let pending = 0; // chunks queued or playing

export const s0Enabled = (): boolean => {
  try {
    return localStorage.getItem('t2t.s0voice') !== 'off';
  } catch {
    return true;
  }
};

// Portuguese/Spanish (and other non-English) markers: accented letters, inverted punctuation, common function words.
const nonEnglishChars = /[^\x00-\x7F\u2018\u2019\u201C\u201D\u2013\u2014\u2026]/;
const nonEnglishWords = /\b(que|não|nao|você|voce|está|esta|para|por|com|uma|el|los|las|del|pero|muy|sí|obrigad[oa]|gracias|hola|olá|ola|está|estoy|tengo|tenho)\b/i;

export type S0Plan = { tier: 'S0' | 'S2'; reason: string };

export const planSpeech = (text: string, opts: { spokenSoFar: number; callActive: boolean; language?: string }): S0Plan => {
  if (!s0Enabled()) return { tier: 'S2', reason: 'disabled' };
  if (opts.callActive) return { tier: 'S2', reason: 'call mode (native barge-in owns playback)' };
  if (opts.language && !/^en/i.test(opts.language)) return { tier: 'S2', reason: `language ${opts.language}` };
  if (nonEnglishChars.test(text) || nonEnglishWords.test(text)) return { tier: 'S2', reason: 'non-English text' };
  if (opts.spokenSoFar + text.length > S0_MAX_CHARS) return { tier: 'S2', reason: `long-form (> ${S0_MAX_CHARS} chars)` };
  return { tier: 'S0', reason: 'short English' };
};

const load = (): Promise<S0Module | null> => {
  // Separate lazy chunk: the 277 KB voice is fetched on first use, not with the overlay.
  mod ??= import('./vendor/s0-voice.js').then(
    (m) => m as S0Module,
    () => null,
  );
  return mod;
};

// Fetch and parse the voice ahead of time (call on hold/press so the first readback is instant). Load only:
// s0-voice's speak() stops whatever is playing, so a warm-up utterance would cut off a queued readback.
export const warmS0 = () => {
  if (s0Enabled()) void load();
};

export type S0Result = { ok: boolean; firstChunkMs?: number; completed?: boolean; seconds?: number; error?: string; stale?: boolean };

// Queue one chunk. Resolves when it has finished or been interrupted. ok=false means the caller should use S2.
export const speakS0 = (text: string, hooks: { onStart?: (firstChunkMs: number) => void; onIdle?: () => void } = {}): Promise<S0Result> => {
  const mine = epoch;
  pending += 1;
  const run = queue.then(async (): Promise<S0Result> => {
    if (mine !== epoch) return { ok: true, stale: true };
    const m = await load();
    if (!m) return { ok: false, error: 'module load failed' };
    if (mine !== epoch) return { ok: true, stale: true };
    const t0 = performance.now();
    try {
      let first: number | undefined;
      let started: (value: boolean) => void = () => undefined;
      const startedP = new Promise<boolean>((resolve) => (started = resolve));
      const timer = setTimeout(() => started(false), START_TIMEOUT_MS);
      const speaking = m.speak(text, {
        onStart: () => {
          first = performance.now() - t0;
          clearTimeout(timer);
          started(true);
          hooks.onStart?.(first);
        },
      });
      // If audio never starts (blocked AudioContext, no output device), give the chunk to S2 instead of going silent.
      const ok = await Promise.race([startedP, speaking.then(() => first !== undefined)]);
      clearTimeout(timer);
      if (!ok) {
        m.stop();
        return { ok: false, error: `no audio within ${START_TIMEOUT_MS} ms` };
      }
      const done = await speaking;
      return { ok: true, firstChunkMs: first, completed: done.completed, seconds: done.seconds };
    } catch (error) {
      return { ok: false, error: String(error) };
    }
  });
  queue = run.then(() => undefined);
  void run.finally(() => {
    pending -= 1;
    if (pending === 0) hooks.onIdle?.();
  });
  return run;
};

// Barge-in: drop everything queued and fade out what is playing (s0-voice ramps to 0 over 15 ms).
export const stopS0 = (): number => {
  const t0 = performance.now();
  epoch += 1;
  if (mod) void mod.then((m) => m?.stop());
  return performance.now() - t0;
};

export const s0Speaking = () => pending > 0;
