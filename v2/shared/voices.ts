// Voice catalog shared by the Worker (synthesis + /agent/voices) and the Settings UI.
// Mirrors My AX src/voice-tts.ts VOICE_TTS_MODELS (origin/main 6d7eba8d) so every
// voice available in My AX is selectable in t2t. Keep the two lists in sync.

export type VoiceProvider =
  | 'deepgram'
  | 'melotts'
  | 'openai-gateway'
  | 'openai-realtime'
  | 'google-live'
  | 'local';

export type VoiceModel = {
  readonly id: string;
  readonly label: string;
  readonly provider: VoiceProvider;
  readonly upstreamModel?: string;
  readonly defaultSpeaker: string;
  readonly speakers: readonly string[];
  /** Output audio container returned by /agent/tts. */
  readonly format: 'mp3' | 'wav' | 'local';
  /** True when the Worker can stream bytes before synthesis finishes. */
  readonly streams: boolean;
  /** Set when the model cannot be reached from t2t (retired upstream or blocked by the AI gateway); hidden from pickers, non-strict requests fall back to Aura. */
  readonly unavailable?: string;
};

const OPENAI_REALTIME_VOICES = ['coral', 'sage', 'ash', 'ballad', 'verse', 'marin', 'cedar', 'alloy', 'echo', 'shimmer'] as const;
const GEMINI_LIVE_VOICES = ['puck', 'charon', 'kore', 'fenrir', 'aoede', 'leda', 'orus', 'zephyr'] as const;

export const VOICE_MODELS: readonly VoiceModel[] = [
  { id: '@cf/deepgram/aura-2-en', label: 'Aura-2 English (Workers AI, fast)', provider: 'deepgram', defaultSpeaker: 'luna', format: 'mp3', streams: true,
    speakers: ['asteria', 'thalia', 'luna', 'orion', 'apollo', 'athena', 'arcas', 'aurora', 'iris', 'jupiter', 'neptune', 'ophelia', 'orpheus', 'pandora'] },
  { id: 'openai/gpt-live-1.2', label: 'GPT Live 1.2 (Live sessions)', unavailable: 'AI gateway: GPT-Live uses /v1/live/sessions, which the gateway rejects (2056 spend-limit model resolution); /realtime rejects gpt-live-1.2 (invalid_model)', provider: 'openai-realtime', upstreamModel: 'gpt-live-1.2', defaultSpeaker: 'coral', format: 'wav', streams: false, speakers: OPENAI_REALTIME_VOICES },
  { id: 'openai/gpt-realtime-2.1', label: 'GPT Realtime 2.1 (Realtime)', provider: 'openai-realtime', upstreamModel: 'gpt-realtime-2.1', defaultSpeaker: 'coral', format: 'wav', streams: false, speakers: OPENAI_REALTIME_VOICES },
  { id: 'openai/gpt-realtime-2.1-mini', label: 'GPT Realtime 2.1 Mini (Realtime, fast)', provider: 'openai-realtime', upstreamModel: 'gpt-realtime-2.1-mini', defaultSpeaker: 'coral', format: 'wav', streams: false, speakers: OPENAI_REALTIME_VOICES },
  { id: 'openai/gpt-4o-mini-tts', label: 'OpenAI GPT-4o Mini TTS (AI Gateway)', provider: 'openai-gateway', upstreamModel: 'gpt-4o-mini-tts', defaultSpeaker: 'coral', format: 'mp3', streams: true,
    speakers: ['coral', 'sage', 'ash', 'ballad', 'verse', 'marin', 'cedar', 'nova', 'alloy', 'onyx', 'shimmer', 'echo', 'fable'] },
  { id: 'openai/tts-1', label: 'OpenAI TTS-1 (AI Gateway, low latency)', provider: 'openai-gateway', upstreamModel: 'tts-1', defaultSpeaker: 'nova', format: 'mp3', streams: true,
    speakers: ['nova', 'alloy', 'echo', 'fable', 'onyx', 'shimmer'] },
  { id: 'gemini-4-live', unavailable: 'AI gateway: google-ai-studio has no WebSocket implementation (2029) and cannot resolve the Live model (2056)', label: 'Gemini 4 Live (AI Gateway)', provider: 'google-live', upstreamModel: 'gemini-4-live', defaultSpeaker: 'puck', format: 'wav', streams: false, speakers: GEMINI_LIVE_VOICES },
  { id: 'gemini-4-live-translate', unavailable: 'AI gateway: google-ai-studio has no WebSocket implementation (2029) and cannot resolve the Live model (2056)', label: 'Gemini 4 Live Translate (AI Gateway)', provider: 'google-live', upstreamModel: 'gemini-4-live-translate', defaultSpeaker: 'puck', format: 'wav', streams: false, speakers: GEMINI_LIVE_VOICES },
  { id: '@cf/myshell-ai/melotts', label: 'MeloTTS Multilingual (Workers AI, retired)', provider: 'melotts', unavailable: 'Workers AI retired @cf/myshell-ai/melotts on 2026-11-20 (error 5028)', defaultSpeaker: 'en', format: 'mp3', streams: false, speakers: ['en', 'es', 'fr', 'zh', 'jp', 'kr'] },
  { id: '@cf/deepgram/aura-2-es', label: 'Aura-2 Spanish (Workers AI)', provider: 'deepgram', defaultSpeaker: 'aquila', format: 'mp3', streams: true,
    speakers: ['aquila', 'celeste', 'estrella', 'nestor', 'sirio', 'diana', 'carina', 'alvaro', 'selena', 'javier'] },
  { id: '@cf/deepgram/aura-1', label: 'Aura-1 English (Workers AI, classic)', provider: 'deepgram', defaultSpeaker: 'asteria', format: 'mp3', streams: true,
    speakers: ['asteria', 'luna', 'stella', 'athena', 'hera', 'orion', 'arcas', 'perseus', 'angus', 'orpheus', 'helios', 'zeus'] },
  // My AX ships a 53 KB offline sanoTTS fallback in the browser; the native t2t equivalent is macOS speech.
  { id: 'local/macos-say', label: 'macOS System Voice (offline fallback)', provider: 'local', defaultSpeaker: 'system', format: 'local', streams: false, speakers: ['system'] },
];

export const SELECTABLE_VOICE_MODELS = VOICE_MODELS.filter((m) => !m.unavailable);

export const DEFAULT_VOICE_MODEL = '@cf/deepgram/aura-2-en';
export const DEFAULT_VOICE_SPEAKER = 'luna';
export const FALLBACK_VOICE_MODELS = ['@cf/deepgram/aura-2-en', '@cf/deepgram/aura-1'] as const;

const BY_ID = new Map(VOICE_MODELS.map((m) => [m.id, m]));
/** Legacy shell values: ttsEngine "aura-2" meant aura-2-en. */
const ALIASES: Readonly<Record<string, string>> = { 'aura-2': '@cf/deepgram/aura-2-en', 'aura-2-en': '@cf/deepgram/aura-2-en', say: 'local/macos-say' };

export const findVoiceModel = (id: string | undefined | null): VoiceModel | undefined => {
  if (!id) return undefined;
  const key = id.trim();
  return BY_ID.get(key) ?? BY_ID.get(ALIASES[key] ?? '');
};

export const resolveVoice = (model?: string | null, speaker?: string | null): { model: VoiceModel; speaker: string } => {
  const resolved = findVoiceModel(model) ?? BY_ID.get(DEFAULT_VOICE_MODEL)!;
  const wanted = (speaker ?? '').trim().toLowerCase();
  return { model: resolved, speaker: resolved.speakers.includes(wanted) ? wanted : resolved.defaultSpeaker };
};
