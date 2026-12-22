// Multi-provider TTS for t2t, matching every voice model in My AX (see shared/voices.ts).
// Deepgram and OpenAI speech stream straight through (no arrayBuffer buffering) so the
// client can start playback on the first bytes; Live/Realtime providers return WAV.
import { FALLBACK_VOICE_MODELS, resolveVoice, type VoiceModel, VOICE_MODELS } from '../../shared/voices';

export type VoiceGateway = { readonly root: string; readonly token: string };
export type SynthResult = {
  readonly body: ReadableStream<Uint8Array> | ArrayBuffer;
  readonly contentType: string;
  readonly model: string;
  readonly speaker: string;
  readonly fallbackFrom?: string;
  readonly firstByteMs: number;
};

type AiRun = (model: string, input: Record<string, unknown>, options?: Record<string, unknown>) => Promise<unknown>;

export const gatewayRootOf = (url: string) => url.replace(/\/+$/, '').replace(/\/(openai|anthropic|google-ai-studio)(\/v1)?$/, '');
const gatewayHeaders = (gw: VoiceGateway): Record<string, string> => ({ 'cf-access-token': gw.token, 'X-Requested-With': 'xmlhttprequest' });

export function pcm16ToWav(pcm: Uint8Array, sampleRate = 24000): ArrayBuffer {
  const buffer = new ArrayBuffer(44 + pcm.byteLength);
  const v = new DataView(buffer);
  const w = (o: number, s: string) => { for (let i = 0; i < s.length; i++) v.setUint8(o + i, s.charCodeAt(i)); };
  w(0, 'RIFF'); v.setUint32(4, 36 + pcm.byteLength, true); w(8, 'WAVE'); w(12, 'fmt ');
  v.setUint32(16, 16, true); v.setUint16(20, 1, true); v.setUint16(22, 1, true); v.setUint32(24, sampleRate, true);
  v.setUint32(28, sampleRate * 2, true); v.setUint16(32, 2, true); v.setUint16(34, 16, true); w(36, 'data'); v.setUint32(40, pcm.byteLength, true);
  new Uint8Array(buffer, 44).set(pcm);
  return buffer;
}

const b64ToBytes = (b64: string): Uint8Array => {
  const bin = atob(b64.replace(/^data:audio\/[^;]+;base64,/i, '').trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};
const concat = (chunks: Uint8Array[]) => {
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.byteLength, 0));
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.byteLength; }
  return out;
};

async function deepgram(run: AiRun, model: VoiceModel, speaker: string, text: string, signal?: AbortSignal) {
  const input: Record<string, unknown> = { text, speaker };
  if (model.id !== '@cf/deepgram/aura-1') input.encoding = 'mp3';
  const res = (await run(model.id, input, { returnRawResponse: true, ...(signal ? { signal } : {}) })) as Response | null;
  if (!res || !res.ok || !res.body) throw new Error(`${model.id} http ${res?.status ?? 'null'}`);
  return { body: res.body, contentType: res.headers.get('content-type') || 'audio/mpeg' };
}

async function melo(run: AiRun, model: VoiceModel, lang: string, text: string, signal?: AbortSignal) {
  const res = (await run(model.id, { prompt: text, lang }, signal ? { signal } : undefined)) as { audio?: string } | ArrayBuffer | Response | null;
  if (res instanceof ArrayBuffer) return { body: res, contentType: 'audio/mpeg' };
  if (res instanceof Response) {
    if (!res.ok) throw new Error(`melotts http ${res.status}`);
    if ((res.headers.get('content-type') ?? '').includes('json')) {
      const j = (await res.json()) as { audio?: string };
      if (!j.audio) throw new Error('melotts empty');
      return { body: b64ToBytes(j.audio).buffer as ArrayBuffer, contentType: 'audio/mpeg' };
    }
    return { body: await res.arrayBuffer(), contentType: res.headers.get('content-type') || 'audio/mpeg' };
  }
  if (res && typeof res === 'object' && typeof (res as { audio?: string }).audio === 'string') {
    return { body: b64ToBytes((res as { audio: string }).audio).buffer as ArrayBuffer, contentType: 'audio/mpeg' };
  }
  throw new Error('melotts empty');
}

async function openaiSpeech(gw: VoiceGateway, model: VoiceModel, voice: string, text: string, signal?: AbortSignal, fetchFn: typeof fetch = fetch) {
  const payload: Record<string, unknown> = { model: model.upstreamModel, voice, input: text, response_format: 'mp3' };
  if (model.upstreamModel === 'gpt-4o-mini-tts') payload.instructions = 'Speak naturally, clearly, and concisely like a sharp teammate on a voice call.';
  const res = await fetchFn(`${gw.root}/openai/audio/speech`, { method: 'POST', headers: { ...gatewayHeaders(gw), 'content-type': 'application/json' }, body: JSON.stringify(payload), ...(signal ? { signal } : {}) });
  if (!res.ok || !res.body) throw new Error(`${model.id} http ${res.status} ${(await res.text().catch(() => '')).slice(0, 120)}`);
  return { body: res.body, contentType: res.headers.get('content-type') || 'audio/mpeg' };
}

type UpgradedSocket = WebSocket & { accept?: () => void };

function collectWs(ws: UpgradedSocket, onMessage: (msg: Record<string, unknown>, done: (rate?: number) => void, chunks: Uint8Array[]) => void, start: () => void, signal?: AbortSignal, timeoutMs = 15000): Promise<ArrayBuffer> {
  return new Promise((resolve, reject) => {
    const chunks: Uint8Array[] = [];
    let rate = 24000;
    let settled = false;
    let lastError = '';
    const finish = (r?: number) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (r) rate = r;
      try { ws.close(1000, 'done'); } catch {}
      chunks.length ? resolve(pcm16ToWav(concat(chunks), rate)) : reject(new Error(`no audio${lastError ? `: ${lastError}` : ''}`));
    };
    const timer = setTimeout(() => finish(), timeoutMs);
    signal?.addEventListener('abort', () => { settled = true; clearTimeout(timer); try { ws.close(1000, 'abort'); } catch {} reject(new Error('aborted')); }, { once: true });
    ws.addEventListener('message', (event: MessageEvent) => {
      try {
        const raw = typeof event.data === 'string' ? event.data : new TextDecoder().decode(event.data as ArrayBuffer);
        const msg = JSON.parse(raw) as Record<string, unknown>;
        if (msg.error || msg.type === 'error') lastError = JSON.stringify(msg.error ?? msg).slice(0, 200);
        onMessage(msg, finish, chunks);
      } catch {}
    });
    ws.addEventListener('error', () => finish());
    ws.addEventListener('close', (e: CloseEvent) => { if (!lastError && e.reason) lastError = `close ${e.code} ${e.reason}`.slice(0, 200); finish(); });
    try { start(); } catch (e) { settled = true; clearTimeout(timer); reject(e); }
  });
}

async function upgrade(fetchFn: typeof fetch, url: string, headers: Record<string, string>): Promise<{ ws?: UpgradedSocket; detail: string }> {
  const res = await fetchFn(url, { headers: { ...headers, Upgrade: 'websocket' } });
  const ws = (res as Response & { webSocket?: UpgradedSocket }).webSocket;
  if (ws) return { ws, detail: 'ok' };
  return { detail: `http ${res.status} ${(await res.text().catch(() => '')).slice(0, 140)}` };
}

/** Gateway URL forms for Gemini Live; the gateway must be able to resolve the model before the WS upgrade. */
export const geminiLiveUrls = (root: string, model: string) => {
  const ws = `${root}/google-ai-studio/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent`;
  return [ws];
};

async function geminiLive(gw: VoiceGateway, model: VoiceModel, voice: string, text: string, signal?: AbortSignal, fetchFn: typeof fetch = fetch) {
  const tried: string[] = [];
  let ws: UpgradedSocket | undefined;
  for (const url of geminiLiveUrls(gw.root, model.upstreamModel ?? '')) {
    const r = await upgrade(fetchFn, url, gatewayHeaders(gw));
    if (r.ws) { ws = r.ws; break; }
    tried.push(`${url.slice(gw.root.length)} -> ${r.detail}`);
  }
  if (!ws) throw new Error(`${model.id} no websocket: ${tried.join(' | ')}`);
  ws.accept?.();
  const name = voice[0].toUpperCase() + voice.slice(1);
  const prompt = model.upstreamModel === 'gemini-4-live-translate' ? text : `Speak the following text aloud naturally and verbatim, without adding commentary:\n\n${text}`;
  let sent = false;
  const live = ws;
  const wav = await collectWs(live, (msg, done, chunks) => {
    if (msg.setupComplete !== undefined && !sent) {
      sent = true;
      live.send(JSON.stringify({ clientContent: { turns: [{ role: 'user', parts: [{ text: prompt }] }], turnComplete: true } }));
    }
    const sc = msg.serverContent as { turnComplete?: boolean; modelTurn?: { parts?: { inlineData?: { mimeType?: string; data?: string } }[] } } | undefined;
    let rate: number | undefined;
    for (const part of sc?.modelTurn?.parts ?? []) {
      if (!part.inlineData?.data) continue;
      const m = part.inlineData.mimeType?.match(/rate=(\d+)/i);
      if (m) rate = Number(m[1]);
      chunks.push(b64ToBytes(part.inlineData.data));
    }
    if (sc?.turnComplete) done(rate);
  }, () => live.send(JSON.stringify({ setup: { model: `models/${model.upstreamModel}`, generationConfig: { responseModalities: ['AUDIO'], speechConfig: { voiceConfig: { prebuiltVoiceConfig: { voiceName: name } } } } } })), signal);
  return { body: wav, contentType: 'audio/wav' };
}

/**
 * GPT-Live is not a Realtime-API model: it runs on wss://.../v1/live/sessions with session.start
 * (full duplex, audio in/out). For TTS we start a session whose instructions are the line to say.
 */
async function openaiLive(gw: VoiceGateway, model: VoiceModel, voice: string, text: string, signal?: AbortSignal, fetchFn: typeof fetch = fetch) {
  const tried: string[] = [];
  let ws: UpgradedSocket | undefined;
  const viaGateway = await upgrade(fetchFn, `${gw.root}/openai/live/sessions`, gatewayHeaders(gw));
  if (viaGateway.ws) ws = viaGateway.ws;
  else tried.push(`gateway live/sessions -> ${viaGateway.detail}`);
  if (!ws) throw new Error(`${model.id} no websocket: ${tried.join(' | ')}`);
  ws.accept?.();
  const live = ws;
  let lastAudioAt = 0;
  let idle: ReturnType<typeof setInterval> | undefined;
  const wav = await collectWs(live, (msg, done, chunks) => {
    const type = String(msg.type ?? '');
    if (type === 'session.output_audio.delta' && typeof msg.delta === 'string') {
      chunks.push(b64ToBytes(msg.delta));
      lastAudioAt = Date.now();
      idle ??= setInterval(() => { if (Date.now() - lastAudioAt > 900) { clearInterval(idle); try { live.send(JSON.stringify({ type: 'session.close' })); } catch {} done(24000); } }, 150);
    }
    if (type === 'session.output_audio.done' || type === 'session.output_transcript.done' || type === 'session.closed' || type === 'error') { if (idle) clearInterval(idle); done(24000); }
  }, () => {
    live.send(JSON.stringify({
      type: 'session.start',
      session: {
        model: model.upstreamModel,
        instructions: `You are a text-to-speech voice. As soon as the session starts, say exactly this, verbatim, then stop and say nothing else: ${text}`,
        audio: { format: { type: 'audio/pcm', rate: 24000 }, output: { voice } },
      },
    }));
  }, signal, 20000);
  if (idle) clearInterval(idle);
  return { body: wav, contentType: 'audio/wav' };
}

async function openaiRealtime(gw: VoiceGateway, model: VoiceModel, voice: string, text: string, signal?: AbortSignal, fetchFn: typeof fetch = fetch) {
  // Same ephemeral-secret path My AX uses for WebRTC, then the Realtime WebSocket transport.
  const secretRes = await fetchFn(`${gw.root}/openai/realtime/client_secrets`, {
    method: 'POST',
    headers: { ...gatewayHeaders(gw), 'content-type': 'application/json' },
    body: JSON.stringify({ session: { type: 'realtime', model: model.upstreamModel, audio: { output: { voice } } } }),
  });
  if (!secretRes.ok) throw new Error(`${model.id} secret http ${secretRes.status} ${(await secretRes.text().catch(() => '')).slice(0, 120)}`);
  const secretJson = (await secretRes.json()) as { value?: string; client_secret?: { value?: string } };
  const secret = secretJson.value ?? secretJson.client_secret?.value;
  if (!secret) throw new Error(`${model.id} no ephemeral secret`);
  const res = await fetchFn(`https://api.openai.com/v1/realtime?model=${encodeURIComponent(model.upstreamModel ?? '')}`, {
    headers: { Upgrade: 'websocket', Authorization: `Bearer ${secret}` },
  });
  const ws = (res as Response & { webSocket?: UpgradedSocket }).webSocket;
  if (!ws) throw new Error(`${model.id} no websocket (http ${res.status})`);
  ws.accept?.();
  const wav = await collectWs(ws, (msg, done, chunks) => {
    const type = String(msg.type ?? '');
    if ((type === 'response.output_audio.delta' || type === 'response.audio.delta') && typeof msg.delta === 'string') chunks.push(b64ToBytes(msg.delta));
    if (type === 'response.done' || type === 'error') done(24000);
  }, () => {
    ws.send(JSON.stringify({ type: 'session.update', session: { type: 'realtime', output_modalities: ['audio'], audio: { output: { voice, format: { type: 'audio/pcm', rate: 24000 } } }, instructions: 'You are a text-to-speech engine. Read the user text aloud verbatim. Never add, answer, or comment.' } }));
    ws.send(JSON.stringify({ type: 'conversation.item.create', item: { type: 'message', role: 'user', content: [{ type: 'input_text', text }] } }));
    ws.send(JSON.stringify({ type: 'response.create' }));
  }, signal);
  return { body: wav, contentType: 'audio/wav' };
}

export async function synthesizeVoice(opts: {
  run: AiRun;
  gateway: VoiceGateway | null;
  text: string;
  model?: string | null;
  speaker?: string | null;
  signal?: AbortSignal;
  fetchFn?: typeof fetch;
  /** When true, never substitute another model (used by the eval/verify harness). */
  strict?: boolean;
}): Promise<SynthResult> {
  const t0 = Date.now();
  const wanted = resolveVoice(opts.model, opts.speaker);
  const attempt = async (model: VoiceModel, speaker: string) => {
    switch (model.provider) {
      case 'deepgram': return deepgram(opts.run, model, speaker, opts.text, opts.signal);
      case 'melotts': return melo(opts.run, model, speaker, opts.text, opts.signal);
      case 'openai-gateway':
        if (!opts.gateway) throw new Error('gateway not configured');
        return openaiSpeech(opts.gateway, model, speaker, opts.text, opts.signal, opts.fetchFn);
      case 'google-live':
        if (!opts.gateway) throw new Error('gateway not configured');
        return geminiLive(opts.gateway, model, speaker, opts.text, opts.signal, opts.fetchFn);
      case 'openai-realtime':
        if (!opts.gateway) throw new Error('gateway not configured');
        if (model.upstreamModel?.startsWith('gpt-live')) return openaiLive(opts.gateway, model, speaker, opts.text, opts.signal, opts.fetchFn);
        return openaiRealtime(opts.gateway, model, speaker, opts.text, opts.signal, opts.fetchFn);
      case 'local': throw new Error('local voice is rendered on the Mac');
    }
  };
  const errors: string[] = [];
  try {
    const out = await attempt(wanted.model, wanted.speaker);
    return { ...out, model: wanted.model.id, speaker: wanted.speaker, firstByteMs: Date.now() - t0 };
  } catch (e) {
    errors.push(String(e));
    if (opts.strict || wanted.model.provider === 'local') throw new Error(errors.join('; '));
  }
  for (const id of FALLBACK_VOICE_MODELS) {
    if (id === wanted.model.id) continue;
    const fb = resolveVoice(id, null);
    try {
      const out = await attempt(fb.model, fb.speaker);
      return { ...out, model: fb.model.id, speaker: fb.speaker, fallbackFrom: `${wanted.model.id}: ${errors[0]}`.slice(0, 200), firstByteMs: Date.now() - t0 };
    } catch (e) {
      errors.push(String(e));
    }
  }
  throw new Error(errors.join('; '));
}

export const voiceCatalog = () => VOICE_MODELS;

/** Split streamed LLM text into speakable chunks: first clause early, then sentences. */
export function takeSpeakable(buffer: string, first: boolean): { chunk: string; rest: string } | null {
  const sentence = buffer.match(/^([\s\S]*?[.!?\u3002\uff01\uff1f])(\s+|$)/);
  if (sentence && sentence[1].trim().length >= 2) return { chunk: sentence[1].trim(), rest: buffer.slice(sentence[0].length) };
  if (first) {
    const clause = buffer.match(/^([\s\S]{12,}?[,;:\u2014])\s+/);
    if (clause) return { chunk: clause[1].trim(), rest: buffer.slice(clause[0].length) };
  }
  return null;
}
