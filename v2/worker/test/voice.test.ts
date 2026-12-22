import { describe, expect, test } from 'bun:test';
import { resolveVoice, VOICE_MODELS } from '../../shared/voices';
import { gatewayRootOf, synthesizeVoice, takeSpeakable } from '../src/voice';

const streamOf = (bytes: number[]) => new Response(new Uint8Array(bytes)).body!;
const gw = { root: 'https://gw.example', token: 'tok' };

class FakeWs extends EventTarget {
  sent: string[] = [];
  constructor(private readonly reply: (msg: Record<string, unknown>, ws: FakeWs) => void) { super(); }
  accept() {}
  send(data: string) { this.sent.push(data); queueMicrotask(() => this.reply(JSON.parse(data), this)); }
  close() {}
  push(obj: unknown) { this.dispatchEvent(Object.assign(new Event('message'), { data: JSON.stringify(obj) })); }
}
const b64 = (bytes: number[]) => btoa(String.fromCharCode(...bytes));

describe('voice catalog', () => {
  test('every model resolves with a valid default speaker', () => {
    for (const m of VOICE_MODELS) expect(m.speakers).toContain(m.defaultSpeaker);
  });
  test('legacy aura-2 alias and unknown speakers resolve safely', () => {
    expect(resolveVoice('aura-2', 'LUNA')).toEqual({ model: VOICE_MODELS[0], speaker: 'luna' });
    expect(resolveVoice('nope', 'nobody').model.id).toBe('@cf/deepgram/aura-2-en');
    expect(resolveVoice('@cf/deepgram/aura-2-es', 'luna').speaker).toBe('aquila');
  });
  test('gateway root strips provider suffixes', () => {
    expect(gatewayRootOf('https://gw.example/openai/v1/')).toBe('https://gw.example');
    expect(gatewayRootOf('https://gw.example/anthropic')).toBe('https://gw.example');
  });
});

describe('synthesizeVoice', () => {
  test('deepgram streams the raw body without buffering', async () => {
    const calls: unknown[] = [];
    const run = async (model: string, input: Record<string, unknown>, opts?: Record<string, unknown>) => { calls.push([model, input, opts]); return new Response(streamOf([1, 2, 3]), { headers: { 'content-type': 'audio/mpeg' } }); };
    const out = await synthesizeVoice({ run, gateway: null, text: 'hi', model: '@cf/deepgram/aura-2-es', speaker: 'celeste' });
    expect(out.body).toBeInstanceOf(ReadableStream);
    expect(out.model).toBe('@cf/deepgram/aura-2-es');
    expect(calls[0]).toEqual(['@cf/deepgram/aura-2-es', { text: 'hi', speaker: 'celeste', encoding: 'mp3' }, { returnRawResponse: true }]);
  });
  test('aura-1 omits encoding', async () => {
    let input: Record<string, unknown> = {};
    const run = async (_m: string, i: Record<string, unknown>) => { input = i; return new Response(streamOf([1])); };
    await synthesizeVoice({ run, gateway: null, text: 'hi', model: '@cf/deepgram/aura-1', speaker: 'zeus' });
    expect(input).toEqual({ text: 'hi', speaker: 'zeus' });
  });
  test('melotts decodes base64 audio', async () => {
    const run = async () => ({ audio: b64([9, 8, 7]) });
    const out = await synthesizeVoice({ run, gateway: null, text: 'hola', model: '@cf/myshell-ai/melotts', speaker: 'es' });
    expect(new Uint8Array(out.body as ArrayBuffer)).toEqual(new Uint8Array([9, 8, 7]));
  });
  test('openai speech goes through the gateway with cf-access-token only', async () => {
    let seen: { url: string; init: RequestInit } | undefined;
    const fetchFn = (async (url: string, init: RequestInit) => { seen = { url, init }; return new Response(streamOf([5])); }) as unknown as typeof fetch;
    const out = await synthesizeVoice({ run: async () => null, gateway: gw, text: 'hey', model: 'openai/gpt-4o-mini-tts', speaker: 'marin', fetchFn });
    expect(seen!.url).toBe('https://gw.example/openai/audio/speech');
    const h = seen!.init.headers as Record<string, string>;
    expect(h['cf-access-token']).toBe('tok');
    expect(h.authorization).toBeUndefined();
    expect(JSON.parse(String(seen!.init.body))).toMatchObject({ model: 'gpt-4o-mini-tts', voice: 'marin', input: 'hey', response_format: 'mp3' });
    expect(out.model).toBe('openai/gpt-4o-mini-tts');
  });
  test('gemini live collects PCM into WAV', async () => {
    const ws = new FakeWs((msg, w) => {
      if ('setup' in msg) w.push({ setupComplete: {} });
      if ('clientContent' in msg) { w.push({ serverContent: { modelTurn: { parts: [{ inlineData: { mimeType: 'audio/pcm;rate=24000', data: b64([1, 0, 2, 0]) } }] } } }); w.push({ serverContent: { turnComplete: true } }); }
    });
    const fetchFn = (async () => Object.assign(new Response(null), { webSocket: ws })) as unknown as typeof fetch;
    const out = await synthesizeVoice({ run: async () => null, gateway: gw, text: 'hi', model: 'gemini-4-live', speaker: 'kore', fetchFn });
    const wav = new Uint8Array(out.body as ArrayBuffer);
    expect(String.fromCharCode(...wav.slice(0, 4))).toBe('RIFF');
    expect(wav.byteLength).toBe(48);
    expect(JSON.parse(ws.sent[0]).setup.generationConfig.speechConfig.voiceConfig.prebuiltVoiceConfig.voiceName).toBe('Kore');
  });
  test('openai realtime mints an ephemeral secret then collects audio deltas', async () => {
    const ws = new FakeWs((msg, w) => {
      if (msg.type === 'response.create') { w.push({ type: 'response.output_audio.delta', delta: b64([3, 0, 4, 0]) }); w.push({ type: 'response.done' }); }
    });
    const urls: string[] = [];
    const fetchFn = (async (url: string) => { urls.push(url); return url.includes('client_secrets') ? Response.json({ value: 'ek_1' }) : Object.assign(new Response(null), { webSocket: ws }); }) as unknown as typeof fetch;
    const out = await synthesizeVoice({ run: async () => null, gateway: gw, text: 'hi', model: 'openai/gpt-realtime-2.1-mini', speaker: 'cedar', fetchFn, strict: true });
    expect(urls[0]).toBe('https://gw.example/openai/realtime/client_secrets');
    expect(urls[1]).toContain('model=gpt-realtime-2.1-mini');
    expect((out.body as ArrayBuffer).byteLength).toBe(48);
  });
  test('failed model falls back to aura-2 and reports it', async () => {
    const run = async (model: string) => (model === '@cf/deepgram/aura-2-en' ? new Response(streamOf([1])) : new Response('x', { status: 500 }));
    const out = await synthesizeVoice({ run, gateway: null, text: 'hi', model: '@cf/deepgram/aura-1', speaker: 'zeus' });
    expect(out.model).toBe('@cf/deepgram/aura-2-en');
    expect(out.fallbackFrom).toContain('@cf/deepgram/aura-1');
  });
  test('strict mode never substitutes', async () => {
    const run = async () => new Response('x', { status: 500 });
    await expect(synthesizeVoice({ run, gateway: null, text: 'hi', model: '@cf/deepgram/aura-1', strict: true })).rejects.toThrow();
  });
});

describe('gpt-live', () => {
  test('uses live/sessions with session.start, not the realtime API', async () => {
    const ws = new FakeWs((msg, w) => {
      if (msg.type === 'session.start') { w.push({ type: 'session.output_audio.delta', delta: b64([7, 0, 8, 0]) }); w.push({ type: 'session.output_audio.done' }); }
    });
    const urls: string[] = [];
    const fetchFn = (async (url: string) => { urls.push(url); return Object.assign(new Response(null), { webSocket: ws }); }) as unknown as typeof fetch;
    const out = await synthesizeVoice({ run: async () => null, gateway: gw, text: 'hi there', model: 'openai/gpt-live-1.2', speaker: 'marin', fetchFn, strict: true });
    expect(urls).toEqual(['https://gw.example/openai/live/sessions']);
    const start = JSON.parse(ws.sent[0]);
    expect(start.type).toBe('session.start');
    expect(start.session).toMatchObject({ model: 'gpt-live-1.2', audio: { output: { voice: 'marin' } } });
    expect(start.session.instructions).toContain('hi there');
    expect((out.body as ArrayBuffer).byteLength).toBe(48);
  });
  test('unreachable models are hidden from pickers', async () => {
    const { SELECTABLE_VOICE_MODELS } = await import('../../shared/voices');
    expect(SELECTABLE_VOICE_MODELS.map((m) => m.id).filter((id) => /melotts|gemini|gpt-live/.test(id))).toEqual([]);
    expect(SELECTABLE_VOICE_MODELS.length).toBe(8);
  });
});

describe('takeSpeakable', () => {
  test('first chunk can be a clause, later chunks wait for sentences', () => {
    expect(takeSpeakable('Sure, checking the deploy now', true)).toBeNull();
    expect(takeSpeakable('Got it Jordan, checking the deploy now', true)).toEqual({ chunk: 'Got it Jordan,', rest: 'checking the deploy now' });
    expect(takeSpeakable('Sure thing, checking', false)).toBeNull();
    expect(takeSpeakable('Done. Next', false)).toEqual({ chunk: 'Done.', rest: 'Next' });
  });
});
