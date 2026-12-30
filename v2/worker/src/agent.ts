import { KIT_SOURCE } from './kit.generated.ts';
import { BACKGROUND_CONTEXT } from '@earendil-works/chord/context';
import { Type } from '@earendil-works/pi-ai';
import { createModels } from '@earendil-works/pi-ai/models';
import { cloudflareWorkersAIProvider } from '@earendil-works/pi-ai/providers/cloudflare-workers-ai';
import {
  type AgentEvent,
  type Conversation,
  createRegistry,
  defineExtension,
  defineTool,
  Harness,
  section,
  watchEvents,
} from '@earendil-works/pi-durable';
import { openDurableObjectSqliteStorage } from '@earendil-works/pi-durable/storage/sqlite/cloudflare';
import { DurableObject } from 'cloudflare:workers';
import * as Effect from 'effect/Effect';
import * as Option from 'effect/Option';
import * as Schema from 'effect/Schema';
import { turnNext } from './turnMachine.ts';
import {
  ClientFrameJson,
  type DrawShape,
  type HeardLedgerEntry,
  type HeardLedgerFrame,
  type McpTool,
  type ServerFrame,
  ServerFrameJson,
  type AgentWindow,
  type TurnRecord,
  TurnRecordsJson,
  type TurnRequest,
} from '../../shared/protocol';
import { gatewayRootOf, synthesizeVoice, takeSpeakable, voiceCatalog, type VoiceGateway } from './voice';
import { resolveVoice } from '../../shared/voices';
import { bindingAuthContext, GATEWAY_PROVIDER, type GatewayEnv, gatewayProvider, tokenExpiry, routeWorkersAIThroughBinding } from './model';
import { installThinkingSafeFetch } from './thinkingBinding';

export type AgentEnv = GatewayEnv & { readonly AI: Ai; readonly MODEL: string; readonly GATEWAY: string };

const CONTEXT = BACKGROUND_CONTEXT;

const RECORD_LIMIT = 200;

const UNANSWERED_MEANING: Readonly<Record<string, string>> = {
  model_error: 'the model call failed',
  aborted: 'the turn was cancelled',
  overflow: 'the conversation is too long for the model',
  no_model: 'no model is configured',
  restart_limit: 'the agent restarted too many times',
  stale: 'the turn waited too long and expired',
  faulted: 'the agent crashed',
};

const unansweredReason = (settled: { status: string; reason?: string; detail?: unknown }) => {
  const reason = settled.reason ?? 'unknown';
  const meaning = UNANSWERED_MEANING[reason] ?? reason;
  const detail = settled.detail === undefined ? '' : `: ${typeof settled.detail === 'string' ? settled.detail : JSON.stringify(settled.detail)}`;
  return `${meaning} (${reason})${detail}`.slice(0, 400);
};

const clip = (value: string, limit: number) => (value.length > limit ? `${value.slice(0, limit)}…` : value);

const traceArgs = (event: { args?: unknown }) => clip(JSON.stringify(event.args ?? {}), 240);

const traceResult = (event: { entry?: unknown; result?: unknown }) => {
  const messages = (event.entry as { model?: { content?: { type: string; text?: string }[]; isError?: boolean }[] } | undefined)?.model ?? [];
  const message = messages.at(-1);
  const fromEntry = message?.content?.map((part) => part.text ?? `[${part.type}]`).join(' ');
  const output = (event.result as { output?: unknown } | undefined)?.output;
  const body = fromEntry ?? (typeof output === 'string' ? output : JSON.stringify(output ?? ''));
  return `${message?.isError ? 'error: ' : ''}${clip(body.replace(/\s+/g, ' '), 300)}`;
};
const MCP_CALL_TIMEOUT_MS = 75_000;

const DEMO_BRIEF = [
  'When the user asks to show, explain, visualise or demo how something works, call scene_open. Write only the scene: regions, boxes, wires and 3 to 6 steps. The kit draws it in a polished, consistent style and animates it.',
  'Scene rules: lowercase, short, true. Box label is 1 to 3 words; kicker is a 1 to 2 word role. Captions are one plain sentence. Place boxes on a grid inside a 1100x470 canvas: boxes 160 to 200 wide, 76 tall, at least 50 apart. Use regions for places (your mac, cloudflare, browser). Each step lights the boxes that act and flows the wires that carry data. Wire ids default to "from>to".',
  'If the user asks for a video, call window_record on the scene id with seconds equal to the total step time (2.2s per step, 3.6s for the last, unless you set ms).',
  'Use window_open only for things the kit cannot show, such as charts, tables, forms or 3d.',
  '',
  'Every window you make is saved. Each request lists past windows that may match. Before you build anything, check them:',
  '- If one already answers the request, call window_reopen. Do not rebuild it.',
  '- If one is close, call window_read, change only what differs, and save it with the same id.',
  '- Build from scratch only when nothing fits. Say in your reply when you reused or changed an old window.',
  'Use window_search when the user refers to earlier work ("the auth diagram", "that chart from yesterday").',
].join('\n');

const PROMPT = [
  'You are the voice assistant inside t2t on a Mac. The user speaks, you answer briefly.',
  'You can draw on top of the user screen with the draw tool. Coordinates are screen points from the top-left corner.',
  'Use draw to point at things, show layouts, or sketch an answer. Use clear_screen to remove your drawings.',
  'Answer in one or two short spoken sentences. No markdown. Windows you open can be as long and detailed as they need to be.',
  'The user may have local MCP tools on their Mac. They are listed with each request. Call mcp_describe to read a tool input schema, then mcp_call to run it.',
  'Only call MCP tools the request needs. Say plainly what a tool returned. If a tool needs a login, tell the user which command to run.',
  'When the user asks you to inspect yourself, fix a bug in yourself, or roll back, use the local keeper MCP tools (keeper.self_inspect, keeper.self_fix, keeper.self_rollback, keeper.self_history). Never claim a repair succeeded unless keeper returned a verified Keel promotion receipt.',
  '',
  DEMO_BRIEF,
].join('\n');

export class HarnessFailed extends Schema.TaggedError<HarnessFailed>()('HarnessFailed', { step: Schema.String, reason: Schema.String }) {}

const pi = <A>(step: string, run: () => Promise<A>) =>
  Effect.tryPromise({ try: run, catch: (cause) => new HarnessFailed({ step, reason: String(cause) }) });

const text = (value: string) => ({ output: [{ type: 'text' as const, text: value }] });

const encodeFrame = Schema.encodeSync(ServerFrameJson);
const decodeClient = Schema.decodeUnknownOption(ClientFrameJson);
const encodeRecords = Schema.encodeSync(TurnRecordsJson);
const decodeRecords = Schema.decodeUnknownOption(TurnRecordsJson);

type Live = { readonly harness: Harness; readonly conversation: Conversation; readonly gateway: ReturnType<typeof gatewayProvider> };

type Active = { turnId: string; ask: string; draws: DrawShape[]; tools: string[] };

type LibraryEntry = {
  id: string;
  title: string;
  kind: 'scene' | 'html';
  summary: string;
  ask: string;
  width: number;
  height: number;
  createdAt: number;
  updatedAt: number;
  opens: number;
  bytes: number;
};

const LIBRARY_LIMIT = 300;
const RECALL_LIMIT = 5;

const wordsOf = (value: string) => new Set(value.toLowerCase().match(/[a-z0-9]{3,}/g) ?? []);

const relevance = (entry: LibraryEntry, query: Set<string>) => {
  const words = wordsOf(`${entry.title} ${entry.summary} ${entry.ask} ${entry.id.replace(/-/g, ' ')}`);
  return [...query].filter((word) => words.has(word)).length;
};

const ago = (at: number) => {
  const minutes = Math.round((Date.now() - at) / 60000);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  return hours < 48 ? `${hours}h ago` : `${Math.round(hours / 24)}d ago`;
};

const describeEntry = (entry: LibraryEntry) => `${entry.id} [${entry.kind}] "${entry.title}" — ${entry.summary} (${ago(entry.updatedAt)}, ${entry.bytes} chars)`;

const sceneSummary = (scene: { subtitle?: string; boxes: readonly { label: string }[]; steps: readonly { label: string }[] }) =>
  [scene.subtitle, `boxes: ${scene.boxes.map((box) => box.label).join(', ')}`, `steps: ${scene.steps.map((step) => step.label).join(' → ')}`].filter(Boolean).join('; ');

const htmlSummary = (html: string) =>
  html.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 160);

const assistantMessages = (events: readonly AgentEvent[]) =>
  events.flatMap((event) => (event.type === 'message_end' ? (event.entry.model ?? []) : [])).flatMap((message) =>
    message.role === 'assistant' ? [message] : [],
  );

const costOf = (events: readonly AgentEvent[]): number =>
  assistantMessages(events).reduce((sum, message) => sum + message.usage.cost.total, 0);

const modelsOf = (events: readonly AgentEvent[]): string[] => [...new Set(assistantMessages(events).map((message) => `${message.provider}/${message.model}`))];

const replyOf = (events: readonly AgentEvent[]): Option.Option<string> => {
  const ends = assistantMessages(events);
  const last = ends.at(-1);
  if (last === undefined) return Option.none();
  const said = last.content.flatMap((block) => (block.type === 'text' ? [block.text] : [])).join('');
  return said === '' ? Option.none() : Option.some(said);
};

const textOfMessage = (message: { content: readonly { type: string; text?: string }[] } | undefined) =>
  message === undefined ? undefined : message.content.flatMap((block) => (block.type === 'text' && block.text !== undefined ? [block.text] : [])).join('');

const thinkingOfMessage = (message: { content: readonly { type: string; thinking?: string }[] } | undefined) =>
  message?.content.flatMap((block) => (block.type === 'thinking' && block.thinking !== undefined ? [block.thinking] : [])).join('\n\n');

const thinkingOf = (event: AgentEvent): string | undefined => {
  if (event.type === 'message_start') return event.message.role === 'assistant' ? thinkingOfMessage(event.message) : undefined;
  if (event.type !== 'message_update') return undefined;
  const whole = event.changes.findLast((change) => change.type === 'message');
  return whole?.type === 'message' ? thinkingOfMessage(whole.message) : undefined;
};

const streamedTextOf = (event: AgentEvent): string | undefined => {
  if (event.type === 'snapshot') return textOfMessage(event.generation?.message);
  if (event.type === 'message_start') return event.message.role === 'assistant' ? textOfMessage(event.message) : undefined;
  if (event.type === 'message_update') {
    const whole = event.changes.findLast((change) => change.type === 'message');
    return whole?.type === 'message' ? textOfMessage(whole.message) : undefined;
  }
  return undefined;
};

export class Agent extends DurableObject<AgentEnv> {
  private live: Option.Option<Promise<Live>> = Option.none();
  private active: Option.Option<Active> = Option.none();
  private catalog: readonly McpTool[] = [];
  private pendingCalls = new Map<string, (result: { ok: boolean; text: string }) => void>();

  private callLocal(server: string, tool: string, args: unknown): Promise<{ ok: boolean; text: string }> {
    const turnId = Option.match(this.active, { onNone: () => 'none', onSome: (active) => active.turnId });
    const callId = crypto.randomUUID();
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pendingCalls.delete(callId);
        resolve({ ok: false, text: `The Mac did not answer the ${server}.${tool} call in time.` });
      }, MCP_CALL_TIMEOUT_MS);
      this.pendingCalls.set(callId, (result) => {
        clearTimeout(timer);
        this.pendingCalls.delete(callId);
        resolve(result);
      });
      this.broadcast({ type: 'mcp_call', turnId, callId, server, tool, arguments: args });
    });
  }

  constructor(ctx: DurableObjectState, env: AgentEnv) {
    super(ctx, env);
    routeWorkersAIThroughBinding(env.AI, env.GATEWAY);
    installThinkingSafeFetch((line) => console.log(line));
  }

  private gatewayToken(): string {
    const stored = this.ctx.storage.kv.get<string>('gatewayToken');
    const candidates = [stored, this.env.LLM_GATEWAY_TOKEN].filter((token): token is string => token !== undefined && token !== '');
    return candidates.sort((left, right) => (tokenExpiry(right) ?? 0) - (tokenExpiry(left) ?? 0))[0] ?? '';
  }

  private gatewayStatus() {
    const expires = tokenExpiry(this.gatewayToken());
    return { expiresAt: expires ?? null, hoursLeft: expires === undefined ? null : Math.round((expires - Date.now()) / 36e5) };
  }

  private broadcast(frame: ServerFrame): void {
    const encoded = encodeFrame(frame);
    for (const socket of this.ctx.getWebSockets()) socket.send(encoded);
  }

  private records(): TurnRecord[] {
    const raw = this.ctx.storage.kv.get<string>('turns');
    return raw === undefined ? [] : [...Option.getOrElse(decodeRecords(raw), () => [])];
  }

  private saveRecord(record: TurnRecord): void {
    const rest = this.records().filter((existing) => existing.turnId !== record.turnId);
    this.ctx.storage.kv.put('turns', encodeRecords([...rest, record].slice(-RECORD_LIMIT)));
  }

  private heardLedgers(): HeardLedgerEntry[] {
    return this.ctx.storage.kv.get<HeardLedgerEntry[]>('heardLedgers') ?? [];
  }

  private saveHeardLedger(frame: HeardLedgerFrame): HeardLedgerEntry {
    const entry: HeardLedgerEntry = {
      turnId: frame.turnId,
      generated: frame.generated,
      heard: frame.heard,
      interrupted: frame.interrupted,
      interruptLatencyMs: frame.interruptLatencyMs,
      reason: frame.reason ?? (frame.interrupted ? 'interrupted' : 'completed'),
      at: Date.now(),
    };
    const next = [...this.heardLedgers(), entry].slice(-100);
    this.ctx.storage.kv.put('heardLedgers', next);
    return entry;
  }

  private pendingInterruptedContext(): string {
    const ledgers = this.heardLedgers();
    const latest = ledgers.at(-1);
    if (latest === undefined || !latest.interrupted) return '';
    const consumedAt = this.ctx.storage.kv.get<number>('lastConsumedLedgerAt') ?? 0;
    if (latest.at <= consumedAt) return '';
    this.ctx.storage.kv.put('lastConsumedLedgerAt', latest.at);
    const heardSummary = latest.heard.trim() === '' ? '[nothing before interruption]' : latest.heard.trim();
    return `\n\n(Your previous reply was interrupted in ${latest.interruptLatencyMs}ms. The user only heard: "${heardSummary}". Do not assume they heard the rest.)`;
  }

  private async transcribeAudio(request: Request, url: URL): Promise<Response> {
    const engine = url.searchParams.get('engine') ?? 'nova-3';
    const language = url.searchParams.get('language') ?? 'multi';
    const task = url.searchParams.get('task') ?? 'transcribe';
    const prompt = url.searchParams.get('prompt') ?? '';
    const keyterms = (url.searchParams.get('keyterms') ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const bytes = await request.arrayBuffer();
    if (!bytes.byteLength) return Response.json({ ok: false, error: 'audio body required' }, { status: 400 });

    const run = this.env.AI.run.bind(this.env.AI) as unknown as (
      model: string,
      input: Record<string, unknown>,
    ) => Promise<Record<string, unknown>>;

    const t0 = Date.now();
    try {
      if (engine === 'nova-3') {
        const input: Record<string, unknown> = {
          audio: {
            body: request.body ?? new Response(bytes).body,
            contentType: request.headers.get('content-type') || 'audio/wav',
          },
          smart_format: true,
          punctuate: true,
        };
        if (language === 'detect') {
          input.detect_language = true;
        } else {
          input.language = language;
        }
        if (keyterms.length > 0 && language === 'en') input.keyterm = keyterms.join(',');
        const bodyStream = new Response(bytes).body;
        input.audio = { body: bodyStream, contentType: request.headers.get('content-type') || 'audio/wav' };
        const res = await run('@cf/deepgram/nova-3', input);
        const sttMs = Date.now() - t0;
        const results = res.results as {
          channels?: {
            detected_language?: string;
            alternatives?: { transcript?: string; confidence?: number; languages?: string[] }[];
          }[];
        } | undefined;
        const ch = results?.channels?.[0];
        const alt = ch?.alternatives?.[0];
        return Response.json({
          ok: true,
          engine: '@cf/deepgram/nova-3',
          sttMs,
          text: (alt?.transcript ?? '').trim(),
          detectedLanguage: ch?.detected_language ?? alt?.languages?.[0] ?? language,
          confidence: alt?.confidence ?? null,
        });
      }

      if (engine === 'whisper-turbo') {
        const u8 = new Uint8Array(bytes);
        let binary = '';
        const chunk = 0x8000;
        for (let i = 0; i < u8.length; i += chunk) {
          binary += String.fromCharCode(...u8.subarray(i, Math.min(u8.length, i + chunk)));
        }
        const base64 = btoa(binary);
        const input: Record<string, unknown> = {
          audio: base64,
          task: task === 'translate' ? 'translate' : 'transcribe',
        };
        if (prompt) input.initial_prompt = prompt;
        const res = await run('@cf/openai/whisper-large-v3-turbo', input);
        const sttMs = Date.now() - t0;
        const info = res.transcription_info as { language?: string } | undefined;
        return Response.json({
          ok: true,
          engine: '@cf/openai/whisper-large-v3-turbo',
          task,
          sttMs,
          text: String(res.text ?? '').trim(),
          detectedLanguage: info?.language ?? 'unknown',
        });
      }

      return Response.json({ ok: false, error: `unknown engine: ${engine}` }, { status: 400 });
    } catch (error) {
      return Response.json({ ok: false, engine, sttMs: Date.now() - t0, error: String(error) }, { status: 500 });
    }
  }

  private async translateAndClean(body: {
    text?: string;
    sourceLanguage?: string;
    targetLanguage?: string;
    model?: string;
    glossary?: string[];
    fastPath?: boolean;
  }): Promise<Response> {
    const rawText = (body.text ?? '').trim();
    if (!rawText) return Response.json({ ok: false, error: 'text required' }, { status: 400 });
    const targetLanguage = body.targetLanguage ?? 'en';
    const sourceLanguage = (body.sourceLanguage ?? 'auto').toLowerCase();
    const model = body.model ?? '@cf/meta/llama-3.1-8b-instruct-fast';
    const glossary = (body.glossary ?? []).slice(0, 40);

    const t0 = Date.now();
    const isEnglishSource = sourceLanguage === 'en' || sourceLanguage === 'english';
    const hasNonAscii = /[^\x20-\x7E]/.test(rawText);
    const hasForeignMarker = /\b(mañana|manana|que|el|la|los|las|est|les|des|und|die|der|das|por|para|con|como|dime|revisa|oye|hazle|corre|antes|hacer|mais|sur|mit|bitte|pruefe|porque|servidor|porta)\b/i.test(rawText);
    const needsTranslation = targetLanguage !== 'en' || !isEnglishSource || hasNonAscii || hasForeignMarker;

    const deterministicClean = (input: string): string => {
      let s = input
        .replace(/\r?\n+/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
      s = s.replace(/^(?:(?:um+|uh+|ah+|er+|like|basically)[,\s]+)+/i, '');
      const fixes: [RegExp, string][] = [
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
      for (const [pattern, replacement] of fixes) s = s.replace(pattern, replacement);
      if (s.length > 0 && /^[a-z]/.test(s)) s = s[0].toUpperCase() + s.slice(1);
      return s.trim();
    };

    const preCleaned = needsTranslation ? rawText.replace(/\r?\n+/g, ' ').replace(/\s+/g, ' ').trim() : deterministicClean(rawText);
    const hasAmbiguity = /\b(route|root|cache|cash|their|there|they're|wait|weight|write|right|steel|steal|2,\s*2|two,\s*too|um|uh|ah|basically)\b/i.test(preCleaned);

    if (body.fastPath && !needsTranslation && !hasAmbiguity) {
      return Response.json({
        ok: true,
        model: 'deterministic-fast-path',
        mode: 'bypass',
        translateMs: Date.now() - t0,
        text: preCleaned,
      });
    }

    const run = this.env.AI.run.bind(this.env.AI) as unknown as (
      m: string,
      input: Record<string, unknown>,
    ) => Promise<Record<string, unknown>>;

    try {
      if (model === '@cf/meta/m2m100-1.2b') {
        if (!needsTranslation) {
          return Response.json({ ok: true, model, mode: 'bypass', translateMs: Date.now() - t0, text: preCleaned });
        }
        const langMap: Record<string, string> = {
          spanish: 'es', french: 'fr', german: 'de', japanese: 'ja', chinese: 'zh', portuguese: 'pt',
          es: 'es', fr: 'fr', de: 'de', ja: 'ja', zh: 'zh', pt: 'pt',
        };
        const src = langMap[sourceLanguage] ?? 'es';
        const res = await run(model, {
          text: preCleaned,
          source_lang: src,
          target_lang: targetLanguage.slice(0, 2),
        });
        return Response.json({
          ok: true,
          model,
          mode: 'nmt',
          translateMs: Date.now() - t0,
          text: deterministicClean(String(res.translated_text ?? '').trim()),
        });
      }

      const glossaryLine = glossary.length ? `Domain glossary (use exact spelling when phonetically matched): ${glossary.join(', ')}.` : '';
      const system = needsTranslation
        ? [
            `You are an exact technical translator for speech recognition transcripts. Translate <transcript> into natural, faithful ${targetLanguage === 'en' ? 'English' : targetLanguage}.`,
            'The input comes from noisy ASR and may contain phonetic mishearings of glossary terms or foreign homophones (e.g. a garbled tech term next to "database", "cluster", "Swift", or "latency"). Repair obvious phonetic ASR errors using context and the glossary.',
            'Translate ALL non-English and code-switched words. Preserve every clause, question, number, and technical term.',
            glossaryLine,
            'Return ONLY the final English text with no tags, quotes, or commentary.',
          ].filter(Boolean).join(' ')
        : [
            'You are a strict speech-recognition copy-editor. Keep every sentence, question, and clause from <transcript>.',
            'Fix ONLY: (1) remove speech fillers (um, uh, ah, like, basically), (2) repair contextually wrong ASR homophones where sound-alike words or repeated digits contradict meaning (for example: "brake/break", "peak/peek", "sent/cent", "4, 4, or 4" when contrasting homophones), (3) apply exact glossary spellings and clean punctuation.',
            'NEVER summarize, NEVER drop any clause or question, NEVER substitute synonyms for already-correct words.',
            glossaryLine,
            'Return ONLY the edited text with no tags, quotes, or commentary.',
          ].filter(Boolean).join(' ');

      const userPrompt = needsTranslation
        ? `Translate to English:\n<transcript>\n${preCleaned}\n</transcript>`
        : `Copy-edit without omitting any words:\n<transcript>\n${preCleaned}\n</transcript>`;

      const callModel = async (targetModel: string): Promise<string> => {
        const res = await run(targetModel, {
          messages: [
            { role: 'system', content: system },
            { role: 'user', content: userPrompt },
          ],
          max_tokens: 180,
          temperature: 0,
        });
        const raw =
          (typeof res.response === 'string' ? res.response : undefined) ??
          ((res.choices as { message?: { content?: string } }[] | undefined)?.[0]?.message?.content ?? '');
        return raw
          .trim()
          .replace(/^<\/?transcript>/gi, '')
          .replace(/<\/?transcript>$/gi, '')
          .replace(/^["'`]+|["'`]+$/g, '')
          .replace(/^(Output|Translation|Edited|Cleaned|English):\s*/i, '')
          .trim();
      };

      const looksStillForeign = (candidate: string): boolean => {
        if (!candidate) return true;
        if (targetLanguage !== 'en') return false;
        if (/[\u3040-\u30ff\u4e00-\u9fff\u0400-\u04ff\u0600-\u06ff]/.test(candidate)) return true;
        if (sourceLanguage !== 'en' && sourceLanguage !== 'english') {
          const glossarySet = new Set(glossary.flatMap((g) => g.toLowerCase().split(/\W+/)).filter((w) => w.length > 1));
          const toWords = (s: string) =>
            s
              .toLowerCase()
              .replace(/[^a-z0-9\u00c0-\u024f]+/g, ' ')
              .trim()
              .split(/\s+/)
              .filter((w) => w.length > 1 && !glossarySet.has(w));
          const srcWords = toWords(preCleaned);
          const outSet = new Set(toWords(candidate));
          if (srcWords.length >= 4) {
            const shared = srcWords.filter((w) => outSet.has(w)).length;
            if (shared / srcWords.length >= 0.45) return true;
          }
        }
        return false;
      };

      let usedModel = model;
      let cleaned = await callModel(model);
      if (needsTranslation && model === '@cf/meta/llama-3.1-8b-instruct-fast' && looksStillForeign(cleaned)) {
        const escalated = await callModel('@cf/meta/llama-3.3-70b-instruct-fp8-fast');
        if (escalated) {
          cleaned = escalated;
          usedModel = '@cf/meta/llama-3.3-70b-instruct-fp8-fast';
        }
      }
      const finalText = cleaned ? deterministicClean(cleaned) : preCleaned;
      return Response.json({
        ok: true,
        model: usedModel,
        mode: needsTranslation ? (usedModel === model ? 'translate' : 'translate-escalated') : 'edit',
        translateMs: Date.now() - t0,
        text: finalText,
      });
    } catch (error) {
      return Response.json({ ok: false, model, translateMs: Date.now() - t0, error: String(error) }, { status: 500 });
    }
  }

  private voiceGateway(): VoiceGateway | null {
    const token = this.gatewayToken();
    if (!this.env.LLM_GATEWAY_URL || !token) return null;
    return { root: gatewayRootOf(this.env.LLM_GATEWAY_URL), token };
  }

  private aiRun() {
    return this.env.AI.run.bind(this.env.AI) as unknown as (model: string, input: Record<string, unknown>, options?: Record<string, unknown>) => Promise<unknown>;
  }

  /** Buffered synthesis for WebSocket frames; any My AX voice model, with Aura-2 -> Aura-1 fallback. */
  private async synthesizeBuffered(text: string, model?: string | null, speaker?: string | null): Promise<{ audio: ArrayBuffer; contentType: string; ttsMs: number; model: string; speaker: string; fallbackFrom?: string }> {
    const t0 = Date.now();
    const out = await synthesizeVoice({ run: this.aiRun(), gateway: this.voiceGateway(), text, model, speaker });
    const audio = out.body instanceof ArrayBuffer ? out.body : await new Response(out.body).arrayBuffer();
    return { audio, contentType: out.contentType, ttsMs: Date.now() - t0, model: out.model, speaker: out.speaker, fallbackFrom: out.fallbackFrom };
  }

  /**
   * Streaming voice turn: tokens stream from the LLM, each clause/sentence starts TTS immediately,
   * and audio bytes are forwarded in order as they arrive (no buffering). `commit` gates output and
   * history so a speculative turn started on Flux EagerEndOfTurn can be discarded on TurnResumed.
   */
  private async runFastVoiceTurn(
    transcript: string,
    voice: { model?: string | null; speaker?: string | null },
    out: {
      start: (meta: { seq: number; text: string; contentType: string; model: string; speaker: string; ttsFirstByteMs: number; sinceTurnMs: number; fallbackFrom?: string }) => void;
      bytes: (data: Uint8Array) => void;
      end: (meta: { seq: number; bytes: number }) => void;
    },
    commit: Promise<boolean> = Promise.resolve(true),
  ): Promise<{ committed: boolean; turnId: string; reply: string; llmFirstTokenMs: number; llmMs: number; firstAudioMs: number; chunks: number; audioBytes: number }> {
    const turnId = `voice-${crypto.randomUUID().slice(0, 8)}`;
    const started = Date.now();
    const history = this.ctx.storage.kv.get<{ role: 'user' | 'assistant'; content: string }[]>('voiceHistory') ?? [];
    const interrupted = this.pendingInterruptedContext();
    const nextHistory = [...history, { role: 'user' as const, content: `${transcript}${interrupted}` }].slice(-12);
    const systemPrompt = [
      'You are t2t, Jordan\u2019s continuous voice partner running on his Cloudflare Durable Object.',
      'Reply in one or two crisp spoken sentences. No markdown, no lists, no filler.',
      'Be honest about what you know and do not fabricate tool actions.',
    ].join(' ');
    const abort = new AbortController();
    let committed: boolean | undefined;
    const dropped = () => committed === false;
    void commit.then((ok) => { committed = ok; if (!ok) abort.abort(); });
    const stream = (await this.aiRun()('@cf/meta/llama-3.1-8b-instruct-fast', {
      messages: [{ role: 'system', content: systemPrompt }, ...nextHistory],
      max_tokens: 72,
      temperature: 0.4,
      stream: true,
    })) as ReadableStream<Uint8Array>;

    let reply = '';
    let pending = '';
    let seq = 0;
    let llmFirstTokenMs = -1;
    let firstAudioMs = -1;
    let audioBytes = 0;
    let chain: Promise<void> = commit.then(() => undefined);
    const gateway = this.voiceGateway();
    const speak = (text: string) => {
      const mySeq = seq++;
      const t0 = Date.now();
      const render = synthesizeVoice({ run: this.aiRun(), gateway, text, model: voice.model, speaker: voice.speaker, signal: abort.signal })
        .then((r) => ({ r, ms: Date.now() - t0 }))
        .catch(() => null);
      chain = chain.then(async () => {
        const got = await render;
        if (!got || dropped()) return;
        const { r, ms } = got;
        out.start({ seq: mySeq, text, contentType: r.contentType, model: r.model, speaker: r.speaker, ttsFirstByteMs: ms, sinceTurnMs: Date.now() - started, fallbackFrom: r.fallbackFrom });
        let n = 0;
        const push = (u: Uint8Array) => {
          if (u.byteLength === 0) return;
          if (firstAudioMs < 0) firstAudioMs = Date.now() - started;
          n += u.byteLength;
          out.bytes(u);
        };
        if (r.body instanceof ArrayBuffer) push(new Uint8Array(r.body));
        else {
          const reader = r.body.getReader();
          for (;;) {
            if (dropped()) { await reader.cancel().catch(() => {}); break; }
            const { done, value } = await reader.read();
            if (done) break;
            push(value);
          }
        }
        audioBytes += n;
        out.end({ seq: mySeq, bytes: n });
      });
    };

    const reader = stream.getReader();
    const decoder = new TextDecoder();
    let sse = '';
    for (;;) {
      if (dropped()) { await reader.cancel().catch(() => {}); break; }
      const { done, value } = await reader.read();
      if (done) break;
      sse += decoder.decode(value, { stream: true });
      const lines = sse.split('\n');
      sse = lines.pop() ?? '';
      for (const line of lines) {
        const data = line.replace(/^data:\s*/, '').trim();
        if (!data || data === '[DONE]') continue;
        try {
          const parsed = JSON.parse(data) as { response?: string; choices?: { delta?: { content?: string } }[] };
          const token = parsed.response ?? parsed.choices?.[0]?.delta?.content ?? '';
          if (!token) continue;
          if (llmFirstTokenMs < 0) llmFirstTokenMs = Date.now() - started;
          reply += token;
          pending += token;
          for (let cut = takeSpeakable(pending, seq === 0); cut; cut = takeSpeakable(pending, seq === 0)) {
            speak(cut.chunk);
            pending = cut.rest;
          }
        } catch {}
      }
    }
    const llmMs = Date.now() - started;
    if (!dropped()) {
      if (pending.trim()) speak(pending.trim());
      reply = reply.trim() || 'Got it.';
      if (seq === 0) speak(reply);
    }
    await chain;
    const ok = (await commit) === true;
    if (ok) {
      this.ctx.storage.kv.put('voiceHistory', [...nextHistory, { role: 'assistant' as const, content: reply }].slice(-20));
      const tts = resolveVoice(voice.model, voice.speaker);
      this.saveRecord({
        turnId,
        startedAt: started,
        endedAt: Date.now(),
        input: transcript,
        status: 'done',
        reply,
        tools: [`voice-ws:flux+${tts.model.id}:${tts.speaker}`],
        draws: [],
        usd: 0,
      });
    }
    return { committed: ok, turnId, reply, llmFirstTokenMs, llmMs, firstAudioMs, chunks: seq, audioBytes };
  }

  private async handleVoiceWebSocket(request: Request): Promise<Response> {
    if (request.headers.get('upgrade') !== 'websocket') {
      return new Response('expected websocket', { status: 426 });
    }
    const url = new URL(request.url);
    const voice = resolveVoice(url.searchParams.get('model') ?? url.searchParams.get('tts'), url.searchParams.get('speaker'));
    const speaker = voice.speaker;
    const ttsModel = voice.model.id;
    const keyterms = (url.searchParams.get('keyterms') ?? '').split(',').map((k) => k.trim()).filter(Boolean).slice(0, 50);
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    server.accept();

    const run = this.env.AI.run.bind(this.env.AI) as unknown as (
      model: string,
      input: Record<string, unknown>,
      options?: Record<string, unknown>,
    ) => Promise<Response & { webSocket?: WebSocket }>;

    let fluxWs: WebSocket | undefined;
    try {
      const fluxResp = await run(
        '@cf/deepgram/flux',
        {
          encoding: 'linear16',
          sample_rate: '16000',
          eot_threshold: url.searchParams.get('eot') ?? '0.7',
          // Same turn-taking tuning as My AX: eager end-of-turn lets the reply start before the final EndOfTurn.
          eager_eot_threshold: url.searchParams.get('eager_eot') ?? '0.45',
          eot_timeout_ms: url.searchParams.get('eot_timeout_ms') ?? '1200',
          ...(keyterms.length ? { keyterm: keyterms } : {}),
        },
        { websocket: true },
      );
      fluxWs = fluxResp.webSocket;
    } catch (error) {
      server.send(JSON.stringify({ type: 'error', detail: `flux init failed: ${String(error)}` }));
    }

    let inFlight = false;
    let suppressBargeUntil = 0;
    // Speculative turn started on Flux EagerEndOfTurn; released on EndOfTurn, dropped on TurnResumed.
    let speculative: { transcript: string; resolve: (ok: boolean) => void; startedAt: number } | undefined;
    const norm = (t: string) => t.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();

    const startTurn = (transcript: string, mode: string, commit: Promise<boolean>) => {
      inFlight = true;
      const tTurn = Date.now();
      return this.runFastVoiceTurn(transcript, { model: ttsModel, speaker }, {
        start: (meta) => {
          suppressBargeUntil = Date.now() + 1500;
          server.send(JSON.stringify({ type: 'voice_audio', ...meta }));
        },
        bytes: (data) => {
          suppressBargeUntil = Date.now() + 1500;
          server.send(data);
        },
        end: (meta) => server.send(JSON.stringify({ type: 'voice_audio_end', ...meta })),
      }, commit)
        .then((result) => {
          if (!result.committed) return;
          server.send(JSON.stringify({
            type: 'voice_turn',
            mode,
            turnId: result.turnId,
            transcript,
            reply: result.reply,
            llmFirstTokenMs: result.llmFirstTokenMs,
            llmMs: result.llmMs,
            firstAudioMs: result.firstAudioMs,
            totalMs: Date.now() - tTurn,
            chunks: result.chunks,
            audioBytes: result.audioBytes,
            tts: ttsModel,
            speaker,
          }));
        })
        .catch((error) => server.send(JSON.stringify({ type: 'error', detail: String(error) })))
        .finally(() => { inFlight = false; });
    };

    const completeTranscript = async (transcript: string, mode: string) => {
      if (!transcript) return;
      if (speculative) {
        const spec = speculative;
        speculative = undefined;
        if (norm(spec.transcript) === norm(transcript)) {
          spec.resolve(true);
          server.send(JSON.stringify({ type: 'eager_commit', savedMs: Date.now() - spec.startedAt }));
          return;
        }
        spec.resolve(false);
        server.send(JSON.stringify({ type: 'eager_discard', reason: 'transcript changed' }));
        for (let i = 0; i < 50 && inFlight; i++) await new Promise((r) => setTimeout(r, 20));
      }
      if (inFlight) return;
      await startTurn(transcript, mode, Promise.resolve(true));
    };

    const beginSpeculative = (transcript: string) => {
      if (!transcript || inFlight || speculative) return;
      let resolve!: (ok: boolean) => void;
      const commit = new Promise<boolean>((r) => { resolve = r; });
      speculative = { transcript, resolve, startedAt: Date.now() };
      const timeout = setTimeout(() => { if (speculative?.resolve === resolve) { speculative = undefined; resolve(false); } }, 4000);
      void commit.finally(() => clearTimeout(timeout));
      this.ctx.waitUntil(startTurn(transcript, 'ws_flux_eager', commit));
    };

    if (fluxWs) {
      fluxWs.accept();
      server.send(JSON.stringify({ type: 'ready', stt: '@cf/deepgram/flux', tts: ttsModel, speaker }));
      fluxWs.addEventListener('message', (event) => {
        if (typeof event.data !== 'string') return;
        let msg: { type?: string; event?: string; transcript?: string };
        try {
          msg = JSON.parse(event.data);
        } catch {
          return;
        }
        const kind = msg.event ?? msg.type ?? '';
        if (kind === 'StartOfTurn' && !inFlight && !speculative && Date.now() > suppressBargeUntil) {
          server.send(JSON.stringify({ type: 'barge_in', at: Date.now() }));
          return;
        }
        if (kind === 'Update' && typeof msg.transcript === 'string' && msg.transcript.trim()) {
          server.send(JSON.stringify({ type: 'interim', transcript: msg.transcript.trim() }));
          return;
        }
        if (kind === 'EagerEndOfTurn') {
          beginSpeculative((msg.transcript ?? '').trim());
          server.send(JSON.stringify({ type: 'eager_eot', transcript: msg.transcript ?? '' }));
          return;
        }
        if (kind === 'TurnResumed') {
          if (speculative) { speculative.resolve(false); speculative = undefined; server.send(JSON.stringify({ type: 'eager_discard', reason: 'turn resumed' })); }
          return;
        }
        if (kind === 'EndOfTurn') {
          const transcript = (msg.transcript ?? '').trim();
          if (transcript) this.ctx.waitUntil(completeTranscript(transcript, 'ws_flux'));
          return;
        }
        server.send(JSON.stringify({ type: 'flux_event', kind, raw: msg }));
      });
      fluxWs.addEventListener('close', (ce) => {
        try {
          server.send(JSON.stringify({ type: 'flux_closed', code: ce.code, reason: ce.reason }));
        } catch {}
      });
    } else {
      server.send(JSON.stringify({ type: 'ready', stt: 'unavailable', tts: ttsModel, speaker }));
    }

    let audioBytesForwarded = 0;
    let audioChunksForwarded = 0;
    let lastBinaryKind = 'none';

    server.addEventListener('message', (event) => {
      if (typeof event.data !== 'string') {
        lastBinaryKind = Object.prototype.toString.call(event.data);
        const forwardBinary = async () => {
          let payload: ArrayBuffer | ArrayBufferView | null = null;
          if (event.data instanceof ArrayBuffer || ArrayBuffer.isView(event.data)) {
            payload = event.data;
          } else if (event.data && typeof (event.data as Blob).arrayBuffer === 'function') {
            payload = await (event.data as Blob).arrayBuffer();
          } else if (event.data && typeof (event.data as { byteLength?: number }).byteLength === 'number') {
            payload = new Uint8Array(event.data as ArrayBuffer);
          }
          if (!payload) return;
          try {
            fluxWs?.send(payload);
            audioBytesForwarded += payload.byteLength;
            audioChunksForwarded += 1;
          } catch (err) {
            server.send(JSON.stringify({ type: 'flux_send_error', detail: String(err) }));
          }
        };
        this.ctx.waitUntil(forwardBinary());
        return;
      }
      try {
        const parsed = JSON.parse(event.data) as { type?: string; text?: string; turnId?: string; generated?: string; heard?: string; interrupted?: boolean; interruptLatencyMs?: number; reason?: string };
        if (parsed.type === 'end_of_speech') {
          server.send(JSON.stringify({ type: 'audio_stats', chunks: audioChunksForwarded, bytes: audioBytesForwarded, kind: lastBinaryKind }));
          try {
            fluxWs?.send(JSON.stringify({ type: 'ForceEndTurn' }));
          } catch (err) {
            server.send(JSON.stringify({ type: 'flux_send_error', detail: String(err) }));
          }
        } else if (parsed.type === 'text_turn' && typeof parsed.text === 'string') {
          this.ctx.waitUntil(completeTranscript(parsed.text.trim(), 'ws_text'));
        } else if (parsed.type === 'heard_ledger' && typeof parsed.turnId === 'string') {
          this.saveHeardLedger({
            type: 'heard_ledger',
            turnId: parsed.turnId,
            generated: parsed.generated ?? '',
            heard: parsed.heard ?? '',
            interrupted: Boolean(parsed.interrupted),
            interruptLatencyMs: parsed.interruptLatencyMs ?? 0,
            reason: parsed.reason,
          });
        }
      } catch {}
    });

    server.addEventListener('close', () => {
      try {
        fluxWs?.close();
      } catch {}
    });

    return new Response(null, { status: 101, webSocket: client });
  }

  private windows(): AgentWindow[] {
    return this.ctx.storage.kv.get<AgentWindow[]>('windows') ?? [];
  }

  private saveWindows(next: AgentWindow[]): void {
    this.ctx.storage.kv.put('windows', next);
  }

  private library(): LibraryEntry[] {
    return this.ctx.storage.kv.get<LibraryEntry[]>('library') ?? this.seedLibrary();
  }

  private seedLibrary(): LibraryEntry[] {
    const seeded = this.windows().map((window) => this.entryFor(window, 'html', htmlSummary(window.html), '', undefined));
    for (const window of this.windows()) this.ctx.storage.kv.put(`library:${window.id}:html`, window.html);
    this.ctx.storage.kv.put('library', seeded);
    return seeded;
  }

  private entryFor(window: AgentWindow, kind: LibraryEntry['kind'], summary: string, ask: string, previous: LibraryEntry | undefined): LibraryEntry {
    return {
      id: window.id,
      title: window.title,
      kind,
      summary,
      ask: ask || previous?.ask || '',
      width: window.width,
      height: window.height,
      createdAt: previous?.createdAt ?? window.updatedAt,
      updatedAt: window.updatedAt,
      opens: (previous?.opens ?? 0) + 1,
      bytes: window.html.length,
    };
  }

  private remember(window: AgentWindow, kind: LibraryEntry['kind'], summary: string, source: string): void {
    const existing = this.library();
    const previous = existing.find((entry) => entry.id === window.id);
    const ask = Option.match(this.active, { onNone: () => '', onSome: (active) => active.ask });
    const entry = this.entryFor(window, kind, summary, ask, previous);
    const next = [...existing.filter((candidate) => candidate.id !== window.id), entry].sort((left, right) => right.updatedAt - left.updatedAt);
    for (const dropped of next.slice(LIBRARY_LIMIT)) {
      this.ctx.storage.kv.delete(`library:${dropped.id}:html`);
      this.ctx.storage.kv.delete(`library:${dropped.id}:source`);
    }
    this.ctx.storage.kv.put('library', next.slice(0, LIBRARY_LIMIT));
    this.ctx.storage.kv.put(`library:${window.id}:html`, window.html);
    this.ctx.storage.kv.put(`library:${window.id}:source`, source);
  }

  private reopen(id: string): AgentWindow | undefined {
    const entry = this.library().find((candidate) => candidate.id === id);
    const html = this.ctx.storage.kv.get<string>(`library:${id}:html`);
    if (entry === undefined || html === undefined) return undefined;
    const window: AgentWindow = { id, title: entry.title, html, width: entry.width, height: entry.height, updatedAt: Date.now() };
    this.saveWindows([...this.windows().filter((open) => open.id !== id), window]);
    this.ctx.storage.kv.put('library', this.library().map((candidate) => (candidate.id === id ? { ...candidate, opens: candidate.opens + 1, updatedAt: window.updatedAt } : candidate)));
    this.broadcast({ type: 'window', turnId: this.currentTurnId(), window });
    return window;
  }

  private forget(id: string): boolean {
    const existing = this.library();
    if (!existing.some((entry) => entry.id === id)) return false;
    this.ctx.storage.kv.put('library', existing.filter((entry) => entry.id !== id));
    this.ctx.storage.kv.delete(`library:${id}:html`);
    this.ctx.storage.kv.delete(`library:${id}:source`);
    return true;
  }

  private recall(ask: string): string {
    const entries = this.library();
    if (entries.length === 0) return '';
    const query = wordsOf(ask);
    const ranked = entries
      .map((entry) => ({ entry, score: relevance(entry, query) }))
      .sort((left, right) => right.score - left.score || right.entry.updatedAt - left.entry.updatedAt);
    const matches = ranked.filter((candidate) => candidate.score > 0).slice(0, RECALL_LIMIT);
    const picked = matches.length > 0 ? matches : ranked.slice(0, 3);
    const heading = matches.length > 0 ? 'Past windows that may match' : 'Most recent past windows';
    return `\n\n(${heading}, ${entries.length} saved in all: ${picked.map(({ entry }) => describeEntry(entry)).join('; ')})`;
  }

  private currentTurnId(): string {
    return Option.match(this.active, { onNone: () => 'none', onSome: (active) => active.turnId });
  }

  private windowTools() {
    return [
      defineTool({
        name: 'window_open',
        description:
          'Open or replace a floating window on the user Mac that shows a complete HTML document you write. Use it for anything visual that should stay: canvases, three.js scenes (load from https://unpkg.com or https://esm.sh), charts, notes, dashboards. The window stays open across restarts until the user or you close it. Reusing an id replaces that window.',
        parameters: Type.Object({
          id: Type.Optional(Type.String({ description: 'Short stable id such as "solar-system". Omit to create a new one.' })),
          title: Type.String(),
          html: Type.String({ description: 'A full HTML document. Inline CSS and JS. External scripts over https are allowed.' }),
          width: Type.Optional(Type.Number()),
          height: Type.Optional(Type.Number()),
        }),
        replay: 'safe',
        execute: async ({ id, title, html, width, height }) => {
          const existing = this.windows();
          const windowId = id ?? `w-${crypto.randomUUID().slice(0, 8)}`;
          const previous = existing.find((entry) => entry.id === windowId);
          const next: AgentWindow = {
            id: windowId,
            title,
            html,
            width: width ?? previous?.width ?? 640,
            height: height ?? previous?.height ?? 480,
            updatedAt: Date.now(),
          };
          this.saveWindows([...existing.filter((entry) => entry.id !== windowId), next]);
          this.remember(next, 'html', htmlSummary(html), html);
          Option.map(this.active, (active) => active.tools.push(`window_open:${windowId}`));
          this.broadcast({ type: 'window', turnId: this.currentTurnId(), window: next });
          return text(`${previous ? 'Replaced' : 'Opened'} window ${windowId} (${next.width}x${next.height}).`);
        },
      }),
      defineTool({
        name: 'window_list',
        description: 'List the windows you have open on the user Mac, with ids, titles and sizes.',
        parameters: Type.Object({}),
        replay: 'safe',
        execute: async () => {
          const open = this.windows();
          return text(open.length === 0 ? 'No windows open.' : open.map((entry) => `${entry.id} "${entry.title}" ${entry.width}x${entry.height} (${entry.html.length} chars)`).join('\n'));
        },
      }),
      defineTool({
        name: 'window_read',
        description: 'Read the source of a window, open or saved: the scene JSON for scenes, the HTML for others. Use it to edit an old window instead of writing a new one.',
        parameters: Type.Object({ id: Type.String() }),
        replay: 'safe',
        execute: async ({ id }) => {
          const source = this.ctx.storage.kv.get<string>(`library:${id}:source`) ?? this.windows().find((entry) => entry.id === id)?.html;
          return text(source ?? `No window ${id}.`);
        },
      }),
      defineTool({
        name: 'window_search',
        description: 'Search every window you have ever made, open or closed, by words in the title, contents or the request that made it. Returns ids to reopen or edit.',
        parameters: Type.Object({ query: Type.String() }),
        replay: 'safe',
        execute: async ({ query }) => {
          const words = wordsOf(query);
          const hits = this.library()
            .map((entry) => ({ entry, score: relevance(entry, words) }))
            .filter((candidate) => candidate.score > 0)
            .sort((left, right) => right.score - left.score || right.entry.updatedAt - left.entry.updatedAt)
            .slice(0, 10);
          return text(hits.length === 0 ? `No saved window matches "${query}".` : hits.map(({ entry }) => describeEntry(entry)).join('\n'));
        },
      }),
      defineTool({
        name: 'window_reopen',
        description: 'Open a saved window again exactly as it was. It costs almost nothing, so prefer it over making a new window when an old one answers the request.',
        parameters: Type.Object({ id: Type.String() }),
        replay: 'safe',
        execute: async ({ id }) => {
          const window = this.reopen(id);
          Option.map(this.active, (active) => active.tools.push(`window_reopen:${id}`));
          return text(window ? `Reopened window ${id}.` : `No saved window ${id}. Try window_search.`);
        },
      }),
      defineTool({
        name: 'scene_open',
        description: 'Open an animated explainer window from a scene description. The kit renders boxes, wires, regions, a step list and captions, and loops the steps.',
        parameters: Type.Object({
          id: Type.String({ description: 'Short stable id such as "how-auth-works".' }),
          scene: Type.Object({
            palette: Type.Optional(Type.Union([Type.Literal('night'), Type.Literal('paper')])),
            title: Type.String(),
            subtitle: Type.Optional(Type.String()),
            regions: Type.Optional(Type.Array(Type.Object({ label: Type.String(), x: Type.Number(), y: Type.Number(), w: Type.Number(), h: Type.Number() }))),
            boxes: Type.Array(Type.Object({ id: Type.String(), label: Type.String(), kicker: Type.Optional(Type.String()), x: Type.Number(), y: Type.Number(), w: Type.Number(), h: Type.Number() })),
            wires: Type.Optional(Type.Array(Type.Object({ from: Type.String(), to: Type.String(), id: Type.Optional(Type.String()), label: Type.Optional(Type.String()), route: Type.Optional(Type.Literal('below')) }))),
            steps: Type.Array(Type.Object({ label: Type.String(), caption: Type.Optional(Type.String()), lit: Type.Optional(Type.Array(Type.String())), flow: Type.Optional(Type.Array(Type.String())), ms: Type.Optional(Type.Number()) })),
          }),
        }),
        replay: 'safe',
        execute: async ({ id, scene }) => {
          const html = `<!doctype html><html><head><meta charset="utf-8"><title>${scene.title}</title><style id="kit-css"></style></head><body><script>\n${KIT_SOURCE}\ndocument.getElementById('kit-css').textContent = css;\nplay(${JSON.stringify(scene).replace(/</g, '\\u003c')});\n</script></body></html>`;
          const entry = { id, title: scene.title, html, width: 1200, height: 760, updatedAt: Date.now() };
          this.saveWindows([...this.windows().filter((existing) => existing.id !== id), entry]);
          this.remember(entry, 'scene', sceneSummary(scene), JSON.stringify(scene));
          this.broadcast({ type: 'window', turnId: this.currentTurnId(), window: entry });
          const total = scene.steps.reduce((sum, step, index) => sum + (step.ms ?? (index === scene.steps.length - 1 ? 3600 : 2200)), 0);
          return text(`Opened scene ${id}. One loop is ${Math.ceil(total / 1000)}s.`);
        },
      }),
      defineTool({
        name: 'window_record',
        description:
          'Record one of your windows to an mp4 on the user Mac. The window reloads first, so the recording starts at the beginning of your animation. Use it after window_open when the user asks for a demo, a video or a clip. Recording runs in the background; say where the file will be.',
        parameters: Type.Object({
          id: Type.String(),
          seconds: Type.Number({ description: 'Length in seconds, 2 to 30. Match one full loop of the animation.' }),
        }),
        replay: 'unsafe',
        execute: async ({ id, seconds }) => {
          if (!this.windows().some((entry) => entry.id === id)) return text(`No window ${id}. Open it with window_open first.`);
          const length = Math.min(30, Math.max(2, Math.round(seconds)));
          const path = `~/Movies/t2t/${id}-${Date.now()}.mp4`;
          this.broadcast({ type: 'window_record', turnId: this.currentTurnId(), id, seconds: length, path });
          return text(`Recording ${id} for ${length}s to ${path}.`);
        },
      }),
      defineTool({
        name: 'window_close',
        description: 'Close one of your windows on the user Mac.',
        parameters: Type.Object({ id: Type.String() }),
        replay: 'safe',
        execute: async ({ id }) => {
          const existing = this.windows();
          if (!existing.some((entry) => entry.id === id)) return text(`No window ${id}.`);
          this.saveWindows(existing.filter((entry) => entry.id !== id));
          this.broadcast({ type: 'window_close', turnId: this.currentTurnId(), id });
          return text(`Closed window ${id}. It stays saved; window_reopen brings it back.`);
        },
      }),
    ];
  }

  private tools() {
    return [
      ...this.windowTools(),
      defineTool({
        name: 'draw',
        description: 'Draw a shape on top of the user screen. kind is box, arrow, text or highlight. x, y, w, h are screen points.',
        parameters: Type.Object({
          kind: Type.Union([Type.Literal('box'), Type.Literal('arrow'), Type.Literal('text'), Type.Literal('highlight')]),
          x: Type.Number(),
          y: Type.Number(),
          w: Type.Number(),
          h: Type.Number(),
          label: Type.Optional(Type.String()),
          color: Type.Optional(Type.String()),
        }),
        replay: 'safe',
        execute: async (args) => {
          const turnId = Option.match(this.active, { onNone: () => 'none', onSome: (active) => active.turnId });
          const shape: DrawShape = { id: crypto.randomUUID(), ...args };
          Option.map(this.active, (active) => active.draws.push(shape));
          this.broadcast({ type: 'draw', turnId, shape });
          return text(`Drew ${args.kind} at ${args.x},${args.y}.`);
        },
      }),
      defineTool({
        name: 'mcp_describe',
        description: 'Read the description and JSON input schema of one local MCP tool before calling it.',
        parameters: Type.Object({ server: Type.String(), tool: Type.String() }),
        replay: 'safe',
        execute: async ({ server, tool }) => {
          const found = this.catalog.find((entry) => entry.server === server && entry.name === tool);
          if (found === undefined) return text(`No tool ${tool} on ${server}. Available: ${this.catalog.map((entry) => `${entry.server}.${entry.name}`).join(', ')}`);
          return text(`${found.description}\n\nInput schema:\n${JSON.stringify(found.inputSchema)}`);
        },
      }),
      defineTool({
        name: 'mcp_call',
        description: 'Run one local MCP tool on the user Mac. arguments must match the tool input schema.',
        parameters: Type.Object({ server: Type.String(), tool: Type.String(), arguments: Type.Optional(Type.Record(Type.String(), Type.Unknown())) }),
        replay: 'unsafe',
        execute: async ({ server, tool, arguments: args }) => {
          Option.map(this.active, (active) => active.tools.push(`${server}.${tool}`));
          const result = await this.callLocal(server, tool, args ?? {});
          const body = result.text.length > 12000 ? `${result.text.slice(0, 12000)}\n[truncated]` : result.text;
          return text(result.ok ? body : `Tool error: ${body}`);
        },
      }),
      defineTool({
        name: 'clear_screen',
        description: 'Remove every drawing from the user screen.',
        parameters: Type.Object({}),
        replay: 'safe',
        execute: async () => {
          const turnId = Option.match(this.active, { onNone: () => 'none', onSome: (active) => active.turnId });
          this.broadcast({ type: 'clear', turnId });
          return text('Cleared the screen.');
        },
      }),
    ];
  }

  private open(): Promise<Live> {
    return Option.getOrElse(this.live, () => {
      const opening = Effect.runPromise(
        Effect.gen({ self: this }, function* () {
          const models = createModels({ authContext: bindingAuthContext });
          const workersAI = cloudflareWorkersAIProvider();
          models.setProvider(workersAI);
          const gateway = gatewayProvider(this.env, () => this.gatewayToken(), (line) => console.log(line));
          models.setProvider(gateway);
          const provider = gateway.getModels().some((model) => model.id === this.env.MODEL) ? { id: GATEWAY_PROVIDER } : workersAI;
          const registry = createRegistry();
          registry.install(
            defineExtension({ name: 't2t', sections: [section('preamble', () => PROMPT, { tag: false })], tools: this.tools() }),
          );
          const storage = yield* pi('storage', () => openDurableObjectSqliteStorage(this.ctx.storage));
          const harness = yield* pi('open', async () => Harness.open(storage, { models, registry }, CONTEXT));
          const conversation = yield* pi('root', () =>
            harness.root(CONTEXT, { agent: { model: { provider: provider.id, modelId: this.env.MODEL } } }),
          );
          yield* pi('configure', () => conversation.configure({ model: { provider: provider.id, modelId: this.env.MODEL }, thinkingLevel: 'low' }, CONTEXT));
          harness.resume();
          return { harness, conversation, gateway };
        }),
      );
      this.live = Option.some(opening);
      opening.catch(() => {
        this.live = Option.none();
      });
      return opening;
    });
  }

  private runTurn(request: TurnRequest) {
    return Effect.gen({ self: this }, function* () {
      const started = Date.now();
      const active: Active = { turnId: request.turnId, ask: request.text, draws: [], tools: [] };
      this.active = Option.some(active);
      this.saveRecord({ turnId: request.turnId, startedAt: started, input: request.text, status: 'running', tools: [], draws: [], usd: 0 });
      const { harness, conversation, gateway } = yield* pi('open', () => this.open());
      // Pinned: the deploy's MODEL (gemini-4-neon) answers every turn. A model saved in the shell is ignored so an
      // old setting can't route turns to an expensive model.
      if (request.model !== undefined && request.model !== this.env.MODEL) console.log(`model pinned: ignoring requested ${request.model}, using ${this.env.MODEL}`);
      const seen: AgentEvent[] = [];
      let streamedSoFar = '';
      let broadcastLength = 0;
      let thoughtLength = 0;
      let lastBeat = 0;
      const stream = yield* pi('watch', () => watchEvents(harness, conversation.id, CONTEXT));
      stream.start(async (events) => {
        seen.push(...events);
        for (const event of events) {
          if (event.type === 'tool_execution_start') {
            lastBeat = Date.now();
            active.tools.push(event.toolName);
            this.broadcast({ type: 'tool', turnId: request.turnId, name: event.toolName });
            this.broadcast({ type: 'trace', turnId: request.turnId, kind: 'tool', text: `${event.toolName} ${traceArgs(event)}` });
          }
          if (event.type === 'tool_execution_end') {
            this.broadcast({ type: 'trace', turnId: request.turnId, kind: 'result', text: traceResult(event) });
          }
          if (event.type === 'message_end') {
            const finalThinking = (event.entry.model ?? []).flatMap((message) => (message.role === 'assistant' ? [thinkingOfMessage(message) ?? ''] : [])).join('');
            if (finalThinking.length > thoughtLength) this.broadcast({ type: 'trace', turnId: request.turnId, kind: 'thinking', text: finalThinking.slice(thoughtLength) });
            streamedSoFar = '';
            broadcastLength = 0;
            thoughtLength = 0;
            continue;
          }
          const thinking = thinkingOf(event);
          if (thinking !== undefined && thinking.length > thoughtLength) {
            this.broadcast({ type: 'trace', turnId: request.turnId, kind: 'thinking', text: thinking.slice(thoughtLength) });
            thoughtLength = thinking.length;
          }
          const known = streamedTextOf(event);
          if (known !== undefined && known.length > broadcastLength && known.startsWith(streamedSoFar.slice(0, broadcastLength))) {
            this.broadcast({ type: 'text', turnId: request.turnId, text: known.slice(broadcastLength) });
            streamedSoFar = known;
            broadcastLength = known.length;
          } else if (event.type === 'message_update') {
            const writingTool = event.changes.some((change) => change.type.startsWith('toolcall'));
            if (writingTool && Date.now() - lastBeat > 3000) {
              lastBeat = Date.now();
              this.broadcast({ type: 'tool', turnId: request.turnId, name: 'writing' });
            }
            const deltas = event.changes.flatMap((change) =>
              change.type === 'text_delta' ? [change.delta] : change.type === 'text_start' && change.block.type === 'text' ? [change.block.text] : [],
            );
            const appended = deltas.join('');
            if (appended !== '') {
              streamedSoFar += appended;
              this.broadcast({ type: 'text', turnId: request.turnId, text: appended });
              broadcastLength = streamedSoFar.length;
            }
          }
        }
      });
      const screen = request.screen === undefined ? '' : `\n\n(Screen is ${request.screen.width}x${request.screen.height} points.)`;
      this.catalog = request.tools ?? [];
      const firstSentence = (value: string) => value.split(/(?<=[.!?])\s/)[0]?.slice(0, 160) ?? '';
      const toolList =
        this.catalog.length === 0
          ? ''
          : `\n\n(Local MCP tools: ${this.catalog.map((entry) => `${entry.server}.${entry.name} — ${firstSentence(entry.description)}`).join('; ')})`;
      const recalled = this.recall(request.text);
      const heardContext = this.pendingInterruptedContext();
      const submission = yield* pi('submit', () =>
        conversation.submit({ type: 'input', content: `${request.text}${screen}${toolList}${recalled}${heardContext}`, requestId: request.turnId }, CONTEXT),
      );
      const heartbeat = setInterval(() => this.broadcast({ type: 'tool', turnId: request.turnId, name: 'writing' }), 5000);
      const settled = yield* pi('wait', () => submission.wait(CONTEXT)).pipe(Effect.ensuring(Effect.sync(() => clearInterval(heartbeat))));
      yield* Effect.promise(() => stream.stop());
      const usd = costOf(seen);
      const reply = Option.getOrElse(replyOf(seen), () => '');
      if (settled.status !== 'done') {
        return yield* Effect.fail(new HarnessFailed({ step: 'settle', reason: unansweredReason(settled) }));
      }
      this.saveRecord({
        turnId: request.turnId,
        startedAt: started,
        endedAt: Date.now(),
        input: request.text,
        status: turnNext('running', 'DONE') ?? 'done',
        reply,
        tools: active.tools,
        draws: active.draws,
        usd,
        models: modelsOf(seen),
      });
      this.broadcast({ type: 'done', turnId: request.turnId, reply, usd });
    }).pipe(
      Effect.catchTag('HarnessFailed', (failure) =>
        Effect.sync(() => {
          const active = Option.getOrUndefined(this.active);
          this.saveRecord({
            turnId: request.turnId,
            startedAt: Date.now(),
            endedAt: Date.now(),
            input: request.text,
            status: turnNext('running', 'FAILED') ?? 'failed',
            tools: active?.tools ?? [],
            draws: active?.draws ?? [],
            usd: 0,
            error: { step: failure.step, reason: failure.reason },
          });
          this.broadcast({ type: 'failed', turnId: request.turnId, step: failure.step, reason: failure.reason });
        }),
      ),
      Effect.ensuring(Effect.sync(() => {
        this.active = Option.none();
      })),
    );
  }

  private cancel(turnId: string) {
    return pi('open', () => this.open()).pipe(
      Effect.flatMap(({ conversation }) => pi('abort', () => conversation.abort(CONTEXT))),
      Effect.tap(() =>
        Effect.sync(() => {
          const record = this.records().find((existing) => existing.turnId === turnId);
          if (record !== undefined) this.saveRecord({ ...record, status: turnNext(record.status, 'CANCEL') ?? record.status, endedAt: Date.now() });
        }),
      ),
      Effect.ignore,
    );
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.endsWith('/gateway-token')) {
      if (request.method === 'PUT') {
        const token = (await request.text()).trim();
        const expires = tokenExpiry(token);
        if (expires === undefined || expires < Date.now()) return Response.json({ ok: false, error: 'token is not a live JWT' }, { status: 400 });
        if (expires > (tokenExpiry(this.gatewayToken()) ?? 0)) this.ctx.storage.kv.put('gatewayToken', token);
      }
      return Response.json({ ok: true, ...this.gatewayStatus() });
    }
    if (url.pathname.endsWith('/library')) {
      const id = url.searchParams.get('id') ?? '';
      if (request.method === 'POST') return Response.json({ ok: this.reopen(id) !== undefined });
      if (request.method === 'DELETE') return Response.json({ ok: this.forget(id) });
      const open = new Set(this.windows().map((window) => window.id));
      return Response.json({ windows: this.library().map((entry) => ({ ...entry, open: open.has(entry.id) })) });
    }
    if (url.pathname.endsWith('/turns')) {
      return new Response(encodeRecords(this.records().slice().reverse()), { headers: { 'content-type': 'application/json' } });
    }
    if (url.pathname.endsWith('/heard-ledgers')) {
      return Response.json({ ledgers: this.heardLedgers().slice().reverse() });
    }
    if (url.pathname.endsWith('/health')) {
      return Response.json({
        ok: true,
        turns: this.records().length,
        windows: this.windows().length,
        heardLedgers: this.heardLedgers().length,
        voicePipe: { stt: '@cf/deepgram/flux', tts: '@cf/deepgram/aura-2-en' },
        gateway: this.gatewayStatus(),
      });
    }
    if (url.pathname.endsWith('/transcribe')) {
      if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
      return this.transcribeAudio(request, url);
    }
    if (url.pathname.endsWith('/translate')) {
      if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
      const body = (await request.json().catch(() => ({}))) as {
        text?: string;
        sourceLanguage?: string;
        targetLanguage?: string;
        model?: string;
        glossary?: string[];
        fastPath?: boolean;
      };
      return this.translateAndClean(body);
    }
    if (url.pathname.endsWith('/voices')) {
      return Response.json({ ok: true, models: voiceCatalog(), gateway: this.voiceGateway() !== null });
    }
    if (url.pathname.endsWith('/tts')) {
      if (request.method !== 'POST') return new Response('method not allowed', { status: 405 });
      const body = (await request.json().catch(() => ({}))) as { text?: string; speaker?: string; model?: string; strict?: boolean };
      const textToSpeak = (body.text ?? '').trim();
      if (!textToSpeak) return Response.json({ ok: false, error: 'text required' }, { status: 400 });
      try {
        const out = await synthesizeVoice({ run: this.aiRun(), gateway: this.voiceGateway(), text: textToSpeak, model: body.model ?? 'aura-2', speaker: body.speaker ?? 'luna', strict: body.strict === true });
        const headers: Record<string, string> = {
          'content-type': out.contentType,
          'x-tts-ms': String(out.firstByteMs),
          'x-tts-first-byte-ms': String(out.firstByteMs),
          'x-tts-engine': out.model,
          'x-tts-model': out.model,
          'x-tts-speaker': out.speaker,
          'x-tts-streaming': out.body instanceof ArrayBuffer ? '0' : '1',
        };
        if (out.fallbackFrom) headers['x-tts-fallback-from'] = out.fallbackFrom.replace(/[^\x20-\x7e]/g, ' ');
        return new Response(out.body, { status: 200, headers });
      } catch (error) {
        return Response.json({ ok: false, error: String(error) }, { status: 502 });
      }
    }
    if (url.pathname.endsWith('/voice-ws')) {
      return this.handleVoiceWebSocket(request);
    }
    if (request.headers.get('upgrade') !== 'websocket') return new Response('expected websocket', { status: 426 });
    const pair = new WebSocketPair();
    this.ctx.acceptWebSocket(pair[1]);
    pair[1].send(JSON.stringify({ type: 'windows', turnId: 'none', windows: this.windows() }));
    return new Response(null, { status: 101, webSocket: pair[0] });
  }

  async webSocketMessage(_socket: WebSocket, message: string | ArrayBuffer): Promise<void> {
    if (typeof message !== 'string') return;
    const frame = decodeClient(message);
    if (Option.isNone(frame)) return;
    const value = frame.value;
    if (value.type === 'turn') this.ctx.waitUntil(Effect.runPromise(this.runTurn(value)));
    if (value.type === 'cancel') await Effect.runPromise(this.cancel(value.turnId));
    if (value.type === 'window_closed') this.saveWindows(this.windows().filter((entry) => entry.id !== value.id));
    if (value.type === 'mcp_result') this.pendingCalls.get(value.callId)?.({ ok: value.ok, text: value.text });
    if (value.type === 'heard_ledger') this.saveHeardLedger(value);
  }
}
