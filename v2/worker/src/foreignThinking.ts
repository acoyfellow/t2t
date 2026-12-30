// A thinking block is only meaningful to the exact provider+model that produced it: Anthropic signatures are bound
// to that model's request prefix, Gemini thought signatures to that model. The agent keeps one long-lived
// conversation across model switches (claude-opus-5-6 -> gemini-4-neon), so stored history carries thinking
// blocks from other models. pi-ai's converters either replay them (Anthropic: 400 "Invalid `signature` in
// `thinking` block") or turn them into plain assistant text (Gemini: old private reasoning reads as something the
// assistant said). Strip them before any API converter sees the context. thinkingBinding.ts still covers
// same-model Anthropic replays and the 400 retry.
import type { ProviderStreams } from '@earendil-works/pi-ai';

type Block = { type: string };
type AnyMessage = { role: string; content?: unknown; provider?: string; model?: string };
type Ctx = Parameters<ProviderStreams['stream']>[1];
type ModelRef = { provider: string; id: string };

const isThinking = (block: unknown) =>
  typeof block === 'object' && block !== null && ((block as Block).type === 'thinking' || (block as Block).type === 'redacted_thinking');

export const stripForeignThinking = <C extends { messages: readonly unknown[] }>(model: ModelRef, context: C): { context: C; removed: number } => {
  let removed = 0;
  const messages = context.messages.map((raw) => {
    const message = raw as AnyMessage;
    if (message.role !== 'assistant' || !Array.isArray(message.content)) return raw;
    if (message.provider === model.provider && message.model === model.id) return raw;
    const kept = message.content.filter((block) => !isThinking(block));
    if (kept.length === message.content.length) return raw;
    removed += message.content.length - kept.length;
    return { ...message, content: kept.length > 0 ? kept : [{ type: 'text', text: '' }] };
  });
  return removed === 0 ? { context, removed } : { context: { ...context, messages } as C, removed };
};

export const withForeignThinkingStripped = (
  api: ProviderStreams,
  extra: { apiKey?: string; log?: (line: string) => void } = {},
): ProviderStreams => {
  const prep = <O extends { apiKey?: string } | undefined>(model: ModelRef, context: Ctx, options: O) => {
    const { context: next, removed } = stripForeignThinking(model, context);
    if (removed > 0) extra.log?.(`foreign-thinking: dropped ${removed} block(s) from other models before ${model.id}`);
    const opts = extra.apiKey !== undefined && options?.apiKey === undefined ? ({ ...options, apiKey: extra.apiKey } as O) : options;
    return [next, opts] as const;
  };
  return {
    ...api,
    stream: (model, context, options) => api.stream(model, ...prep(model, context, options)),
    streamSimple: (model, context, options) => api.streamSimple(model, ...prep(model, context, options)),
  };
};
