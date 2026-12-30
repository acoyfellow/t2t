import assert from 'node:assert/strict';
import { test } from 'node:test';
import { stripForeignThinking, withForeignThinkingStripped } from './foreignThinking.ts';

const neon = { provider: 't2t-opencode', id: 'gemini-4-neon' };
const opus = (content: unknown[]) => ({ role: 'assistant', provider: 't2t-opencode', model: 'claude-opus-5-6', content });
const mine = (content: unknown[]) => ({ role: 'assistant', provider: 't2t-opencode', model: 'gemini-4-neon', content });
const think = { type: 'thinking', thinking: 'old', thinkingSignature: 'sig' };

test('drops thinking from other models, keeps text and tool calls', () => {
  const ctx = { messages: [{ role: 'user', content: 'a' }, opus([think, { type: 'text', text: 'A' }, { type: 'toolCall', id: 't', name: 'look', arguments: {} }]), { role: 'user', content: 'b' }] };
  const { context, removed } = stripForeignThinking(neon, ctx);
  assert.equal(removed, 1);
  assert.deepEqual((context.messages[1] as { content: { type: string }[] }).content.map((b) => b.type), ['text', 'toolCall']);
  assert.equal((ctx.messages[1] as { content: unknown[] }).content.length, 3, 'input not mutated');
});

test('keeps thinking produced by the same model', () => {
  const ctx = { messages: [mine([think, { type: 'text', text: 'A' }])] };
  const { context, removed } = stripForeignThinking(neon, ctx);
  assert.equal(removed, 0);
  assert.equal(context, ctx);
});

test('thinking-only message from another model stays a valid assistant turn', () => {
  const { context } = stripForeignThinking(neon, { messages: [opus([think, { type: 'redacted_thinking', data: 'x' }])] });
  assert.deepEqual((context.messages[0] as { content: unknown }).content, [{ type: 'text', text: '' }]);
});

test('wrapper strips before the API sees the context and injects the gateway api key', () => {
  const seen: { ctx: unknown; opts: unknown }[] = [];
  const fake = { stream: (_m: unknown, ctx: unknown, opts: unknown) => (seen.push({ ctx, opts }), 'S'), streamSimple: (_m: unknown, ctx: unknown, opts: unknown) => (seen.push({ ctx, opts }), 'SS') };
  const lines: string[] = [];
  const api = withForeignThinkingStripped(fake as never, { apiKey: 'gateway', log: (l) => lines.push(l) });
  const out = api.streamSimple(neon as never, { messages: [opus([think, { type: 'text', text: 'A' }])] } as never, { headers: { a: 'b' } } as never);
  assert.equal(out, 'SS');
  assert.deepEqual(JSON.stringify(seen[0].ctx).includes('"thinking"'), false);
  assert.deepEqual(seen[0].opts, { headers: { a: 'b' }, apiKey: 'gateway' });
  assert.match(lines[0], /dropped 1 block/);
});
