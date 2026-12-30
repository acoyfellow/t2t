import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isBindingError, sanitizeThinking, thinkingSafeFetch } from './thinkingBinding.ts';

// The exact error Jordan hit on work (2026-12-30 11:28).
const BINDING_400 = JSON.stringify({
  type: 'error',
  error: {
    type: 'invalid_request_error',
    message:
      'messages.10.content.0: Invalid `signature` in `thinking` block. The block is bound to a different conversation. Remove the block, or set `thinking.block_binding.prefix_mismatch_behavior` to "drop_block". That setting requires the `thinking-binding-controls-2026-08-01` value in the `anthropic-beta` header',
  },
});

const think = (n: number) => ({ type: 'thinking', thinking: `t${n}`, signature: `sig-from-old-prefix-${n}` });

// History like the agent DO replays: two finished turns (with signed thinking), then a tool loop in progress.
const body = () => ({
  model: 'claude-opus-5-6',
  thinking: { type: 'enabled', budget_tokens: 1024 },
  messages: [
    { role: 'user', content: [{ type: 'text', text: 'what is on my screen' }] },
    { role: 'assistant', content: [think(1), { type: 'text', text: 'A terminal.' }] },
    { role: 'user', content: [{ type: 'text', text: 'open settings' }] },
    { role: 'assistant', content: [think(2), { type: 'redacted_thinking', data: 'x' }, { type: 'tool_use', id: 'a', name: 'hand', input: {} }] },
    { role: 'user', content: [{ type: 'tool_result', tool_use_id: 'a', content: 'ok' }] },
    { role: 'assistant', content: [think(3), { type: 'text', text: 'Done.' }] },
    { role: 'user', content: [{ type: 'text', text: 'say build passed' }] },
    { role: 'assistant', content: [think(4), { type: 'tool_use', id: 'b', name: 'look', input: {} }] },
    { role: 'user', content: [{ type: 'tool_result', tool_use_id: 'b', content: 'img' }] },
  ],
});

const thinkingIn = (messages: { role: string; content: { type: string }[] }[]) =>
  messages.flatMap((m, i) => m.content.filter((b) => b.type === 'thinking' || b.type === 'redacted_thinking').map(() => i));

test('recognises the exact production 400', () => {
  assert.equal(isBindingError(400, BINDING_400), true);
  assert.equal(isBindingError(400, '{"error":{"message":"max_tokens too large"}}'), false);
  assert.equal(isBindingError(500, BINDING_400), false);
});

test('drops thinking from completed turns, keeps the tool loop in progress', () => {
  const { body: out, removed } = sanitizeThinking(body());
  assert.equal(removed, 4);
  assert.deepEqual(thinkingIn(out.messages as never), [7]);
  assert.deepEqual(out.thinking, { type: 'enabled', budget_tokens: 1024 });
  // tool_use / text blocks survive
  assert.equal((out.messages as never as { content: { type: string }[] }[])[3].content[0].type, 'tool_use');
});

test('all=true removes every thinking block and disables thinking', () => {
  const { body: out } = sanitizeThinking(body(), true);
  assert.deepEqual(thinkingIn(out.messages as never), []);
  assert.equal('thinking' in out, false);
});

test('assistant message that was only thinking stays valid', () => {
  const { body: out } = sanitizeThinking({ messages: [{ role: 'user', content: 'a' }, { role: 'assistant', content: [think(9)] }, { role: 'user', content: 'b' }] });
  assert.deepEqual((out.messages as never as { content: unknown }[])[1].content, [{ type: 'text', text: '(no reply)' }]);
});

// Fake Anthropic: rejects any request still carrying a thinking block signed under the old prefix.
const fakeAnthropic = (calls: Record<string, unknown>[]) => async (_input: RequestInfo | URL, init?: RequestInit) => {
  const sent = JSON.parse(String(init?.body)) as { messages: { content: { type: string; signature?: string }[] }[] };
  calls.push(sent);
  const stale = sent.messages.findIndex((m) => Array.isArray(m.content) && m.content.some((b) => b.type === 'thinking' && b.signature?.startsWith('sig-from-old-prefix')));
  if (stale >= 0) return new Response(BINDING_400, { status: 400, headers: { 'content-type': 'application/json' } });
  return new Response('event: message_stop\ndata: {}\n\n', { status: 200, headers: { 'content-type': 'text/event-stream' } });
};

const URL_ = 'https://opencode.cloudflare.dev/anthropic/v1/messages';

test('reproduces the wedge without the fix', async () => {
  const calls: Record<string, unknown>[] = [];
  const res = await fakeAnthropic(calls)(URL_, { method: 'POST', body: JSON.stringify(body()) });
  assert.equal(res.status, 400);
  assert.match(await res.text(), /Invalid `signature` in `thinking` block/);
});

test('fix: retry without thinking recovers the turn (in-progress loop block also stale)', async () => {
  const calls: Record<string, unknown>[] = [];
  const lines: string[] = [];
  const f = thinkingSafeFetch(fakeAnthropic(calls), (l) => lines.push(l));
  const res = await f(URL_, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body()) });
  assert.equal(res.status, 200);
  assert.equal(calls.length, 2);
  assert.equal('thinking' in calls[1], false);
  assert.match(lines.join('\n'), /retrying without thinking/);
});

test('fix: one request when only completed turns carry stale thinking', async () => {
  const calls: Record<string, unknown>[] = [];
  const b = body();
  b.messages[7].content[0] = { type: 'thinking', thinking: 'fresh', signature: 'valid-current' };
  const res = await thinkingSafeFetch(fakeAnthropic(calls))(URL_, { method: 'POST', body: JSON.stringify(b) });
  assert.equal(res.status, 200);
  assert.equal(calls.length, 1);
});

test('leaves non-Anthropic and non-POST requests untouched', async () => {
  const seen: string[] = [];
  const inner = async (input: RequestInfo | URL, init?: RequestInit) => (seen.push(`${String(input)} ${init?.body ?? ''}`), new Response('ok'));
  const f = thinkingSafeFetch(inner);
  await f('https://example.com/openai/v1/chat/completions', { method: 'POST', body: '{"messages":[]}' });
  await f(URL_, { method: 'GET' });
  assert.deepEqual(seen, ['https://example.com/openai/v1/chat/completions {"messages":[]}', `${URL_} `]);
});
