// Anthropic signs every `thinking` block and binds it to the exact request prefix (system prompt, tools, earlier
// messages) it was produced under. The agent keeps one long-lived conversation in the Durable Object and replays
// stored thinking blocks on every turn, while the prefix keeps moving (model switch per turn, local MCP tool list,
// prompt changes on deploy). Anthropic then rejects the whole turn with
//   400 invalid_request_error: messages.N.content.0: Invalid `signature` in `thinking` block.
//   The block is bound to a different conversation.
// and every later turn fails the same way, so the conversation is wedged.
//
// Fix, applied to every Anthropic Messages request on the way out:
// 1. Strip thinking blocks from completed turns. Anthropic ignores them anyway; only the assistant turns of the
//    tool loop in progress (after the last real user message) must keep theirs.
// 2. If Anthropic still returns that 400, retry once with every thinking block removed and extended thinking
//    turned off for that one request, so a turn never wedges.

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type Block = { type?: string; [key: string]: Json | undefined };
type Message = { role?: string; content?: Json };

const THINKING = new Set(['thinking', 'redacted_thinking']);

const isThinking = (block: Json): boolean =>
  typeof block === 'object' && block !== null && !Array.isArray(block) && THINKING.has(String((block as Block).type));

const isRealUserMessage = (message: Message): boolean => {
  if (message.role !== 'user') return false;
  if (!Array.isArray(message.content)) return true;
  return message.content.some((block) => !(typeof block === 'object' && block !== null && !Array.isArray(block) && (block as Block).type === 'tool_result'));
};

const withoutThinking = (message: Message): Message => {
  if (message.role !== 'assistant' || !Array.isArray(message.content)) return message;
  const kept = message.content.filter((block) => !isThinking(block));
  if (kept.length === message.content.length) return message;
  return { ...message, content: kept.length > 0 ? kept : [{ type: 'text', text: '(no reply)' }] };
};

export type Sanitized = { body: Record<string, unknown>; removed: number };

const countThinking = (messages: Message[]) =>
  messages.reduce((sum, message) => sum + (message.role === 'assistant' && Array.isArray(message.content) ? message.content.filter(isThinking).length : 0), 0);

// Keep thinking only in the tool loop in progress; `all` drops every thinking block and disables thinking.
export const sanitizeThinking = (body: Record<string, unknown>, all = false): Sanitized => {
  const messages = Array.isArray(body.messages) ? (body.messages as Message[]) : [];
  let lastReal = -1;
  messages.forEach((message, index) => {
    if (isRealUserMessage(message)) lastReal = index;
  });
  const next = messages.map((message, index) => (all || index < lastReal ? withoutThinking(message) : message));
  const removed = countThinking(messages) - countThinking(next);
  const out: Record<string, unknown> = { ...body, messages: next };
  if (all && 'thinking' in out) {
    delete out.thinking;
  }
  return { body: out, removed };
};

export const isBindingError = (status: number, text: string): boolean =>
  status === 400 && /Invalid `?signature`? in `?thinking`? block|bound to a different conversation/i.test(text);

const MESSAGES_URL = /\/anthropic(\/v1)?\/messages(\?|$)/;

const urlOf = (input: RequestInfo | URL): string => (input instanceof Request ? input.url : String(input));

export type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export const thinkingSafeFetch =
  (inner: Fetch, log: (line: string) => void = () => undefined): Fetch =>
  async (input, init) => {
    if (!MESSAGES_URL.test(urlOf(input)) || (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase() !== 'POST') return inner(input, init);
    const request = new Request(input, init);
    const raw = await request.text();
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      return inner(request.url, { method: 'POST', headers: request.headers, body: raw, signal: request.signal });
    }
    const headers = new Headers(request.headers);
    headers.delete('content-length');
    const send = (body: Record<string, unknown>) => inner(request.url, { method: 'POST', headers, body: JSON.stringify(body), signal: request.signal });
    const first = sanitizeThinking(parsed);
    if (first.removed > 0) log(`thinking-binding: dropped ${first.removed} thinking block(s) from completed turns`);
    const response = await send(first.body);
    if (response.status !== 400) return response;
    const text = await response.clone().text();
    if (!isBindingError(response.status, text)) return response;
    const retry = sanitizeThinking(parsed, true);
    log(`thinking-binding: 400 signature mismatch; retrying without thinking (dropped ${retry.removed})`);
    return send(retry.body);
  };

let installed = false;

// Wrap globalThis.fetch once; the Anthropic SDK client picks it up when pi-ai creates it.
export const installThinkingSafeFetch = (log?: (line: string) => void): void => {
  if (installed) return;
  installed = true;
  globalThis.fetch = thinkingSafeFetch(globalThis.fetch.bind(globalThis), log);
};
