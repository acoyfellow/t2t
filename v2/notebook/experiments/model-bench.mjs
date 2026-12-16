import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

const V2_ROOT = join(import.meta.dirname, '..', '..');
const key = readFileSync(join(V2_ROOT, '.secrets', 'key'), 'utf8').trim();
const agentHttp = process.env.T2T_URL ?? 'https://t2t-v2.customer0.dev';
const shell = process.env.T2T_SHELL_URL ?? 'http://127.0.0.1:5198';
const models = ['claude-haiku-5-5', 'gpt-6-luna', 'claude-sonnet-5-5', 'claude-opus-5-5'];
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const getJson = async (url, init) => {
  const res = await fetch(url, init);
  if (!res.ok) throw new Error(`${url} -> HTTP ${res.status}`);
  return res.json();
};

const waitTurn = async (marker, timeoutMs = 45000) => {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const turns = await getJson(`${agentHttp}/agent/turns`, { headers: { authorization: `Bearer ${key}` } });
    const found = turns.find((t) => t.input.includes(marker) && t.status !== 'running');
    if (found) return found;
    await pause(500);
  }
  return null;
};

const runCase = async (model, kind, prompt) => {
  await fetch(`${shell}/set?key=model&value=${encodeURIComponent(model)}`);
  await pause(350);
  const marker = `mb-${kind}-${Date.now().toString(36)}`;
  const t0 = Date.now();
  await fetch(`${shell}/hold?mode=agent&seconds=0.15&text=${encodeURIComponent(`${marker}. ${prompt}`)}`);
  const turn = await waitTurn(marker);
  const wallMs = Date.now() - t0;
  return {
    model,
    kind,
    status: turn?.status ?? 'timeout',
    wallMs,
    serverMs: turn?.endedAt && turn?.startedAt ? turn.endedAt - turn.startedAt : null,
    usd: turn?.usd ?? 0,
    tools: turn?.tools ?? [],
    reply: (turn?.reply ?? '').slice(0, 120),
    error: turn?.error ?? null,
  };
};

const originalModel = (await getJson(`${shell}/state`)).model ?? 'gpt-6-luna';
const rows = [];

try {
  for (const model of models) {
    const simple = await runCase(model, 'simple', 'Reply in one short spoken sentence: what is 17 times 6?');
    console.log(`${model.padEnd(18)} simple  status=${simple.status} serverMs=${simple.serverMs} usd=$${simple.usd.toFixed(5)} reply="${simple.reply}"`);
    rows.push(simple);

    const tool = await runCase(
      model,
      'tool',
      'Call mcp_call on server keeper tool self_inspect with {}. Then say in one short sentence whether health ok is true.',
    );
    console.log(`${model.padEnd(18)} tool    status=${tool.status} serverMs=${tool.serverMs} usd=$${tool.usd.toFixed(5)} tools=${tool.tools.join(',')} reply="${tool.reply}"`);
    rows.push(tool);
  }
} finally {
  await fetch(`${shell}/set?key=model&value=${encodeURIComponent(originalModel)}`);
}

const outDir = join(V2_ROOT, 'notebook', 'receipts');
mkdirSync(outDir, { recursive: true });
const receiptPath = join(outDir, 'model-bench-latest.json');
writeFileSync(receiptPath, `${JSON.stringify({ at: new Date().toISOString(), rows }, null, 2)}\n`);
console.log(`saved ${receiptPath}`);
