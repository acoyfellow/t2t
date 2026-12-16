import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as Alchemy from 'alchemy';
import * as Cloudflare from 'alchemy/Cloudflare';
import * as Effect from 'effect/Effect';
import * as Redacted from 'effect/Redacted';
import type { Agent } from './worker/src/agent.ts';

const readSecretOr = (file: string, fallback: () => string) => {
  const full = join(import.meta.dirname, '.secrets', file);
  return existsSync(full) ? readFileSync(full, 'utf8').trim() : fallback();
};

const key = readFileSync(join(import.meta.dirname, '.secrets', 'key'), 'utf8').trim();
const gatewayUrl = readSecretOr('gateway.url', () => (process.env.LLM_GATEWAY_URL ?? '').trim());
const gatewayToken = readSecretOr('opencode.token', () => {
  if (process.env.LLM_GATEWAY_TOKEN) return process.env.LLM_GATEWAY_TOKEN.trim();
  const accessApp = (process.env.LLM_GATEWAY_ACCESS_APP ?? gatewayUrl).trim();
  if (!accessApp) throw new Error('Set .secrets/opencode.token or LLM_GATEWAY_TOKEN');
  return execFileSync('cloudflared', ['access', 'token', '-app', accessApp], { encoding: 'utf8' }).trim();
});

export default Alchemy.Stack(
  't2t-v2',
  { providers: Cloudflare.providers(), state: Alchemy.localState() },
  Effect.gen(function* () {
    const worker = yield* Cloudflare.Worker('worker', {
      name: 't2t-v2',
      main: './worker/src/index.ts',
      compatibility: { date: '2026-09-30', flags: ['nodejs_compat'] },
      workersDev: false,
      domain: 't2t-v2.customer0.dev',
      env: {
        AGENT: Cloudflare.DurableObject<Agent>('Agent'),
        AI: Cloudflare.Workers.AI('AI'),
        GATEWAY: 'default',
        MODEL: 'claude-opus-5-5',
        LLM_GATEWAY_URL: gatewayUrl,
        LLM_GATEWAY_TOKEN: Redacted.make(gatewayToken),
        T2T_KEY: Redacted.make(key),
      },
    });
    return { url: worker.url };
  }),
);
