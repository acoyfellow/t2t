import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

const SPORE_BIN = '/Users/jcoeyman/cloudflare/spore/bin/spore.mjs';
const SPORE_CONFIG = join(homedir(), '.spore', 'config.json');

export function inspectSporeAvailability() {
  const binExists = existsSync(SPORE_BIN);
  let config = null;
  if (existsSync(SPORE_CONFIG)) {
    try {
      config = JSON.parse(readFileSync(SPORE_CONFIG, 'utf8'));
    } catch {
      config = null;
    }
  }
  const hasToken = Boolean(process.env.SPORE_TOKEN || config?.token);
  const url = process.env.SPORE_URL || config?.url || 'https://spore.customer0.dev';
  return {
    available: binExists,
    authenticated: hasToken,
    url,
    binPath: SPORE_BIN,
  };
}

export async function runPortableLane(candidateV2Dir) {
  const startedAt = Date.now();
  const checks = [];

  try {
    const tscBin = join(candidateV2Dir, 'node_modules', '.bin', 'tsc');
    execFileSync(tscBin, ['-p', '.'], { cwd: candidateV2Dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    checks.push({ name: 'typecheck', ok: true });
  } catch (error) {
    checks.push({ name: 'typecheck', ok: false, detail: String(error.stderr || error.stdout || error.message).slice(0, 400) });
  }

  try {
    const out = execFileSync(process.execPath, ['--test', join(candidateV2Dir, 'shared', 'machines.test.mjs')], {
      cwd: candidateV2Dir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const passLine = out.split('\n').find((line) => line.includes('pass ')) ?? 'passed';
    checks.push({ name: 'machines-test', ok: true, detail: passLine.trim() });
  } catch (error) {
    checks.push({ name: 'machines-test', ok: false, detail: String(error.stderr || error.message).slice(0, 400) });
  }

  const sporeInfo = inspectSporeAvailability();
  let sporeResult = {
    ...sporeInfo,
    used: false,
    reachable: false,
    detail: sporeInfo.authenticated ? 'ready' : 'not authenticated locally (~/.spore/config.json missing token); ran portable checks locally',
  };

  try {
    const res = await fetch(sporeInfo.url, { signal: AbortSignal.timeout(4000) });
    sporeResult.reachable = res.status < 500;
    if (!sporeInfo.authenticated) {
      sporeResult.detail = `${sporeInfo.url} reachable (HTTP ${res.status}); local ~/.spore/config.json token not set, ran portable checks locally`;
    }
  } catch (error) {
    sporeResult.detail = `spore unreachable (${error.message}); ran portable checks locally`;
  }

  if (sporeInfo.available && sporeInfo.authenticated) {
    try {
      const out = execFileSync(process.execPath, [SPORE_BIN, 'spores', '--url', sporeInfo.url], {
        encoding: 'utf8',
        timeout: 10000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      sporeResult.used = true;
      sporeResult.detail = out.trim().slice(0, 240) || 'spore connected';
    } catch (error) {
      sporeResult.detail = `spore cli check failed: ${String(error.stderr || error.message).slice(0, 200)}`;
    }
  }

  return {
    ok: checks.every((c) => c.ok),
    durationMs: Date.now() - startedAt,
    checks,
    spore: sporeResult,
  };
}
