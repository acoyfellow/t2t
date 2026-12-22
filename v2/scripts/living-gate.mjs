import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  appBinaryDigest,
  appSignature,
  fetchShellJson,
  inspectSelf,
  LIVE_APP,
  RECEIPTS_DIR,
  selfFix,
  snapshotKnownGood,
  V2_ROOT,
} from '../keeper/keeper.mjs';
import { verifyDecisionLog } from '../keeper/keel.mjs';

const key = readFileSync(join(V2_ROOT, '.secrets', 'key'), 'utf8').trim();
const agent = process.env.T2T_URL ?? 'https://t2t-v2.customer0.dev';
const shell = process.env.T2T_SHELL_URL ?? 'http://127.0.0.1:5198';
const mcpHost = 'http://127.0.0.1:5196';
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const results = [];
const record = (id, name, ok, detail) => {
  results.push({ id, name, ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name} · ${detail}`);
};

const getJson = async (url, init) => {
  const res = await fetch(url, init);
  if (!res.ok) throw new Error(`${url} -> HTTP ${res.status}`);
  return res.json();
};

const mcpPost = async (path, body) =>
  getJson(`${mcpHost}/${path}`, {
    method: 'POST',
    headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });

const checkLiveHealth = async () => {
  const health = await fetchShellJson('/health');
  const ok =
    health.ok === true &&
    health.keys === true &&
    health.inputMonitoring === true &&
    health.accessibility === true &&
    typeof health.revision === 'string' &&
    health.revision.length > 0;
  record(
    'live-shell-health',
    'live shell /health reports signed permissions and revision',
    ok,
    `ok=${health.ok} rev=${health.revision} pid=${health.pid} keys=${health.keys}`,
  );
  return health;
};

const checkContinuousCallAndBargeIn = async () => {
  const started = await fetchShellJson('/call-start');
  const callStartedOk = started.ok === true && started.active === true && started.phase === 'listening' && started.micActive === true;

  const turnId = `barge-${Date.now()}`;
  const longText =
    'This is a long continuous voice reply designed to be interrupted mid sentence while the speaker is actively playing audio on macOS so we can measure real stop latency and heard prefix tracking.';
  await fetchShellJson(`/speak?turnId=${encodeURIComponent(turnId)}&text=${encodeURIComponent(longText)}`);
  await pause(650);

  const barged = await fetchShellJson('/barge-in?reason=living-gate');
  const ledger = barged.ledger;
  const bargeOk =
    Boolean(ledger) &&
    ledger.interrupted === true &&
    typeof ledger.interruptLatencyMs === 'number' &&
    ledger.interruptLatencyMs <= 100 &&
    ledger.heard.length < ledger.generated.length &&
    barged.speaking === false;

  let storedInDo = false;
  for (let i = 0; i < 12 && !storedInDo; i++) {
    await pause(400);
    const body = await getJson(`${agent}/agent/heard-ledgers`, { headers: { authorization: `Bearer ${key}` } }).catch(() => ({ ledgers: [] }));
    storedInDo = (body.ledgers ?? []).some((entry) => entry.turnId === turnId && entry.interrupted === true);
  }

  const marker = `callturn-${Date.now()}`;
  await fetchShellJson(`/call-utterance?text=${encodeURIComponent(`${marker}. Reply with two words: call works.`)}`);
  let turn;
  for (let i = 0; i < 25 && turn === undefined; i++) {
    await pause(1500);
    const turns = await getJson(`${agent}/agent/turns`, { headers: { authorization: `Bearer ${key}` } });
    turn = turns.find((t) => t.input.includes(marker) && t.status !== 'running');
  }
  const turnOk = turn?.status === 'done' && (turn.reply ?? '').length > 0;

  record(
    'continuous-call-barge-in-and-heard-ledger',
    'continuous call mode interrupts speech <=100ms, stores heard ledger in DO, and completes live turn',
    callStartedOk && bargeOk && storedInDo && turnOk,
    `started=${callStartedOk} stopMs=${ledger?.interruptLatencyMs} heard=${ledger?.heard?.length}/${ledger?.generated?.length} doLedger=${storedInDo} turn=${turn?.status}`,
  );

  const muted = await fetchShellJson('/call-mute?value=true');
  const muteOk = muted.ok === true && muted.active === true && muted.muted === true && muted.micActive === false;
  const stopped = await fetchShellJson('/call-stop');
  const stopOk = stopped.ok === true && stopped.active === false && stopped.phase === 'off' && stopped.micActive === false;

  record(
    'mute-stops-mic-capture',
    'call mute physically stops mic capture while preserving call; call stop exits cleanly',
    muteOk && stopOk,
    `mutedMic=${muted.micActive} stoppedActive=${stopped.active} stoppedMic=${stopped.micActive}`,
  );
};

const checkKeeperMcp = async () => {
  const refreshed = await mcpPost('refresh', { server: 'keeper' });
  const tools = (refreshed.tools ?? []).map((t) => t.name);
  const hasTools = ['self_inspect', 'self_fix', 'self_rollback', 'self_history'].every((name) => tools.includes(name));
  const callRes = hasTools ? await mcpPost('call', { server: 'keeper', tool: 'self_inspect', arguments: {} }) : { ok: false, text: '' };
  let parsed;
  try {
    parsed = JSON.parse(callRes.text);
  } catch {
    parsed = null;
  }
  const ok = refreshed.state === 'connected' && hasTools && callRes.ok === true && parsed?.health?.ok === true && parsed?.keelChain?.ok === true;
  record(
    'keeper-mcp-live-roundtrip',
    'keeper MCP server connects via t2t MCP host and runs self_inspect',
    ok,
    `state=${refreshed.state} tools=${tools.join(',')} chainOk=${parsed?.keelChain?.ok}`,
  );
};

const checkTamperedProofRefused = async () => {
  const beforeDigest = appBinaryDigest(LIVE_APP);
  const res = await selfFix({
    bug: 'verify fail-closed refusal on tampered Keel signature',
    tamperProof: true,
    revisionTag: `tamper-${Date.now().toString(36)}`,
  });
  const afterDigest = appBinaryDigest(LIVE_APP);
  const ok = res.promoted === false && res.refusedBeforeDeploy === true && beforeDigest === afterDigest && res.chainOk === true;
  record(
    'keel-refuses-tampered-proof',
    'Keel refuses tampered Ed25519 proof before touching live T2T.app',
    ok,
    `refused=${res.refusedBeforeDeploy} reason="${res.reason}" digestUnchanged=${beforeDigest === afterDigest} chainOk=${res.chainOk}`,
  );
};

const checkVerifiedSelfFixAndCallResume = async () => {
  const beforeSig = appSignature(LIVE_APP);
  const probeTag = `probe-${Date.now().toString(36)}`;
  await fetchShellJson('/call-start');
  await pause(400);

  const patchCommand = `node -e '
    const fs = require("node:fs");
    const p = "shell/Sources/T2T/App.swift";
    const s = fs.readFileSync(p, "utf8");
    const target = "\\"uptimeSeconds\\": Int(Date().timeIntervalSince(launchedAt)),";
    if (!s.includes(target)) process.exit(2);
    const next = s.replace(target, target + "\\n                \\"selfFixProbe\\": \\"${probeTag}\\",");
    fs.writeFileSync(p, next);
  '`;

  const res = await selfFix({
    bug: `seed and verify live selfFixProbe=${probeTag}`,
    patchCommand,
    revisionTag: `fix-${probeTag}`,
    liveAssert: (health) => ({ ok: health.selfFixProbe === probeTag, detail: `selfFixProbe=${health.selfFixProbe}` }),
  });

  const afterSig = appSignature(LIVE_APP);
  const callState = await fetchShellJson('/call-state');
  await fetchShellJson('/call-stop');

  const ok =
    res.promoted === true &&
    res.chainOk === true &&
    beforeSig === afterSig &&
    res.health?.selfFixProbe === probeTag &&
    callState.active === true &&
    typeof callState.resumedFromToken === 'string' &&
    callState.resumedFromToken.length > 0;

  record(
    'verified-self-fix-signed-restart-and-call-resume',
    'self-fix builds in isolated worktree, passes Keel signed proof, keeps cert, restarts, and resumes active call',
    ok,
    `promoted=${res.promoted} sigSame=${beforeSig === afterSig} probe=${res.health?.selfFixProbe} callResumed=${callState.active} spore=${res.portable?.spore?.detail ?? 'n/a'}`,
  );
};

const checkBrokenCandidateAutoRollback = async () => {
  const knownGoodDigest = appBinaryDigest(LIVE_APP);
  const res = await selfFix({
    bug: 'deliberately fail live /health to prove automatic rollback',
    breakLiveHealth: true,
    revisionTag: `broken-${Date.now().toString(36)}`,
  });
  const liveDigest = appBinaryDigest(LIVE_APP);
  const liveHealth = await fetchShellJson('/health');
  const ok =
    res.promoted === false &&
    res.rolledBack === true &&
    res.chainOk === true &&
    liveDigest === knownGoodDigest &&
    liveHealth.ok === true;

  record(
    'broken-candidate-auto-rollback',
    'candidate that fails live /health automatically rolls back to known-good T2T.app',
    ok,
    `rolledBack=${res.rolledBack} restoredDigestMatch=${liveDigest === knownGoodDigest} liveOk=${liveHealth.ok} chainOk=${res.chainOk}`,
  );
};

const restoreBaselineBuild = () => {
  execFileSync(join(V2_ROOT, 'scripts', 'build-shell.sh'), { cwd: V2_ROOT, stdio: 'ignore' });
  snapshotKnownGood();
};

await checkLiveHealth();
snapshotKnownGood();
await checkContinuousCallAndBargeIn();
await checkKeeperMcp();
await checkTamperedProofRefused();
await checkVerifiedSelfFixAndCallResume();
await checkBrokenCandidateAutoRollback();

const chain = verifyDecisionLog();
record('keel-decision-chain-valid', 'Keel hash-chained decision log verifies end-to-end', chain.ok === true && chain.count >= 4, `count=${chain.count} ok=${chain.ok}`);

mkdirSync(RECEIPTS_DIR, { recursive: true });
const summaryPath = join(RECEIPTS_DIR, 'living-gate-latest.json');
const summary = {
  at: new Date().toISOString(),
  passed: results.filter((r) => r.ok).length,
  total: results.length,
  results,
  self: await inspectSelf(),
};
writeFileSync(summaryPath, `${JSON.stringify(summary, null, 2)}\n`);

const statusPath = join(V2_ROOT, 'notebook', 'status.json');
if (existsSync(statusPath)) {
  const status = JSON.parse(readFileSync(statusPath, 'utf8'));
  status.lastRunAt = summary.at;
  status.proven = results.filter((r) => r.ok).map((r) => ({ claim: r.id, receipt: 'notebook/receipts/living-gate-latest.json', detail: r.detail }));
  status.unproven = results.filter((r) => !r.ok).map((r) => r.id);
  writeFileSync(statusPath, `${JSON.stringify(status, null, 2)}\n`);
}

restoreBaselineBuild();
execFileSync('pkill', ['-f', 'T2T.app/Contents/MacOS/T2T'], { stdio: 'ignore' });
await pause(700);
execFileSync('open', [LIVE_APP]);
for (let i = 0; i < 20 && !(await fetchShellJson('/health').then((h) => h.ok, () => false)); i++) await pause(500);

console.log(`${summary.passed}/${summary.total} living checks pass · receipt ${summaryPath}`);
process.exit(summary.passed === summary.total ? 0 : 1);
