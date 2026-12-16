import { createHash, randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { appendDecisionRecords, loadOrCreateKeyring, mintSignedProof, trustedPublicKeys, verifyCandidateProof, verifyDecisionLog } from './keel.mjs';
import { runPortableLane } from './spore-lane.mjs';

export const V2_ROOT = join(import.meta.dirname, '..');
export const REPO_ROOT = join(V2_ROOT, '..');
export const KEEPER_DIR = join(V2_ROOT, '.tmp', 'keeper');
export const KNOWN_GOOD_APP = join(KEEPER_DIR, 'known-good', 'T2T.app');
export const STATE_PATH = join(KEEPER_DIR, 'state.json');
export const RESUME_PATH = join(KEEPER_DIR, 'resume.json');
export const RECEIPTS_DIR = join(V2_ROOT, 'notebook', 'receipts');
export const LIVE_APP = join(V2_ROOT, 'dist', 'T2T.app');
export const INSTALLED_APP = '/Applications/T2T.app';
export const SHELL_URL = process.env.T2T_SHELL_URL ?? 'http://127.0.0.1:5198';

function syncInstalledApp() {
  if (!existsSync(INSTALLED_APP)) return;
  rmSync(INSTALLED_APP, { recursive: true, force: true });
  cpSync(LIVE_APP, INSTALLED_APP, { recursive: true });
}

const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export function sha256File(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

export function appBinaryDigest(appPath) {
  return sha256File(join(appPath, 'Contents', 'MacOS', 'T2T'));
}

export function appSignature(appPath) {
  const out = execFileSync('codesign', ['-d', '-r-', appPath], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  return out.trim().split('\n').at(-1) ?? '';
}

export function currentGitRevision(cwd = REPO_ROOT) {
  return execFileSync('git', ['rev-parse', '--short', 'HEAD'], { cwd, encoding: 'utf8' }).trim();
}

export function readKeeperState() {
  if (!existsSync(STATE_PATH)) return { knownGood: null, current: null, history: [] };
  return JSON.parse(readFileSync(STATE_PATH, 'utf8'));
}

function writeKeeperState(state) {
  mkdirSync(KEEPER_DIR, { recursive: true });
  writeFileSync(STATE_PATH, `${JSON.stringify(state, null, 2)}\n`);
}

function writeReceipt(prefix, payload) {
  mkdirSync(RECEIPTS_DIR, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const file = join(RECEIPTS_DIR, `${stamp}-${prefix}.json`);
  writeFileSync(file, `${JSON.stringify(payload, null, 2)}\n`);
  return file;
}

export async function fetchShellJson(path) {
  const res = await fetch(`${SHELL_URL}${path}`, { signal: AbortSignal.timeout(3000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

export async function waitForLiveHealth(timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  let lastError = 'no response';
  while (Date.now() < deadline) {
    try {
      const health = await fetchShellJson('/health');
      if (health && typeof health.pid === 'number') return health;
    } catch (error) {
      lastError = error.message;
    }
    await pause(300);
  }
  return { ok: false, error: lastError };
}

export async function restartLiveApp() {
  try {
    execFileSync('pkill', ['-f', 'T2T.app/Contents/MacOS/T2T'], { stdio: 'ignore' });
  } catch {}
  await pause(700);
  syncInstalledApp();
  execFileSync('open', ['-g', existsSync(INSTALLED_APP) ? INSTALLED_APP : LIVE_APP]);
  return waitForLiveHealth(15000);
}

export function snapshotKnownGood() {
  if (!existsSync(LIVE_APP)) throw new Error(`live app missing at ${LIVE_APP}`);
  mkdirSync(join(KEEPER_DIR, 'known-good'), { recursive: true });
  rmSync(KNOWN_GOOD_APP, { recursive: true, force: true });
  cpSync(LIVE_APP, KNOWN_GOOD_APP, { recursive: true });
  const entry = {
    revision: currentGitRevision(),
    bundlePath: KNOWN_GOOD_APP,
    binarySha256: appBinaryDigest(KNOWN_GOOD_APP),
    signature: appSignature(KNOWN_GOOD_APP),
    capturedAt: new Date().toISOString(),
  };
  const state = readKeeperState();
  state.knownGood = entry;
  if (!state.current) state.current = { ...entry, bundlePath: LIVE_APP };
  writeKeeperState(state);
  return entry;
}

export async function inspectSelf() {
  const state = readKeeperState();
  const health = await fetchShellJson('/health').catch((error) => ({ ok: false, error: error.message }));
  const callState = await fetchShellJson('/call-state').catch((error) => ({ active: false, error: error.message }));
  const chain = verifyDecisionLog();
  const liveDigest = existsSync(LIVE_APP) ? appBinaryDigest(LIVE_APP) : null;
  const liveSig = existsSync(LIVE_APP) ? appSignature(LIVE_APP) : null;
  return {
    health,
    callState,
    liveBinarySha256: liveDigest,
    liveSignature: liveSig,
    knownGood: state.knownGood,
    current: state.current,
    keelChain: { ok: chain.ok, count: chain.count, brokenIndex: chain.brokenIndex },
  };
}

function overlayWorkingTreeIntoCandidate(candidateV2Dir) {
  const items = ['shared', 'shell/Sources', 'shell/Package.swift', 'shell/Resources', 'scripts', 'worker', 'ui/src', 'bridge', 'keeper', 'package.json', 'tsconfig.json'];
  for (const rel of items) {
    const src = join(V2_ROOT, rel);
    const dst = join(candidateV2Dir, rel);
    if (!existsSync(src)) continue;
    rmSync(dst, { recursive: true, force: true });
    cpSync(src, dst, { recursive: true });
  }
  const secretsDst = join(candidateV2Dir, '.secrets');
  rmSync(secretsDst, { recursive: true, force: true });
  symlinkSync(join(V2_ROOT, '.secrets'), secretsDst);
  const nmDst = join(candidateV2Dir, 'node_modules');
  rmSync(nmDst, { recursive: true, force: true });
  symlinkSync(join(V2_ROOT, 'node_modules'), nmDst);
  mkdirSync(join(candidateV2Dir, '.tmp'), { recursive: true });
}

export function createCandidateWorkspace(id) {
  const candidatesRoot = join(KEEPER_DIR, 'candidates');
  mkdirSync(candidatesRoot, { recursive: true });
  const wtDir = join(candidatesRoot, id);
  rmSync(wtDir, { recursive: true, force: true });
  execFileSync('git', ['worktree', 'add', '--detach', wtDir, 'HEAD'], { cwd: REPO_ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
  const candidateV2 = join(wtDir, 'v2');
  overlayWorkingTreeIntoCandidate(candidateV2);
  return { wtDir, candidateV2 };
}

export function cleanupCandidateWorkspace(wtDir) {
  try {
    execFileSync('git', ['worktree', 'remove', '--force', wtDir], { cwd: REPO_ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
  } catch {
    rmSync(wtDir, { recursive: true, force: true });
  }
}

export async function verifyCandidate(candidateV2, { revisionTag, testCommand, expectedSignature } = {}) {
  const portable = await runPortableLane(candidateV2);
  if (!portable.ok) {
    return { ok: false, stage: 'portable', portable };
  }
  const env = { ...process.env };
  if (revisionTag) env.T2T_REVISION = revisionTag;
  try {
    execFileSync(join(candidateV2, 'scripts', 'build-shell.sh'), { cwd: candidateV2, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (error) {
    return { ok: false, stage: 'swift-build', portable, error: String(error.stderr || error.message).slice(0, 600) };
  }
  const candidateApp = join(candidateV2, 'dist', 'T2T.app');
  const signature = appSignature(candidateApp);
  const signatureOk =
    signature.includes('identifier "dev.coey.t2t"') &&
    signature.includes('certificate leaf = H"') &&
    (!expectedSignature || signature === expectedSignature);
  if (!signatureOk) {
    return { ok: false, stage: 'codesign', portable, signature, expectedSignature };
  }

  let customTest = { ran: false, ok: true };
  if (testCommand) {
    try {
      const out = execFileSync('/bin/zsh', ['-lc', testCommand], { cwd: candidateV2, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
      customTest = { ran: true, ok: true, output: out.trim().slice(0, 300) };
    } catch (error) {
      return { ok: false, stage: 'custom-test', portable, error: String(error.stderr || error.message).slice(0, 500) };
    }
  }

  const binaryDigest = appBinaryDigest(candidateApp);
  const keyring = loadOrCreateKeyring();
  const evidence = JSON.stringify({
    revisionTag: revisionTag ?? currentGitRevision(),
    signatureOk,
    portableChecks: portable.checks,
    spore: portable.spore,
    customTest,
  });
  const signedProof = mintSignedProof({ artifactDigest: binaryDigest, result: 'pass', evidence }, keyring);
  return {
    ok: true,
    candidateApp,
    binaryDigest,
    signature,
    portable,
    customTest,
    signedProof,
  };
}

export async function activateAndVerifyLive({
  candidateApp,
  binaryDigest,
  signedProof,
  revisionTag,
  resumeMessage = 'Self-fix verified. I am back online.',
  speakResume = false,
  liveAssert,
  trustedKeysOverride,
  subject = 't2t-self-fix',
}) {
  const state = readKeeperState();
  const knownGood = state.knownGood ?? snapshotKnownGood();
  const trusted = trustedKeysOverride ?? trustedPublicKeys();
  const admission = verifyCandidateProof(signedProof, binaryDigest, trusted);

  if (!admission.admitted) {
    const logResult = appendDecisionRecords([
      { subject, action: 'verify-proof', argsRef: revisionTag, outcome: 'deny', reason: admission.reason },
    ]);
    const receipt = writeReceipt('keel-refused', {
      at: new Date().toISOString(),
      subject,
      revisionTag,
      binaryDigest,
      admitted: false,
      reason: admission.reason,
      chainOk: logResult.chainOk,
    });
    return { promoted: false, rolledBack: false, refusedBeforeDeploy: true, reason: admission.reason, receipt, chainOk: logResult.chainOk };
  }

  const beforeCall = await fetchShellJson('/call-state').catch(() => ({ active: false }));
  const resumeToken = randomUUID().slice(0, 12);
  mkdirSync(KEEPER_DIR, { recursive: true });
  writeFileSync(
    RESUME_PATH,
    `${JSON.stringify({ token: resumeToken, wasCallActive: Boolean(beforeCall.active), message: resumeMessage, speak: speakResume, at: Date.now() }, null, 2)}\n`,
  );

  rmSync(LIVE_APP, { recursive: true, force: true });
  cpSync(candidateApp, LIVE_APP, { recursive: true });

  const health = await restartLiveApp();
  await pause(1200);
  const liveSig = existsSync(LIVE_APP) ? appSignature(LIVE_APP) : '';
  const baseHealthy =
    health.ok === true &&
    health.keys === true &&
    health.inputMonitoring === true &&
    health.accessibility === true &&
    health.resumedFromToken === resumeToken &&
    liveSig === knownGood.signature;

  let customLiveOk = true;
  let customLiveDetail = 'none';
  if (baseHealthy && typeof liveAssert === 'function') {
    try {
      const check = await liveAssert(health);
      customLiveOk = Boolean(check?.ok ?? check);
      customLiveDetail = check?.detail ?? String(customLiveOk);
    } catch (error) {
      customLiveOk = false;
      customLiveDetail = error.message;
    }
  }

  if (baseHealthy && customLiveOk) {
    const promotedEntry = {
      revision: revisionTag,
      bundlePath: LIVE_APP,
      binarySha256: binaryDigest,
      signature: liveSig,
      promotedAt: new Date().toISOString(),
      proofKeyId: signedProof.keyId,
    };
    const nextState = readKeeperState();
    nextState.current = promotedEntry;
    nextState.history = [...(nextState.history ?? []), { outcome: 'promoted', ...promotedEntry }].slice(-50);
    writeKeeperState(nextState);
    snapshotKnownGood();
    const logResult = appendDecisionRecords([
      { subject, action: 'deploy', argsRef: revisionTag, outcome: 'allow', reason: `deployed digest ${binaryDigest.slice(0, 12)}` },
      { subject, action: 'promote', argsRef: revisionTag, outcome: 'approve', reason: `keel verified and live health passed (${customLiveDetail})` },
    ]);
    const receipt = writeReceipt('self-fix-promoted', {
      at: new Date().toISOString(),
      subject,
      revisionTag,
      binaryDigest,
      signature: liveSig,
      resumeToken,
      health,
      customLiveDetail,
      signedProof,
      chainOk: logResult.chainOk,
    });
    return { promoted: true, rolledBack: false, health, resumeToken, binaryDigest, signature: liveSig, receipt, chainOk: logResult.chainOk };
  }

  const failureReason = !baseHealthy
    ? `live health failed: ok=${health.ok} keys=${health.keys} resumed=${health.resumedFromToken === resumeToken} sigMatch=${liveSig === knownGood.signature} err=${health.error ?? 'none'}`
    : `live assert failed: ${customLiveDetail}`;

  rmSync(LIVE_APP, { recursive: true, force: true });
  cpSync(KNOWN_GOOD_APP, LIVE_APP, { recursive: true });
  const rollbackToken = randomUUID().slice(0, 12);
  writeFileSync(
    RESUME_PATH,
    `${JSON.stringify({ token: rollbackToken, wasCallActive: Boolean(beforeCall.active), message: 'Candidate failed health check. Rolled back to known-good version.', speak: false, at: Date.now() }, null, 2)}\n`,
  );
  const restoredHealth = await restartLiveApp();
  await pause(800);
  const restoredDigest = appBinaryDigest(LIVE_APP);
  const logResult = appendDecisionRecords([
    { subject, action: 'deploy', argsRef: revisionTag, outcome: 'allow', reason: `deployed candidate ${binaryDigest.slice(0, 12)}` },
    { subject, action: 'promote', argsRef: revisionTag, outcome: 'deny', reason: failureReason },
    { subject, action: 'rollback', argsRef: knownGood.revision, outcome: 'allow', reason: `restored known-good ${restoredDigest.slice(0, 12)}` },
  ]);
  const nextState = readKeeperState();
  nextState.history = [
    ...(nextState.history ?? []),
    { outcome: 'rolled-back', revision: revisionTag, reason: failureReason, restoredDigest, at: new Date().toISOString() },
  ].slice(-50);
  writeKeeperState(nextState);
  const receipt = writeReceipt('self-fix-rollback', {
    at: new Date().toISOString(),
    subject,
    revisionTag,
    candidateDigest: binaryDigest,
    failureReason,
    restoredDigest,
    restoredHealth,
    chainOk: logResult.chainOk,
  });
  return {
    promoted: false,
    rolledBack: true,
    reason: failureReason,
    restoredDigest,
    restoredHealth,
    receipt,
    chainOk: logResult.chainOk,
  };
}

export async function rollbackToKnownGood(reason = 'manual rollback') {
  const state = readKeeperState();
  if (!state.knownGood || !existsSync(KNOWN_GOOD_APP)) {
    throw new Error('no known-good snapshot exists');
  }
  rmSync(LIVE_APP, { recursive: true, force: true });
  cpSync(KNOWN_GOOD_APP, LIVE_APP, { recursive: true });
  const token = randomUUID().slice(0, 12);
  writeFileSync(
    RESUME_PATH,
    `${JSON.stringify({ token, wasCallActive: false, message: 'Rolled back to known-good version.', speak: false, at: Date.now() }, null, 2)}\n`,
  );
  const health = await restartLiveApp();
  const restoredDigest = appBinaryDigest(LIVE_APP);
  const logResult = appendDecisionRecords([
    { subject: 't2t-rollback', action: 'rollback', argsRef: state.knownGood.revision, outcome: 'allow', reason },
  ]);
  const receipt = writeReceipt('manual-rollback', {
    at: new Date().toISOString(),
    knownGood: state.knownGood,
    restoredDigest,
    health,
    chainOk: logResult.chainOk,
  });
  return { ok: health.ok === true, restoredDigest, health, receipt, chainOk: logResult.chainOk };
}

export async function selfFix({
  bug,
  patchCommand,
  testCommand,
  liveAssert,
  revisionTag,
  usePi = false,
  speakResume = false,
  tamperProof = false,
  breakLiveHealth = false,
}) {
  const state = readKeeperState();
  const knownGood = state.knownGood ?? snapshotKnownGood();
  const id = `cand-${Date.now().toString(36)}-${randomUUID().slice(0, 4)}`;
  const tag = revisionTag ?? `${currentGitRevision()}-${id}`;
  const { wtDir, candidateV2 } = createCandidateWorkspace(id);

  try {
    if (patchCommand) {
      execFileSync('/bin/zsh', ['-lc', patchCommand], { cwd: candidateV2, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    } else if (usePi) {
      const prompt = [
        `You are fixing a reported bug in t2t v2 inside this isolated candidate directory: ${candidateV2}.`,
        `Bug report: ${bug}`,
        'Make the minimal real fix, do not add source-code comments, and ensure swift build and npm run typecheck succeed.',
      ].join('\n');
      execFileSync('pi', ['-p', '--no-session', prompt], { cwd: candidateV2, encoding: 'utf8', timeout: 180000, stdio: ['ignore', 'pipe', 'pipe'] });
    }

    if (breakLiveHealth) {
      const appPath = join(candidateV2, 'shell', 'Sources', 'T2T', 'App.swift');
      const source = readFileSync(appPath, 'utf8');
      const broken = source.replace(
        '"ok": keysListening && Keys.inputMonitoringGranted(prompt: false) && Paste.trusted(prompt: false),',
        '"ok": false,',
      );
      if (broken === source) throw new Error('failed to inject broken health probe');
      writeFileSync(appPath, broken);
    }

    const verified = await verifyCandidate(candidateV2, {
      revisionTag: tag,
      testCommand,
      expectedSignature: knownGood.signature,
    });
    if (!verified.ok) {
      const logResult = appendDecisionRecords([
        { subject: 't2t-self-fix', action: 'verify-candidate', argsRef: tag, outcome: 'deny', reason: `candidate failed at ${verified.stage}` },
      ]);
      const receipt = writeReceipt('candidate-failed', { at: new Date().toISOString(), bug, tag, verified, chainOk: logResult.chainOk });
      return { promoted: false, rolledBack: false, stage: verified.stage, verified, receipt, chainOk: logResult.chainOk };
    }

    const proof = tamperProof
      ? { ...verified.signedProof, signature: Buffer.from('tampered-signature').toString('base64') }
      : verified.signedProof;

    const activation = await activateAndVerifyLive({
      candidateApp: verified.candidateApp,
      binaryDigest: verified.binaryDigest,
      signedProof: proof,
      revisionTag: tag,
      resumeMessage: `Fixed: ${bug}. Back online on ${tag}.`,
      speakResume,
      liveAssert,
    });
    return { ...activation, tag, portable: verified.portable };
  } finally {
    cleanupCandidateWorkspace(wtDir);
  }
}

export function keeperHistory() {
  const state = readKeeperState();
  const chain = verifyDecisionLog();
  return {
    knownGood: state.knownGood,
    current: state.current,
    history: state.history ?? [],
    keelChain: { ok: chain.ok, count: chain.count, brokenIndex: chain.brokenIndex, recent: chain.records.slice(-15) },
  };
}
