import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { makeKeyPair, signProof, verifySignedProof } from '/Users/jcoeyman/cloudflare/keel/src/signed-proof.ts';
import { makeProof } from '/Users/jcoeyman/cloudflare/keel/src/proof.ts';
import { DecisionLog, verifyChain } from '/Users/jcoeyman/cloudflare/keel/src/decision.ts';

const root = join(import.meta.dirname, '..');
export const KEYRING_PATH = join(root, '.secrets', 'keeper-keyring.json');
export const DECISION_LOG_PATH = join(root, 'notebook', 'receipts', 'keel-decisions.jsonl');

export function loadOrCreateKeyring(keyringPath = KEYRING_PATH) {
  if (existsSync(keyringPath)) {
    return JSON.parse(readFileSync(keyringPath, 'utf8'));
  }
  const pair = makeKeyPair();
  const keyring = {
    createdAt: new Date().toISOString(),
    activeKeyId: pair.keyId,
    keys: {
      [pair.keyId]: {
        keyId: pair.keyId,
        publicPem: pair.publicPem,
        privatePem: pair.privatePem,
      },
    },
  };
  mkdirSync(dirname(keyringPath), { recursive: true, mode: 0o700 });
  writeFileSync(keyringPath, `${JSON.stringify(keyring, null, 2)}\n`, { mode: 0o600 });
  return keyring;
}

export function trustedPublicKeys(keyring = loadOrCreateKeyring()) {
  const trusted = {};
  for (const [id, entry] of Object.entries(keyring.keys)) {
    trusted[id] = entry.publicPem;
  }
  return trusted;
}

export function mintSignedProof({ artifactDigest, verifier = 't2t-keeper-verifier', policy = 't2t-v2-living-v1', result, evidence }, keyring = loadOrCreateKeyring()) {
  const proof = makeProof({ artifactDigest, verifier, policy, result, evidence });
  const active = keyring.keys[keyring.activeKeyId];
  return signProof(proof, active.keyId, active.privatePem);
}

export function verifyCandidateProof(signedProof, expectedArtifactDigest, trusted = trustedPublicKeys()) {
  return verifySignedProof(signedProof, expectedArtifactDigest, trusted);
}

export function readDecisionRecords(logPath = DECISION_LOG_PATH) {
  if (!existsSync(logPath)) return [];
  const raw = readFileSync(logPath, 'utf8').trim();
  if (!raw) return [];
  return raw.split('\n').filter(Boolean).map((line) => JSON.parse(line));
}

export function appendDecisionRecords(entries, logPath = DECISION_LOG_PATH) {
  const existing = readDecisionRecords(logPath);
  const log = new DecisionLog();
  for (const record of existing) log.records.push(record);
  const added = entries.map((entry) => log.append(entry));
  const check = verifyChain(log.records);
  if (!check.ok) {
    throw new Error(`keel decision chain broken at index ${check.brokenIndex}`);
  }
  mkdirSync(dirname(logPath), { recursive: true });
  writeFileSync(logPath, `${log.records.map((r) => JSON.stringify(r)).join('\n')}\n`);
  return { added, total: log.records.length, chainOk: check.ok };
}

export function verifyDecisionLog(logPath = DECISION_LOG_PATH) {
  const records = readDecisionRecords(logPath);
  const check = verifyChain(records);
  return { records, count: records.length, ...check };
}
