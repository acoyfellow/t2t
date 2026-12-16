import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PolicyHost } from './policy-host.mjs';

test('PolicyHost loads transforms, hot-reloads valid updates, and keeps last-known-good on syntax error', () => {
  const dir = mkdtempSync(join(tmpdir(), 't2t-policy-'));
  const file = join(dir, 't2t.config.mjs');
  try {
    const host = new PolicyHost(file);
    host.ensureTemplate();
    const r1 = host.reload();
    assert.equal(r1.ok, true);
    const cleaned = host.applyTransforms('Um, check the deploy');
    assert.equal(cleaned.text, 'check the deploy');
    assert.deepEqual(cleaned.applied, ['trim-filler']);

    writeFileSync(
      file,
      `({
        wakeWords: ['t2t', 'jarvis'],
        ambientLatchMs: 60000,
        transforms: [{ id: 'upper', apply: (t) => t.toUpperCase() }],
      })`,
    );
    const r2 = host.reload();
    assert.equal(r2.ok, true);
    assert.equal(host.applyTransforms('hello').text, 'HELLO');
    assert.deepEqual(host.current.wakeWords, ['t2t', 'jarvis']);

    writeFileSync(file, '({ broken syntax !!!');
    const r3 = host.reload();
    assert.equal(r3.ok, false);
    assert.equal(r3.usedFallback, true);
    assert.equal(host.applyTransforms('still good').text, 'STILL GOOD');
    assert.ok(host.status().lastError);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
