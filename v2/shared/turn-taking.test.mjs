import { test } from 'node:test';
import assert from 'node:assert/strict';
import { computeEndpointDelayMs, createAmbientState, stepAmbient } from './turn-taking.mjs';

test('semantic endpoint delay separates complete, mid-thought, and neutral speech', () => {
  assert.equal(computeEndpointDelayMs('Check the deploy status.'), 350);
  assert.equal(computeEndpointDelayMs('Is the build green?'), 350);
  assert.equal(computeEndpointDelayMs('I think we should use Rune because'), 1600);
  assert.equal(computeEndpointDelayMs('Wait um'), 1600);
  assert.equal(computeEndpointDelayMs('deploy worker'), 700);
  assert.equal(computeEndpointDelayMs(''), 700);
});

test('ambient state machine latches on wake word, expires to standby, and respects mute', () => {
  const s0 = createAmbientState(45_000, ['t2t', 'blue']);
  const r1 = stepAmbient(s0, 'just talking to myself', 1000);
  assert.equal(r1.action, 'ignore');
  assert.equal(r1.next.mode, 'standby');

  const r2 = stepAmbient(r1.next, 'Hey t2t, check health', 2000);
  assert.equal(r2.action, 'respond');
  assert.equal(r2.cleanedText, 'check health');
  assert.equal(r2.next.mode, 'active');

  const r3 = stepAmbient(r2.next, 'and check the receipts too', 10_000);
  assert.equal(r3.action, 'respond');
  assert.equal(r3.cleanedText, 'and check the receipts too');

  const r4 = stepAmbient(r3.next, 'background chatter after latch expired', 100_000);
  assert.equal(r4.action, 'ignore');
  assert.equal(r4.next.mode, 'standby');

  const r5 = stepAmbient(r3.next, 't2t, mute', 12_000);
  assert.equal(r5.next.mode, 'muted');
  const r6 = stepAmbient(r5.next, 't2t, check health', 13_000);
  assert.equal(r6.action, 'ignore');

  const r7 = stepAmbient(r6.next, 't2t, resume', 14_000);
  assert.equal(r7.next.mode, 'active');
});

test('ambient state machine joins and drops agents', () => {
  const s0 = createAmbientState();
  const joined = stepAmbient(s0, 'Hey blue, pull keeper into this call', 1000);
  assert.equal(joined.action, 'join_agent');
  assert.equal(joined.targetAgent, 'keeper');
  assert.deepEqual(joined.next.joinedAgents, ['keeper']);

  const dropped = stepAmbient(joined.next, 'thanks keeper, you can drop off', 2000);
  assert.equal(dropped.action, 'leave_agent');
  assert.deepEqual(dropped.next.joinedAgents, []);
});
