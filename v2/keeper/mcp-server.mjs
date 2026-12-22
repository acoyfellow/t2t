import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { inspectSelf, keeperHistory, rollbackToKnownGood, selfFix, snapshotKnownGood } from './keeper.mjs';
import { PolicyHost } from '../policy/policy-host.mjs';

const policyHost = new PolicyHost();
policyHost.ensureTemplate();
policyHost.reload();

const server = new McpServer({ name: 't2t-keeper', version: '0.0.1' });

const asText = (value) => ({ content: [{ type: 'text', text: JSON.stringify(value, null, 2) }] });

server.tool(
  'self_inspect',
  'Inspect the running t2t binary, health, call state, signing identity, known-good snapshot, and Keel decision chain.',
  {},
  async () => asText(await inspectSelf()),
);

server.tool(
  'self_fix',
  'Diagnose and repair a bug in t2t inside an isolated candidate worktree, verify with Keel Ed25519 signed proof, restart T2T.app, resume the conversation, and auto-rollback if live health fails.',
  {
    bug: z.string().describe('Plain description of the bug to fix in t2t.'),
    patchCommand: z.string().optional().describe('Optional shell command to apply a deterministic fix in the candidate worktree.'),
    testCommand: z.string().optional().describe('Optional verification command that must exit 0 inside the candidate worktree.'),
    usePi: z.boolean().optional().describe('Run ephemeral Pi inside the isolated candidate worktree when no patchCommand is supplied.'),
    speakResume: z.boolean().optional().describe('Speak the resume line after restart.'),
  },
  async ({ bug, patchCommand, testCommand, usePi, speakResume }) =>
    asText(await selfFix({ bug, patchCommand, testCommand, usePi: usePi ?? !patchCommand, speakResume: speakResume ?? true })),
);

server.tool(
  'self_rollback',
  'Restore the last known-good signed T2T.app snapshot, restart it, and verify live health.',
  { reason: z.string().optional() },
  async ({ reason }) => asText(await rollbackToKnownGood(reason ?? 'voice rollback request')),
);

server.tool(
  'self_snapshot',
  'Capture the currently running verified T2T.app as the known-good rollback snapshot.',
  {},
  async () => asText(snapshotKnownGood()),
);

server.tool(
  'self_history',
  'Return t2t self-repair history and verify the Keel hash-chained decision log.',
  {},
  async () => asText(keeperHistory()),
);

server.tool(
  'policy_status',
  'Reload and inspect the hot-reloadable ~/.config/t2t/t2t.config.mjs voice policy, active transforms, and Hex local API detection.',
  {},
  async () => {
    policyHost.reload();
    return asText(policyHost.status());
  },
);

server.tool(
  'policy_apply',
  'Run the current hot-reloadable t2t.config.mjs transcript transforms on text without rebuilding T2T.app.',
  { text: z.string() },
  async ({ text }) => {
    policyHost.reload();
    return asText({ ...policyHost.applyTransforms(text), status: policyHost.status() });
  },
);

const transport = new StdioServerTransport();
await server.connect(transport);
